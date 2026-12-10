"""API routes for evidence collector configuration and management.

All endpoints require admin authentication. Credentials are never returned
from any endpoint (not even masked). Credential updates are logged to the
audit trail via the existing PostgreSQL audit triggers on the
collector_config table.
"""

import uuid
from datetime import datetime, timezone

from flask import Blueprint, g, jsonify, request

from app.auth import require_admin, require_api_key
from app.models import db
from app.models.collector_config import CollectorConfig
from app.models.collector_run import CollectorRun
from app.security import csrf_exempt
from app.services import collector_triggers, rate_limit
from app.services.collector_encryption import (
    CollectorEncryptionError,
    encrypt_credentials,
)
from app.services.scheduler import (
    ActiveRunConflict,
    enqueue_collector_run,
    next_run_time,
    parse_cron,
)
from app.services.credential_resolver import (
    CredentialResolutionError,
    CredentialResolver,
    SUPPORTED_MODES,
)
from app.services.permission_prober import PermissionProber
from collectors.http_json_collector import validate_settings as validate_http_json_settings
from collectors.registry import get_collector_class

collectors_api_bp = Blueprint("collectors_api", __name__)


KNOWN_COLLECTOR_NAMES = {"aws", "git", "http_json", "platform", "policy", "vendor"}


def _next_run_iso(config: CollectorConfig) -> str | None:
    if not config.enabled:
        return None
    upcoming = next_run_time(config.schedule_cron)
    return upcoming.isoformat() if upcoming else None


def _serialize_config(config: CollectorConfig) -> dict:
    """Serialize a CollectorConfig for API responses. Never includes credentials."""
    return {
        "id": config.id,
        "name": config.name,
        "enabled": config.enabled,
        "credential_mode": config.credential_mode,
        "has_stored_credentials": config.encrypted_credentials is not None,
        "config": config.config or {},
        "schedule_cron": config.schedule_cron,
        "last_run_at": config.last_run_at.isoformat() if config.last_run_at else None,
        "next_run_at": _next_run_iso(config),
        "last_run_status": config.last_run_status,
        "permission_check_at": (
            config.permission_check_at.isoformat() if config.permission_check_at else None
        ),
        "permission_check_result": config.permission_check_result,
        "created_at": config.created_at.isoformat() if config.created_at else None,
        "updated_at": config.updated_at.isoformat() if config.updated_at else None,
    }


def _serialize_run(run: CollectorRun) -> dict:
    return {
        "id": run.id,
        "collector_config_id": run.collector_config_id,
        "triggered_by_team_member_id": run.triggered_by_team_member_id,
        "trigger_type": run.trigger_type,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "status": run.status,
        "evidence_count": run.evidence_count,
        "check_pass_count": run.check_pass_count,
        "check_fail_count": run.check_fail_count,
        "error_message": run.error_message,
    }


def _http_json_problems(existing: CollectorConfig | None, data: dict, credential_mode: str) -> list[str]:
    """Validation problems of the ``http_json`` setup this request would leave stored."""
    from app.services.collector_encryption import decrypt_credentials

    config = data["config"] if "config" in data else (existing.config if existing else None)
    credentials = data.get("credentials")
    if credentials is None:
        try:
            credentials = decrypt_credentials(existing.encrypted_credentials) if existing else {}
        except CollectorEncryptionError:
            return ["the stored credentials cannot be read; send credentials again"]
    elif not isinstance(credentials, dict):
        return ["credentials must be an object"]
    # Stored credentials stay only while the mode keeps them.
    if credential_mode in ("task_role", "none"):
        credentials = {}
    return validate_http_json_settings(
        config, credential_mode, set(credentials), credentials.get("signing_private_key"))


@collectors_api_bp.route("/collectors/environment", methods=["GET"])
@require_api_key
@require_admin
def detect_environment():
    """Detect the running environment (ECS/EC2/other) and current AWS identity.

    Used by the setup wizard to pre-fill sensible defaults.
    ---
    responses:
      200:
        description: Environment detection result
    """
    import os

    env_info = {
        "is_ecs": bool(os.environ.get("ECS_CONTAINER_METADATA_URI_V4")),
        "is_ec2": False,  # probed below
        "default_region": os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"),
        "identity": None,
        "account_id": None,
    }

    try:
        from app.services.aws_session import get_session, runtime_role_arn

        session = get_session()
        env_info["runtime_role_arn"] = runtime_role_arn()
        sts = session.client("sts")
        caller = sts.get_caller_identity()
        env_info["identity"] = caller.get("Arn")
        env_info["account_id"] = caller.get("Account")
        env_info["default_region"] = env_info["default_region"] or session.region_name
    except Exception as exc:  # noqa: BLE001
        env_info["error"] = str(exc)

    return jsonify(env_info), 200


@collectors_api_bp.route("/collectors", methods=["GET"])
@require_api_key
@require_admin
def list_collectors():
    """List all configured collectors.
    ---
    responses:
      200:
        description: List of collector configs
    """
    configs = CollectorConfig.query.order_by(CollectorConfig.name).all()
    return jsonify([_serialize_config(c) for c in configs]), 200


@collectors_api_bp.route("/collectors/<name>", methods=["GET"])
@require_api_key
@require_admin
def get_collector(name):
    """Get a single collector config by name (credentials never returned).
    ---
    parameters:
      - name: name
        in: path
        type: string
        required: true
    responses:
      200:
        description: Collector config
      404:
        description: Not found
    """
    config = CollectorConfig.query.filter_by(name=name).first()
    if not config:
        return jsonify({"error": f"No collector named {name}"}), 404
    return jsonify(_serialize_config(config)), 200


@collectors_api_bp.route("/collectors/<name>/configure", methods=["POST"])
@require_api_key
@require_admin
def configure_collector(name):
    """Create or update a collector config.

    Request body:
        {
          "credential_mode": "task_role | task_role_assume | access_keys | none",
          "credentials": { ... },       # optional, mode-dependent
          "config": { ... },            # optional, non-secret config
          "schedule_cron": "0 6 * * 1", # optional
          "enabled": true               # optional, default false
        }
    ---
    responses:
      200:
        description: Updated config
      400:
        description: Validation error
    """
    if name not in KNOWN_COLLECTOR_NAMES:
        return jsonify({"error": f"Unknown collector: {name}"}), 400

    data = request.get_json() or {}
    credential_mode = data.get("credential_mode", "task_role")
    if credential_mode not in SUPPORTED_MODES:
        return jsonify({"error": f"Invalid credential_mode: {credential_mode}"}), 400

    existing = CollectorConfig.query.filter_by(name=name).first()
    if name == "http_json":
        problems = _http_json_problems(existing, data, credential_mode)
        if problems:
            return jsonify({"error": "Invalid http_json configuration", "problems": problems[:20]}), 400

    config = existing
    if not config:
        config = CollectorConfig(id=str(uuid.uuid4()), name=name)
        db.session.add(config)

    config.credential_mode = credential_mode
    if "config" in data:
        config.config = data["config"]
    if "schedule_cron" in data:
        cron = (data["schedule_cron"] or "").strip() or None
        if cron and parse_cron(cron) is None:
            db.session.rollback()
            return jsonify({"error": f"Invalid cron expression: {cron}"}), 400
        config.schedule_cron = cron
    if "enabled" in data:
        config.enabled = bool(data["enabled"])

    # Handle credentials: only encrypt and store if provided.
    credentials = data.get("credentials")
    if credentials is not None:
        if credential_mode in ("task_role", "none"):
            # No credentials stored in these modes; clear any existing ciphertext.
            config.encrypted_credentials = None
        else:
            try:
                config.encrypted_credentials = encrypt_credentials(credentials)
            except CollectorEncryptionError as exc:
                return jsonify({"error": str(exc)}), 400

    member = getattr(g, "current_team_member", None)
    if member:
        if not config.created_by_id:
            config.created_by_id = member.id
        config.updated_by_id = member.id

    db.session.commit()
    return jsonify(_serialize_config(config)), 200


@collectors_api_bp.route("/collectors/<name>/test-connection", methods=["POST"])
@require_api_key
@require_admin
def test_connection(name):
    """Resolve credentials and run a minimal connection test (e.g., sts:GetCallerIdentity).
    ---
    responses:
      200:
        description: Connection result
      404:
        description: Collector not configured
    """
    config = CollectorConfig.query.filter_by(name=name).first()
    if not config:
        return jsonify({"error": f"No collector named {name}"}), 404

    resolver = CredentialResolver()
    try:
        resolved = resolver.resolve(config)
    except CredentialResolutionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 200

    prober = PermissionProber()
    result = prober.probe(resolved, required_actions=[])
    return jsonify({"ok": result.all_passed, "probe": result.to_dict()}), 200


@collectors_api_bp.route("/collectors/<name>/probe", methods=["POST"])
@require_api_key
@require_admin
def probe_collector(name):
    """Run the full permission probe for the collector and cache the result.

    If a collector class is registered for this name, the probe uses the
    collector's declared ``required_permissions`` list. Callers may override
    by passing ``required_actions`` in the request body.
    ---
    responses:
      200:
        description: Probe result
      404:
        description: Collector not configured
    """
    config = CollectorConfig.query.filter_by(name=name).first()
    if not config:
        return jsonify({"error": f"No collector named {name}"}), 404

    resolver = CredentialResolver()
    try:
        resolved = resolver.resolve(config)
    except CredentialResolutionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 200

    body = request.get_json() or {}
    required_actions = body.get("required_actions")
    if required_actions is None:
        collector_cls = get_collector_class(name)
        required_actions = list(collector_cls.required_permissions) if collector_cls else []

    prober = PermissionProber()
    result = prober.probe(resolved, required_actions=required_actions,
                          collector_config=config.config or {})

    config.permission_check_at = datetime.now(timezone.utc)
    config.permission_check_result = result.to_dict()
    db.session.commit()

    return jsonify({"ok": result.all_passed, "probe": result.to_dict()}), 200


@collectors_api_bp.route("/collectors/<name>/required-policy", methods=["GET"])
@require_api_key
@require_admin
def collector_required_policy(name):
    """Return the AWS IAM policy JSON that grants this collector's required actions.

    Reads from ``iam/trust-portal-collector-policy.json`` if present; falls
    back to a policy generated from the collector's declared permissions.
    ---
    responses:
      200:
        description: IAM policy document
      404:
        description: Collector not registered
    """
    import json
    import os

    collector_cls = get_collector_class(name)
    if collector_cls is None:
        return jsonify({"error": f"No collector registered for name {name}"}), 404

    repo_root = os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    )
    policy_path = os.path.join(repo_root, "iam", "trust-portal-collector-policy.json")
    if os.path.exists(policy_path):
        with open(policy_path) as f:
            policy = json.load(f)
    else:
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "TrustPortalCollectorReadOnly",
                    "Effect": "Allow",
                    "Action": list(collector_cls.required_permissions),
                    "Resource": "*",
                }
            ],
        }

    return jsonify({
        "collector": name,
        "required_permissions": list(collector_cls.required_permissions),
        "policy": policy,
    }), 200


@collectors_api_bp.route("/collectors/<name>/enable", methods=["POST"])
@require_api_key
@require_admin
def enable_collector(name):
    """Enable or disable a collector.
    ---
    responses:
      200:
        description: Updated config
    """
    config = CollectorConfig.query.filter_by(name=name).first()
    if not config:
        return jsonify({"error": f"No collector named {name}"}), 404
    data = request.get_json() or {}
    config.enabled = bool(data.get("enabled", True))
    member = getattr(g, "current_team_member", None)
    if member:
        config.updated_by_id = member.id
    db.session.commit()
    return jsonify(_serialize_config(config)), 200


@collectors_api_bp.route("/collectors/<name>/runs", methods=["GET"])
@require_api_key
@require_admin
def list_runs(name):
    """List recent runs for a collector.
    ---
    responses:
      200:
        description: List of runs
    """
    config = CollectorConfig.query.filter_by(name=name).first()
    if not config:
        return jsonify({"error": f"No collector named {name}"}), 404
    runs = (
        CollectorRun.query
        .filter_by(collector_config_id=config.id)
        .order_by(CollectorRun.started_at.desc())
        .limit(100)
        .all()
    )
    return jsonify([_serialize_run(r) for r in runs]), 200


@collectors_api_bp.route("/collectors/runs/<run_id>", methods=["GET"])
@require_api_key
@require_admin
def get_run(run_id):
    """Get a single run with its check results.
    ---
    responses:
      200:
        description: Run detail
      404:
        description: Run not found
    """
    run = db.session.get(CollectorRun, run_id)
    if not run:
        return jsonify({"error": "Run not found"}), 404
    checks = run.check_results.all()
    return jsonify({
        "run": _serialize_run(run),
        "checks": [
            {
                "id": c.id,
                "check_name": c.check_name,
                "target_test_id": c.target_test_id,
                "status": c.status,
                "evidence_id": c.evidence_id,
                "message": c.message,
                "detail": c.detail,
            }
            for c in checks
        ],
    }), 200


@collectors_api_bp.route("/collectors/<name>/run", methods=["POST"])
@require_api_key
@require_admin
def run_collector(name):
    """Queue an immediate collector run ("Run now").

    The run executes asynchronously on the scheduler leader; poll
    ``GET /api/collectors/runs/<run_id>`` until ``status`` is no longer
    ``queued`` or ``running``. When a run of this collector is already queued
    or running, that run is returned with status 409; when that run cannot be
    read back, the 409 body is ``{"error": ...}``.
    ---
    responses:
      202:
        description: Run queued; body is the run (status "queued")
      404:
        description: Collector not configured or not registered
      409:
        description: A run of this collector is already queued or running (body is that run, or an error)
    """
    config = CollectorConfig.query.filter_by(name=name).first()
    if not config:
        return jsonify({"error": f"No collector named {name}"}), 404

    collector_cls = get_collector_class(name)
    if collector_cls is None:
        return jsonify({"error": f"No collector class registered for {name}"}), 404

    member = getattr(g, "current_team_member", None)
    try:
        run, created = enqueue_collector_run(config, "manual", member.id if member else None)
    except ActiveRunConflict:
        return jsonify({"error": f"A run of collector {name} is already queued or running"}), 409
    body = _serialize_run(run)
    body["poll_url"] = f"/api/collectors/runs/{run.id}"
    return jsonify(body), (202 if created else 409)


def _trigger_config_or_404(name):
    config = CollectorConfig.query.filter_by(name=name).first()
    if not config:
        return None, (jsonify({"error": f"No collector named {name}"}), 404)
    return config, None


@collectors_api_bp.route("/collectors/<name>/trigger-credential", methods=["GET"])
@require_api_key
@require_admin
def get_trigger_credential(name):
    """Show whether the collector has an active trigger credential (its metadata; the secret is never returned).
    ---
    responses:
      200:
        description: "{active: bool, credential: {id, created_at, last_used_at} or null}"
      404:
        description: Collector not configured
    """
    config, error = _trigger_config_or_404(name)
    if error:
        return error
    credential = collector_triggers.active_credential(config)
    return jsonify({"active": credential is not None,
                    "credential": collector_triggers.serialize(credential)}), 200


@collectors_api_bp.route("/collectors/<name>/trigger-credential", methods=["POST"])
@require_api_key
@require_admin
def create_trigger_credential(name):
    """Create the collector's trigger credential; the secret is in this response only.

    The credential can queue a run of this collector through
    ``POST /api/collectors/<name>/trigger`` and do nothing else. Send it in the
    ``X-Trigger-Key`` header. A collector has at most one active credential: while one
    is active this answers 409 and ``POST .../trigger-credential/rotate`` replaces it.
    ---
    responses:
      201:
        description: "{credential: {...}, secret: <shown once>, header: X-Trigger-Key}"
      404:
        description: Collector not configured
      409:
        description: An active credential exists
    """
    config, error = _trigger_config_or_404(name)
    if error:
        return error
    issued = collector_triggers.create(config, getattr(g, "current_team_member", None))
    if issued is None:
        return jsonify({"error": "This collector already has an active trigger credential; rotate it"}), 409
    credential, secret = issued
    response = jsonify({"credential": collector_triggers.serialize(credential), "secret": secret,
                        "header": collector_triggers.TRIGGER_HEADER})
    response.headers["Cache-Control"] = "no-store"
    return response, 201


@collectors_api_bp.route("/collectors/<name>/trigger-credential/rotate", methods=["POST"])
@require_api_key
@require_admin
def rotate_trigger_credential(name):
    """Revoke the collector's active trigger credential, if any, and issue a new one; the secret is in this response only.
    ---
    responses:
      201:
        description: "{credential: {...}, secret: <shown once>, header: X-Trigger-Key}"
      404:
        description: Collector not configured
    """
    config, error = _trigger_config_or_404(name)
    if error:
        return error
    credential, secret = collector_triggers.rotate(config, getattr(g, "current_team_member", None))
    response = jsonify({"credential": collector_triggers.serialize(credential), "secret": secret,
                        "header": collector_triggers.TRIGGER_HEADER})
    response.headers["Cache-Control"] = "no-store"
    return response, 201


@collectors_api_bp.route("/collectors/<name>/trigger-credential", methods=["DELETE"])
@require_api_key
@require_admin
def revoke_trigger_credential(name):
    """Revoke the collector's active trigger credential; its secret stops working at once.
    ---
    responses:
      200:
        description: Revoked
      404:
        description: Collector not configured or no active credential
    """
    config, error = _trigger_config_or_404(name)
    if error:
        return error
    if not collector_triggers.revoke(config, getattr(g, "current_team_member", None)):
        return jsonify({"error": "No active trigger credential"}), 404
    return jsonify({"active": False}), 200


def _body_exceeds_limit() -> bool:
    limit = collector_triggers.MAX_BODY_BYTES
    if request.content_length is not None:
        return request.content_length > limit
    return len(request.stream.read(limit + 1)) > limit


@collectors_api_bp.route("/collectors/<name>/trigger", methods=["POST"])
@csrf_exempt
def trigger_collector(name):
    """Queue a run of the collector because an event happened (event-triggered run).

    Authenticated only by the collector's trigger credential in the ``X-Trigger-Key``
    header; an admin key does not authenticate here. The body, for example an Amazon
    EventBridge event, is not read: it may be at most 64 KiB. The run executes
    asynchronously on the scheduler leader. When a run of the collector is already
    queued, that run covers the event; when one is running, exactly one more run
    follows it however many events arrive meanwhile. Every request counts against a
    per-client volume limit, and every refused credential against the failed-attempt
    limit (429 beyond either).
    ---
    responses:
      202:
        description: "{queued: true, outcome: queued | already_queued | follow_up_requested, run_id}; run_id is null when the scheduler queues the follow-up run"
      401:
        description: Missing, revoked or unknown credential, or a credential of another collector
      409:
        description: The collector is disabled
      413:
        description: Body over 64 KiB
      429:
        description: Too many requests
    """
    if rate_limit.is_limited("trigger_failed") or not rate_limit.consume(
            "trigger", limit=rate_limit.TRIGGER_ATTEMPTS):
        return jsonify({"error": "Too many requests. Try again later."}), 429
    if _body_exceeds_limit():
        return jsonify({"error": "Request body too large"}), 413
    config = collector_triggers.authenticate(request.headers.get(collector_triggers.TRIGGER_HEADER), name)
    if config is None:
        rate_limit.record_failure("trigger_failed")
        return jsonify({"error": "Invalid trigger credential"}), 401
    if not config.enabled:
        return jsonify({"error": f"Collector {name} is disabled"}), 409
    if get_collector_class(name) is None:
        return jsonify({"error": f"No collector class registered for {name}"}), 404
    run, outcome = collector_triggers.trigger(config)
    return jsonify({"queued": True, "outcome": outcome, "run_id": run.id if run else None}), 202
