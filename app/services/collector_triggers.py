"""Event-triggered collector runs: the trigger credential and the run it queues.

A collector runs on its cron schedule, on "Run now", and on a trigger: an external event source (for
example an Amazon EventBridge rule) calls ``POST /api/collectors/<name>/trigger`` with the collector's
trigger credential in the ``X-Trigger-Key`` header. A collector without a ``schedule_cron`` runs only on a
trigger or "Run now".

The credential
--------------
One active credential per collector. ``create`` and ``rotate`` return the secret once; the database keeps
its SHA-256 only (``tpt_`` followed by 43 URL-safe characters, 256 bits). ``revoke`` ends it at once. A
credential authenticates that one request for that one collector and nothing else. Every change is an
audited row (``collector_trigger_credentials``).

The trigger
-----------
``trigger`` queues a run of the collector (trigger type ``trigger``) and returns it with its outcome. When a run of the
collector is already queued, that run covers the event, because it reads its inputs after it starts. When a
run is already running, the event may have happened after the run read its inputs: the collector's
``follow_up_requested_at`` records that one more run follows, however many events arrive meanwhile. The
follow-up is queued by ``queue_follow_up`` as soon as the active run ends (the scheduler calls it after each
collector run and on every dispatch pass).
"""

import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timezone

from sqlalchemy import update

from app.models import db
from app.models.collector_config import CollectorConfig
from app.models.collector_run import CollectorRun
from app.models.collector_trigger_credential import CollectorTriggerCredential
from app.services.scheduler import ActiveRunConflict, enqueue_collector_run

SECRET_PREFIX = "tpt_"
TRIGGER_HEADER = "X-Trigger-Key"
TRIGGER_TYPE = "trigger"
MAX_BODY_BYTES = 65536


def _now():
    return datetime.now(timezone.utc)


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def active_credential(config: CollectorConfig) -> CollectorTriggerCredential | None:
    return CollectorTriggerCredential.query.filter_by(
        collector_config_id=config.id, revoked_at=None).first()


def _issue(config: CollectorConfig, member) -> tuple[CollectorTriggerCredential, str]:
    secret = SECRET_PREFIX + secrets.token_urlsafe(32)
    credential = CollectorTriggerCredential(
        id=str(uuid.uuid4()), collector_config_id=config.id, secret_hash=digest(secret),
        created_by_id=member.id if member else None)
    db.session.add(credential)
    return credential, secret


def create(config: CollectorConfig, member) -> tuple[CollectorTriggerCredential, str] | None:
    """Issue the collector's credential; None when one is already active (rotate it instead)."""
    if active_credential(config) is not None:
        return None
    credential, secret = _issue(config, member)
    db.session.commit()
    return credential, secret


def rotate(config: CollectorConfig, member) -> tuple[CollectorTriggerCredential, str]:
    """Revoke the active credential, if any, and issue a new one in the same transaction."""
    previous = active_credential(config)
    if previous is not None:
        previous.revoked_at = _now()
        previous.revoked_by_id = member.id if member else None
        db.session.flush()
    credential, secret = _issue(config, member)
    db.session.commit()
    return credential, secret


def revoke(config: CollectorConfig, member) -> bool:
    """Revoke the active credential; False when there is none."""
    credential = active_credential(config)
    if credential is None:
        return False
    credential.revoked_at = _now()
    credential.revoked_by_id = member.id if member else None
    db.session.commit()
    return True


def serialize(credential: CollectorTriggerCredential | None) -> dict | None:
    """The credential's metadata (never its secret or digest)."""
    if credential is None:
        return None
    return {
        "id": credential.id,
        "created_at": credential.created_at.isoformat() if credential.created_at else None,
        "last_used_at": credential.last_used_at.isoformat() if credential.last_used_at else None,
    }


def authenticate(secret: str | None, name: str) -> CollectorConfig | None:
    """The collector named ``name`` when ``secret`` is its active trigger credential, else None."""
    if not secret or not secret.startswith(SECRET_PREFIX) or len(secret) > 128:
        return None
    wanted = digest(secret)
    credential = CollectorTriggerCredential.query.filter_by(secret_hash=wanted, revoked_at=None).first()
    if credential is None or not hmac.compare_digest(credential.secret_hash, wanted):
        return None
    config = db.session.get(CollectorConfig, credential.collector_config_id)
    if config is None or config.name != name:
        return None
    credential.last_used_at = _now()
    db.session.commit()
    return config


def _request_follow_up(config_id: str) -> None:
    db.session.execute(
        update(CollectorConfig).where(CollectorConfig.id == config_id)
        .values(follow_up_requested_at=_now()).execution_options(synchronize_session=False))
    db.session.commit()


def trigger(config: CollectorConfig) -> tuple[CollectorRun | None, str]:
    """Queue a run for an event. Returns ``(run, outcome)``:

    ``queued``: a new run was queued; ``already_queued``: a queued run covers the event;
    ``follow_up_requested``: a run is running and one more follows it (``run`` is the running run, or None
    when it ended and its follow-up could not be read back; the scheduler queues the follow-up)."""
    config_id = config.id
    try:
        run, created = enqueue_collector_run(config, TRIGGER_TYPE)
    except ActiveRunConflict:
        _request_follow_up(config_id)
        return None, "follow_up_requested"
    if created:
        return run, "queued"
    if run.status == "queued":
        return run, "already_queued"
    _request_follow_up(config_id)
    db.session.refresh(run)
    if run.status not in ("queued", "running"):
        queue_follow_up(config_id)  # the run ended before the request: nothing else will queue it
    return run, "follow_up_requested"


def queue_follow_up(config_id: str) -> CollectorRun | None:
    """Queue the requested follow-up run of a collector when none is active; returns it, else None."""
    claimed = db.session.execute(
        update(CollectorConfig)
        .where(CollectorConfig.id == config_id, CollectorConfig.follow_up_requested_at.is_not(None))
        .values(follow_up_requested_at=None).execution_options(synchronize_session=False)).rowcount
    db.session.commit()
    if claimed != 1:
        return None
    config = db.session.get(CollectorConfig, config_id)
    try:
        run, created = enqueue_collector_run(config, TRIGGER_TYPE)
    except ActiveRunConflict:
        run, created = None, False
    if not created:
        _request_follow_up(config_id)  # a run is still active: its end queues the follow-up
        return None
    return run


def queue_pending_follow_ups() -> int:
    """Queue the follow-up of every collector that requested one and has no active run."""
    ids = [row[0] for row in db.session.query(CollectorConfig.id)
           .filter(CollectorConfig.follow_up_requested_at.is_not(None)).all()]
    db.session.commit()
    active = {row[0] for row in db.session.query(CollectorRun.collector_config_id)
              .filter(CollectorRun.status.in_(("queued", "running"))).all()}
    db.session.commit()
    return sum(1 for config_id in ids if config_id not in active and queue_follow_up(config_id) is not None)
