"""AWS IAM permission checks for the v2 collector.

Each function takes a boto3 session and returns a list of CheckResult.
Functions must not raise; any exception is captured as ``status="error"``.

Access key rotation (test "Access key rotation") has two checks, selected by
the collector's non-secret settings (``collector_config.config``); the
dispatcher passes the settings dict to ``check_access_key_age_for`` and
``check_access_key_rotation_events`` as their second argument:

- ``access_key_max_age_days``: integer. Absent = 90. ``null`` or ``0`` = no age
  rule (``check_access_key_age_for`` returns no results).
- ``access_key_rotation_events``: boolean, default false. True runs
  ``check_access_key_rotation_events``: an active key is rotated on suspected
  compromise and when the person tied to it leaves or changes job role.
- ``access_key_person_tag``: default ``trust-portal:person``. The IAM user tag
  whose value is the email of the person tied to the user's keys (the person
  themself, or the person who administers an automation user).

The events check fails an active key when the user has no person tag, or the
tag's email matches no team member; the person has left (``end_date`` before
today UTC, or inactive) or changed ``job_role`` after the key was created
(read from the ``team_members`` UPDATE rows of ``audit_log``, whose
``old_values.job_role`` and ``new_values.job_role`` are the stored values or
their keyed digests: two values compare equal exactly when the job roles do; an
empty old value is a first assignment, not a change); or GuardDuty, in the
collector's region, holds a non-archived ``AccessKey`` finding that is neither a
``Policy:`` type nor a sample finding, names the key id or user name and was updated after the key
was created. Without a GuardDuty detector the check reports an error.
"""

import json
import logging
from datetime import date, datetime, timezone
from typing import Any

from collectors.base import CheckResult, read_snapshot

logger = logging.getLogger(__name__)


_MFA_TEST = "Multi-factor authentication enabled for all users"


def _has_console_password(iam: Any, username: str) -> bool:
    """True when the IAM user has a console password (a login profile)."""
    try:
        iam.get_login_profile(UserName=username)
        return True
    except Exception as exc:  # noqa: BLE001
        if getattr(exc, "response", {}).get("Error", {}).get("Code", "") == "NoSuchEntity":
            return False
        raise


def check_iam_mfa(session: Any) -> list[CheckResult]:
    """Verify MFA is enabled for every IAM user that has a console password.

    Users with only access keys sign in to nothing and produce no result.
    """
    try:
        iam = session.client("iam")
        users = iam.list_users().get("Users", [])
        results: list[CheckResult] = []
        for user in users:
            username = user["UserName"]
            try:
                if not _has_console_password(iam, username):
                    continue
                devices = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
            except Exception as exc:  # noqa: BLE001
                results.append(
                    CheckResult(
                        check_name=f"iam_mfa:{username}",
                        status="error",
                        target_test_name=_MFA_TEST,
                        message=f"Error on IAM user {username}: {exc}",
                    )
                )
                continue
            enabled = len(devices) > 0
            results.append(
                CheckResult(
                    check_name=f"iam_mfa:{username}",
                    status="pass" if enabled else "fail",
                    target_test_name=_MFA_TEST,
                    message=(
                        f"IAM user {username}: MFA {'enabled' if enabled else 'NOT enabled'}"
                    ),
                    detail={"user": username, "mfa_device_count": len(devices)},
                    evidence_description=(
                        f"IAM user {username} MFA check: "
                        f"{len(devices)} device(s) registered"
                    ),
                )
            )
        if not results:
            # No console users: record a neutral pass so auditors see the check ran.
            results.append(
                CheckResult(
                    check_name="iam_mfa",
                    status="pass",
                    target_test_name=_MFA_TEST,
                    message="No IAM users with a console password",
                    detail={"console_user_count": 0},
                    evidence_description=(
                        "No IAM user has a console password; MFA check vacuously passes"
                    ),
                )
            )
        return results
    except Exception as exc:  # noqa: BLE001
        logger.exception("iam_mfa check failed")
        return [
            CheckResult(
                check_name="iam_mfa",
                status="error",
                target_test_name=_MFA_TEST,
                message=str(exc),
            )
        ]


def check_password_policy(session: Any) -> list[CheckResult]:
    """Verify an account password policy exists and meets minimum requirements."""
    try:
        iam = session.client("iam")
        try:
            policy = iam.get_account_password_policy().get("PasswordPolicy", {})
        except iam.exceptions.NoSuchEntityException:
            return [
                CheckResult(
                    check_name="iam_password_policy",
                    status="fail",
                    target_test_name="Password policy configured",
                    message="No account password policy configured",
                    evidence_description="AWS account has no password policy set",
                )
            ]
        min_length = policy.get("MinimumPasswordLength", 0)
        requires_symbols = policy.get("RequireSymbols", False)
        requires_numbers = policy.get("RequireNumbers", False)
        requires_upper = policy.get("RequireUppercaseCharacters", False)
        requires_lower = policy.get("RequireLowercaseCharacters", False)
        passed = (
            min_length >= 12
            and requires_symbols
            and requires_numbers
            and requires_upper
            and requires_lower
        )
        return [
            CheckResult(
                check_name="iam_password_policy",
                status="pass" if passed else "fail",
                target_test_name="Password policy configured",
                message=(
                    f"Password policy: min_length={min_length}, "
                    f"symbols={requires_symbols}, numbers={requires_numbers}, "
                    f"upper={requires_upper}, lower={requires_lower}"
                ),
                detail=policy,
                evidence_description="Account password policy configuration",
            )
        ]
    except Exception as exc:  # noqa: BLE001
        logger.exception("iam_password_policy check failed")
        return [
            CheckResult(
                check_name="iam_password_policy",
                status="error",
                target_test_name="Password policy configured",
                message=str(exc),
            )
        ]


DEFAULT_MAX_AGE_DAYS = 90
DEFAULT_PERSON_TAG = "trust-portal:person"
_ROTATION_TEST = "Access key rotation"


def check_access_key_age_for(session: Any, settings: dict) -> list[CheckResult]:
    """The age rule at the collector's ``access_key_max_age_days`` (absent = 90; null or 0 = off)."""
    max_age = settings.get("access_key_max_age_days", DEFAULT_MAX_AGE_DAYS)
    if not max_age:
        return []
    return check_access_key_age(session, max_age_days=int(max_age))


def check_access_key_age(session: Any, max_age_days: int = 90) -> list[CheckResult]:
    """Flag IAM access keys older than ``max_age_days``."""
    try:
        iam = session.client("iam")
        users = iam.list_users().get("Users", [])
        now = datetime.now(timezone.utc)
        results: list[CheckResult] = []
        for user in users:
            username = user["UserName"]
            keys = iam.list_access_keys(UserName=username).get("AccessKeyMetadata", [])
            for key in keys:
                create_date = key["CreateDate"]
                if create_date.tzinfo is None:
                    create_date = create_date.replace(tzinfo=timezone.utc)
                age_days = (now - create_date).days
                status_active = key.get("Status") == "Active"
                passed = not (status_active and age_days > max_age_days)
                results.append(
                    CheckResult(
                        check_name=f"iam_access_key_age:{key['AccessKeyId']}",
                        status="pass" if passed else "fail",
                        target_test_name="Access key rotation",
                        message=(
                            f"Key {key['AccessKeyId']} for {username}: "
                            f"age {age_days}d, status {key.get('Status')}"
                        ),
                        detail={
                            "user": username,
                            "key_id": key["AccessKeyId"],
                            "age_days": age_days,
                            "status": key.get("Status"),
                        },
                        evidence_description=(
                            f"IAM access key {key['AccessKeyId']} for {username}: "
                            f"{age_days} days old"
                        ),
                    )
                )
        if not results:
            results.append(
                CheckResult(
                    check_name="iam_access_key_age",
                    status="pass",
                    target_test_name="Access key rotation",
                    message="No IAM access keys in account",
                    evidence_description="No IAM access keys present",
                )
            )
        return results
    except Exception as exc:  # noqa: BLE001
        logger.exception("iam_access_key_age check failed")
        return [
            CheckResult(
                check_name="iam_access_key_age",
                status="error",
                target_test_name="Access key rotation",
                message=str(exc),
            )
        ]


def _utc(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _parse_moment(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return _utc(value)
    try:
        return _utc(datetime.fromisoformat(str(value).replace("Z", "+00:00")))
    except ValueError:
        return None


def _load_people() -> tuple[dict, dict]:
    """Team members by lower-case email, and each member's latest job role change moment by id."""
    from app.models import AuditLog, TeamMember

    members = read_snapshot(TeamMember.query)
    rows = read_snapshot(AuditLog.query.filter_by(table_name="team_members", action="UPDATE")
                         .order_by(AuditLog.changed_at))
    by_email = {m.email.strip().lower(): m for m in members}
    role_changes: dict[str, datetime] = {}
    for row in rows:
        old = (row.old_values or {}).get("job_role")
        new = (row.new_values or {}).get("job_role")
        if old and old != new and row.changed_at:
            moment = _utc(row.changed_at)
            if row.record_id not in role_changes or moment > role_changes[row.record_id]:
                role_changes[row.record_id] = moment
    return by_email, role_changes


def _guardduty_findings(session: Any, region: str | None) -> list[dict]:
    """Non-archived access key findings of every detector in the region; raises when none exists."""
    client = session.client("guardduty", region_name=region)
    detectors = client.list_detectors().get("DetectorIds", [])
    if not detectors:
        raise LookupError("GuardDuty is not enabled in the collector's region")
    criteria = {"Criterion": {"service.archived": {"Eq": ["false"]},
                              "resource.resourceType": {"Eq": ["AccessKey"]}}}
    found: list[dict] = []
    for detector in detectors:
        ids: list[str] = []
        token = None
        while True:
            kwargs = {"DetectorId": detector, "FindingCriteria": criteria, "MaxResults": 50}
            if token:
                kwargs["NextToken"] = token
            page = client.list_findings(**kwargs)
            ids.extend(page.get("FindingIds", []))
            token = page.get("NextToken")
            if not token:
                break
        for start in range(0, len(ids), 50):
            found.extend(client.get_findings(DetectorId=detector, FindingIds=ids[start:start + 50])
                         .get("Findings", []))
    return found


def _is_sample_finding(finding: dict) -> bool:
    """True for a GuardDuty sample finding (``service.additionalInfo.sample`` is true).

    The API gives ``AdditionalInfo`` either as an object holding ``sample`` or as ``{"Value": "<JSON>"}``.
    """
    info = (finding.get("Service") or {}).get("AdditionalInfo") or {}
    if isinstance(info, dict) and isinstance(info.get("Value"), str):
        try:
            parsed = json.loads(info["Value"])
        except ValueError:
            parsed = {}
        info = parsed if isinstance(parsed, dict) else {}
    return isinstance(info, dict) and info.get("sample") in (True, "true")


def _compromise_findings(findings: list[dict], key: dict) -> list[dict]:
    """The findings that mark ``key`` (a list_access_keys entry) as suspected compromised.

    Sample findings (GuardDuty's ``CreateSampleFindings``, which the exercises produce) are not compromise.
    """
    created = _utc(key["CreateDate"])
    hits = []
    for finding in findings:
        resource = finding.get("Resource") or {}
        details = resource.get("AccessKeyDetails") or {}
        if (resource.get("ResourceType") != "AccessKey" or (finding.get("Service") or {}).get("Archived")
                or str(finding.get("Type", "")).startswith("Policy:") or _is_sample_finding(finding)):
            continue
        if key["AccessKeyId"] != details.get("AccessKeyId") and key["UserName"] != details.get("UserName"):
            continue
        updated = _parse_moment(finding.get("UpdatedAt"))
        if updated and updated > created:
            hits.append(finding)
    return hits


def _person_tag(iam: Any, username: str, tag_key: str) -> str | None:
    marker = None
    while True:
        kwargs = {"UserName": username}
        if marker:
            kwargs["Marker"] = marker
        page = iam.list_user_tags(**kwargs)
        for tag in page.get("Tags", []):
            if tag["Key"] == tag_key:
                return tag["Value"].strip().lower()
        if not page.get("IsTruncated"):
            return None
        marker = page.get("Marker")


def _personnel_reason(member: Any, role_changes: dict, key: dict, today: date) -> str | None:
    if not member.is_active or (member.end_date and member.end_date < today):
        return "the person tied to the key has left"
    changed = role_changes.get(member.id)
    if changed and changed > _utc(key["CreateDate"]):
        return "the person tied to the key changed job role after the key was created"
    return None


def check_access_key_rotation_events(session: Any, settings: dict) -> list[CheckResult]:
    """Fail each active key whose person left or changed role, or that GuardDuty reports compromised.

    Runs only when ``settings["access_key_rotation_events"]`` is true.
    """
    if not settings.get("access_key_rotation_events"):
        return []
    try:
        tag_key = settings.get("access_key_person_tag") or DEFAULT_PERSON_TAG
        by_email, role_changes = _load_people()
        iam = session.client("iam")
        active = []
        for user in iam.list_users().get("Users", []):
            for key in iam.list_access_keys(UserName=user["UserName"]).get("AccessKeyMetadata", []):
                if key.get("Status") == "Active":
                    active.append((user["UserName"], key, _person_tag(iam, user["UserName"], tag_key)))
        if not active:
            return [CheckResult(check_name="iam_access_key_rotation_events", status="pass",
                                target_test_name=_ROTATION_TEST, message="No active IAM access keys in account",
                                evidence_description="No active IAM access keys present")]
        findings: list[dict] = []
        guardduty_problem = None
        try:
            findings = _guardduty_findings(session, settings.get("region"))
        except Exception as exc:  # noqa: BLE001
            guardduty_problem = str(exc) if isinstance(exc, LookupError) else f"GuardDuty could not be read: {exc}"
        today = datetime.now(timezone.utc).date()
        results = []
        for username, key, email in active:
            key_id = key["AccessKeyId"]
            key = {**key, "UserName": username}
            member = by_email.get(email) if email else None
            status, reason, name = "pass", "no personnel change and no compromise finding", None
            if member is None:
                status = "fail"
                reason = "no person is tied to the key (no person tag, or its email matches no team member)"
            else:
                name = member.name
                personnel = _personnel_reason(member, role_changes, key, today)
                hits = _compromise_findings(findings, key)
                if personnel:
                    status, reason = "fail", personnel
                elif hits:
                    status = "fail"
                    reason = "GuardDuty reports suspected compromise: " + ", ".join(
                        sorted({str(h.get("Type")) for h in hits}))
                elif guardduty_problem:
                    status, reason = "error", guardduty_problem
            results.append(CheckResult(
                check_name=f"iam_access_key_rotation_events:{key_id}", status=status,
                target_test_name=_ROTATION_TEST,
                message=f"Key {key_id} for {username} (person: {name or 'none'}): {reason}",
                detail={"user": username, "key_id": key_id, "person": name, "reason": reason},
                evidence_description=f"IAM access key {key_id} for {username}: {reason}"))
        return results
    except Exception as exc:  # noqa: BLE001
        logger.exception("iam_access_key_rotation_events check failed")
        return [CheckResult(check_name="iam_access_key_rotation_events", status="error",
                            target_test_name=_ROTATION_TEST, message=str(exc))]
