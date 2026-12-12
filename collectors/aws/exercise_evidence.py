"""Shared evidence reading for the AWS exercise checks (restore, disaster recovery, security incident).

Each exercise (a restore, a disaster recovery run, a security incident drill) leaves records in the
write-once evidence store, and AWS keeps its own records of the same events (backup jobs, execution
histories, CloudTrail events, metrics). The three checks judge an exercise by reading both, so a
hand-written or altered record contradicts AWS's. This module holds what the three checks share:

- ``run_check``: the driver. A check supplies its settings defaults, its required settings and a
  ``judge(ctx)`` function; the driver returns the ``CheckResult`` list and never raises.
- ``Context``: what ``judge`` uses. ``ctx.fail`` records a finding, ``ctx.note`` records a value
  compared, ``ctx.criterion`` runs one criterion and turns an unreadable source into a finding,
  ``ctx.corroboration`` runs a criterion that reads AWS's own job, execution or event records.
- ``list_records`` and ``verify_record``: the store reads (one version per key, a stored SHA-256
  checksum equal to the body's, Object Lock retention in the future).
- ``lookup_events`` (paged and paced CloudTrail lookup), ``retry`` (AWS throttling),
  ``check_approval_records`` (the optional standing-approval gate), ``finding`` (a failed result).

Rules every check follows (they come from ``run_check``):

1. A check whose settings key is absent returns one ``skipped`` result, so an adopter that does not
   use the exercises is unaffected.
2. A configured check fails closed. An unreadable source, a malformed record or a missing setting is
   a ``fail`` result and never an ``error`` result (an ``error`` has no target test, so a stale pass
   would stay in place).
3. All criteria passing yields one ``pass`` result whose ``detail`` lists the values compared; each
   failed criterion yields one ``fail`` result named ``<function>:<criterion id>``.
4. A record younger than ``corroboration_delay_seconds`` (default 1800) is judged on the criteria
   that read the store and live resources; the criteria that read CloudTrail, which lags by up to
   about 15 minutes, wait for the next run and the check returns ``skipped`` unless a criterion
   already failed.
5. A record older than ``corroboration_max_age_days`` (default 85) passes on the store and live
   criteria and carries ``detail.corroborated`` false with a ``warning``, because CloudTrail
   ``LookupEvents`` and Step Functions keep history for 90 days.
6. Each AWS call is retried up to three times on throttling, after 1, 2 and 4 seconds;
   ``LookupEvents`` is called at most 1.5 times per second.
7. ``require_approval_records`` (default false) makes every ``approval_records`` entry
   (``repository``, ``branch``, ``path``) resolve through ``codecommit:GetFile`` and every
   ``approval_record_ids`` entry of the record match one entry's file name.
"""

import base64
import hashlib
import json
import logging
import re
import time
from collections import namedtuple
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from collectors.base import CheckResult

logger = logging.getLogger(__name__)

THROTTLE_CODES = frozenset({"Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException"})
RETRY_WAITS = (1, 2, 4)
LOOKUP_MIN_INTERVAL = 1 / 1.5
MAX_RECORD_BYTES = 900 * 1024

Exercise = namedtuple("Exercise", "function result_name target_test_name settings_key label")

RESTORE = Exercise("check_restore_exercise", "restore_exercise", "Restore testing", "restore_exercise",
                   "Restore exercise")
DR = Exercise("check_dr_exercise", "dr_exercise", "Disaster recovery testing", "dr_exercise",
              "Disaster recovery exercise")
INCIDENT = Exercise("check_incident_exercise", "incident_exercise", "Security incident testing",
                    "incident_exercise", "Incident exercise")

COMMON_DEFAULTS = {
    "corroboration_max_age_days": 85,
    "corroboration_delay_seconds": 1800,
    "require_approval_records": False,
    "approval_records": [],
}

_TIME_FORMAT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_NOT_FOUND_CODES = frozenset({"FileDoesNotExistException", "PathDoesNotExistException",
                              "CommitDoesNotExistException", "RepositoryDoesNotExistException",
                              "InvalidPathException"})


class RecordIntegrityError(Exception):
    """A store object failed verification; ``code`` is one of no_checksum, checksum_mismatch,
    no_retention, retention_expired, not_json, too_large."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class SettingError(Exception):
    """A setting the check requires is missing."""


# ---- small helpers ----------------------------------------------------------------------------

def now() -> datetime:
    """The current UTC time (tests replace this function)."""
    return datetime.now(timezone.utc)


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def _monotonic() -> float:
    return time.monotonic()


def error_code(exc: BaseException) -> str:
    """The AWS error code of a botocore ClientError, else the exception class name."""
    code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code")
    return str(code) if code else type(exc).__name__


def parse_time(value: Any) -> datetime | None:
    """Parse ``YYYY-MM-DDTHH:MM:SSZ`` to an aware UTC datetime; anything else is None."""
    if not isinstance(value, str) or not _TIME_FORMAT.match(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def as_utc(value: Any) -> datetime | None:
    """An aware UTC datetime from a datetime, an ISO-8601 string or an epoch number; else None."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(value, timezone.utc)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return None


def iso(value: datetime | None) -> str | None:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if value else None


def is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _jsonable(value: Any) -> Any:
    if isinstance(value, datetime):
        return iso(value)
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def retry(call: Callable, *args, **kwargs) -> Any:
    """Call ``call``; on a throttling error wait 1, 2 and 4 seconds and retry, then raise."""
    for attempt in range(len(RETRY_WAITS) + 1):
        try:
            return call(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001
            if error_code(exc) in THROTTLE_CODES and attempt < len(RETRY_WAITS):
                _sleep(RETRY_WAITS[attempt])
                continue
            raise


# ---- the evidence store -----------------------------------------------------------------------

def list_records(s3: Any, bucket: str, prefix: str, key_pattern: str) -> tuple[list[dict], list[dict]]:
    """List the store's versions under ``prefix``.

    Returns ``(records, anomalies)``. ``records`` has one entry per key matching the regular
    expression ``key_pattern`` (the latest version), each ``{"key", "version_id", "last_modified"
    (aware datetime), "is_latest", "size"}``. ``anomalies`` lists every key with more than one
    version (``kind`` ``multiple_versions``), every delete marker (``delete_marker``) and every key
    under the prefix that does not match (``unexpected_key``); each is ``{"kind", "key", "count"}``.
    """
    pattern = re.compile(key_pattern)
    versions: dict[str, list[dict]] = {}
    markers: dict[str, int] = {}
    request: dict[str, Any] = {"Bucket": bucket, "Prefix": prefix}
    while True:
        page = retry(s3.list_object_versions, **request)
        for item in page.get("Versions", []) or []:
            versions.setdefault(item["Key"], []).append(item)
        for item in page.get("DeleteMarkers", []) or []:
            markers[item["Key"]] = markers.get(item["Key"], 0) + 1
        if not page.get("IsTruncated"):
            break
        request["KeyMarker"] = page.get("NextKeyMarker")
        request["VersionIdMarker"] = page.get("NextVersionIdMarker")
        if not request["KeyMarker"]:
            break
    records: list[dict] = []
    anomalies: list[dict] = []
    for key in sorted(versions):
        items = versions[key]
        latest = next((i for i in items if i.get("IsLatest")), items[0])
        if not pattern.match(key):
            anomalies.append({"kind": "unexpected_key", "key": key, "count": len(items)})
            continue
        if len(items) > 1:
            anomalies.append({"kind": "multiple_versions", "key": key, "count": len(items)})
        records.append({"key": key, "version_id": latest.get("VersionId"),
                        "last_modified": as_utc(latest.get("LastModified")),
                        "is_latest": bool(latest.get("IsLatest")), "size": latest.get("Size")})
    for key in sorted(markers):
        anomalies.append({"kind": "delete_marker", "key": key, "count": markers[key]})
    return records, anomalies


def verify_record(s3: Any, bucket: str, key: str, version_id: str, parse_json: bool = True,
                  max_bytes: int = MAX_RECORD_BYTES) -> dict:
    """Read one object version and verify it.

    The object's stored SHA-256 (``ChecksumSHA256``, a full-object checksum) must equal the SHA-256
    of the body read, and Object Lock retention (GOVERNANCE or COMPLIANCE) must run into the future.
    Returns ``{"document", "sha256_hex", "retention_mode", "retain_until", "last_modified", "size"}``
    (``document`` is None when ``parse_json`` is false). Raises ``RecordIntegrityError``.
    """
    head = retry(s3.head_object, Bucket=bucket, Key=key, VersionId=version_id, ChecksumMode="ENABLED")
    size = head.get("ContentLength")
    if is_int(size) and size > max_bytes:
        raise RecordIntegrityError("too_large")
    stored = head.get("ChecksumSHA256")
    if not stored or head.get("ChecksumType") == "COMPOSITE":
        raise RecordIntegrityError("no_checksum")
    body_response = retry(s3.get_object, Bucket=bucket, Key=key, VersionId=version_id)
    body = body_response["Body"].read()
    if len(body) > max_bytes:
        raise RecordIntegrityError("too_large")
    digest = hashlib.sha256(body).digest()
    if base64.b64encode(digest).decode() != stored:
        raise RecordIntegrityError("checksum_mismatch")
    retention = retry(s3.get_object_retention, Bucket=bucket, Key=key, VersionId=version_id).get("Retention") or {}
    mode = retention.get("Mode")
    until = as_utc(retention.get("RetainUntilDate"))
    if mode not in ("GOVERNANCE", "COMPLIANCE") or until is None:
        raise RecordIntegrityError("no_retention")
    if until <= now():
        raise RecordIntegrityError("retention_expired")
    document = None
    if parse_json:
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise RecordIntegrityError("not_json") from None
        if not isinstance(document, dict):
            raise RecordIntegrityError("not_json")
    return {"document": document, "sha256_hex": digest.hex(), "retention_mode": mode, "retain_until": until,
            "last_modified": as_utc(head.get("LastModified")), "size": len(body)}


def integrity_text(label: str, run_id: str, code: str) -> str:
    """The finding text for a ``RecordIntegrityError`` code."""
    if code == "too_large":
        return f"{label} {run_id}: the evidence object is larger than a record may be."
    if code == "not_json":
        return f"{label} {run_id}: the record is malformed: not a JSON object."
    if code == "retention_expired":
        return f"{label} {run_id}: the evidence object's retention has expired."
    return f"{label} {run_id}: the evidence object has no retention or its checksum does not match."


# ---- CloudTrail -------------------------------------------------------------------------------

_last_lookup = [0.0]


def lookup_events(cloudtrail: Any, attribute_key: str, attribute_value: str, start: datetime,
                  end: datetime) -> list[dict]:
    """All CloudTrail events with one attribute between ``start`` and ``end``.

    Paged, throttled to 1.5 calls per second and retried on throttling. Each event is returned as
    the API gives it plus ``"detail"``, the parsed ``CloudTrailEvent`` JSON (an empty dict when it
    does not parse).
    """
    events: list[dict] = []
    request: dict[str, Any] = {
        "LookupAttributes": [{"AttributeKey": attribute_key, "AttributeValue": attribute_value}],
        "StartTime": start, "EndTime": end, "MaxResults": 50,
    }
    while True:
        wait = LOOKUP_MIN_INTERVAL - (_monotonic() - _last_lookup[0])
        if wait > 0:
            _sleep(wait)
        try:
            page = retry(cloudtrail.lookup_events, **request)
        finally:
            _last_lookup[0] = _monotonic()
        for event in page.get("Events", []) or []:
            item = dict(event)
            try:
                item["detail"] = json.loads(event.get("CloudTrailEvent") or "{}")
            except ValueError:
                item["detail"] = {}
            events.append(item)
        token = page.get("NextToken")
        if not token:
            return events
        request["NextToken"] = token


def event_time(event: dict) -> datetime | None:
    return as_utc(event.get("EventTime")) or as_utc((event.get("detail") or {}).get("eventTime"))


def principal_role(event: dict) -> str | None:
    """The role name behind an assumed-role session of a parsed CloudTrail event, else None."""
    identity = (event.get("detail") or {}).get("userIdentity") or {}
    issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
    if issuer.get("userName"):
        return issuer["userName"]
    match = re.search(r":assumed-role/([^/]+)/", str(identity.get("arn", "")))
    return match.group(1) if match else None


def principal_arn(event: dict) -> str:
    return str(((event.get("detail") or {}).get("userIdentity") or {}).get("arn", ""))


# ---- standing approval records ----------------------------------------------------------------

def check_approval_records(session: Any, block: dict, label: str, record_ids: list | None = None) -> list[str]:
    """Rule 7: the finding texts of the approval-record gate (empty when the gate is off or holds).

    Every ``block["approval_records"]`` entry must resolve with ``codecommit:GetFile``; every id in
    ``record_ids`` must equal the file name of one entry's path.
    """
    if not block.get("require_approval_records", False):
        return []
    entries = block.get("approval_records") or []
    texts: list[str] = []
    codecommit = session.client("codecommit")
    names = set()
    for entry in entries:
        path = str(entry.get("path", ""))
        names.add(path.rsplit("/", 1)[-1])
        try:
            retry(codecommit.get_file, repositoryName=entry.get("repository"),
                  commitSpecifier=entry.get("branch"), filePath=path)
        except Exception as exc:  # noqa: BLE001
            if error_code(exc) not in _NOT_FOUND_CODES:
                raise
            texts.append(f"{label}: standing approval record {path} not found.")
    for record_id in record_ids or []:
        if record_id not in names:
            texts.append(f"{label}: the record cites approval record {record_id}, which is not a standing approval.")
    return texts


# ---- results ----------------------------------------------------------------------------------

def finding(exercise: Exercise, code: str, text: str, **detail: Any) -> CheckResult:
    """A ``fail`` result for one failed criterion."""
    return CheckResult(check_name=f"{exercise.function}:{code}", status="fail",
                       target_test_name=exercise.target_test_name, message=text, detail=_jsonable(detail),
                       evidence_description=text)


class Context:
    """One judgement: the settings, the clients, the findings and the values compared."""

    def __init__(self, exercise: Exercise, session: Any, block: dict):
        self.exercise = exercise
        self.session = session
        self.block = block
        self.now = now()
        self.failures: list[tuple[str, str, dict]] = []
        self.detail: dict[str, Any] = {}
        self.warnings: list[str] = []
        self.exercise_id: str | None = None
        self.record_key: str | None = None
        self.record_time: datetime | None = None
        self._clients: dict[tuple, Any] = {}
        self._source = "its sources"

    @property
    def label(self) -> str:
        return self.exercise.label

    def setting(self, name: str) -> Any:
        return self.block[name]

    def client(self, service: str, region: str | None = None) -> Any:
        key = (service, region)
        if key not in self._clients:
            self._clients[key] = (self.session.client(service, region_name=region) if region
                                  else self.session.client(service))
        return self._clients[key]

    def fail(self, code: str, text: str, **detail: Any) -> None:
        self.failures.append((code, text, detail))

    def failed(self, *codes: str) -> bool:
        return any(code in codes for code, _, _ in self.failures) if codes else bool(self.failures)

    def note(self, name: str, value: Any) -> None:
        self.detail[name] = value

    def warn(self, text: str) -> None:
        self.warnings.append(text)

    def set_record_time(self, moment: datetime) -> None:
        """Fix the judged record's time; it decides ``pending`` and ``corroborate``."""
        self.record_time = moment

    @property
    def age_seconds(self) -> float:
        return (self.now - self.record_time).total_seconds() if self.record_time else 0.0

    @property
    def pending(self) -> bool:
        return self.record_time is not None and self.age_seconds < self.block["corroboration_delay_seconds"]

    @property
    def corroborate(self) -> bool:
        """True when AWS's own records are read: past the delay and within the corroboration window."""
        if self.record_time is None:
            return False
        return (not self.pending) and self.age_seconds <= self.block["corroboration_max_age_days"] * 86400

    @property
    def too_old_to_corroborate(self) -> bool:
        return (self.record_time is not None
                and self.age_seconds > self.block["corroboration_max_age_days"] * 86400)

    def criterion(self, code: str, source: str, body: Callable[[], None]) -> None:
        """Run one criterion; an exception is a finding that the judge could not read ``source``."""
        try:
            body()
        except Exception as exc:  # noqa: BLE001
            logger.warning("%s criterion %s could not read %s: %s", self.exercise.function, code, source,
                           error_code(exc))
            self.fail(code, f"{self.label} judge could not read {source}: {error_code(exc)}. Failing closed.",
                      source=source, error=error_code(exc))

    def corroboration(self, code: str, source: str, body: Callable[[], None]) -> None:
        """Run a criterion that reads AWS's own records, only when the record is in the window."""
        if self.corroborate:
            self.criterion(code, source, body)

    def finish(self) -> list[CheckResult]:
        ex = self.exercise
        if self.failures:
            return [finding(ex, code, text, exercise_id=self.exercise_id, record_key=self.record_key, **detail)
                    for code, text, detail in self.failures]
        if self.pending:
            minutes = int(self.age_seconds // 60)
            return [CheckResult(check_name=ex.result_name, status="skipped",
                                message=f"{self.exercise_id} recorded {minutes} minutes ago; "
                                        "AWS corroboration pending",
                                detail=_jsonable({"exercise_id": self.exercise_id, "record_key": self.record_key,
                                                  "pending": True}))]
        detail = dict(self.detail)
        detail["exercise_id"] = self.exercise_id
        detail["record_key"] = self.record_key
        detail["corroborated"] = not self.too_old_to_corroborate
        if self.too_old_to_corroborate:
            self.warn("The record is older than the corroboration window; AWS job, execution and event "
                      "records were not read and the immutable store record stands in.")
        if self.warnings:
            detail["warning"] = " ".join(self.warnings)
        return [CheckResult(check_name=ex.result_name, status="pass", target_test_name=ex.target_test_name,
                            message=f"{self.label} {self.exercise_id} passed every criterion.",
                            detail=_jsonable(detail),
                            evidence_description=f"{self.label} {self.exercise_id}: record {self.record_key}")]


def run_check(exercise: Exercise, session: Any, settings: Any, defaults: dict, required: list[str],
              judge: Callable[[Context], None]) -> list[CheckResult]:
    """Run one exercise check. Returns results and never raises.

    ``defaults`` fills absent settings (the common defaults apply first); ``required`` names the
    settings that have no default, each missing one is a ``fail``. ``judge(ctx)`` reads the sources
    and records findings with ``ctx.fail``; an exception it does not catch is a ``fail`` that the
    judge could not read its sources.
    """
    try:
        configured = settings.get(exercise.settings_key) if isinstance(settings, dict) else None
        if configured is None:
            return [CheckResult(check_name=exercise.result_name, status="skipped",
                                message=f"{exercise.settings_key} is not configured")]
        key = exercise.settings_key
        if not isinstance(configured, dict):
            return [finding(exercise, "settings", f"{key} setting must be an object")]
        block = {**COMMON_DEFAULTS, **defaults, **configured}
        missing = [name for name in required if configured.get(name) in (None, "")]
        if missing:
            return [finding(exercise, "settings", f"{key} setting {name} is required", setting=name)
                    for name in missing]
        ctx = Context(exercise, session, block)
        try:
            judge(ctx)
        except Exception as exc:  # noqa: BLE001
            logger.exception("%s failed", exercise.function)
            ctx.fail("judge", f"{ctx.label} judge could not read {ctx._source}: {error_code(exc)}. "
                              "Failing closed.", error=error_code(exc))
        return ctx.finish()
    except Exception as exc:  # noqa: BLE001
        logger.exception("%s failed", exercise.function)
        return [finding(exercise, "judge", f"{exercise.label} judge could not read its sources: "
                                           f"{error_code(exc)}. Failing closed.", error=error_code(exc))]


def newest_by_key_date(records: list[dict]) -> dict | None:
    """The newest record: key date, then store time, then key."""
    def order(record: dict):
        match = re.search(r"/(\d{8})/", record["key"])
        return (match.group(1) if match else "", record["last_modified"] or datetime.min.replace(
            tzinfo=timezone.utc), record["key"])
    return max(records, key=order) if records else None


def seconds_between(later: datetime, earlier: datetime) -> int:
    return int((later - earlier).total_seconds())


def days_between(later: datetime, earlier: datetime) -> int:
    return (later - earlier) // timedelta(days=1)
