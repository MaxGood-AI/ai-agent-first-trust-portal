"""Restore testing check: judges the newest restore exercise record against AWS's own records.

A restore exercise restores a database from its backups (a backup copy through AWS Backup, a
point-in-time restore) and an object-versioning probe, validates the restored data, deletes the
scratch resources and writes one write-once record to the evidence store. This check reads that
record and verifies it against what AWS itself holds (the AWS Backup restore job, the CloudTrail
events of the scratch instances, the storage metrics) and against the live resources (nothing left
behind, versioning and backup configuration still in place).

Settings come from ``config["restore_exercise"]``; ``DEFAULTS`` lists the optional ones and
``REQUIRED`` the ones that have none. The check follows the rules of ``exercise_evidence``
(fail closed, pending, corroboration window).

Criteria (a failing criterion yields one ``fail`` result named ``check_restore_exercise:<id>``):

- RS-1 a record exists and no key holds a second version or a delete marker
- RS-2 the record is at most ``max_age_days`` old
- RS-3 the record verifies (checksum, retention) and is well formed
- RS-4 the record states a passing run with every required leg passing and cleanup verified
- RS-5 the AWS Backup restore job completed, on the right database and vault, within the RTO
- RS-6 the restored recovery point was recent and among the newest of the vault
- RS-7 CloudTrail shows each scratch instance created and deleted by the restore runner role
- RS-8 the point-in-time restore lagged the latest restorable time by at most the RPO
- RS-9 the restored instances ran and held a plausible share of production's data
- RS-10 no scratch instance or snapshot exists now
- RS-11 the object-versioning probe returned the original content (judged from the write-once record)
- RS-12 production versioning, lifecycle, backup retention and vault lock are in place
- RS-13 the standing approval records exist (optional gate)
- RS-14 the validator verdict recorded for every leg is a pass (attested by the validator)

The S3 leg (RS-11) is judged from the write-once record alone: the runner permanently deletes
every version and delete marker of the probe under ``runs/<run_id>/`` before it writes the record,
and S3 object operations are data events that CloudTrail does not record by default, so neither
the scratch bucket nor CloudTrail can corroborate it. RS-11 passes when the record's ``legs.s3``
shows every step (put_v1, put_v2, delete, restore_v1, remove_marker) ``ok`` with timestamps in
order, four distinct version ids, ``restored_current`` equal to ``v1`` and different from ``v2``,
and ``content_matches_original`` true.

RS-5 to RS-9 read AWS's own job, event and metric records and run only while the record is inside
the corroboration window and past the corroboration delay.
"""

import re
from datetime import timedelta
from typing import Any

from collectors.aws import exercise_evidence as ev

GIB = 2 ** 30
DAY_SECONDS = 86400
RESTORED_TIME_TOLERANCE_SECONDS = 2
CREATION_EVENT_TOLERANCE_SECONDS = 300
MAX_RECORD_END_LAG = timedelta(hours=24)

DEFAULTS = {
    "evidence_prefix": "evidence/artifacts/restore-tests/",
    "max_age_days": 90,
    "rto_seconds": 86400,
    "rpo_seconds": 300,
    "max_recovery_point_age_seconds": 93600,
    "recovery_point_slack_seconds": 3600,
    "required_legs": ["backup_copy", "pitr", "s3"],
    "min_storage_ratio": 0.5,
    "production_buckets": [],
    "min_noncurrent_retention_days": 30,
    "min_backup_retention_days": 7,
    "require_vault_lock": True,
}

REQUIRED = [
    "evidence_bucket",
    "source_db_identifier",
    "backup_vault",
    "scratch_prefix",
    "restore_runner_role_name",
    "recorder_role_name",
]

CREATION_EVENTS = (
    ("backup_copy", "RestoreDBInstanceFromDBSnapshot"),
    ("pitr", "RestoreDBInstanceToPointInTime"),
)


def check_restore_exercise(session, settings):
    """Judge the newest restore exercise record; returns a list of ``CheckResult``."""
    return ev.run_check(ev.RESTORE, session, settings, DEFAULTS, REQUIRED, _judge)


# ---- small helpers ----------------------------------------------------------------------------

def _d(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _leg(doc: dict, name: str) -> dict:
    return _d(_d(doc.get("legs")).get(name))


def _leg_active(doc: dict, name: str) -> bool:
    leg = _leg(doc, name)
    return bool(leg) and leg.get("status") != "not_run"


def _key_pattern(prefix: str) -> str:
    return "^" + re.escape(prefix) + r"\d{8}/[^/]+\.json$"


def _run_id_of(key: str) -> str:
    name = key.rsplit("/", 1)[-1]
    return name[:-5] if name.endswith(".json") else name


def _event_name(event: dict) -> str:
    return str(event.get("EventName") or _d(event.get("detail")).get("eventName") or "")


def _event_ok(event: dict) -> bool:
    return not _d(event.get("detail")).get("errorCode")


def _event_time(event: dict):
    moment = ev.event_time(event)
    if moment is None:
        raise ValueError("NoEventTime")
    return moment


def _principal(event: dict) -> str:
    return ev.principal_role(event) or ev.principal_arn(event) or "an unknown principal"


# ---- the judge --------------------------------------------------------------------------------

def _judge(ctx: ev.Context) -> None:
    label = ctx.label
    s3 = ctx.client("s3")
    bucket = ctx.setting("evidence_bucket")
    prefix = ctx.setting("evidence_prefix")
    ctx._source = "the evidence store"

    # RS-1
    listing: dict = {}

    def list_body() -> None:
        listing["result"] = ev.list_records(s3, bucket, prefix, _key_pattern(prefix))

    ctx.criterion("RS-1", "the evidence store", list_body)
    if "result" not in listing:
        return
    records, anomalies = listing["result"]
    for anomaly in anomalies:
        ctx.fail("RS-1", f"{label}: the evidence store holds {anomaly['count']} version(s) or a delete "
                         f"marker for {anomaly['key']}.", key=anomaly["key"], kind=anomaly["kind"])
    record = ev.newest_by_key_date(records)
    if record is None:
        ctx.fail("RS-1", f"{label}: no evidence under {prefix}. The exercise has not run.", prefix=prefix)
        return

    key = record["key"]
    run_id = _run_id_of(key)
    ctx.exercise_id = run_id
    ctx.record_key = key
    last_modified = record["last_modified"]
    if last_modified is None:
        ctx.fail("RS-2", f"{label} judge could not read the evidence store: MissingLastModified. "
                         "Failing closed.")
        return
    ctx.set_record_time(last_modified)
    ctx.note("source_db_identifier", ctx.setting("source_db_identifier"))
    ctx.note("backup_vault", ctx.setting("backup_vault"))
    ctx.note("recorder_role_name", ctx.setting("recorder_role_name"))
    ctx.note("restore_runner_role_name", ctx.setting("restore_runner_role_name"))
    ctx.note("record_version_id", record.get("version_id"))
    ctx.note("record_last_modified", last_modified)

    # RS-2
    max_age_days = ctx.setting("max_age_days")
    age_days = ev.days_between(ctx.now, last_modified)
    ctx.note("record_age_days", age_days)
    ctx.note("max_age_days", max_age_days)
    if age_days > max_age_days:
        ctx.fail("RS-2", f"{label}: newest evidence {run_id} is {age_days} days old; the limit is "
                         f"{max_age_days} days.", age_days=age_days)

    # RS-3
    doc = _verify(ctx, s3, record, run_id)
    state: dict = {}
    if doc is None:
        # The record's content cannot be trusted; judge only what does not depend on it.
        ctx.criterion("RS-10", "RDS", lambda: _check_nothing_left(ctx, run_id))
        _check_standing_configuration(ctx)
        ctx.criterion("RS-13", "the approval records", lambda: _check_approvals(ctx, None))
        return

    ctx.criterion("RS-4", "the evidence store", lambda: _check_record_result(ctx, doc, run_id))
    ctx.corroboration("RS-5", "AWS Backup", lambda: _check_backup_job(ctx, doc, run_id, state))
    ctx.corroboration("RS-6", "AWS Backup", lambda: _check_recovery_point(ctx, doc, run_id, state))
    ctx.corroboration("RS-7", "CloudTrail", lambda: _check_instance_life(ctx, doc, run_id, state))
    ctx.corroboration("RS-8", "CloudTrail", lambda: _check_point_in_time_lag(ctx, doc, run_id, state))
    ctx.corroboration("RS-9", "CloudWatch", lambda: _check_size(ctx, doc, run_id, state))
    ctx.criterion("RS-10", "RDS", lambda: _check_nothing_left(ctx, run_id))
    _check_object_versions(ctx, doc, run_id)
    _check_standing_configuration(ctx)
    ctx.criterion("RS-13", "the approval records", lambda: _check_approvals(ctx, doc))
    ctx.criterion("RS-14", "the evidence store", lambda: _check_validators(ctx, doc, run_id))


# ---- RS-3 -------------------------------------------------------------------------------------

def _verify(ctx: ev.Context, s3: Any, record: dict, run_id: str) -> dict | None:
    """Verify the record version and return its document; None when RS-3 failed."""
    label = ctx.label
    out: dict = {}

    def body() -> None:
        try:
            verified = ev.verify_record(s3, ctx.setting("evidence_bucket"), record["key"], record["version_id"])
        except ev.RecordIntegrityError as exc:
            ctx.fail("RS-3", ev.integrity_text(label, run_id, exc.code), integrity_code=exc.code)
            return
        stored_time = verified.get("last_modified") or record["last_modified"]
        ctx.set_record_time(stored_time)
        ctx.note("record_sha256", verified.get("sha256_hex"))
        ctx.note("record_retention_mode", verified.get("retention_mode"))
        ctx.note("record_retain_until", verified.get("retain_until"))
        document = verified["document"]
        bad = _malformed_field(ctx, document, run_id, stored_time)
        if bad:
            ctx.fail("RS-3", f"{label} {run_id}: the record is malformed: {bad}.", field=bad)
            return
        out["document"] = document

    ctx.criterion("RS-3", "the evidence store", body)
    return out.get("document")


def _malformed_field(ctx: ev.Context, doc: dict, run_id: str, last_modified: Any) -> str | None:
    if not ev.is_int(doc.get("schema_version")) or doc.get("schema_version") != 1:
        return "schema_version"
    if doc.get("kind") != "restore":
        return "kind"
    if doc.get("run_id") != run_id:
        return "run_id"
    started = ev.parse_time(doc.get("started_at"))
    if started is None or started > ctx.now:
        return "started_at"
    ended = ev.parse_time(doc.get("ended_at"))
    if ended is None or ended > ctx.now or last_modified - ended > MAX_RECORD_END_LAG:
        return "ended_at"
    if doc.get("result") not in ("pass", "fail"):
        return "result"
    if doc.get("failure") is not None and not isinstance(doc.get("failure"), dict):
        return "failure"
    for name in ("source", "legs", "cleanup"):
        if not isinstance(doc.get(name), dict):
            return name
    if not isinstance(doc.get("approval_record_ids"), list):
        return "approval_record_ids"
    return None


# ---- RS-4 -------------------------------------------------------------------------------------

def _check_record_result(ctx: ev.Context, doc: dict, run_id: str) -> None:
    label = ctx.label
    failure = doc.get("failure")
    ctx.note("record_result", doc.get("result"))
    if doc.get("result") != "pass" or failure is not None:
        details = _d(failure)
        ctx.fail("RS-4", f"{label} {run_id} failed at {details.get('step', 'unknown')}: "
                         f"{details.get('message', 'no failure message recorded')}.",
                 step=details.get("step"), failure_code=details.get("code"))
    expected = ctx.setting("source_db_identifier")
    recorded = _d(doc.get("source")).get("db_identifier")
    if recorded != expected:
        ctx.fail("RS-4", f"{label} {run_id}: the record's source database is {recorded}; the exercise "
                         f"covers {expected}.", recorded=recorded, expected=expected)
    for leg in ctx.setting("required_legs"):
        status = _leg(doc, leg).get("status")
        ctx.note(f"leg_{leg}_status", status)
        if status != "pass":
            ctx.fail("RS-4", f"{label} {run_id}: leg {leg} is {status if status else 'missing'}.", leg=leg)
    cleanup = _d(doc.get("cleanup"))
    remaining = cleanup.get("remaining")
    ctx.note("cleanup_verified", cleanup.get("verified"))
    ctx.note("cleanup_remaining", remaining)
    if cleanup.get("verified") is not True or remaining != []:
        ctx.fail("RS-4", f"{label} {run_id}: cleanup left resources or is not verified.",
                 remaining=remaining)


# ---- RS-5, RS-6 -------------------------------------------------------------------------------

def _restore_job(ctx: ev.Context, state: dict, leg: dict) -> dict | None:
    """DescribeRestoreJob of the backup copy leg (None when AWS has no such job); cached."""
    if "job" in state:
        return state["job"]
    backup = ctx.client("backup")
    job_id = leg.get("restore_job_id")
    job = None
    if isinstance(job_id, str) and job_id:
        try:
            job = backup.describe_restore_job(RestoreJobId=job_id)
        except Exception as exc:  # noqa: BLE001
            if ev.error_code(exc) != "ResourceNotFoundException":
                raise
    state["job"] = job
    return job


def _check_backup_job(ctx: ev.Context, doc: dict, run_id: str, state: dict) -> None:
    if not _leg_active(doc, "backup_copy"):
        return
    label = ctx.label
    leg = _leg(doc, "backup_copy")
    job_id = leg.get("restore_job_id")
    job = _restore_job(ctx, state, leg)
    ctx.note("backup_restore_job_id", job_id)
    if job is None:
        ctx.fail("RS-5", f"{label} {run_id}: AWS Backup restore job {job_id} is missing; the record "
                         "claims COMPLETED.", restore_job_id=job_id, status="missing")
        return
    status = job.get("Status")
    ctx.note("backup_restore_job_status", status)
    if status != "COMPLETED":
        ctx.fail("RS-5", f"{label} {run_id}: AWS Backup restore job {job_id} is {status}; the record "
                         "claims COMPLETED.", restore_job_id=job_id, status=status)
        return
    mismatches = []
    if not str(job.get("SourceResourceArn", "")).endswith(":db:" + ctx.setting("source_db_identifier")):
        mismatches.append("SourceResourceArn")
    if not str(job.get("BackupVaultArn", "")).endswith(":backup-vault:" + ctx.setting("backup_vault")):
        mismatches.append("BackupVaultArn")
    if (":db:" + ctx.setting("scratch_prefix")) not in str(job.get("CreatedResourceArn", "")):
        mismatches.append("CreatedResourceArn")
    if job.get("RecoveryPointArn") != leg.get("recovery_point_arn"):
        mismatches.append("RecoveryPointArn")
    for name in mismatches:
        ctx.fail("RS-5", f"{label} {run_id}: AWS Backup restore job {job_id} does not match the record: "
                         f"{name}.", restore_job_id=job_id, field=name)
    created = ev.as_utc(job.get("CreationDate"))
    completed = ev.as_utc(job.get("CompletionDate"))
    if created is None or completed is None:
        ctx.fail("RS-5", f"{label} {run_id}: AWS Backup restore job {job_id} does not match the record: "
                         "CreationDate.", restore_job_id=job_id, field="CreationDate")
        return
    seconds = ev.seconds_between(completed, created)
    rto = ctx.setting("rto_seconds")
    ctx.note("backup_restore_seconds", seconds)
    ctx.note("backup_recovery_point_arn", job.get("RecoveryPointArn"))
    ctx.note("rto_seconds", rto)
    if seconds > rto:
        ctx.fail("RS-5", f"{label} {run_id}: restore took {seconds} seconds; the RTO is {rto}.",
                 seconds=seconds, rto=rto)
    recorded = leg.get("restore_duration_seconds")
    if not ev.is_int(recorded) or abs(recorded - seconds) > RESTORED_TIME_TOLERANCE_SECONDS:
        ctx.fail("RS-5", f"{label} {run_id}: the record claims a restore of {recorded} seconds; AWS "
                         f"Backup shows {seconds}.", recorded=recorded, aws=seconds)


def _check_recovery_point(ctx: ev.Context, doc: dict, run_id: str, state: dict) -> None:
    if "job" not in state or state["job"] is None or state["job"].get("Status") != "COMPLETED":
        return
    label = ctx.label
    job = state["job"]
    backup = ctx.client("backup")
    created = ev.as_utc(job.get("CreationDate"))
    point_created = ev.as_utc(job.get("RecoveryPointCreationDate"))
    if created is None or point_created is None:
        raise ValueError("NoRecoveryPointTime")
    age = ev.seconds_between(created, point_created)
    limit = ctx.setting("max_recovery_point_age_seconds")
    ctx.note("backup_recovery_point_age_seconds", age)
    ctx.note("max_recovery_point_age_seconds", limit)
    if age > limit:
        ctx.fail("RS-6", f"{label} {run_id}: the restored backup was {age / 3600:.1f} hours old; the "
                         f"limit is {limit / 3600:g} hours.", age_seconds=age, limit_seconds=limit)
    points: list = []
    request: dict = {"BackupVaultName": ctx.setting("backup_vault"), "ByCreatedBefore": created}
    while True:
        page = backup.list_recovery_points_by_backup_vault(**request)
        points.extend(page.get("RecoveryPoints") or [])
        token = page.get("NextToken")
        if not token:
            break
        request["NextToken"] = token
    completed = [(ev.as_utc(p.get("CreationDate")), p.get("RecoveryPointArn")) for p in points
                 if p.get("Status") == "COMPLETED" and ev.as_utc(p.get("CreationDate")) is not None]
    newest = max((moment for moment, _ in completed), default=None)
    mine = next((moment for moment, arn in completed if arn == job.get("RecoveryPointArn")), None)
    ctx.note("vault_newest_recovery_point_at", newest)
    slack = ctx.setting("recovery_point_slack_seconds")
    if mine is None or newest is None or ev.seconds_between(newest, mine) > slack:
        ctx.fail("RS-6", f"{label} {run_id}: the restored backup is not among the newest recovery points "
                         "of the vault.", slack_seconds=slack)


# ---- RS-7, RS-8 -------------------------------------------------------------------------------

def _check_instance_life(ctx: ev.Context, doc: dict, run_id: str, state: dict) -> None:
    label = ctx.label
    cloudtrail = ctx.client("cloudtrail")
    started = ev.parse_time(doc.get("started_at"))
    start = started - timedelta(hours=1)
    rto = ctx.setting("rto_seconds")
    runner_role = ctx.setting("restore_runner_role_name")
    state["life"] = {}
    for leg_name, create_name in CREATION_EVENTS:
        if not _leg_active(doc, leg_name):
            continue
        leg = _leg(doc, leg_name)
        instance = str(leg.get("scratch_instance_id"))
        events = ev.lookup_events(cloudtrail, "ResourceName", instance, start, ctx.now)
        creates = sorted((e for e in events if _event_name(e) == create_name and _event_ok(e)), key=_event_time)
        deletes = sorted((e for e in events if _event_name(e) == "DeleteDBInstance" and _event_ok(e)),
                         key=_event_time)
        if not creates:
            ctx.fail("RS-7", f"{label} {run_id}: no CloudTrail record of {create_name} for {instance}.",
                     instance=instance, event=create_name)
            continue
        if not deletes:
            ctx.fail("RS-7", f"{label} {run_id}: no CloudTrail record of DeleteDBInstance for {instance}.",
                     instance=instance, event="DeleteDBInstance")
            continue
        create_event, delete_event = creates[0], deletes[0]
        created_at, deleted_at = _event_time(create_event), _event_time(delete_event)
        ctx.note(f"cloudtrail_{leg_name}_instance", instance)
        ctx.note(f"cloudtrail_{leg_name}_created_at", created_at)
        ctx.note(f"cloudtrail_{leg_name}_deleted_at", deleted_at)
        principal = _principal(delete_event)
        if ev.principal_role(delete_event) != runner_role:
            ctx.fail("RS-7", f"{label} {run_id}: scratch instance {instance} was deleted by {principal}.",
                     instance=instance, principal=principal)
        params = _d(_d(delete_event.get("detail")).get("requestParameters"))
        if params.get("skipFinalSnapshot") is not True or params.get("deleteAutomatedBackups") is not True:
            ctx.fail("RS-7", f"{label} {run_id}: scratch instance {instance} was deleted without "
                             "skipFinalSnapshot and deleteAutomatedBackups.", instance=instance)
        lifetime = ev.seconds_between(deleted_at, created_at)
        ctx.note(f"cloudtrail_{leg_name}_lifetime_seconds", lifetime)
        if lifetime > rto:
            ctx.fail("RS-7", f"{label} {run_id}: scratch instance {instance} lived {lifetime} seconds; "
                             f"the RTO is {rto}.", instance=instance, lifetime_seconds=lifetime)
        anchor = None
        if leg_name == "backup_copy" and state.get("job"):
            anchor = ev.as_utc(state["job"].get("CreationDate"))
        if anchor is None:
            anchor = ev.parse_time(leg.get("restore_requested_at"))
        if anchor is None:
            raise ValueError("NoRequestTime")
        offset = abs(ev.seconds_between(created_at, anchor))
        if offset > CREATION_EVENT_TOLERANCE_SECONDS:
            ctx.fail("RS-7", f"{label} {run_id}: the creation event of {instance} is {offset} seconds "
                             "from the recorded request.", instance=instance, offset_seconds=offset)
        state["life"][leg_name] = {"instance": instance, "create": created_at, "delete": deleted_at,
                                   "create_event": create_event}


def _check_point_in_time_lag(ctx: ev.Context, doc: dict, run_id: str, state: dict) -> None:
    life = _d(state.get("life")).get("pitr")
    if not life:
        return
    label = ctx.label
    leg = _leg(doc, "pitr")
    params = _d(_d(life["create_event"].get("detail")).get("requestParameters"))
    if params.get("useLatestRestorableTime") is not True:
        ctx.fail("RS-8", f"{label} {run_id}: the point-in-time restore of {life['instance']} did not use "
                         "the latest restorable time.", instance=life["instance"])
    latest = ev.parse_time(leg.get("source_latest_restorable_time"))
    if latest is None:
        raise ValueError("NoLatestRestorableTime")
    lag = ev.seconds_between(life["create"], latest)
    rpo = ctx.setting("rpo_seconds")
    ctx.note("pitr_lag_seconds", lag)
    ctx.note("rpo_seconds", rpo)
    if lag > rpo:
        ctx.fail("RS-8", f"{label} {run_id}: point-in-time lag was {lag} seconds; the RPO is {rpo}.",
                 lag_seconds=lag, rpo_seconds=rpo)


# ---- RS-9 -------------------------------------------------------------------------------------

def _source_instance(ctx: ev.Context, state: dict) -> dict:
    """DescribeDBInstances of the production database; cached."""
    if "source" not in state:
        rds = ctx.client("rds")
        response = rds.describe_db_instances(DBInstanceIdentifier=ctx.setting("source_db_identifier"))
        instances = response.get("DBInstances") or []
        if not instances:
            raise LookupError("NoSourceInstance")
        state["source"] = instances[0]
    return state["source"]


def _check_size(ctx: ev.Context, doc: dict, run_id: str, state: dict) -> None:
    life = _d(state.get("life"))
    if not life:
        return
    label = ctx.label
    cloudwatch = ctx.client("cloudwatch")
    period = 300 if ctx.age_seconds < 60 * DAY_SECONDS else 3600
    source = _source_instance(ctx, state)
    source_id = ctx.setting("source_db_identifier")
    minimum_ratio = ctx.setting("min_storage_ratio")

    def minimum_free(identifier: str, start: Any, end: Any):
        response = cloudwatch.get_metric_statistics(
            Namespace="AWS/RDS", MetricName="FreeStorageSpace",
            Dimensions=[{"Name": "DBInstanceIdentifier", "Value": identifier}],
            StartTime=start, EndTime=end, Period=period, Statistics=["Minimum"])
        points = response.get("Datapoints") or []
        return min(point["Minimum"] for point in points) if points else None

    for leg_name, window in life.items():
        instance = window["instance"]
        free = minimum_free(instance, window["create"], window["delete"])
        if free is None:
            ctx.fail("RS-9", f"{label} {run_id}: no storage metric for {instance}; it did not run as an "
                             "instance.", instance=instance)
            continue
        production_free = minimum_free(source_id, window["create"], window["delete"])
        if production_free is None:
            ctx.fail("RS-9", f"{label} {run_id}: no storage metric for {source_id}; the restored size "
                             "cannot be compared.", instance=source_id)
            continue
        allocated = _leg(doc, leg_name).get("scratch_allocated_gb")
        restored_used = allocated * GIB - free
        production_used = source["AllocatedStorage"] * GIB - production_free
        ratio = restored_used / production_used if production_used > 0 else 1.0
        ctx.note(f"{leg_name}_restored_used_bytes", restored_used)
        ctx.note(f"{leg_name}_production_used_bytes", production_used)
        ctx.note(f"{leg_name}_storage_ratio", round(ratio, 4))
        if ratio < minimum_ratio:
            ctx.fail("RS-9", f"{label} {run_id}: the restored data is {ratio * 100:.1f}% of production "
                             "size.", leg=leg_name, ratio=ratio, minimum_ratio=minimum_ratio)


# ---- RS-10 ------------------------------------------------------------------------------------

def _check_nothing_left(ctx: ev.Context, run_id: str) -> None:
    rds = ctx.client("rds")
    prefix = ctx.setting("scratch_prefix")
    leftovers: list = []
    request: dict = {}
    while True:
        page = rds.describe_db_instances(**request)
        for instance in page.get("DBInstances") or []:
            name = str(instance.get("DBInstanceIdentifier", ""))
            if name.startswith(prefix) and name not in leftovers:
                leftovers.append(name)
        marker = page.get("Marker")
        if not marker:
            break
        request["Marker"] = marker
    for snapshot_type in ("manual", "automated"):
        request = {"SnapshotType": snapshot_type}
        while True:
            page = rds.describe_db_snapshots(**request)
            for snapshot in page.get("DBSnapshots") or []:
                name = str(snapshot.get("DBSnapshotIdentifier", ""))
                owner = str(snapshot.get("DBInstanceIdentifier", ""))
                if (name.startswith(prefix) or owner.startswith(prefix)) and name not in leftovers:
                    leftovers.append(name)
            marker = page.get("Marker")
            if not marker:
                break
            request["Marker"] = marker
    ctx.note("scratch_resources_remaining", len(leftovers))
    for name in leftovers:
        ctx.fail("RS-10", f"{ctx.label} {run_id}: scratch resource {name} still exists.", resource=name)


# ---- RS-11 ------------------------------------------------------------------------------------

S3_STEPS = ("put_v1", "put_v2", "delete", "restore_v1", "remove_marker")
S3_VERSION_IDS = ("v1", "v2", "delete_marker", "restored_current")


def _check_object_versions(ctx: ev.Context, doc: dict, run_id: str) -> None:
    """Judge the S3 leg from the write-once record; the runner deletes the probe's objects at cleanup."""
    if not _leg_active(doc, "s3"):
        return
    leg = _leg(doc, "s3")
    hashes = _d(leg.get("sha256_hex"))
    ctx.note("s3_sha256_v1", hashes.get("v1"))
    ctx.note("s3_sha256_restored_current", hashes.get("restored_current"))
    reason = _s3_leg_problem(leg, hashes)
    if reason:
        ctx.fail("RS-11", f"{ctx.label} {run_id}: the S3 version restore did not return the original content.",
                 reason=reason)


def _s3_leg_problem(leg: dict, hashes: dict) -> str | None:
    """The first reason the S3 leg is not a proven version restore, or None."""
    if leg.get("content_matches_original") is not True or not hashes.get("v1") \
            or hashes.get("restored_current") != hashes.get("v1"):
        return "record"
    if not hashes.get("v2") or hashes.get("v2") == hashes.get("v1"):
        return "record"
    ids = _d(leg.get("version_ids"))
    values = [ids.get(name) for name in S3_VERSION_IDS]
    if not all(isinstance(value, str) and value for value in values) or len(set(values)) != len(values):
        return "versions"
    steps = leg.get("steps")
    by_name: dict = {}
    for step in steps if isinstance(steps, list) else []:
        if isinstance(step, dict) and isinstance(step.get("name"), str):
            by_name.setdefault(step["name"], []).append(step)
    moments = []
    for name in S3_STEPS:
        found = by_name.get(name) or []
        if len(found) != 1 or found[0].get("ok") is not True:
            return "steps"
        moments.append(ev.as_utc(found[0].get("at")))
    if None in moments or any(later < earlier for earlier, later in zip(moments, moments[1:])):
        return "order"
    return None


# ---- RS-12 ------------------------------------------------------------------------------------

def _check_standing_configuration(ctx: ev.Context) -> None:
    label = ctx.label
    minimum_days = ctx.setting("min_noncurrent_retention_days")
    for name in ctx.setting("production_buckets"):
        ctx.criterion("RS-12", "S3", lambda name=name: _check_bucket(ctx, name, minimum_days))
    ctx.criterion("RS-12", "RDS", lambda: _check_database_retention(ctx))
    if ctx.setting("require_vault_lock"):
        ctx.criterion("RS-12", "AWS Backup", lambda: _check_vault_lock(ctx))
    ctx.note("standing_configuration_buckets", list(ctx.setting("production_buckets")))
    del label


def _check_bucket(ctx: ev.Context, name: str, minimum_days: int) -> None:
    s3 = ctx.client("s3")
    versioning = s3.get_bucket_versioning(Bucket=name)
    state = versioning.get("Status") or "Disabled"
    ctx.note(f"bucket_{name}_versioning", state)
    if state != "Enabled":
        ctx.fail("RS-12", f"{ctx.label}: bucket {name} versioning is {state}.", bucket=name)
    try:
        lifecycle = s3.get_bucket_lifecycle_configuration(Bucket=name)
    except Exception as exc:  # noqa: BLE001
        if ev.error_code(exc) != "NoSuchLifecycleConfiguration":
            raise
        lifecycle = {}
    for rule in lifecycle.get("Rules") or []:
        if rule.get("Status") != "Enabled":
            continue
        days = _d(rule.get("NoncurrentVersionExpiration")).get("NoncurrentDays")
        if ev.is_int(days) and days < minimum_days:
            ctx.fail("RS-12", f"{ctx.label}: bucket {name} has a lifecycle rule that expires noncurrent "
                              f"versions after {days} days; the limit is {minimum_days}.",
                     bucket=name, days=days)


def _check_database_retention(ctx: ev.Context) -> None:
    rds = ctx.client("rds")
    response = rds.describe_db_instances(DBInstanceIdentifier=ctx.setting("source_db_identifier"))
    instances = response.get("DBInstances") or []
    if not instances:
        raise LookupError("NoSourceInstance")
    retention = instances[0]["BackupRetentionPeriod"]
    minimum = ctx.setting("min_backup_retention_days")
    ctx.note("database_backup_retention_days", retention)
    if retention < minimum:
        ctx.fail("RS-12", f"{ctx.label}: database backup retention is {retention} days; the limit is "
                          f"{minimum}.", retention_days=retention)


def _check_vault_lock(ctx: ev.Context) -> None:
    backup = ctx.client("backup")
    vault = backup.describe_backup_vault(BackupVaultName=ctx.setting("backup_vault"))
    locked = vault.get("Locked") is True
    ctx.note("backup_vault_locked", locked)
    if not locked:
        ctx.fail("RS-12", f"{ctx.label}: the backup vault is not locked.")


# ---- RS-13, RS-14 -----------------------------------------------------------------------------

def _check_approvals(ctx: ev.Context, doc: dict | None) -> None:
    record_ids = doc.get("approval_record_ids") if doc else None
    texts = ev.check_approval_records(ctx.session, ctx.block, ctx.label, record_ids)
    ctx.note("approval_record_ids", record_ids)
    for text in texts:
        ctx.fail("RS-13", text)


def _check_validators(ctx: ev.Context, doc: dict, run_id: str) -> None:
    checked = []
    for leg_name in ("backup_copy", "pitr"):
        if not _leg_active(doc, leg_name):
            continue
        checked.append(leg_name)
        for name, reason in _validator_failures(_leg(doc, leg_name).get("validator")):
            ctx.fail("RS-14", f"{ctx.label} {run_id}: validator check {name} failed on leg {leg_name}.",
                     leg=leg_name, check=name, reason=reason)
    ctx.note("validator_legs_checked", checked)


def _validator_failures(validator: Any) -> list[tuple[str, str | None]]:
    """The (check name, reason) of every failed validator check; malformed data fails closed.

    A check passes with result ``pass``, or ``skipped`` with a reason other than ``upgrade_failed``.
    Reason codes are free strings: they only appear in the finding detail.
    """
    try:
        if not isinstance(validator, dict):
            return [("verdict", None)]
        failures: list[tuple[str, str | None]] = []
        checks = validator.get("checks")
        if not isinstance(checks, list):
            failures.append(("checks", None))
            checks = []
        for index, check in enumerate(checks):
            if not isinstance(check, dict):
                failures.append((f"entry {index}", None))
                continue
            result, reason = check.get("result"), check.get("reason")
            reason = reason if isinstance(reason, str) else None
            if result == "pass" or (result == "skipped" and reason != "upgrade_failed"):
                continue
            failures.append((str(check.get("name", f"entry {index}")), reason))
        if validator.get("result") != "pass" and not failures:
            failures.append(("verdict", None))
        return failures
    except Exception:  # noqa: BLE001
        return [("verdict", None)]
