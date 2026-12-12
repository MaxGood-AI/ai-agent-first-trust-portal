"""Disaster recovery exercise check of the AWS collector (test "Disaster recovery testing").

An automated disaster recovery exercise rebuilds the database three ways (point in time, snapshot,
locked copy), runs the application against the restored data and deletes everything it made. It
leaves one write-once record in the evidence store, and AWS keeps its own records of the same run
(the Step Functions execution, CloudTrail events). ``check_dr_exercise`` judges the newest record
by reading both, so a hand-written or altered record contradicts AWS's, and it re-reads the live
account to confirm the application is still rebuildable and nothing was left behind.

Settings (``config["dr_exercise"]``): see ``DEFAULTS`` and ``REQUIRED``. The shared rules (not
configured, fail-closed, pending, corroboration window, approval records) come from
``collectors.aws.exercise_evidence.run_check``.

Criteria (each failed criterion yields one ``fail`` result named ``check_dr_exercise:<id>``):

- DR-1  a record exists and the store holds no second version, delete marker or stray key
- DR-2  the newest record is at most ``window_days`` old (warning past ``warn_age_days``)
- DR-3  the record verifies (checksum, retention) and is well formed
- DR-4  the run passed, every required path and scenario passed, cleanup was verified
- DR-5  recovery time, data loss and zone placement recomputed from the record's timestamps
- DR-6  the validator verdict of every path (attested)
- DR-7  the application ran healthy on scratch secrets only
- DR-8  the Step Functions execution and its CloudTrail start and record-writing events (AWS record)
- DR-9  each scratch database instance's creation and deletion in CloudTrail (AWS record)
- DR-10 every audited service is still rebuildable now: image, secrets and log groups exist
- DR-11 nothing of an exercise remains now
- DR-12 the optional standing approval records
"""

import logging
import re
from datetime import timedelta
from typing import Any

from collectors.aws import exercise_evidence as ev
from collectors.base import CheckResult

logger = logging.getLogger(__name__)

DEFAULT_REQUIRED_STATES = [
    "Prepare", "Audit", "CreateStack", "PathPitr", "PathSnapshot", "PathLockedCopy", "Application",
    "Measure", "DeleteStack", "VerifyAbsence", "RecordEvidence",
]

DEFAULTS: dict[str, Any] = {
    "evidence_prefix": "evidence/artifacts/dr-exercises/",
    "window_days": 365,
    "warn_age_days": 120,
    "corroboration_max_age_days": 85,
    "corroboration_delay_seconds": 1800,
    "tag_key": "exercise:purpose",
    "tag_value": "dr-exercise",
    "leftover_max_age_hours": 6,
    "required_paths": ["pitr", "snapshot", "locked_copy"],
    "required_scenarios": [
        "database_corruption", "instance_failure", "database_and_backups_deleted",
        "availability_zone_loss", "complete_service_failure",
    ],
    "accepted_unexercised": [],
    "rto_seconds": 86400,
    "rpo_seconds_by_path": {"pitr": 300, "snapshot": 93600, "locked_copy": 93600},
    "app_path": "pitr",
    "app_required_process_role": "media-worker",
    "allowed_scratch_secret_names": ["POSTGRES_PASSWORD"],
    "authorised_start_principal_patterns": [],
    "required_states": DEFAULT_REQUIRED_STATES,
    "require_approval_records": False,
    "approval_records": [],
}

REQUIRED = ["evidence_bucket", "state_machine_name", "stack_prefix", "scratch_db_prefix",
            "audit_services", "recorder_role_name"]

SKEW_SECONDS = 300
DB_CREATE_EVENTS = ("RestoreDBInstanceToPointInTime", "RestoreDBInstanceFromDBSnapshot")
_FAILURE_EVENT = re.compile(r"(Failed|TimedOut|Aborted)$")
_SECRET_SUFFIX = re.compile(r"-[A-Za-z0-9]{6}$")


def check_dr_exercise(session: Any, settings: Any) -> list[CheckResult]:
    """Judge the newest disaster recovery exercise record against AWS's own records."""
    return ev.run_check(ev.DR, session, settings, DEFAULTS, REQUIRED, _judge)


# ---- small helpers ------------------------------------------------------------------------------

def _number(value: float) -> str:
    return format(round(value, 2), "g")


def _hours(seconds: float) -> str:
    return _number(seconds / 3600)


def _minutes(seconds: float) -> str:
    return _number(seconds / 60)


def _run(ctx: ev.Context, code: str, source: str, body, corroboration: bool = False) -> None:
    """Run one criterion; ``body(texts)`` appends finding texts. One failed criterion, one finding."""
    texts: list[str] = []
    runner = ctx.corroboration if corroboration else ctx.criterion
    runner(code, source, lambda: body(texts))
    if texts:
        ctx.fail(code, " ".join(texts), problems=list(texts))


def _path_entry(doc: dict, path: str) -> dict | None:
    entry = (doc.get("paths") or {}).get(path)
    return entry if isinstance(entry, dict) else None


def _malformed(doc: dict, run_id: str, last_modified: Any, now: Any) -> str | None:
    """The name of the first malformed field of a DR record, else None."""
    if not ev.is_int(doc.get("schema_version")) or doc["schema_version"] != 1:
        return "schema_version"
    if doc.get("kind") != "dr":
        return "kind"
    if doc.get("run_id") != run_id:
        return "run_id"
    if doc.get("result") not in ("pass", "fail"):
        return "result"
    started = ev.parse_time(doc.get("started_at"))
    ended = ev.parse_time(doc.get("ended_at"))
    if started is None:
        return "started_at"
    if ended is None:
        return "ended_at"
    if started > ended:
        return "started_at"
    if ended > now:
        return "ended_at"
    if last_modified is not None and (last_modified - ended).total_seconds() > 86400:
        return "ended_at"
    failure = doc.get("failure")
    if failure is not None and not isinstance(failure, dict):
        return "failure"
    for name in ("trigger", "targets", "source", "execution", "stack", "paths", "app", "audit", "cleanup"):
        if not isinstance(doc.get(name), dict):
            return name
    if not isinstance(doc.get("scenarios"), list):
        return "scenarios"
    ids = doc.get("approval_record_ids")
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        return "approval_record_ids"
    if not ev.is_hex64(doc.get("settings_sha256")):
        return "settings_sha256"
    execution = doc["execution"]
    for name in ("execution_arn", "state_machine_arn"):
        if not isinstance(execution.get(name), str) or not execution[name]:
            return f"execution.{name}"
    if not isinstance(doc["audit"].get("services"), list):
        return "audit.services"
    if not isinstance(doc["app"].get("checks"), list):
        return "app.checks"
    if doc["trigger"].get("mode") not in ("scheduled", "manual", "retry"):
        return "trigger.mode"
    return None


# ---- the judge ----------------------------------------------------------------------------------

def _judge(ctx: ev.Context) -> None:
    ctx._source = "the evidence store"
    label = ctx.label
    bucket = ctx.setting("evidence_bucket")
    prefix = ctx.setting("evidence_prefix")
    pattern = "^" + re.escape(prefix) + r"\d{8}/[^/]+\.json$"
    s3 = ctx.client("s3")
    found: dict[str, Any] = {}

    def read_listing(texts: list[str]) -> None:
        records, anomalies = ev.list_records(s3, bucket, prefix, pattern)
        found["records"] = records
        for anomaly in anomalies:
            texts.append(f"{label}: the evidence store holds {anomaly['count']} version(s) or a delete "
                         f"marker for {anomaly['key']}.")
        if not records:
            texts.append(f"{label}: no exercise evidence found under {prefix}; the exercise has never run.")

    _run(ctx, "DR-1", "the evidence store", read_listing)
    newest = ev.newest_by_key_date(found.get("records") or [])
    if newest is None:
        return
    run_id = newest["key"].rsplit("/", 1)[-1][: -len(".json")]
    ctx.exercise_id = run_id
    ctx.record_key = newest["key"]
    ctx.note("newest_run_id", run_id)
    ctx.note("record_version_id", newest.get("version_id"))

    def judge_age(texts: list[str]) -> None:
        modified = newest["last_modified"]
        age_days = ev.days_between(ctx.now, modified)
        window = ctx.setting("window_days")
        warn_after = ctx.setting("warn_age_days")
        ctx.note("store_last_modified", ev.iso(modified))
        ctx.note("age_days", age_days)
        ctx.note("window_days", window)
        if (ctx.now - modified).total_seconds() > window * 86400:
            texts.append(f"{label}: newest exercise {run_id} is {age_days} days old; the window is {window} days.")
        elif (ctx.now - modified).total_seconds() > warn_after * 86400:
            ctx.warn(f"The newest exercise is {age_days} days old; the warning age is {warn_after} days.")

    _run(ctx, "DR-2", "the evidence store", judge_age)

    def read_record(texts: list[str]) -> None:
        try:
            verified = ev.verify_record(s3, bucket, newest["key"], newest["version_id"])
        except ev.RecordIntegrityError as exc:
            texts.append(ev.integrity_text(label, run_id, exc.code))
            return
        found["verified"] = verified
        ctx.note("record_sha256", verified.get("sha256_hex"))
        ctx.note("retention_mode", verified.get("retention_mode"))
        ctx.note("retain_until", ev.iso(verified.get("retain_until")))
        modified = verified.get("last_modified") or newest["last_modified"]
        problem = _malformed(verified["document"], run_id, modified, ctx.now)
        if problem:
            texts.append(f"{label}: record {run_id} is malformed: {problem}.")
            found["malformed"] = True

    _run(ctx, "DR-3", "the evidence store", read_record)
    if ctx.failed("DR-3") or "verified" not in found:
        return
    verified = found["verified"]
    doc = verified["document"]
    ctx.set_record_time(verified.get("last_modified") or newest["last_modified"])

    _run(ctx, "DR-4", "the exercise record", lambda texts: _check_outcome(ctx, doc, run_id, texts))
    _run(ctx, "DR-5", "the exercise record", lambda texts: _check_targets(ctx, doc, texts))
    _run(ctx, "DR-6", "the exercise record", lambda texts: _check_validators(ctx, doc, texts))
    _run(ctx, "DR-7", "the exercise record", lambda texts: _check_application(ctx, doc, texts))
    _run(ctx, "DR-8", "AWS Step Functions and CloudTrail",
         lambda texts: _check_execution(ctx, doc, run_id, texts), corroboration=True)
    _run(ctx, "DR-9", "CloudTrail", lambda texts: _check_instances(ctx, doc, texts), corroboration=True)
    _run(ctx, "DR-10", "the live services, registry, secrets and log groups",
         lambda texts: _check_rebuildability(ctx, doc, run_id, texts))
    _run(ctx, "DR-11", "the live resource inventory", lambda texts: _check_nothing_left(ctx, texts))
    _run(ctx, "DR-12", "the approval records",
         lambda texts: texts.extend(ev.check_approval_records(ctx.session, ctx.block, ctx.label,
                                                              doc.get("approval_record_ids"))))


# ---- DR-4 ---------------------------------------------------------------------------------------

def _check_outcome(ctx: ev.Context, doc: dict, run_id: str, texts: list[str]) -> None:
    label = ctx.label
    result = doc.get("result")
    failure = doc.get("failure")
    ctx.note("result", result)
    if result != "pass" or failure is not None:
        failure = failure if isinstance(failure, dict) else {}
        texts.append(f"{label}: run {run_id} ended {result} at state {failure.get('step') or 'unknown'}: "
                     f"{failure.get('message') or 'no message'}.")
    for path in ctx.setting("required_paths"):
        entry = _path_entry(doc, path)
        status = entry.get("status") if entry else "missing"
        ctx.note(f"path_{path}_status", status)
        if status != "pass":
            texts.append(f"{label}: path {path} is {status}.")
    outcomes = {}
    for item in doc.get("scenarios") or []:
        if isinstance(item, dict):
            outcomes[item.get("name")] = item.get("result")
    accepted = ctx.setting("accepted_unexercised")
    for name in ctx.setting("required_scenarios"):
        status = outcomes.get(name, "missing")
        ctx.note(f"scenario_{name}", status)
        if status == "pass" or (status == "not_run" and name in accepted):
            continue
        texts.append(f"{label}: scenario {name} is {status}.")
    cleanup = doc.get("cleanup") or {}
    ctx.note("cleanup_verified", cleanup.get("verified"))
    if cleanup.get("verified") is not True:
        texts.append(f"{label}: cleanup of run {run_id} is not verified.")
    listing = cleanup.get("absence_listing")
    if not isinstance(listing, list) or listing:
        count = len(listing) if isinstance(listing, list) else "unknown"
        texts.append(f"{label}: cleanup left {count} resource(s) in the absence listing.")


# ---- DR-5 ---------------------------------------------------------------------------------------

def _check_targets(ctx: ev.Context, doc: dict, texts: list[str]) -> None:
    label = ctx.label
    rto_target = ctx.setting("rto_seconds")
    rpo_targets = ctx.setting("rpo_seconds_by_path")
    ctx.note("rto_target_seconds", rto_target)
    for path in ctx.setting("required_paths"):
        entry = _path_entry(doc, path)
        if entry is None or entry.get("status") != "pass":
            continue
        requested = ev.parse_time(entry.get("restore_requested_at"))
        available = ev.parse_time(entry.get("available_at"))
        source_time = ev.parse_time(entry.get("source_time"))
        if requested is None or available is None or source_time is None:
            texts.append(f"{label}: {path} timestamps are missing or malformed.")
            continue
        rto = ev.seconds_between(available, requested)
        recorded_rto = entry.get("rto_seconds")
        ctx.note(f"{path}_rto_seconds", rto)
        if not ev.is_int(recorded_rto) or abs(rto - recorded_rto) > 1:
            texts.append(f"{label}: {path} recorded RTO {recorded_rto} s differs from its timestamps ({rto} s).")
        if rto > rto_target:
            texts.append(f"{label}: {path} RTO {_hours(rto)} h exceeds {_hours(rto_target)} h.")
        loss = ev.seconds_between(requested, source_time)
        recorded_loss = entry.get("data_loss_window_seconds")
        rpo = rpo_targets[path]
        ctx.note(f"{path}_data_loss_seconds", loss)
        ctx.note(f"{path}_rpo_seconds", rpo)
        if loss < 0:
            texts.append(f"{label}: {path} source time is after the restore request.")
        if not ev.is_int(recorded_loss) or abs(loss - recorded_loss) > 1:
            texts.append(f"{label}: {path} recorded data loss window {recorded_loss} s differs from its "
                         f"timestamps ({loss} s).")
        if loss > rpo:
            texts.append(f"{label}: {path} data older than the RPO by {_minutes(loss - rpo)} minutes.")
        if path == "pitr":
            source_az = entry.get("source_az")
            target_az = entry.get("target_az")
            ctx.note("pitr_source_az", source_az)
            ctx.note("pitr_target_az", target_az)
            if (entry.get("az_differs") is not True or not source_az or not target_az
                    or source_az == target_az):
                texts.append(f"{label}: availability-zone path restored into the source's zone.")


# ---- DR-6 ---------------------------------------------------------------------------------------

def _check_validators(ctx: ev.Context, doc: dict, texts: list[str]) -> None:
    label = ctx.label
    for path in ctx.setting("required_paths"):
        entry = _path_entry(doc, path)
        if entry is None or entry.get("status") != "pass":
            continue
        validator = entry.get("validator")
        if not isinstance(validator, dict):
            texts.append(f"{label}: {path} check validator failed: validator output is missing.")
            continue
        checks = validator.get("checks")
        if not isinstance(checks, list) or not checks:
            texts.append(f"{label}: {path} check validator failed: no checks recorded.")
            continue
        failed_names = []
        for index, check in enumerate(checks):
            if not isinstance(check, dict):
                texts.append(f"{label}: {path} check entry {index} failed: entry is malformed.")
                failed_names.append(f"entry {index}")
                continue
            result = check.get("result")
            reason = check.get("reason")
            passed = result == "pass" or (result == "skipped" and reason != "upgrade_failed")
            if not passed:
                name = check.get("name")
                texts.append(f"{label}: {path} check {name} failed: {reason or result}.")
                failed_names.append(str(name))
        verdict = validator.get("result")
        ctx.note(f"{path}_validator_result", verdict)
        ctx.note(f"{path}_validator_checks", len(checks))
        if verdict != "pass" and not failed_names:
            texts.append(f"{label}: {path} check validator failed: result is {verdict}.")


# ---- DR-7 ---------------------------------------------------------------------------------------

def _check_application(ctx: ev.Context, doc: dict, texts: list[str]) -> None:
    label = ctx.label
    app = doc.get("app") or {}
    ctx.note("app_status", app.get("status"))
    ctx.note("app_target_health", app.get("target_health"))
    if app.get("status") != "pass":
        texts.append(f"{label}: application run status is {app.get('status')}.")
    if app.get("target_health") != "healthy":
        texts.append(f"{label}: target never healthy.")
    checks = app.get("checks")
    if not isinstance(checks, list) or not checks:
        texts.append(f"{label}: no application route was checked.")
        checks = []
    for check in checks:
        if not isinstance(check, dict):
            texts.append(f"{label}: an application route check is malformed.")
            continue
        path = check.get("path")
        if check.get("status_code") != 200:
            texts.append(f"{label}: route {path} returned {check.get('status_code')}.")
        elif check.get("nonempty_json") is not None and check.get("nonempty_json") is not True:
            texts.append(f"{label}: route {path} returned an empty JSON body.")
    ctx.note("app_routes_checked", len(checks))
    code = app.get("checker_exit_code")
    ctx.note("checker_exit_code", code)
    if not ev.is_int(code) or code != 0:
        texts.append(f"{label}: the checker exited {code}.")
    if app.get("checker_terminal_line") != "::dr-result:: exit=0":
        texts.append(f"{label}: the checker's terminal line is not '::dr-result:: exit=0'.")
    required_role = ctx.setting("app_required_process_role")
    ctx.note("app_process_role", app.get("process_role"))
    if app.get("process_role") != required_role:
        texts.append(f"{label}: application process role is {app.get('process_role')}, not {required_role}.")
    if app.get("static_keys_present") is not False:
        texts.append(f"{label}: the scratch application held static access keys.")
    allowed = ctx.setting("allowed_scratch_secret_names")
    kept = app.get("secret_names_kept")
    if not isinstance(kept, list):
        texts.append(f"{label}: the scratch application's secret names are missing.")
        kept = []
    ctx.note("app_secret_names_kept", kept)
    for name in kept:
        if name not in allowed:
            texts.append(f"{label}: the scratch application held secret {name}.")


# ---- DR-8 ---------------------------------------------------------------------------------------

def _mentions(event: dict, value: str) -> bool:
    detail = event.get("detail") or {}
    for section in ("requestParameters", "responseElements"):
        data = detail.get(section)
        if isinstance(data, dict) and value in data.values():
            return True
    return False


def _check_execution(ctx: ev.Context, doc: dict, run_id: str, texts: list[str]) -> None:
    label = ctx.label
    execution = doc["execution"]
    arn = execution["execution_arn"]
    started_at = ev.parse_time(doc["started_at"])
    stepfunctions = ctx.client("stepfunctions")
    cloudtrail = ctx.client("cloudtrail")

    described = stepfunctions.describe_execution(executionArn=arn)
    status = described.get("status")
    ctx.note("execution_status", status)
    if status != "SUCCEEDED":
        texts.append(f"{label}: document says SUCCEEDED but execution history says {status}.")
    start_date = ev.as_utc(described.get("startDate"))
    if start_date is None:
        texts.append(f"{label}: execution {run_id} has no start date.")
    else:
        skew = abs(ev.seconds_between(start_date, started_at))
        ctx.note("execution_start_skew_seconds", skew)
        if skew > SKEW_SECONDS:
            texts.append(f"{label}: execution start {ev.iso(start_date)} is {skew} seconds from the "
                         "record's start.")
    machine = str(described.get("stateMachineArn") or "")
    name = ctx.setting("state_machine_name")
    ctx.note("state_machine_arn", machine)
    if not machine.endswith(":stateMachine:" + name) or machine != execution["state_machine_arn"]:
        texts.append(f"{label}: run {run_id} executed state machine {machine}, not {name}.")

    required = list(ctx.setting("required_states"))
    entered: list[str] = []
    exited: set[str] = set()
    failures: list[tuple[str, Any, int]] = []
    last_exit: dict[str, int] = {}
    position = 0
    current = None
    request: dict[str, Any] = {"executionArn": arn, "includeExecutionData": False, "maxResults": 1000}
    while True:
        page = stepfunctions.get_execution_history(**request)
        for event in page.get("events", []) or []:
            entered_details = event.get("stateEnteredEventDetails")
            exited_details = event.get("stateExitedEventDetails")
            # Every state type (Task, Parallel, Choice, Wait, Pass, ...) writes its own
            # ``<Type>StateEntered`` / ``<Type>StateExited`` event; the runner's polling loops are
            # one-branch Parallel states, so states are matched by name from the details block,
            # never by the event type.
            if isinstance(entered_details, dict) and entered_details.get("name") in required:
                current = entered_details.get("name")
                entered.append(current)
            position += 1
            if isinstance(exited_details, dict):
                exited.add(exited_details.get("name"))
                last_exit[exited_details.get("name")] = position
            event_type = str(event.get("type", ""))
            if _FAILURE_EVENT.search(event_type):
                failures.append((event_type, current, position))
        token = page.get("nextToken")
        if not token:
            break
        request["nextToken"] = token
    sequence: list[str] = []
    for state in entered:
        if state in required and (not sequence or sequence[-1] != state):
            sequence.append(state)
    ctx.note("execution_states_entered", sequence)
    # The state machine retries transient failures: a failure event of a state that later exits is a
    # retry that succeeded, and only a state whose last event is a failure fails the run.
    failed_states: set[str] = set()
    for event_type, state, at in failures:
        if state is not None and last_exit.get(state, 0) > at:
            continue
        if state is not None:
            failed_states.add(state)
        texts.append(f"{label}: execution history shows {event_type} in state {state or 'the execution'}.")
    if sequence != required:
        texts.append(f"{label}: execution history state sequence is {', '.join(sequence)}, expected "
                     f"{', '.join(required)}.")
    else:
        for state in required:
            if state not in exited and state not in failed_states:
                texts.append(f"{label}: execution history never exited state {state}.")

    patterns = list(ctx.setting("authorised_start_principal_patterns") or [])
    ctx.note("authorised_start_principal_patterns", patterns)
    if patterns:
        begin = (start_date or started_at) - timedelta(seconds=SKEW_SECONDS)
        events = ev.lookup_events(cloudtrail, "EventName", "StartExecution", begin,
                                  min(begin + timedelta(seconds=3600), ctx.now))
        matched = sorted((e for e in events if _mentions(e, arn)), key=lambda e: str(ev.event_time(e)))
        if not matched:
            texts.append(f"{label}: no CloudTrail record of StartExecution for {arn}.")
        else:
            principal = ev.principal_arn(matched[0])
            ctx.note("start_principal", principal)
            recorded = (doc.get("trigger") or {}).get("principal_arn")
            if not any(pattern in principal for pattern in patterns):
                texts.append(f"{label}: run {run_id} was started by {principal}, not an authorised principal.")
            elif (doc.get("trigger") or {}).get("mode") == "manual" and principal != recorded:
                texts.append(f"{label}: run {run_id} was started by {principal}, not by the recorded "
                             f"principal {recorded}.")

    moment = ctx.record_time
    window = timedelta(seconds=SKEW_SECONDS)
    role = ctx.setting("recorder_role_name")
    assumed = ev.lookup_events(cloudtrail, "EventName", "AssumeRole", moment - window,
                               min(moment + window, ctx.now))
    close = []
    for event in assumed:
        when = ev.event_time(event)
        if ev.principal_role(event) == role and when is not None and \
                abs(ev.seconds_between(when, moment)) <= SKEW_SECONDS:
            close.append(event)
    ctx.note("recorder_assume_role_events", len(close))
    if not close:
        texts.append(f"{label}: no CloudTrail record of AssumeRole by {role} within {SKEW_SECONDS} seconds "
                     f"of record {run_id}.")


# ---- DR-9 ---------------------------------------------------------------------------------------

def _check_instances(ctx: ev.Context, doc: dict, texts: list[str]) -> None:
    label = ctx.label
    cloudtrail = ctx.client("cloudtrail")
    prefix = ctx.setting("scratch_db_prefix")
    started = ev.parse_time(doc["started_at"])
    ended = ev.parse_time(doc["ended_at"])
    begin = started - timedelta(seconds=600)
    finish = min(ended + timedelta(seconds=3600), ctx.now)
    rto_target = ctx.setting("rto_seconds")
    expected = " or ".join(DB_CREATE_EVENTS)
    for path, entry in sorted(doc["paths"].items()):
        if not isinstance(entry, dict) or entry.get("status") == "not_run":
            continue
        instance = entry.get("scratch_instance_id")
        if not isinstance(instance, str) or not instance.startswith(prefix):
            texts.append(f"{label}: {path} scratch instance {instance} does not start with {prefix}.")
            continue
        events = ev.lookup_events(cloudtrail, "ResourceName", instance, begin, finish)
        created = sorted((e for e in events if e.get("EventName") in DB_CREATE_EVENTS),
                         key=lambda e: str(ev.event_time(e)))
        deleted = [e for e in events if e.get("EventName") == "DeleteDBInstance"]
        proper = []
        for event in deleted:
            params = (event.get("detail") or {}).get("requestParameters") or {}
            if params.get("skipFinalSnapshot") is True and params.get("deleteAutomatedBackups") is True:
                proper.append(event)
        ctx.note(f"{path}_instance", {"id": instance, "creation_events": len(created),
                                      "deletion_events": len(deleted), "proper_deletions": len(proper)})
        created_at = None
        if not created:
            texts.append(f"{label}: no CloudTrail record of {expected} for {instance}.")
        else:
            created_at = ev.event_time(created[0])
            requested = ev.parse_time(entry.get("restore_requested_at"))
            if created_at is None or requested is None or \
                    abs(ev.seconds_between(created_at, requested)) > SKEW_SECONDS:
                skew = abs(ev.seconds_between(created_at, requested)) if created_at and requested else "unknown"
                texts.append(f"{label}: creation of {instance} was {skew} seconds from the recorded request.")
        if not deleted:
            texts.append(f"{label}: no CloudTrail record of DeleteDBInstance for {instance}.")
        elif not proper:
            texts.append(f"{label}: DeleteDBInstance for {instance} did not set skipFinalSnapshot and "
                         "deleteAutomatedBackups.")
        elif created_at is not None:
            deleted_at = ev.event_time(proper[0])
            if deleted_at is not None:
                lifetime = ev.seconds_between(deleted_at, created_at)
                ctx.note(f"{path}_instance_lifetime_seconds", lifetime)
                if lifetime > rto_target:
                    texts.append(f"{label}: scratch instance {instance} lived {lifetime} seconds; the "
                                 f"limit is {rto_target}.")


# ---- DR-10 --------------------------------------------------------------------------------------

def _parse_image(image: str) -> tuple[str, str | None, str | None] | None:
    """(repository, digest, tag) of an ECR image reference, None for another registry."""
    host, _, rest = image.partition("/")
    if ".dkr.ecr." not in host or not rest:
        return None
    if "@" in rest:
        repository, digest = rest.split("@", 1)
        return repository.split(":", 1)[0], digest, None
    if ":" in rest:
        repository, tag = rest.rsplit(":", 1)
        return repository, None, tag
    return rest, None, "latest"


def _check_rebuildability(ctx: ev.Context, doc: dict, run_id: str, texts: list[str]) -> None:
    label = ctx.label
    audit = doc.get("audit") or {}
    ctx.note("audit_passed", audit.get("passed"))
    if audit.get("passed") is not True:
        texts.append(f"{label}: record {run_id} audit did not pass.")
    listed = {(s.get("cluster"), s.get("service")) for s in audit.get("services") or [] if isinstance(s, dict)}
    services = ctx.setting("audit_services")
    for entry in services:
        if (entry.get("cluster"), entry.get("service")) not in listed:
            texts.append(f"{label}: record {run_id} audit does not list {entry.get('cluster')}/"
                         f"{entry.get('service')}.")

    ecs = ctx.client("ecs")
    ecr = ctx.client("ecr")
    secretsmanager = ctx.client("secretsmanager")
    logs = ctx.client("logs")

    secret_arns: set[str] = set()
    secret_request: dict[str, Any] = {}
    while True:
        page = secretsmanager.list_secrets(**secret_request)
        for item in page.get("SecretList", []) or []:
            secret_arns.add(item.get("ARN"))
        token = page.get("NextToken")
        if not token:
            break
        secret_request["NextToken"] = token

    live: dict[str, Any] = {}
    for entry in services:
        cluster = entry["cluster"]
        service = entry["service"]
        described = ecs.describe_services(cluster=cluster, services=[service])
        matches = [s for s in described.get("services", []) or [] if s.get("serviceName") == service]
        if not matches:
            texts.append(f"{label}: rebuildability regression: service {service} does not exist.")
            continue
        task_arn = matches[0]["taskDefinition"]
        definition = ecs.describe_task_definition(taskDefinition=task_arn)["taskDefinition"]
        images: list[str] = []
        for container in definition.get("containerDefinitions", []) or []:
            image = str(container.get("image") or "")
            parsed = _parse_image(image)
            if parsed is None:
                images.append(f"{image} (not in the container registry; not checked)")
            else:
                repository, digest, tag = parsed
                image_id = {"imageDigest": digest} if digest else {"imageTag": tag}
                reference = digest or f"{repository}:{tag}"
                images.append(reference)
                try:
                    ecr.describe_images(repositoryName=repository, imageIds=[image_id])
                except Exception as exc:  # noqa: BLE001
                    if ev.error_code(exc) not in ("ImageNotFoundException", "RepositoryNotFoundException"):
                        raise
                    texts.append(f"{label}: rebuildability regression: {service} image {reference} "
                                 "missing from the registry.")
            for secret in container.get("secrets", []) or []:
                parts = str(secret.get("valueFrom") or "").split(":")
                if len(parts) < 7 or parts[2] != "secretsmanager":
                    continue
                base = ":".join(parts[:7])
                if base in secret_arns or any(str(a).startswith(base + "-") for a in secret_arns):
                    continue
                secret_name = _SECRET_SUFFIX.sub("", parts[6])
                texts.append(f"{label}: {service} secret {secret_name} does not exist.")
            group = ((container.get("logConfiguration") or {}).get("options") or {}).get("awslogs-group")
            if group:
                group_found = False
                group_request: dict[str, Any] = {"logGroupNamePrefix": group}
                while True:
                    group_page = logs.describe_log_groups(**group_request)
                    if any(g.get("logGroupName") == group for g in group_page.get("logGroups", []) or []):
                        group_found = True
                    group_token = group_page.get("nextToken")
                    if group_found or not group_token:
                        break
                    group_request["nextToken"] = group_token
                if not group_found:
                    texts.append(f"{label}: {service} log group {group} does not exist.")
        live[f"{cluster}/{service}"] = {"task_definition": task_arn, "images": images}
    ctx.note("live_services", live)


# ---- DR-11 --------------------------------------------------------------------------------------

def _check_nothing_left(ctx: ev.Context, texts: list[str]) -> None:
    label = ctx.label
    tag_key = ctx.setting("tag_key")
    tag_value = ctx.setting("tag_value")
    stack_prefix = ctx.setting("stack_prefix")
    scratch_prefix = ctx.setting("scratch_db_prefix")
    limit = ctx.setting("leftover_max_age_hours") * 3600
    namespace, separator, _ = tag_key.rpartition(":")
    expires_key = f"{namespace}:expires" if separator else "expires"
    left: list[str] = []

    tagging = ctx.client("resourcegroupstaggingapi")
    cloudformation = ctx.client("cloudformation")
    rds = ctx.client("rds")

    tagged = 0
    tag_request: dict[str, Any] = {"TagFilters": [{"Key": tag_key, "Values": [tag_value]}]}
    while True:
        page = tagging.get_resources(**tag_request)
        for item in page.get("ResourceTagMappingList", []) or []:
            tagged += 1
            tags = {t.get("Key"): t.get("Value") for t in item.get("Tags", []) or []}
            expires = ev.as_utc(tags.get(expires_key))
            if expires is None or (ctx.now - expires).total_seconds() > limit:
                left.append(str(item.get("ResourceARN")))
        token = page.get("PaginationToken")
        if not token:
            break
        tag_request["PaginationToken"] = token

    stacks = 0
    stack_request: dict[str, Any] = {}
    while True:
        page = cloudformation.list_stacks(**stack_request)
        for stack in page.get("StackSummaries", []) or []:
            name = str(stack.get("StackName") or "")
            if not name.startswith(stack_prefix) or stack.get("StackStatus") == "DELETE_COMPLETE":
                continue
            stacks += 1
            created = ev.as_utc(stack.get("CreationTime"))
            if created is None or (ctx.now - created).total_seconds() > limit:
                left.append(name)
        token = page.get("NextToken")
        if not token:
            break
        stack_request["NextToken"] = token

    instance_request: dict[str, Any] = {}
    while True:
        page = rds.describe_db_instances(**instance_request)
        for instance in page.get("DBInstances", []) or []:
            identifier = str(instance.get("DBInstanceIdentifier") or "")
            if identifier.startswith(scratch_prefix):
                left.append(identifier)
        marker = page.get("Marker")
        if not marker:
            break
        instance_request["Marker"] = marker

    for snapshot_type in ("manual", "automated"):
        snapshot_request: dict[str, Any] = {"SnapshotType": snapshot_type}
        while True:
            page = rds.describe_db_snapshots(**snapshot_request)
            for snapshot in page.get("DBSnapshots", []) or []:
                identifier = str(snapshot.get("DBSnapshotIdentifier") or "")
                source = str(snapshot.get("DBInstanceIdentifier") or "")
                if identifier.startswith(scratch_prefix) or source.startswith(scratch_prefix):
                    left.append(identifier)
            marker = page.get("Marker")
            if not marker:
                break
            snapshot_request["Marker"] = marker

    ctx.note("tagged_resources_listed", tagged)
    ctx.note("open_stacks_with_prefix", stacks)
    ctx.note("leftover_max_age_hours", ctx.setting("leftover_max_age_hours"))
    if left:
        texts.append(f"{label}: resources left after the run: {', '.join(sorted(set(left)))}.")
