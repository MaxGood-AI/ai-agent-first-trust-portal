"""Security incident exercise check of the AWS collector (test "Security incident testing").

A security incident drill leaves records in the write-once evidence store (``start.json``,
``artifacts/*`` and ``result.json`` under one exercise id), and AWS keeps its own records of the same
events (CloudTrail events, a GuardDuty finding, CloudWatch metrics). This check judges the newest
exercise by reading both, so a hand-written or altered record contradicts AWS's.

Criteria (finding codes equal the criterion ids):

- IN-1  an exercise exists, has ``start.json`` and ``result.json``, and the store has no anomaly
- IN-2  the result is at most ``window_days`` old
- IN-3  every record verifies (stored SHA-256, retention), the envelope is right, every phase passed
- IN-4  CloudTrail holds the drill's actions (sample finding, canary role assumption, containment)
- IN-5  GuardDuty holds the sample finding and it is archived
- IN-6  metrics show the alert path ran (rules, topic, notifier, responder)
- IN-7  the evidence was stored before containment
- IN-8  timings recomputed from AWS timestamps stay within their targets
- IN-9  triage severity, card and email are as required
- IN-10 the canary role is restored (live)
- IN-11 the detection sources exist and are enabled now (live)
- IN-12 the drill's and responder's code is the code of the run (live)
- IN-13 the standing approval records resolve (optional gate)

IN-4, IN-6, IN-8 and the CloudTrail part of IN-7 are corroboration criteria: they read AWS's own
records and run while the record is inside the corroboration window (see ``exercise_evidence``).
"""

import json
import re
import urllib.parse
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from collectors.aws import exercise_evidence as ev
from collectors.base import CheckResult

DEFAULT_TARGETS = {"detection_to_alert": 900, "alert_to_triage": 900, "triage_to_containment": 900}

DEFAULTS = {
    "evidence_prefix": "evidence/artifacts/incident-exercises/",
    "window_days": 70,
    "discord_function": "",
    "min_finding_severity": 7,
    "expected_severity": "SEV-1",
    "target_seconds": dict(DEFAULT_TARGETS),
    "required_subscription_filter": {"detail-type": ["GuardDuty Finding"]},
    "require_card": True,
    "require_email": True,
    "allowed_code_sha256": [],
}

REQUIRED = [
    "evidence_bucket", "drill_function", "responder_function", "drill_role_name", "responder_role_name",
    "recorder_role_name", "canary_role_arn", "topic_arn", "finding_type", "required_rules",
]

PHASES = ("detection", "alert", "triage", "incident_record", "notification", "escalation",
          "evidence_preservation", "containment", "containment_verification", "communication_drafts",
          "post_mortem", "cleanup")

BEFORE_CONTAINMENT = ("finding.json", "services.json", "cloudtrail-exercise-session.json", "triage.json")

_ID_PATTERN = (r"EX-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}/"
               r"(start\.json|result\.json|artifacts/[A-Za-z0-9._-]{1,100})$")

_ANOMALY_TEXT = {
    "multiple_versions": "has more than one version in the evidence store",
    "delete_marker": "has a delete marker in the evidence store",
    "unexpected_key": "is not a recognised evidence key",
}


def check_incident_exercise(session, settings) -> list[CheckResult]:
    """Judge the newest security incident exercise; returns results and never raises."""
    return ev.run_check(ev.INCIDENT, session, settings, DEFAULTS, REQUIRED, _judge)


class _State:
    """What the criteria share about the judged exercise."""

    def __init__(self):
        self.id = None
        self.prefix = None
        self.records = {}
        self.start_rec = None
        self.result_rec = None
        self.result_time = None
        self.doc = None
        self.start_doc = None
        self.created = None
        self.put_time = None
        self.put_searched = False
        self.gd_rules = None


def _judge(ctx: ev.Context) -> None:
    ctx._source = "the evidence store"
    st = _State()
    if not _locate(ctx, st):
        return
    ctx.criterion("IN-2", "the evidence store", lambda: _freshness(ctx, st))
    ctx.criterion("IN-3", "the evidence store", lambda: _verify(ctx, st))
    ctx.criterion("IN-7", "the evidence store", lambda: _artifacts_present(ctx, st))
    if st.doc is not None:
        ctx.criterion("IN-9", "the evidence store", lambda: _triage(ctx, st))
        ctx.criterion("IN-5", "GuardDuty", lambda: _finding(ctx, st))
    ctx.criterion("IN-10", "IAM", lambda: _cleanup(ctx, st))
    ctx.criterion("IN-11", "EventBridge rules", lambda: _detection_rules(ctx, st))
    ctx.criterion("IN-11", "SNS subscriptions", lambda: _detection_subscription(ctx, st))
    ctx.criterion("IN-11", "the GuardDuty detector", lambda: _detection_detector(ctx, st))
    ctx.criterion("IN-11", "the CloudTrail trail", lambda: _detection_trail(ctx, st))
    if st.doc is not None or st.start_doc is not None:
        ctx.criterion("IN-12", "Lambda", lambda: _code_on_record(ctx, st))
    ctx.criterion("IN-13", "CodeCommit", lambda: _approvals(ctx, st))
    if st.doc is not None:
        ctx.corroboration("IN-4", "CloudTrail", lambda: _drill_actions(ctx, st))
        ctx.corroboration("IN-6", "CloudWatch metrics", lambda: _alert_path(ctx, st))
        ctx.corroboration("IN-7", "CloudTrail", lambda: _evidence_order(ctx, st))
        ctx.corroboration("IN-8", "CloudWatch metrics and CloudTrail", lambda: _timing(ctx, st))


# ---- helpers ----------------------------------------------------------------------------------

def _lambda_name(value) -> str:
    text = str(value)
    parts = text.split(":")
    return parts[6] if text.startswith("arn:") and len(parts) > 6 else text


def _minutes(seconds) -> str:
    return f"{seconds / 60:.1f}"


def _targets(ctx) -> dict:
    return {**DEFAULT_TARGETS, **(ctx.setting("target_seconds") or {})}


def _started_at(st) -> datetime:
    doc = st.start_doc or st.doc
    started = ev.parse_time(doc.get("started_at"))
    if started is None:
        raise ValueError("started_at")
    return started


def _created(st) -> datetime:
    if st.created is not None:
        return st.created
    created = ev.parse_time(((st.doc or {}).get("detection") or {}).get("finding_created_at"))
    if created is None:
        raise ValueError("finding_created_at")
    return created


def _floor(moment: datetime, period: int) -> datetime:
    epoch = int(moment.timestamp())
    return datetime.fromtimestamp(epoch - epoch % period, timezone.utc)


def _period(ctx, created: datetime) -> int:
    """CloudWatch keeps one-minute data 15 days, five-minute data 63 days, then hourly data."""
    age_days = (ctx.now - created).total_seconds() / 86400
    if age_days <= 14:
        return 60
    return 300 if age_days <= 60 else 3600


def _contains(node, value) -> bool:
    if isinstance(node, dict):
        return any(_contains(item, value) for item in node.values())
    if isinstance(node, list):
        return any(_contains(item, value) for item in node)
    return node == value


def _sample_marker(service: dict) -> bool:
    info = service.get("AdditionalInfo")
    candidates = []
    if isinstance(info, dict):
        candidates.append(info)
        value = info.get("Value")
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                candidates.append(parsed)
        elif isinstance(value, dict):
            candidates.append(value)
    return any(item.get("sample") in (True, "true", "True") for item in candidates)


def _metric(ctx, namespace, metric, dimension, value, start, end, period) -> list[dict]:
    cloudwatch = ctx.client("cloudwatch")
    response = cloudwatch.get_metric_statistics(
        Namespace=namespace, MetricName=metric, Dimensions=[{"Name": dimension, "Value": value}],
        StartTime=start, EndTime=end, Period=period, Statistics=["Sum"])
    return sorted(response.get("Datapoints") or [], key=lambda point: ev.as_utc(point["Timestamp"]))


def _total(points) -> float:
    return sum(float(point.get("Sum", 0)) for point in points)


def _guardduty_rules(ctx, st) -> list[str]:
    """Names of the required rules whose event pattern names the GuardDuty source."""
    if st.gd_rules is None:
        names = []
        for rule in ctx.setting("required_rules"):
            events = ctx.client("events", rule.get("region"))
            try:
                described = events.describe_rule(Name=rule["name"])
            except ClientError as exc:
                if ev.error_code(exc) != "ResourceNotFoundException":
                    raise
                continue  # IN-11 reports a rule that does not exist
            pattern = json.loads(described.get("EventPattern") or "{}")
            source = pattern.get("source")
            sources = source if isinstance(source, list) else [source]
            if "aws.guardduty" in sources:
                names.append(rule["name"])
        st.gd_rules = names
    return st.gd_rules


def _containment_time(ctx, st):
    """The time of the responder's ``PutRolePolicy`` on the canary role (CloudTrail), or None."""
    if st.put_searched:
        return st.put_time
    cloudtrail = ctx.client("cloudtrail")
    started = _started_at(st)
    end = min(ctx.now, st.result_time + timedelta(seconds=900))
    canary = ctx.setting("canary_role_arn").rsplit("/", 1)[-1]
    responder = ctx.setting("responder_role_name")
    times = []
    for event in ev.lookup_events(cloudtrail, "EventName", "PutRolePolicy",
                                  started - timedelta(seconds=300), end):
        params = (event.get("detail") or {}).get("requestParameters") or {}
        moment = ev.event_time(event)
        if moment is not None and ev.principal_role(event) == responder and params.get("roleName") == canary:
            times.append(moment)
    st.put_time = min(times) if times else None
    st.put_searched = True
    ctx.note("containment_put_role_policy_at", ev.iso(st.put_time))
    return st.put_time


# ---- IN-1 -------------------------------------------------------------------------------------

def _locate(ctx, st) -> bool:
    """IN-1. Finds the newest exercise; False when there is nothing more to judge."""
    prefix = ctx.setting("evidence_prefix")
    st.prefix = prefix if prefix.endswith("/") else prefix + "/"
    s3 = ctx.client("s3")
    records, anomalies = ev.list_records(s3, ctx.setting("evidence_bucket"), st.prefix,
                                         "^" + re.escape(st.prefix) + _ID_PATTERN)
    for anomaly in anomalies:
        ctx.fail("IN-1", f"ALTERED: {anomaly['key']} {_ANOMALY_TEXT.get(anomaly['kind'], 'is an anomaly')}.",
                 kind=anomaly["kind"], key=anomaly["key"], count=anomaly.get("count"))
    if not records:
        ctx.fail("IN-1", f"NO EXERCISE: no record under {st.prefix}.")
        return False
    st.id = max(record["key"][len(st.prefix):].split("/", 1)[0] for record in records)
    ctx.exercise_id = st.id
    own = st.prefix + st.id + "/"
    st.records = {record["key"]: record for record in records if record["key"].startswith(own)}
    st.start_rec = st.records.get(own + "start.json")
    st.result_rec = st.records.get(own + "result.json")
    ctx.record_key = own + "result.json"
    ctx.note("exercise_id", st.id)
    if st.result_rec is None:
        if st.start_rec is None:
            ctx.fail("IN-1", f"INCOMPLETE: {st.id} has no start.json and no result.json.")
        else:
            ctx.fail("IN-1", f"INCOMPLETE: {st.id} started {ev.iso(st.start_rec['last_modified'])}, "
                             "never finished.")
        return False
    if st.start_rec is None:
        ctx.fail("IN-1", f"INCOMPLETE: {st.id} has no start.json.")
        return False
    st.result_time = st.result_rec["last_modified"] or ctx.now
    ctx.set_record_time(st.result_time)
    ctx.note("result_last_modified", ev.iso(st.result_time))
    return True


# ---- IN-2 -------------------------------------------------------------------------------------

def _freshness(ctx, st) -> None:
    age = ev.days_between(ctx.now, st.result_time)
    limit = int(ctx.setting("window_days"))
    ctx.note("result_age_days", age)
    ctx.note("window_days", limit)
    if age > limit:
        ctx.fail("IN-2", f"STALE: newest complete exercise {st.id} is {age} days old (limit {limit}).",
                 age_days=age, limit_days=limit)


# ---- IN-3 -------------------------------------------------------------------------------------

def _envelope_problem(doc: dict, exercise_id: str) -> str | None:
    if doc.get("run_id") != exercise_id:
        return "run_id does not match the exercise id"
    if doc.get("kind") != "incident":
        return "kind is not incident"
    if doc.get("schema_version") != 1 or not ev.is_int(doc.get("schema_version")):
        return "schema_version is not 1"
    return None


def _full_key(st, key: str) -> str:
    if key.startswith(st.prefix):
        return key
    name = key if key.startswith("artifacts/") else "artifacts/" + key
    return f"{st.prefix}{st.id}/{name}"


def _listed_artifacts(doc: dict) -> list[tuple]:
    entries = []
    for item in (doc.get("evidence_preservation") or {}).get("artifacts") or []:
        entries.append((item["key"], item.get("sha256_hex")))
    for item in (doc.get("communications") or {}).get("drafts") or []:
        entries.append((item["key"], item.get("sha256_hex")))
    post_mortem = doc.get("post_mortem") or {}
    if post_mortem.get("draft_key"):
        entries.append((post_mortem["draft_key"], post_mortem.get("sha256_hex")))
    return entries


def _verify(ctx, st) -> None:
    s3 = ctx.client("s3")
    bucket = ctx.setting("evidence_bucket")

    def read(record, parse_json):
        try:
            return ev.verify_record(s3, bucket, record["key"], record["version_id"], parse_json=parse_json)
        except ev.RecordIntegrityError as exc:
            if exc.code == "checksum_mismatch":
                text = f"ALTERED: {record['key']} checksum does not match."
            else:
                text = ev.integrity_text(ctx.label, st.id, exc.code)
            ctx.fail("IN-3", text, key=record["key"], integrity_code=exc.code)
            return None

    def accept(read_result, name):
        if read_result is None:
            return None
        document = read_result["document"]
        problem = _envelope_problem(document, st.id)
        if problem:
            ctx.fail("IN-3", f"{ctx.label} {st.id}: the record is malformed: {name} {problem}.", record=name)
            return None
        return document

    st.start_doc = accept(read(st.start_rec, True), "start.json")
    st.doc = accept(read(st.result_rec, True), "result.json")
    verified = 2
    if st.doc is None:
        return
    seen = set()
    for key, sha in _listed_artifacts(st.doc):
        full = _full_key(st, str(key))
        if full in seen:
            continue
        seen.add(full)
        record = st.records.get(full)
        if record is None:
            ctx.fail("IN-3", f"ALTERED: {full} is not in the evidence store.", key=full)
            continue
        if not ev.is_hex64(sha):
            ctx.fail("IN-3", f"{ctx.label} {st.id}: the record is malformed: no SHA-256 listed for {full}.",
                     key=full)
            continue
        result = read(record, False)
        verified += 1
        if result is not None and result["sha256_hex"] != sha:
            ctx.fail("IN-3", f"ALTERED: {full} checksum does not match.", key=full)
    ctx.note("verified_objects", verified)
    _phases(ctx, st)


def _phases(ctx, st) -> None:
    doc = st.doc
    phases = doc.get("phases")
    names = [item.get("name") if isinstance(item, dict) else None for item in phases] \
        if isinstance(phases, list) else None
    if names != list(PHASES):
        ctx.fail("IN-3", f"{ctx.label} {st.id}: the record is malformed: phases are not the twelve phases "
                         "in order.")
        return
    failed = 0
    for item in phases:
        name, status = item["name"], item.get("status")
        if status == "pass":
            continue
        if status == "skipped" and ((name == "incident_record" and not ctx.setting("require_card"))
                                    or (name == "notification" and not ctx.setting("require_email"))):
            continue
        reason = str(item.get("reason") or status).rstrip(".")
        ctx.fail("IN-3", f"PHASE FAILED: {name} for {st.id}: {reason}.", phase=name)
        failed += 1
    ctx.note("phases", {item["name"]: item.get("status") for item in phases})
    if doc.get("result") != "pass" and not failed:
        failure = doc.get("failure") if isinstance(doc.get("failure"), dict) else {}
        step = failure.get("step") or "result"
        reason = str(failure.get("message") or f"the exercise result is {doc.get('result')}").rstrip(".")
        ctx.fail("IN-3", f"PHASE FAILED: {step} for {st.id}: {reason}.", phase=step)


# ---- IN-9 -------------------------------------------------------------------------------------

def _triage(ctx, st) -> None:
    doc = st.doc
    triage = doc.get("triage") or {}
    alert = doc.get("alert") or {}
    severity = triage.get("severity")
    ctx.note("triage_severity", severity)
    ctx.note("triage_card_id", triage.get("card_id"))
    ctx.note("alert_email_message_id", alert.get("email_message_id"))
    if severity != ctx.setting("expected_severity"):
        ctx.fail("IN-9", f"PHASE FAILED: triage for {st.id}: severity {severity}.", severity=severity)
    if ctx.setting("require_card") and not triage.get("card_id"):
        ctx.fail("IN-9", f"PHASE FAILED: incident_record for {st.id}: no card id recorded.")
    if ctx.setting("require_email") and not alert.get("email_message_id"):
        ctx.fail("IN-9", f"PHASE FAILED: notification for {st.id}: no email message id recorded.")


# ---- IN-5 -------------------------------------------------------------------------------------

def _finding(ctx, st) -> None:
    guardduty = ctx.client("guardduty")
    detection = st.doc["detection"]
    finding_id = detection["finding_id"]
    started = _started_at(st)
    response = guardduty.get_findings(DetectorId=detection["detector_id"], FindingIds=[finding_id])
    findings = response.get("Findings") or []
    missing = f"NOT CORROBORATED: GuardDuty holds no finding {finding_id} of the exercise."
    if not findings:
        ctx.fail("IN-5", missing, finding_id=finding_id)
        return
    found = findings[0]
    service = found.get("Service") or {}
    created = ev.as_utc(found.get("CreatedAt"))
    ctx.note("finding_id", finding_id)
    ctx.note("finding_type", found.get("Type"))
    ctx.note("finding_severity", found.get("Severity"))
    ctx.note("finding_created_at", ev.iso(created))
    ctx.note("finding_archived", service.get("Archived"))
    matches = (found.get("Type") == ctx.setting("finding_type")
               and _sample_marker(service)
               and float(found.get("Severity", 0)) >= float(ctx.setting("min_finding_severity"))
               and created is not None
               and created > started - timedelta(seconds=300))
    if not matches:
        ctx.fail("IN-5", missing, finding_id=finding_id)
        return
    st.created = created
    if service.get("Archived") is not True:
        ctx.fail("IN-5", "CLEANUP: the sample finding is not archived.", finding_id=finding_id)


# ---- IN-10 ------------------------------------------------------------------------------------

def _trust_names_only(trust, drill_role: str) -> bool:
    if isinstance(trust, str):
        trust = json.loads(urllib.parse.unquote(trust))
    statements = trust.get("Statement") or []
    if isinstance(statements, dict):
        statements = [statements]
    principals = []
    for statement in statements:
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal")
        if not isinstance(principal, dict) or set(principal) - {"AWS"}:
            return False
        values = principal.get("AWS")
        principals.extend(values if isinstance(values, list) else [values])
    return bool(principals) and all(drill_role in str(value) for value in principals)


def _cleanup(ctx, st) -> None:
    iam = ctx.client("iam")
    role = ctx.setting("canary_role_arn").rsplit("/", 1)[-1]
    inline = iam.list_role_policies(RoleName=role).get("PolicyNames") or []
    attached = iam.list_attached_role_policies(RoleName=role).get("AttachedPolicies") or []
    trust = iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]
    ctx.note("canary_inline_policies", inline)
    ctx.note("canary_attached_policies", [item.get("PolicyName") for item in attached])
    if inline:
        ctx.fail("IN-10", f"CLEANUP: canary inline policies not restored for {st.id}.", policies=inline)
    if attached:
        ctx.fail("IN-10", f"CLEANUP: canary attached policies not restored for {st.id}.")
    trusted = _trust_names_only(trust, ctx.setting("drill_role_name"))
    ctx.note("canary_trust_names_only_drill_role", trusted)
    if not trusted:
        ctx.fail("IN-10", f"CLEANUP: canary trust policy not restored for {st.id}.")


# ---- IN-11 ------------------------------------------------------------------------------------

def _detection_rules(ctx, st) -> None:
    topic = ctx.setting("topic_arn")
    states = {}
    for rule in ctx.setting("required_rules"):
        name = rule["name"]
        events = ctx.client("events", rule.get("region"))
        try:
            described = events.describe_rule(Name=name)
            targets = events.list_targets_by_rule(Rule=name).get("Targets") or []
        except ClientError as exc:
            if ev.error_code(exc) != "ResourceNotFoundException":
                raise
            states[name] = "missing"
            ctx.fail("IN-11", f"DETECTION GAP: {name} missing or disabled.", rule=name)
            continue
        arns = [str(target.get("Arn")) for target in targets]
        targeted = any(arn == topic or ":event-bus/" in arn for arn in arns)
        states[name] = described.get("State")
        if described.get("State") != "ENABLED" or not targeted:
            ctx.fail("IN-11", f"DETECTION GAP: {name} missing or disabled.", rule=name,
                     state=described.get("State"), targets_topic=targeted)
    ctx.note("detection_rules", states)


def _detection_subscription(ctx, st) -> None:
    sns = ctx.client("sns")
    topic = ctx.setting("topic_arn")
    responder = _lambda_name(ctx.setting("responder_function"))
    subscriptions = []
    request = {"TopicArn": topic}
    while True:
        page = sns.list_subscriptions_by_topic(**request)
        subscriptions.extend(page.get("Subscriptions") or [])
        token = page.get("NextToken")
        if not token:
            break
        request["NextToken"] = token
    matching = [item for item in subscriptions
                if item.get("Protocol") == "lambda" and _lambda_name(item.get("Endpoint", "")) == responder]
    confirmed = [item for item in matching if item.get("SubscriptionArn") != "PendingConfirmation"]
    ctx.note("responder_subscription_confirmed", bool(confirmed))
    if not confirmed:
        ctx.fail("IN-11", f"DETECTION GAP: {responder} subscription missing or disabled.")
        return
    attributes = sns.get_subscription_attributes(
        SubscriptionArn=confirmed[0]["SubscriptionArn"]).get("Attributes") or {}
    raw = attributes.get("FilterPolicy")
    if not raw:
        return
    policies = json.loads(raw)
    if isinstance(policies, dict):
        policies = [policies]
    required = ctx.setting("required_subscription_filter") or {}
    for key, values in required.items():
        for value in values:
            if not any(_filter_admits(policy, key, value) for policy in policies):
                ctx.fail("IN-11", f"DETECTION GAP: subscription filter does not admit {key} {value}.",
                         key=key, value=value)


def _filter_admits(policy, key, value) -> bool:
    """True when an SNS filter policy lets a message whose `key` is `value` through.

    A key the policy does not name is unconstrained; a named key admits the value when one of its
    entries equals it or is a `prefix` operator it starts with.
    """
    if not isinstance(policy, dict) or key not in policy:
        return True
    entries = policy[key]
    if not isinstance(entries, list):
        return False
    for entry in entries:
        if entry == value:
            return True
        if isinstance(entry, dict) and isinstance(entry.get("prefix"), str) and str(value).startswith(entry["prefix"]):
            return True
    return False


def _detector_id(st) -> str | None:
    for doc in (st.doc, st.start_doc):
        if not doc:
            continue
        detector = (doc.get("detection") or {}).get("detector_id") or doc.get("detector_id")
        if detector:
            return detector
    return None


def _detection_detector(ctx, st) -> None:
    guardduty = ctx.client("guardduty")
    detector = _detector_id(st)
    if detector is None:
        ids = guardduty.list_detectors().get("DetectorIds") or []
        detector = ids[0] if ids else None
    if detector is None:
        ctx.fail("IN-11", "DETECTION GAP: GuardDuty detector missing or disabled.")
        return
    status = guardduty.get_detector(DetectorId=detector).get("Status")
    ctx.note("detector_status", status)
    if status != "ENABLED":
        ctx.fail("IN-11", "DETECTION GAP: GuardDuty detector missing or disabled.", status=status)


def _detection_trail(ctx, st) -> None:
    cloudtrail = ctx.client("cloudtrail")
    trails = cloudtrail.describe_trails(includeShadowTrails=False).get("trailList") or []
    logging_now = False
    for trail in trails:
        status = cloudtrail.get_trail_status(Name=trail.get("TrailARN") or trail["Name"])
        if status.get("IsLogging"):
            logging_now = True
            break
    ctx.note("trail_logging", logging_now)
    if not logging_now:
        ctx.fail("IN-11", "DETECTION GAP: CloudTrail trail missing or disabled.")


# ---- IN-12 ------------------------------------------------------------------------------------

def _code_on_record(ctx, st) -> None:
    lambda_client = ctx.client("lambda")
    code = (st.start_doc or st.doc).get("code") or {}
    allowed = set(ctx.setting("allowed_code_sha256") or [])
    for function, field in ((ctx.setting("drill_function"), "drill_code_sha256_b64"),
                            (ctx.setting("responder_function"), "responder_code_sha256_b64")):
        current = lambda_client.get_function_configuration(FunctionName=function).get("CodeSha256")
        ctx.note(f"code_sha256_{function}", current)
        if current != code.get(field) and current not in allowed:
            ctx.fail("IN-12", f"CODE CHANGED: {function} code differs from the run's.", function=function)


# ---- IN-13 ------------------------------------------------------------------------------------

def _approvals(ctx, st) -> None:
    doc = st.doc or st.start_doc or {}
    for text in ev.check_approval_records(ctx.session, ctx.block, ctx.label, doc.get("approval_record_ids")):
        ctx.fail("IN-13", text)


# ---- IN-7 -------------------------------------------------------------------------------------

def _artifacts_present(ctx, st) -> None:
    for name in BEFORE_CONTAINMENT:
        if f"{st.prefix}{st.id}/artifacts/{name}" not in st.records:
            ctx.fail("IN-7", f"ORDER: evidence for {st.id} lacks {name}.", artifact=name)


def _evidence_order(ctx, st) -> None:
    put = _containment_time(ctx, st)
    if put is None:
        ctx.fail("IN-7", f"NOT CORROBORATED: CloudTrail holds no PutRolePolicy for {st.id}.")
        return
    late = []
    for name in BEFORE_CONTAINMENT:
        record = st.records.get(f"{st.prefix}{st.id}/artifacts/{name}")
        if record is not None and not (record["last_modified"] and record["last_modified"] < put):
            late.append(name)
    ctx.note("evidence_after_containment", late)
    if late:
        ctx.fail("IN-7", f"ORDER: evidence for {st.id} was preserved after containment.", late=late)


# ---- IN-4 -------------------------------------------------------------------------------------

def _requests(event: dict) -> dict:
    return (event.get("detail") or {}).get("requestParameters") or {}


def _drill_actions(ctx, st) -> None:
    cloudtrail = ctx.client("cloudtrail")
    started = _started_at(st)
    end = min(ctx.now, st.result_time + timedelta(seconds=900))
    first = started - timedelta(seconds=300)
    canary_arn = ctx.setting("canary_role_arn")
    canary = canary_arn.rsplit("/", 1)[-1]

    def missing(event_name):
        ctx.fail("IN-4", f"NOT CORROBORATED: CloudTrail holds no {event_name} for {st.id}.", event=event_name)

    samples = [event for event in ev.lookup_events(cloudtrail, "EventName", "CreateSampleFindings",
                                                   started - timedelta(seconds=600),
                                                   started + timedelta(seconds=600))
               if ev.principal_role(event) == ctx.setting("drill_role_name")
               and ev.event_time(event) is not None
               and abs((ev.event_time(event) - started).total_seconds()) <= 300]
    ctx.note("cloudtrail_create_sample_findings", len(samples))
    if not samples:
        missing("CreateSampleFindings")

    assumed = [event for event in ev.lookup_events(cloudtrail, "EventName", "AssumeRole", first, end)
               if _requests(event).get("roleArn") == canary_arn
               and _requests(event).get("roleSessionName") == st.id]
    ctx.note("cloudtrail_assume_role", len(assumed))
    if not assumed:
        missing("AssumeRole")

    put = _containment_time(ctx, st)
    if put is None:
        missing("PutRolePolicy")
        return
    calls = [event for event in ev.lookup_events(cloudtrail, "EventName", "GetAccountSettings", first, end)
             if (event.get("detail") or {}).get("eventSource") == "lambda.amazonaws.com"
             and ev.principal_arn(event).endswith("/" + st.id)
             and ev.event_time(event) is not None]
    before_ok = [event for event in calls if ev.event_time(event) < put
                 and not (event.get("detail") or {}).get("errorCode")]
    after = [event for event in calls if ev.event_time(event) > put]
    after_denied = [event for event in after if str(
        (event.get("detail") or {}).get("errorCode") or "").startswith("AccessDenied")]
    after_worked = [event for event in after if not (event.get("detail") or {}).get("errorCode")]
    ctx.note("canary_calls_before_containment_ok", len(before_ok))
    ctx.note("canary_calls_after_containment_denied", len(after_denied))
    if not before_ok:
        missing("GetAccountSettings success before containment")
    if after_worked:
        ctx.fail("IN-4", "CONTAINMENT: the canary session still worked after the revoke policy was applied.",
                 canary_role=canary)
    elif not after_denied:
        missing("GetAccountSettings AccessDenied after containment")


# ---- IN-6 -------------------------------------------------------------------------------------

def _alert_path(ctx, st) -> None:
    created = _created(st)
    period = _period(ctx, created)
    start = _floor(created, period)
    end = created + timedelta(seconds=int(_targets(ctx)["detection_to_alert"]) + 300)
    topic = ctx.setting("topic_arn").rsplit(":", 1)[-1]

    def no(metric, what):
        ctx.fail("IN-6", f"NOT CORROBORATED: {metric} shows {what} for {st.id}.", metric=metric)

    for rule in _guardduty_rules(ctx, st):
        points = _metric(ctx, "AWS/Events", "Invocations", "RuleName", rule, start, end, period)
        if not _total(points):
            points = _metric(ctx, "AWS/Events", "TriggeredRules", "RuleName", rule, start, end, period)
        if not _total(points):
            no(f"AWS/Events Invocations of {rule}", "no invocation")
    ctx.note("alert_path_rules", _guardduty_rules(ctx, st))
    published = _total(_metric(ctx, "AWS/SNS", "NumberOfMessagesPublished", "TopicName", topic, start, end, period))
    failed = _total(_metric(ctx, "AWS/SNS", "NumberOfNotificationsFailed", "TopicName", topic, start, end, period))
    ctx.note("topic_messages_published", published)
    ctx.note("topic_notifications_failed", failed)
    if not published:
        no(f"AWS/SNS NumberOfMessagesPublished of {topic}", "no publish")
    if failed:
        no(f"AWS/SNS NumberOfNotificationsFailed of {topic}", "failed deliveries")
    functions = [ctx.setting("discord_function")] if ctx.setting("discord_function") else []
    functions.append(ctx.setting("responder_function"))
    for function in functions:
        name = _lambda_name(function)
        invocations = _total(_metric(ctx, "AWS/Lambda", "Invocations", "FunctionName", name, start, end, period))
        errors = _total(_metric(ctx, "AWS/Lambda", "Errors", "FunctionName", name, start, end, period))
        ctx.note(f"lambda_invocations_{name}", invocations)
        ctx.note(f"lambda_errors_{name}", errors)
        if not invocations:
            no(f"AWS/Lambda Invocations of {name}", "no invocation")
        if errors:
            no(f"AWS/Lambda Errors of {name}", "errors")


# ---- IN-8 -------------------------------------------------------------------------------------

def _timing(ctx, st) -> None:
    created = _created(st)
    targets = _targets(ctx)
    period = _period(ctx, created)
    start = _floor(created, period)
    end = created + timedelta(seconds=2 * int(targets["detection_to_alert"]) + 300)
    source = _lambda_name(ctx.setting("discord_function") or ctx.setting("responder_function"))
    alert = None
    for point in _metric(ctx, "AWS/Lambda", "Invocations", "FunctionName", source, start, end, period):
        moment = ev.as_utc(point["Timestamp"])
        if float(point.get("Sum", 0)) > 0 and moment >= start:
            alert = max(moment, created)
            break
    if alert is None:
        ctx.fail("IN-8", f"NOT CORROBORATED: AWS/Lambda Invocations of {source} shows no invocation "
                         f"for {st.id}.")
        return
    triage = st.records.get(f"{st.prefix}{st.id}/artifacts/triage.json")
    put = _containment_time(ctx, st)
    if put is None:
        ctx.fail("IN-8", f"NOT CORROBORATED: CloudTrail holds no PutRolePolicy for {st.id}.")
        return
    if triage is None or triage["last_modified"] is None:
        return
    measured = {
        "detection_to_alert": ev.seconds_between(alert, created),
        "alert_to_triage": ev.seconds_between(triage["last_modified"], alert),
        "triage_to_containment": ev.seconds_between(put, triage["last_modified"]),
    }
    ctx.note("timings_seconds", measured)
    for phase, seconds in measured.items():
        limit = int(targets[phase])
        if seconds > limit:
            ctx.fail("IN-8", f"TIMING: {phase} took {_minutes(seconds)} min, target {_minutes(limit)} min.",
                     phase=phase, seconds=seconds, target_seconds=limit)
