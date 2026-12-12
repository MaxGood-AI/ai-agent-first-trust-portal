"""Security incident exercise check of the AWS collector, against fake clients (no network)."""

import base64
import copy
import hashlib
import io
import json
import re
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from collectors.aws import exercise_evidence as ev
from collectors.aws.incident_exercise_checks import check_incident_exercise

_REAL_LIST = ev.list_records
_REAL_VERIFY = ev.verify_record

UTC = timezone.utc
NOW = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
EID = "EX-20261209T100000Z-abcdef12"
PREFIX = "evidence/artifacts/incident-exercises/"
BASE = PREFIX + EID + "/"
START_KEY = BASE + "start.json"
RESULT_KEY = BASE + "result.json"
TOPIC = "arn:aws:sns:us-east-1:123456789012:example-alert-topic"
CANARY = "arn:aws:iam::123456789012:role/example-canary-role"
DRILL_ROLE_ARN = "arn:aws:iam::123456789012:role/example-drill-role"
RESPONDER_ARN = "arn:aws:lambda:us-east-1:123456789012:function:example-responder-fn"
FINDING_TYPE = "Example:Type/Exfil"
ARTIFACT_NAMES = ["finding.json", "services.json", "cloudtrail-exercise-session.json", "triage.json",
                  "containment.json", "draft-customer-notice.md", "post-mortem.md"]
PHASES = ["detection", "alert", "triage", "incident_record", "notification", "escalation",
          "evidence_preservation", "containment", "containment_verification", "communication_drafts",
          "post_mortem", "cleanup"]


def at(hour, minute, second=0):
    return datetime(2026, 12, 9, hour, minute, second, tzinfo=UTC)


def sha(name):
    return hashlib.sha256(name.encode()).hexdigest()


def client_error(code):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, "Operation")


def point(moment, total):
    return {"Timestamp": moment, "Sum": total}


def envelope(result):
    return {"schema_version": 1, "kind": "incident", "run_id": EID, "result": result, "failure": None,
            "trigger": {"mode": "manual", "reason": "test", "principal_arn": None, "execution_arn": "req-1"},
            "started_at": "2026-12-09T10:00:00Z", "ended_at": "2026-12-09T10:40:00Z",
            "account_id": "123456789012", "region": "us-east-1", "approval_record_ids": [],
            "settings_sha256": "0" * 64}


def build_start():
    doc = envelope("started")
    doc["code"] = {"drill_code_sha256_b64": "drillsha", "responder_code_sha256_b64": "respsha"}
    doc["detector_id"] = "det-1"
    return doc


def build_result():
    doc = envelope("pass")
    doc["code"] = {"drill_code_sha256_b64": "drillsha", "responder_code_sha256_b64": "respsha"}
    doc["detection"] = {"detector_id": "det-1", "finding_id": "find-1", "finding_type": FINDING_TYPE,
                        "finding_sample": True, "finding_severity": 8.0,
                        "finding_created_at": "2026-12-09T10:00:30Z"}
    doc["alert"] = {"alert_topic_arn": TOPIC, "email_message_id": "msg-1"}
    doc["triage"] = {"severity": "SEV-1", "provisional": True, "card_id": "card-1", "card_url": "u"}
    doc["evidence_preservation"] = {"artifacts": [
        {"key": BASE + "artifacts/" + name, "sha256_hex": sha(name), "size": 1}
        for name in ("finding.json", "services.json", "cloudtrail-exercise-session.json", "triage.json",
                     "containment.json")]}
    doc["communications"] = {"drafts": [{"name": "draft-customer-notice.md",
                                         "key": BASE + "artifacts/draft-customer-notice.md",
                                         "sha256_hex": sha("draft-customer-notice.md")}]}
    doc["post_mortem"] = {"draft_key": BASE + "artifacts/post-mortem.md", "sha256_hex": sha("post-mortem.md"),
                          "corrective_cards": []}
    doc["phases"] = [{"name": name, "status": "pass", "started_at": None, "completed_at": None,
                      "reason": None} for name in PHASES]
    return doc


class Session:
    def __init__(self, clients):
        self.clients = clients
        self.requested = []

    def client(self, service, region_name=None):
        self.requested.append((service, region_name))
        return self.clients[service]


class World:
    """Fake AWS holding a passing exercise; tests change one thing and run the check."""

    def __init__(self):
        self.now = NOW
        self.settings = {
            "evidence_bucket": "example-evidence-bucket",
            "drill_function": "example-drill-fn",
            "responder_function": "example-responder-fn",
            "discord_function": "example-notifier-fn",
            "drill_role_name": "example-drill-role",
            "responder_role_name": "example-responder-role",
            "recorder_role_name": "example-recorder-role",
            "canary_role_arn": CANARY,
            "topic_arn": TOPIC,
            "finding_type": FINDING_TYPE,
            "required_rules": [{"name": "example-gd-rule", "region": "us-east-1"},
                               {"name": "example-ct-rule", "region": "us-east-1"}],
        }
        self.lm = {START_KEY: at(10, 0, 10), RESULT_KEY: at(10, 40)}
        for name, moment in zip(ARTIFACT_NAMES, [at(10, 4), at(10, 4, 10), at(10, 4, 20), at(10, 5),
                                                 at(10, 10, 30), at(10, 20), at(10, 30)]):
            self.lm[BASE + "artifacts/" + name] = moment
        self.anomalies = []
        self.list_error = None
        self.verify_errors = {}
        self.verify_raise = set()
        self.sha_override = {}
        self.docs = {START_KEY: build_start(), RESULT_KEY: build_result()}
        self.findings = [{"Id": "find-1", "Type": FINDING_TYPE, "Severity": 8.0,
                          "CreatedAt": "2026-12-09T10:00:30.000Z",
                          "Service": {"Archived": True,
                                      "AdditionalInfo": {"Type": "default", "Value": json.dumps({"sample": True})}}}]
        self.create_at = at(10, 0, 5)
        self.create_principal = "example-drill-role"
        self.assume_at = at(10, 0, 35)
        self.put_at = at(10, 10)
        self.before_at = at(10, 0, 40)
        self.denied_at = at(10, 12)
        self.after_error = "AccessDenied"
        self.trail_drop = set()
        self.metrics = {
            ("AWS/Events", "Invocations", "example-gd-rule"): [point(at(10, 0), 1)],
            ("AWS/SNS", "NumberOfMessagesPublished", "example-alert-topic"): [point(at(10, 1), 1)],
            ("AWS/Lambda", "Invocations", "example-notifier-fn"): [point(at(10, 1), 1)],
            ("AWS/Lambda", "Invocations", "example-responder-fn"): [point(at(10, 2), 1)],
        }
        self.cloudwatch_calls = []
        self.rules = {
            "example-gd-rule": {"State": "ENABLED", "EventPattern": json.dumps({"source": ["aws.guardduty"]}),
                                "targets": [TOPIC]},
            "example-ct-rule": {"State": "ENABLED", "EventPattern": json.dumps({"source": ["aws.cloudtrail"]}),
                                "targets": [TOPIC]},
        }
        self.subscriptions = [{"Protocol": "lambda", "Endpoint": RESPONDER_ARN + ":live",
                               "SubscriptionArn": "arn:aws:sns:us-east-1:123456789012:t:sub-1"}]
        self.filter_policy = json.dumps({"detail-type": ["GuardDuty Finding", "Example Call"]})
        self.detector_status = "ENABLED"
        self.logging = True
        self.inline = []
        self.attached = []
        self.trust_principal = DRILL_ROLE_ARN
        self.code = {"example-drill-fn": "drillsha", "example-responder-fn": "respsha"}
        self.missing_files = set()
        self.clients = self._clients()
        self.session = Session(self.clients)

    @property
    def result(self):
        return self.docs[RESULT_KEY]

    def _event(self, detail, when):
        return {"EventTime": when, "CloudTrailEvent": json.dumps(detail)}

    def trail(self, name):
        if name in self.trail_drop:
            return []
        if name == "CreateSampleFindings":
            return [self._event({"userIdentity": {"arn": "arn:aws:sts::123456789012:assumed-role/x/s",
                                                  "sessionContext": {"sessionIssuer": {
                                                      "userName": self.create_principal}}}}, self.create_at)]
        if name == "AssumeRole":
            return [self._event({"requestParameters": {"roleArn": CANARY, "roleSessionName": EID}},
                                self.assume_at)]
        if name == "PutRolePolicy":
            return [self._event({"userIdentity": {"sessionContext": {"sessionIssuer": {
                "userName": "example-responder-role"}}},
                "requestParameters": {"roleName": "example-canary-role", "policyName": "revoke"}}, self.put_at)]
        if name == "GetAccountSettings":
            who = {"arn": f"arn:aws:sts::123456789012:assumed-role/example-canary-role/{EID}"}
            events = []
            if self.before_at is not None:
                events.append(self._event({"eventSource": "lambda.amazonaws.com", "userIdentity": who},
                                          self.before_at))
            if self.denied_at is not None:
                detail = {"eventSource": "lambda.amazonaws.com", "userIdentity": who}
                if self.after_error:
                    detail["errorCode"] = self.after_error
                events.append(self._event(detail, self.denied_at))
            return events
        return []

    def _clients(self):
        clients = {name: MagicMock() for name in
                   ("s3", "cloudtrail", "guardduty", "cloudwatch", "events", "sns", "iam", "lambda",
                    "codecommit")}
        clients["cloudtrail"].lookup_events.side_effect = (
            lambda **kw: {"Events": self.trail(kw["LookupAttributes"][0]["AttributeValue"])})
        clients["cloudtrail"].describe_trails.side_effect = (
            lambda **kw: {"trailList": [{"Name": "example-trail", "TrailARN": "arn:example:trail"}]})
        clients["cloudtrail"].get_trail_status.side_effect = lambda **kw: {"IsLogging": self.logging}
        clients["guardduty"].get_findings.side_effect = lambda **kw: {"Findings": copy.deepcopy(self.findings)}
        clients["guardduty"].get_detector.side_effect = lambda **kw: {"Status": self.detector_status}
        clients["guardduty"].list_detectors.side_effect = lambda **kw: {"DetectorIds": ["det-1"]}

        def metrics(**kw):
            key = (kw["Namespace"], kw["MetricName"], kw["Dimensions"][0]["Value"])
            self.cloudwatch_calls.append(key)
            return {"Datapoints": list(self.metrics.get(key, []))}

        clients["cloudwatch"].get_metric_statistics.side_effect = metrics

        def describe(**kw):
            if kw["Name"] not in self.rules:
                raise client_error("ResourceNotFoundException")
            rule = self.rules[kw["Name"]]
            return {"State": rule["State"], "EventPattern": rule["EventPattern"]}

        clients["events"].describe_rule.side_effect = describe
        clients["events"].list_targets_by_rule.side_effect = (
            lambda **kw: {"Targets": [{"Arn": arn} for arn in self.rules[kw["Rule"]]["targets"]]})
        clients["sns"].list_subscriptions_by_topic.side_effect = (
            lambda **kw: {"Subscriptions": list(self.subscriptions)})
        clients["sns"].get_subscription_attributes.side_effect = (
            lambda **kw: {"Attributes": ({"FilterPolicy": self.filter_policy} if self.filter_policy else {})})
        clients["iam"].list_role_policies.side_effect = lambda **kw: {"PolicyNames": list(self.inline)}
        clients["iam"].list_attached_role_policies.side_effect = (
            lambda **kw: {"AttachedPolicies": [{"PolicyName": p} for p in self.attached]})
        clients["iam"].get_role.side_effect = lambda **kw: {"Role": {"AssumeRolePolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": self.trust_principal},
                           "Action": "sts:AssumeRole"}]}}}
        clients["lambda"].get_function_configuration.side_effect = (
            lambda **kw: {"CodeSha256": self.code[kw["FunctionName"]]})

        def get_file(**kw):
            if kw["filePath"] in self.missing_files:
                raise client_error("FileDoesNotExistException")
            return {}

        clients["codecommit"].get_file.side_effect = get_file
        return clients


@pytest.fixture
def world(monkeypatch):
    w = World()
    monkeypatch.setattr(ev, "now", lambda: w.now)
    monkeypatch.setattr(ev, "_sleep", lambda seconds: None)

    def fake_list(s3, bucket, prefix, key_pattern):
        assert bucket == "example-evidence-bucket"
        if w.list_error:
            raise client_error(w.list_error)
        records = [{"key": key, "version_id": "v1", "last_modified": moment, "is_latest": True, "size": 10}
                   for key, moment in sorted(w.lm.items()) if re.match(key_pattern, key)]
        return records, list(w.anomalies)

    def fake_verify(s3, bucket, key, version_id, parse_json=True, max_bytes=0):
        if key in w.verify_raise:
            raise client_error("AccessDenied")
        if key in w.verify_errors:
            raise ev.RecordIntegrityError(w.verify_errors[key])
        document = copy.deepcopy(w.docs[key]) if parse_json else None
        return {"document": document, "sha256_hex": w.sha_override.get(key, sha(key.rsplit("/", 1)[-1])),
                "retention_mode": "GOVERNANCE", "retain_until": NOW + timedelta(days=365),
                "last_modified": w.lm[key], "size": 10}

    monkeypatch.setattr(ev, "list_records", fake_list)
    monkeypatch.setattr(ev, "verify_record", fake_verify)
    return w


def run(w):
    return check_incident_exercise(w.session, {"incident_exercise": w.settings})


def messages(results):
    return [r.message for r in results]


def only_failure(results, code, text):
    fails = [r for r in results if r.status == "fail"]
    assert [r.message for r in fails] == [text], messages(results)
    assert fails[0].check_name == f"check_incident_exercise:{code}"
    assert not [r for r in results if r.status == "pass"]


# ---- the passing run and the generic paths ------------------------------------------------------

def test_full_pass_is_one_result(world):
    results = run(world)
    assert [(r.status, r.check_name) for r in results] == [("pass", "incident_exercise")]
    result = results[0]
    assert result.target_test_name == "Security incident testing"
    assert result.detail["exercise_id"] == EID
    assert result.detail["record_key"] == RESULT_KEY
    assert result.detail["corroborated"] is True
    assert result.detail["timings_seconds"] == {"detection_to_alert": 30, "alert_to_triage": 240,
                                                "triage_to_containment": 300}
    assert EID in result.evidence_description


def test_not_configured_is_skipped(world):
    results = check_incident_exercise(world.session, {})
    assert [(r.status, r.check_name, r.message) for r in results] == [
        ("skipped", "incident_exercise", "incident_exercise is not configured")]


def test_missing_required_setting_fails(world):
    del world.settings["topic_arn"]
    results = run(world)
    assert messages(results) == ["incident_exercise setting topic_arn is required"]
    assert results[0].status == "fail"


def test_record_younger_than_a_day_passes(world):
    world.lm[RESULT_KEY] = NOW - timedelta(hours=2)
    results = run(world)
    assert [r.status for r in results] == ["pass"]
    assert results[0].detail["result_age_days"] == 0
    assert results[0].detail["corroborated"] is True


def test_pending_record_skips_corroboration(world):
    world.lm[RESULT_KEY] = NOW - timedelta(minutes=10)
    results = run(world)
    assert [(r.status, r.check_name) for r in results] == [("skipped", "incident_exercise")]
    assert results[0].message == f"{EID} recorded 10 minutes ago; AWS corroboration pending"
    world.clients["cloudtrail"].lookup_events.assert_not_called()
    world.clients["cloudwatch"].get_metric_statistics.assert_not_called()
    world.clients["guardduty"].get_findings.assert_called()


def test_pending_record_still_fails_a_live_criterion(world):
    world.lm[RESULT_KEY] = NOW - timedelta(minutes=10)
    world.findings[0]["Service"]["Archived"] = False
    only_failure(run(world), "IN-5", "CLEANUP: the sample finding is not archived.")


def test_record_older_than_corroboration_window_is_not_corroborated(world):
    world.settings["window_days"] = 100
    world.now = world.lm[RESULT_KEY] + timedelta(days=86)
    results = run(world)
    assert [r.status for r in results] == ["pass"]
    assert results[0].detail["corroborated"] is False
    assert "warning" in results[0].detail
    world.clients["cloudtrail"].lookup_events.assert_not_called()
    world.clients["cloudwatch"].get_metric_statistics.assert_not_called()
    world.clients["guardduty"].get_findings.assert_called()
    world.clients["lambda"].get_function_configuration.assert_called()


def test_record_inside_corroboration_window_reads_cloudtrail(world):
    world.settings["window_days"] = 100
    world.now = world.lm[RESULT_KEY] + timedelta(days=84)
    results = run(world)
    assert results[0].detail["corroborated"] is True
    world.clients["cloudtrail"].lookup_events.assert_called()


def test_older_data_uses_a_coarser_metric_period(world):
    world.now = world.lm[RESULT_KEY] + timedelta(days=30)
    world.settings["window_days"] = 100
    run(world)
    periods = {call.kwargs["Period"] for call in world.clients["cloudwatch"].get_metric_statistics.call_args_list}
    assert periods == {300}


def test_recent_data_uses_one_minute_metric_period(world):
    run(world)
    periods = {call.kwargs["Period"] for call in world.clients["cloudwatch"].get_metric_statistics.call_args_list}
    assert periods == {60}


# ---- IN-1 ---------------------------------------------------------------------------------------

def test_in1_no_exercise(world):
    world.lm = {}
    only_failure(run(world), "IN-1", f"NO EXERCISE: no record under {PREFIX}.")


def test_in1_incomplete_exercise(world):
    del world.lm[RESULT_KEY]
    only_failure(run(world), "IN-1", f"INCOMPLETE: {EID} started 2026-12-09T10:00:10Z, never finished.")


def test_in1_newest_exercise_is_judged(world):
    newer = "EX-20261210T090000Z-00000001"
    world.lm[PREFIX + newer + "/start.json"] = datetime(2026, 12, 10, 9, 0, 0, tzinfo=UTC)
    only_failure(run(world), "IN-1", f"INCOMPLETE: {newer} started 2026-12-10T09:00:00Z, never finished.")


def test_in1_start_missing(world):
    del world.lm[START_KEY]
    only_failure(run(world), "IN-1", f"INCOMPLETE: {EID} has no start.json.")


def test_in1_second_version_is_an_anomaly(world):
    world.anomalies = [{"kind": "multiple_versions", "key": RESULT_KEY, "count": 2}]
    only_failure(run(world), "IN-1",
                 f"ALTERED: {RESULT_KEY} has more than one version in the evidence store.")


def test_in1_delete_marker_is_an_anomaly(world):
    world.anomalies = [{"kind": "delete_marker", "key": START_KEY, "count": 1}]
    only_failure(run(world), "IN-1", f"ALTERED: {START_KEY} has a delete marker in the evidence store.")


def test_in1_unreadable_store_fails_closed(world):
    world.list_error = "AccessDenied"
    results = run(world)
    assert messages(results) == [
        "Incident exercise judge could not read the evidence store: AccessDenied. Failing closed."]
    assert results[0].status == "fail"


# ---- IN-2 ---------------------------------------------------------------------------------------

def test_in2_stale_exercise(world):
    world.now = world.lm[RESULT_KEY] + timedelta(days=71)
    only_failure(run(world), "IN-2", f"STALE: newest complete exercise {EID} is 71 days old (limit 70).")


def test_in2_exercise_inside_window_passes(world):
    world.now = world.lm[RESULT_KEY] + timedelta(days=69)
    assert [r.status for r in run(world)] == ["pass"]


# ---- IN-3 ---------------------------------------------------------------------------------------

def test_in3_result_checksum_mismatch(world):
    world.verify_errors[RESULT_KEY] = "checksum_mismatch"
    only_failure(run(world), "IN-3", f"ALTERED: {RESULT_KEY} checksum does not match.")


def test_in3_artifact_checksum_differs_from_the_listed_one(world):
    key = BASE + "artifacts/finding.json"
    world.sha_override[key] = "f" * 64
    only_failure(run(world), "IN-3", f"ALTERED: {key} checksum does not match.")


def test_in3_listed_artifact_missing_from_the_store(world):
    key = BASE + "artifacts/post-mortem.md"
    del world.lm[key]
    only_failure(run(world), "IN-3", f"ALTERED: {key} is not in the evidence store.")


def test_in3_missing_retention(world):
    world.verify_errors[START_KEY] = "no_retention"
    only_failure(run(world), "IN-3", f"Incident exercise {EID}: the evidence object has no retention "
                                     "or its checksum does not match.")


def test_in3_expired_retention(world):
    world.verify_errors[START_KEY] = "retention_expired"
    only_failure(run(world), "IN-3", f"Incident exercise {EID}: the evidence object's retention has expired.")


def test_in3_malformed_record(world):
    world.verify_errors[RESULT_KEY] = "not_json"
    only_failure(run(world), "IN-3", f"Incident exercise {EID}: the record is malformed: not a JSON object.")


def test_in3_wrong_kind(world):
    world.result["kind"] = "restore"
    only_failure(run(world), "IN-3",
                 f"Incident exercise {EID}: the record is malformed: result.json kind is not incident.")


def test_in3_wrong_run_id(world):
    world.docs[START_KEY]["run_id"] = "EX-20200101T000000Z-00000000"
    only_failure(run(world), "IN-3", f"Incident exercise {EID}: the record is malformed: start.json run_id "
                                     "does not match the exercise id.")


def test_in3_wrong_schema_version(world):
    world.result["schema_version"] = 2
    only_failure(run(world), "IN-3", f"Incident exercise {EID}: the record is malformed: result.json "
                                     "schema_version is not 1.")


def test_in3_phase_failed(world):
    world.result["phases"][7].update(status="fail", reason="revoke policy not applied")
    world.result["result"] = "fail"
    only_failure(run(world), "IN-3", f"PHASE FAILED: containment for {EID}: revoke policy not applied.")


def test_in3_failed_result_with_every_phase_passing(world):
    world.result["result"] = "fail"
    world.result["failure"] = {"step": "cleanup", "code": "X", "message": "cleanup did not finish"}
    only_failure(run(world), "IN-3", f"PHASE FAILED: cleanup for {EID}: cleanup did not finish.")


def test_in3_phases_malformed(world):
    world.result["phases"] = world.result["phases"][:5]
    only_failure(run(world), "IN-3", f"Incident exercise {EID}: the record is malformed: phases are not the "
                                     "twelve phases in order.")


def test_in3_skipped_phase_allowed_when_the_card_is_not_required(world):
    world.settings["require_card"] = False
    world.result["phases"][3].update(status="skipped", reason="disabled")
    world.result["triage"]["card_id"] = None
    assert [r.status for r in run(world)] == ["pass"]


def test_in3_skipped_phase_fails_when_the_card_is_required(world):
    world.result["phases"][3].update(status="skipped", reason="disabled")
    world.result["triage"]["card_id"] = None
    texts = messages(run(world))
    assert f"PHASE FAILED: incident_record for {EID}: disabled." in texts
    assert f"PHASE FAILED: incident_record for {EID}: no card id recorded." in texts


def test_in3_unreadable_object_fails_closed(world):
    world.verify_raise.add(RESULT_KEY)
    only_failure(run(world), "IN-3",
                 "Incident exercise judge could not read the evidence store: AccessDenied. Failing closed.")


# ---- IN-4 ---------------------------------------------------------------------------------------

def test_in4_no_sample_finding_event(world):
    world.trail_drop.add("CreateSampleFindings")
    only_failure(run(world), "IN-4", f"NOT CORROBORATED: CloudTrail holds no CreateSampleFindings for {EID}.")


def test_in4_sample_finding_by_another_role(world):
    world.create_principal = "someone-else"
    only_failure(run(world), "IN-4", f"NOT CORROBORATED: CloudTrail holds no CreateSampleFindings for {EID}.")


def test_in4_sample_finding_far_from_the_start(world):
    world.create_at = at(10, 30)
    only_failure(run(world), "IN-4", f"NOT CORROBORATED: CloudTrail holds no CreateSampleFindings for {EID}.")


def test_in4_no_assume_role_event(world):
    world.trail_drop.add("AssumeRole")
    only_failure(run(world), "IN-4", f"NOT CORROBORATED: CloudTrail holds no AssumeRole for {EID}.")


def test_in4_no_put_role_policy_event_fails_three_criteria(world):
    world.trail_drop.add("PutRolePolicy")
    results = run(world)
    text = f"NOT CORROBORATED: CloudTrail holds no PutRolePolicy for {EID}."
    assert set(messages(results)) == {text}
    assert {r.check_name for r in results} == {"check_incident_exercise:IN-4", "check_incident_exercise:IN-7",
                                               "check_incident_exercise:IN-8"}


def test_in4_canary_session_still_worked_after_revoke(world):
    world.after_error = None
    only_failure(run(world), "IN-4",
                 "CONTAINMENT: the canary session still worked after the revoke policy was applied.")


def test_in4_accepts_the_lambda_error_name(world):
    world.after_error = "AccessDeniedException"
    assert [r.status for r in run(world)] == ["pass"]


def test_in4_other_error_after_revoke_is_not_a_denial(world):
    world.after_error = "ThrottlingException"
    only_failure(run(world), "IN-4", "NOT CORROBORATED: CloudTrail holds no GetAccountSettings AccessDenied "
                                     f"after containment for {EID}.")


def test_in4_no_denied_call_after_revoke(world):
    world.denied_at = None
    only_failure(run(world), "IN-4", "NOT CORROBORATED: CloudTrail holds no GetAccountSettings AccessDenied "
                                     f"after containment for {EID}.")


def test_in4_no_success_before_revoke(world):
    world.before_at = None
    only_failure(run(world), "IN-4", "NOT CORROBORATED: CloudTrail holds no GetAccountSettings success "
                                     f"before containment for {EID}.")


# ---- IN-5 ---------------------------------------------------------------------------------------

def test_in5_no_finding(world):
    world.findings = []
    only_failure(run(world), "IN-5", "NOT CORROBORATED: GuardDuty holds no finding find-1 of the exercise.")


def test_in5_finding_not_a_sample(world):
    world.findings[0]["Service"]["AdditionalInfo"] = {"Value": json.dumps({"sample": False})}
    only_failure(run(world), "IN-5", "NOT CORROBORATED: GuardDuty holds no finding find-1 of the exercise.")


def test_in5_finding_severity_too_low(world):
    world.findings[0]["Severity"] = 3.0
    only_failure(run(world), "IN-5", "NOT CORROBORATED: GuardDuty holds no finding find-1 of the exercise.")


def test_in5_finding_of_another_type(world):
    world.findings[0]["Type"] = "Other:Type/X"
    only_failure(run(world), "IN-5", "NOT CORROBORATED: GuardDuty holds no finding find-1 of the exercise.")


def test_in5_finding_created_before_the_exercise(world):
    world.findings[0]["CreatedAt"] = "2026-12-09T09:00:00.000Z"
    only_failure(run(world), "IN-5", "NOT CORROBORATED: GuardDuty holds no finding find-1 of the exercise.")


def test_in5_finding_not_archived(world):
    world.findings[0]["Service"]["Archived"] = False
    only_failure(run(world), "IN-5", "CLEANUP: the sample finding is not archived.")


def test_in5_unreadable_guardduty_fails_closed(world):
    world.clients["guardduty"].get_findings.side_effect = client_error("AccessDenied")
    only_failure(run(world), "IN-5",
                 "Incident exercise judge could not read GuardDuty: AccessDenied. Failing closed.")


# ---- IN-6 ---------------------------------------------------------------------------------------

def test_in6_rule_never_invoked(world):
    del world.metrics[("AWS/Events", "Invocations", "example-gd-rule")]
    only_failure(run(world), "IN-6",
                 f"NOT CORROBORATED: AWS/Events Invocations of example-gd-rule shows no invocation for {EID}.")


def test_in6_triggered_rules_metric_also_counts(world):
    metrics = world.metrics
    metrics[("AWS/Events", "TriggeredRules", "example-gd-rule")] = metrics.pop(
        ("AWS/Events", "Invocations", "example-gd-rule"))
    assert [r.status for r in run(world)] == ["pass"]


def test_in6_rule_without_the_finding_source_is_not_read(world):
    run(world)
    assert not [call for call in world.cloudwatch_calls if call[2] == "example-ct-rule"]


def test_in6_topic_published_nothing(world):
    del world.metrics[("AWS/SNS", "NumberOfMessagesPublished", "example-alert-topic")]
    only_failure(run(world), "IN-6", "NOT CORROBORATED: AWS/SNS NumberOfMessagesPublished of "
                                     f"example-alert-topic shows no publish for {EID}.")


def test_in6_topic_deliveries_failed(world):
    world.metrics[("AWS/SNS", "NumberOfNotificationsFailed", "example-alert-topic")] = [point(at(10, 1), 2)]
    only_failure(run(world), "IN-6", "NOT CORROBORATED: AWS/SNS NumberOfNotificationsFailed of "
                                     f"example-alert-topic shows failed deliveries for {EID}.")


def test_in6_notifier_errors(world):
    world.metrics[("AWS/Lambda", "Errors", "example-notifier-fn")] = [point(at(10, 1), 1)]
    only_failure(run(world), "IN-6",
                 f"NOT CORROBORATED: AWS/Lambda Errors of example-notifier-fn shows errors for {EID}.")


def test_in6_responder_never_invoked(world):
    del world.metrics[("AWS/Lambda", "Invocations", "example-responder-fn")]
    only_failure(run(world), "IN-6", "NOT CORROBORATED: AWS/Lambda Invocations of example-responder-fn "
                                     f"shows no invocation for {EID}.")


def test_in6_without_a_notifier_the_responder_alone_is_read(world):
    world.settings["discord_function"] = ""
    del world.metrics[("AWS/Lambda", "Invocations", "example-notifier-fn")]
    results = run(world)
    assert [r.status for r in results] == ["pass"]
    assert not [call for call in world.cloudwatch_calls if call[2] == "example-notifier-fn"]
    assert results[0].detail["timings_seconds"]["detection_to_alert"] == 90


def test_in6_and_in8_unreadable_metrics_fail_closed(world):
    world.clients["cloudwatch"].get_metric_statistics.side_effect = client_error("AccessDenied")
    results = run(world)
    texts = messages(results)
    assert "Incident exercise judge could not read CloudWatch metrics: AccessDenied. Failing closed." in texts
    assert ("Incident exercise judge could not read CloudWatch metrics and CloudTrail: AccessDenied. "
            "Failing closed.") in texts
    assert not [r for r in results if r.status == "pass"]


# ---- IN-7 ---------------------------------------------------------------------------------------

def test_in7_evidence_preserved_after_containment(world):
    world.lm[BASE + "artifacts/triage.json"] = at(10, 11)
    only_failure(run(world), "IN-7", f"ORDER: evidence for {EID} was preserved after containment.")


def test_in7_required_artifact_missing(world):
    del world.lm[BASE + "artifacts/services.json"]
    assert f"ORDER: evidence for {EID} lacks services.json." in messages(run(world))


# ---- IN-8 ---------------------------------------------------------------------------------------

def test_in8_triage_to_containment_too_slow(world):
    world.put_at = at(10, 40)
    world.denied_at = at(10, 41)
    only_failure(run(world), "IN-8", "TIMING: triage_to_containment took 35.0 min, target 15.0 min.")


def test_in8_detection_to_alert_too_slow(world):
    world.metrics[("AWS/Lambda", "Invocations", "example-notifier-fn")] = [point(at(10, 20), 1)]
    only_failure(run(world), "IN-8", "TIMING: detection_to_alert took 19.5 min, target 15.0 min.")


def test_in8_alert_to_triage_too_slow(world):
    world.put_at = at(10, 28)
    world.denied_at = at(10, 29)
    world.lm[BASE + "artifacts/triage.json"] = at(10, 25)
    only_failure(run(world), "IN-8", "TIMING: alert_to_triage took 24.0 min, target 15.0 min.")


def test_in8_target_override_is_merged_with_the_defaults(world):
    world.settings["target_seconds"] = {"alert_to_triage": 60}
    only_failure(run(world), "IN-8", "TIMING: alert_to_triage took 4.0 min, target 1.0 min.")


def test_in8_no_notifier_datapoint(world):
    world.metrics[("AWS/Lambda", "Invocations", "example-notifier-fn")] = []
    results = run(world)
    text = f"NOT CORROBORATED: AWS/Lambda Invocations of example-notifier-fn shows no invocation for {EID}."
    assert set(messages(results)) == {text}
    assert {r.check_name for r in results} == {"check_incident_exercise:IN-6", "check_incident_exercise:IN-8"}


# ---- IN-9 ---------------------------------------------------------------------------------------

def test_in9_wrong_severity(world):
    world.result["triage"]["severity"] = "SEV-2"
    only_failure(run(world), "IN-9", f"PHASE FAILED: triage for {EID}: severity SEV-2.")


def test_in9_missing_card(world):
    world.result["triage"]["card_id"] = None
    only_failure(run(world), "IN-9", f"PHASE FAILED: incident_record for {EID}: no card id recorded.")


def test_in9_missing_card_allowed_when_not_required(world):
    world.settings["require_card"] = False
    world.result["triage"]["card_id"] = None
    assert [r.status for r in run(world)] == ["pass"]


def test_in9_missing_email(world):
    world.result["alert"]["email_message_id"] = None
    only_failure(run(world), "IN-9", f"PHASE FAILED: notification for {EID}: no email message id recorded.")


def test_in9_missing_email_allowed_when_not_required(world):
    world.settings["require_email"] = False
    world.result["alert"]["email_message_id"] = None
    assert [r.status for r in run(world)] == ["pass"]


def test_in9_expected_severity_is_a_setting(world):
    world.settings["expected_severity"] = "SEV-2"
    only_failure(run(world), "IN-9", f"PHASE FAILED: triage for {EID}: severity SEV-1.")


# ---- IN-10 --------------------------------------------------------------------------------------

def test_in10_inline_policy_left_on_the_canary(world):
    world.inline = ["revoke-policy"]
    only_failure(run(world), "IN-10", f"CLEANUP: canary inline policies not restored for {EID}.")


def test_in10_attached_policy_on_the_canary(world):
    world.attached = ["SomePolicy"]
    only_failure(run(world), "IN-10", f"CLEANUP: canary attached policies not restored for {EID}.")


def test_in10_trust_names_another_principal(world):
    world.trust_principal = "arn:aws:iam::123456789012:role/someone-else"
    only_failure(run(world), "IN-10", f"CLEANUP: canary trust policy not restored for {EID}.")


def test_in10_unreadable_iam_fails_closed(world):
    world.clients["iam"].get_role.side_effect = client_error("AccessDenied")
    only_failure(run(world), "IN-10", "Incident exercise judge could not read IAM: AccessDenied. Failing closed.")


# ---- IN-11 --------------------------------------------------------------------------------------

def test_in11_rule_disabled(world):
    world.rules["example-gd-rule"]["State"] = "DISABLED"
    only_failure(run(world), "IN-11", "DETECTION GAP: example-gd-rule missing or disabled.")


def test_in11_rule_does_not_target_the_topic(world):
    world.rules["example-ct-rule"]["targets"] = ["arn:aws:sns:us-east-1:123456789012:other"]
    only_failure(run(world), "IN-11", "DETECTION GAP: example-ct-rule missing or disabled.")


def test_in11_rule_forwarding_to_an_event_bus_is_accepted(world):
    world.rules["example-ct-rule"]["targets"] = ["arn:aws:events:us-east-1:123456789012:event-bus/default"]
    assert [r.status for r in run(world)] == ["pass"]


def test_in11_rule_missing(world):
    del world.rules["example-ct-rule"]
    only_failure(run(world), "IN-11", "DETECTION GAP: example-ct-rule missing or disabled.")


def test_in11_rule_client_is_bound_to_the_rule_region(world):
    run(world)
    assert ("events", "us-east-1") in world.session.requested


def test_in11_subscription_pending_confirmation(world):
    world.subscriptions[0]["SubscriptionArn"] = "PendingConfirmation"
    only_failure(run(world), "IN-11", "DETECTION GAP: example-responder-fn subscription missing or disabled.")


def test_in11_subscription_missing(world):
    world.subscriptions = []
    only_failure(run(world), "IN-11", "DETECTION GAP: example-responder-fn subscription missing or disabled.")


def test_in11_subscription_filter_does_not_admit_the_required_detail_type(world):
    world.filter_policy = json.dumps({"detail-type": ["Example"]})
    only_failure(run(world), "IN-11",
                 "DETECTION GAP: subscription filter does not admit detail-type GuardDuty Finding.")


def test_in11_subscription_filter_without_the_required_key_admits_everything(world):
    world.filter_policy = json.dumps({"source": ["aws.example"]})
    assert [r.status for r in run(world)] == ["pass"]


def test_in11_subscription_filter_admits_every_required_value_of_a_configured_filter(world):
    world.settings["required_subscription_filter"] = {"detail-type": ["GuardDuty Finding", "Example Call"]}
    assert [r.status for r in run(world)] == ["pass"]
    world.filter_policy = json.dumps({"detail-type": ["GuardDuty Finding"]})
    only_failure(run(world), "IN-11",
                 "DETECTION GAP: subscription filter does not admit detail-type Example Call.")


def test_in11_subscription_without_filter_receives_everything(world):
    world.filter_policy = ""
    assert [r.status for r in run(world)] == ["pass"]


def test_in11_detector_disabled(world):
    world.detector_status = "DISABLED"
    only_failure(run(world), "IN-11", "DETECTION GAP: GuardDuty detector missing or disabled.")


def test_in11_trail_not_logging(world):
    world.logging = False
    only_failure(run(world), "IN-11", "DETECTION GAP: CloudTrail trail missing or disabled.")


# ---- IN-12 --------------------------------------------------------------------------------------

def test_in12_drill_code_changed(world):
    world.code["example-drill-fn"] = "changed"
    only_failure(run(world), "IN-12", "CODE CHANGED: example-drill-fn code differs from the run's.")


def test_in12_responder_code_changed(world):
    world.code["example-responder-fn"] = "changed"
    only_failure(run(world), "IN-12", "CODE CHANGED: example-responder-fn code differs from the run's.")


def test_in12_changed_code_in_the_allowed_list(world):
    world.code["example-drill-fn"] = "redeployed"
    world.settings["allowed_code_sha256"] = ["redeployed"]
    assert [r.status for r in run(world)] == ["pass"]


# ---- IN-13 --------------------------------------------------------------------------------------

APPROVAL = {"repository": "example-repo", "branch": "main", "path": "decisions/decision-1.md"}


def test_in13_gate_on_and_records_resolve(world):
    world.settings.update(require_approval_records=True, approval_records=[APPROVAL])
    world.result["approval_record_ids"] = ["decision-1.md"]
    assert [r.status for r in run(world)] == ["pass"]


def test_in13_standing_record_not_found(world):
    world.settings.update(require_approval_records=True, approval_records=[APPROVAL])
    world.missing_files = {"decisions/decision-1.md"}
    only_failure(run(world), "IN-13",
                 "Incident exercise: standing approval record decisions/decision-1.md not found.")


def test_in13_cited_record_is_not_a_standing_approval(world):
    world.settings.update(require_approval_records=True, approval_records=[APPROVAL])
    world.result["approval_record_ids"] = ["other.md"]
    only_failure(run(world), "IN-13", "Incident exercise: the record cites approval record other.md, "
                                      "which is not a standing approval.")


def test_in13_gate_off_reads_nothing(world):
    world.settings.update(approval_records=[APPROVAL])
    world.missing_files = {"decisions/decision-1.md"}
    assert [r.status for r in run(world)] == ["pass"]
    world.clients["codecommit"].get_file.assert_not_called()


# ---- the real store reads, against a fake S3 ----------------------------------------------------

class FakeS3:
    def __init__(self, objects):
        self.objects = objects

    def list_object_versions(self, **kw):
        versions = []
        for key, obj in sorted(self.objects.items()):
            if key.startswith(kw["Prefix"]):
                for n in range(obj.get("versions", 1)):
                    versions.append({"Key": key, "VersionId": f"v{n}", "IsLatest": n == 0,
                                     "LastModified": obj["lm"], "Size": len(obj["body"])})
        return {"Versions": versions, "IsTruncated": False}

    def head_object(self, **kw):
        obj = self.objects[kw["Key"]]
        stored = obj.get("stored") or base64.b64encode(hashlib.sha256(obj["body"]).digest()).decode()
        return {"ContentLength": len(obj["body"]), "ChecksumSHA256": stored, "LastModified": obj["lm"]}

    def get_object(self, **kw):
        return {"Body": io.BytesIO(self.objects[kw["Key"]]["body"])}

    def get_object_retention(self, **kw):
        return {"Retention": {"Mode": "GOVERNANCE", "RetainUntilDate": NOW + timedelta(days=365)}}


def real_store(world, monkeypatch, **changes):
    objects = {}
    for key, moment in world.lm.items():
        body = json.dumps(world.docs[key]).encode() if key in world.docs else key.rsplit("/", 1)[-1].encode()
        objects[key] = {"body": body, "lm": moment}
    for key, change in changes.items():
        if change is None:
            del objects[key]
        else:
            objects[key].update(change)
    monkeypatch.setattr(ev, "list_records", _REAL_LIST)
    monkeypatch.setattr(ev, "verify_record", _REAL_VERIFY)
    world.clients["s3"] = FakeS3(objects)


def test_real_store_read_passes(world, monkeypatch):
    real_store(world, monkeypatch)
    results = run(world)
    assert [r.status for r in results] == ["pass"], messages(results)


def test_real_store_checksum_mismatch(world, monkeypatch):
    real_store(world, monkeypatch, **{RESULT_KEY: {"stored": base64.b64encode(b"x" * 32).decode()}})
    results = run(world)
    assert f"ALTERED: {RESULT_KEY} checksum does not match." in messages(results)
    assert not [r for r in results if r.status == "pass"]


def test_real_store_second_version(world, monkeypatch):
    real_store(world, monkeypatch, **{RESULT_KEY: {"versions": 2}})
    results = run(world)
    assert f"ALTERED: {RESULT_KEY} has more than one version in the evidence store." in messages(results)


def test_real_store_foreign_key_under_the_prefix(world, monkeypatch):
    real_store(world, monkeypatch)
    world.clients["s3"].objects[PREFIX + "notes.txt"] = {"body": b"x", "lm": at(10, 0)}
    results = run(world)
    assert f"ALTERED: {PREFIX}notes.txt is not a recognised evidence key." in messages(results)
