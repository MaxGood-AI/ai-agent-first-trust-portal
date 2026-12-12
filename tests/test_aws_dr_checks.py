"""Disaster recovery exercise check of the AWS collector, against fakes (no network, no moto).

The store reads are patched (``list_records``, ``verify_record``) except in the tests that exercise
the real functions against a ``MagicMock`` S3 client. Step Functions, CloudTrail, ECS, ECR, Secrets
Manager, CloudWatch Logs, the tagging API, CloudFormation and RDS are fakes returned by a fake session.
"""

import base64
import copy
import hashlib
import io
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from collectors.aws import dr_checks
from collectors.aws import exercise_evidence as ev
from collectors.aws.dr_checks import REQUIRED, check_dr_exercise

REAL_LIST_RECORDS = ev.list_records
REAL_VERIFY_RECORD = ev.verify_record

P = "Disaster recovery exercise"
BASE = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
RUN_ID = "dr-20261120T100000Z-ab12cd34"
PREFIX = "evidence/artifacts/dr-exercises/"
KEY = f"{PREFIX}20261120/{RUN_ID}.json"
LAST_MODIFIED = BASE + timedelta(seconds=5405)
SM_ARN = "arn:aws:states:region-1:111122223333:stateMachine:example-dr-runner"
EXEC_ARN = f"arn:aws:states:region-1:111122223333:execution:example-dr-runner:{RUN_ID}"
START_ARN = "arn:aws:sts::111122223333:assumed-role/example-agent-role/session-1"
STATES = list(dr_checks.DEFAULT_REQUIRED_STATES)
DIGEST = "sha256:" + "b" * 64
IMAGE = f"111122223333.dkr.ecr.region-1.amazonaws.com/example-repo@{DIGEST}"
SECRET_ARN = "arn:aws:secretsmanager:region-1:111122223333:secret:example/app-AbCdEf"
TASK_DEFINITION_ARN = "arn:aws:ecs:region-1:111122223333:task-definition/example-app:7"
SCENARIOS = ["database_corruption", "instance_failure", "database_and_backups_deleted",
             "availability_zone_loss", "complete_service_failure"]
INSTANCES = {name: f"example-dr-test-{name}-{RUN_ID}" for name in ("pitr", "snapshot", "locked_copy")}

SETTINGS = {"dr_exercise": {
    "evidence_bucket": "example-evidence-bucket",
    "state_machine_name": "example-dr-runner",
    "stack_prefix": "example-dr-",
    "scratch_db_prefix": "example-dr-test-",
    "audit_services": [{"cluster": "example-cluster", "service": "example-service"}],
    "recorder_role_name": "example-recorder-role",
    "authorised_start_principal_patterns": ["assumed-role/example-agent-role/"],
}}


def at(seconds):
    return BASE + timedelta(seconds=seconds)


def ts(seconds):
    return ev.iso(at(seconds))


def client_error(code, operation="Operation"):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, operation)


def path_doc(name, request, available, source, source_az="zone-a", target_az="zone-b"):
    return {
        "status": "pass", "scratch_instance_id": INSTANCES[name], "source_id": "example-source",
        "source_time": ts(source), "restore_requested_at": ts(request), "available_at": ts(available),
        "rto_seconds": available - request, "data_loss_window_seconds": request - source,
        "source_az": source_az, "target_az": target_az, "az_differs": source_az != target_az,
        "scratch_allocated_gb": 100, "scratch_used_bytes": 1000,
        "validator": {"result": "pass", "checks": [{"name": "row_counts", "result": "pass", "reason": None}]},
        "deleted_at": ts(3000), "delete_verified": True,
    }


def make_doc():
    return {
        "schema_version": 1, "kind": "dr", "run_id": RUN_ID, "result": "pass", "failure": None,
        "trigger": {"mode": "scheduled", "reason": "schedule", "principal_arn": None, "execution_arn": EXEC_ARN},
        "started_at": ts(0), "ended_at": ts(5400), "account_id": "111122223333", "region": "region-1",
        "approval_record_ids": [], "settings_sha256": "a" * 64,
        "code": {"runner_code_sha256_b64": "x", "app_image_uri": IMAGE, "app_image_digest": DIGEST,
                 "source_task_definition_arn": TASK_DEFINITION_ARN, "template_sha256": "c" * 64},
        "targets": {"rto_seconds": 86400, "rpo_seconds_by_path": {"pitr": 300, "snapshot": 93600,
                                                                   "locked_copy": 93600}},
        "source": {"db_identifier": "example-db", "availability_zone": "zone-a"},
        "execution": {"execution_arn": EXEC_ARN, "state_machine_arn": SM_ARN, "states": []},
        "stack": {"name": "example-dr-run", "create_completed_at": ts(100), "delete_started_at": ts(4000),
                  "delete_completed_at": ts(4500), "delete_status": "DELETE_COMPLETE"},
        "paths": {
            "pitr": path_doc("pitr", 600, 2400, 540),
            "snapshot": path_doc("snapshot", 1200, 3000, -80000),
            "locked_copy": path_doc("locked_copy", 1800, 3600, -80000),
        },
        "app": {
            "status": "pass", "process_role": "media-worker", "env_names_kept": [],
            "secret_names_kept": ["POSTGRES_PASSWORD"], "secret_names_removed_count": 2,
            "static_keys_present": False, "target_health": "healthy",
            "checks": [{"path": "/health", "status_code": 200, "nonempty_json": True},
                       {"path": "/ready", "status_code": 200, "nonempty_json": None}],
            "checker_exit_code": 0, "checker_terminal_line": "::dr-result:: exit=0",
        },
        "audit": {"services": [{"cluster": "example-cluster", "service": "example-service"}], "passed": True},
        "scenarios": [{"name": name, "paths": ["pitr"], "result": "pass"} for name in SCENARIOS],
        "cleanup": {"completed_at": ts(5300), "verified": True, "remaining": [], "stack_deleted": True,
                    "secret_deleted": True, "task_definitions_deregistered": True, "absence_listing": []},
    }


def ct_event(name, when, arn="", issuer=None, request=None, response=None):
    identity = {"arn": arn}
    if issuer:
        identity["sessionContext"] = {"sessionIssuer": {"userName": issuer}}
    detail = {"eventName": name, "eventTime": ev.iso(when), "userIdentity": identity,
              "requestParameters": request, "responseElements": response}
    return {"EventName": name, "EventTime": when, "CloudTrailEvent": json.dumps(detail)}


PARALLEL_STATES = ("CreateStack", "PathPitr", "PathSnapshot", "PathLockedCopy", "Application", "DeleteStack")


def history(states=None, skip_exit=(), failure_after=None, retried=False):
    """An execution history; polling-loop states are one-branch Parallel states with inner states.

    ``failure_after`` adds a failure event inside that state; the state then exits unless it is named in
    ``skip_exit``. ``retried`` adds the retry that follows the failure (the failure stays in the history).
    """
    events = []
    number = 0
    for state in (STATES if states is None else states):
        kind = "Parallel" if state in PARALLEL_STATES else "Task"
        number += 1
        events.append({"id": number, "type": f"{kind}StateEntered", "stateEnteredEventDetails": {"name": state}})
        if kind == "Parallel":
            number += 2
            events.append({"id": number - 1, "type": "ChoiceStateEntered",
                           "stateEnteredEventDetails": {"name": f"{state}PollDone"}})
            events.append({"id": number, "type": "ChoiceStateExited",
                           "stateExitedEventDetails": {"name": f"{state}PollDone"}})
        if failure_after == state:
            number += 1
            events.append({"id": number, "type": "TaskFailed"})
            if retried:
                number += 1
                events.append({"id": number, "type": "TaskScheduled"})
        if state == "Application":
            number += 2
            events.append({"id": number - 1, "type": "WaitStateEntered",
                           "stateEnteredEventDetails": {"name": "WaitForTarget"}})
            events.append({"id": number, "type": "WaitStateExited",
                           "stateExitedEventDetails": {"name": "WaitForTarget"}})
        if state not in skip_exit:
            number += 1
            events.append({"id": number, "type": f"{kind}StateExited", "stateExitedEventDetails": {"name": state}})
    return events


class FakeCloudTrail:
    def __init__(self):
        self.events = {}
        self.calls = []

    def lookup_events(self, **kwargs):
        attribute = kwargs["LookupAttributes"][0]
        key = (attribute["AttributeKey"], attribute["AttributeValue"])
        self.calls.append(key)
        return {"Events": list(self.events.get(key, []))}


class FakeSession:
    def __init__(self, clients):
        self.clients = clients

    def client(self, service, region_name=None):
        return self.clients[service]


class Env:
    """One fully passing scenario; a test changes one thing and runs the check."""

    def __init__(self, monkeypatch):
        self.monkeypatch = monkeypatch
        self.now = NOW
        self.last_modified = LAST_MODIFIED
        self.doc = make_doc()
        self.settings = copy.deepcopy(SETTINGS)
        self.records = None
        self.anomalies = []
        self.list_error = None
        self.verify_error = None

        self.s3 = MagicMock()
        self.sfn = MagicMock()
        self.sfn.describe_execution.return_value = {
            "status": "SUCCEEDED", "startDate": at(10), "stateMachineArn": SM_ARN, "executionArn": EXEC_ARN}
        self.sfn.get_execution_history.return_value = {"events": history()}
        self.ct = FakeCloudTrail()
        self.ct.events[("EventName", "StartExecution")] = [
            ct_event("StartExecution", at(10), arn=START_ARN, request={"stateMachineArn": SM_ARN},
                     response={"executionArn": EXEC_ARN})]
        self.ct.events[("EventName", "AssumeRole")] = [
            ct_event("AssumeRole", LAST_MODIFIED + timedelta(seconds=2), issuer="example-recorder-role")]
        creations = {"pitr": ("RestoreDBInstanceToPointInTime", 605),
                     "snapshot": ("RestoreDBInstanceFromDBSnapshot", 1205),
                     "locked_copy": ("RestoreDBInstanceFromDBSnapshot", 1805)}
        for name, (event, seconds) in creations.items():
            self.ct.events[("ResourceName", INSTANCES[name])] = [
                ct_event(event, at(seconds)), self.deletion(3000)]
        self.ecs = MagicMock()
        self.ecs.describe_services.return_value = {
            "services": [{"serviceName": "example-service", "taskDefinition": TASK_DEFINITION_ARN}]}
        self.ecs.describe_task_definition.return_value = {"taskDefinition": {"containerDefinitions": [{
            "name": "app", "image": IMAGE,
            "secrets": [{"name": "SECRET", "valueFrom": SECRET_ARN}],
            "logConfiguration": {"logDriver": "awslogs", "options": {"awslogs-group": "/example/app"}},
        }]}}
        self.ecr = MagicMock()
        self.ecr.describe_images.return_value = {"imageDetails": [{"imageDigest": DIGEST}]}
        self.secrets = MagicMock()
        self.secrets.list_secrets.return_value = {"SecretList": [{"ARN": SECRET_ARN, "Name": "example/app"}]}
        self.logs = MagicMock()
        self.logs.describe_log_groups.return_value = {"logGroups": [{"logGroupName": "/example/app"}]}
        self.tagging = MagicMock()
        self.tagging.get_resources.return_value = {"ResourceTagMappingList": []}
        self.cloudformation = MagicMock()
        self.cloudformation.list_stacks.return_value = {"StackSummaries": []}
        self.rds = MagicMock()
        self.rds.describe_db_instances.return_value = {"DBInstances": []}
        self.rds.describe_db_snapshots.return_value = {"DBSnapshots": []}
        self.codecommit = MagicMock()
        self.clients = {
            "s3": self.s3, "stepfunctions": self.sfn, "cloudtrail": self.ct, "ecs": self.ecs, "ecr": self.ecr,
            "secretsmanager": self.secrets, "logs": self.logs, "resourcegroupstaggingapi": self.tagging,
            "cloudformation": self.cloudformation, "rds": self.rds, "codecommit": self.codecommit,
        }
        monkeypatch.setattr(ev, "now", lambda: self.now)
        monkeypatch.setattr(ev, "_sleep", lambda seconds: None)
        monkeypatch.setattr(ev, "list_records", self._list_records)
        monkeypatch.setattr(ev, "verify_record", self._verify_record)

    @staticmethod
    def deletion(seconds, skip=True, backups=True):
        return ct_event("DeleteDBInstance", at(seconds),
                        request={"skipFinalSnapshot": skip, "deleteAutomatedBackups": backups})

    @property
    def cfg(self):
        return self.settings["dr_exercise"]

    def _list_records(self, s3, bucket, prefix, key_pattern):
        if self.list_error:
            raise self.list_error
        records = self.records
        if records is None:
            records = [{"key": KEY, "version_id": "v1", "last_modified": self.last_modified,
                        "is_latest": True, "size": 1000}]
        return records, list(self.anomalies)

    def _verify_record(self, s3, bucket, key, version_id, **kwargs):
        if self.verify_error:
            raise ev.RecordIntegrityError(self.verify_error)
        return {"document": self.doc, "sha256_hex": "d" * 64, "retention_mode": "GOVERNANCE",
                "retain_until": NOW + timedelta(days=1000), "last_modified": self.last_modified, "size": 1000}

    def use_real_store(self, versions=1, checksum=None, retention=True):
        body = json.dumps(self.doc, sort_keys=True).encode()
        digest = checksum or base64.b64encode(hashlib.sha256(body).digest()).decode()
        self.s3.list_object_versions.return_value = {
            "Versions": [{"Key": KEY, "VersionId": f"v{i}", "IsLatest": i == 0, "LastModified": self.last_modified,
                          "Size": len(body)} for i in range(versions)],
            "IsTruncated": False}
        self.s3.head_object.return_value = {"ContentLength": len(body), "ChecksumSHA256": digest,
                                            "LastModified": self.last_modified}
        self.s3.get_object.return_value = {"Body": io.BytesIO(body)}
        self.s3.get_object_retention.return_value = (
            {"Retention": {"Mode": "GOVERNANCE", "RetainUntilDate": NOW + timedelta(days=1000)}}
            if retention else {})
        self.monkeypatch.setattr(ev, "list_records", REAL_LIST_RECORDS)
        self.monkeypatch.setattr(ev, "verify_record", REAL_VERIFY_RECORD)

    def run(self):
        return check_dr_exercise(FakeSession(self.clients), self.settings)


@pytest.fixture
def env(monkeypatch):
    return Env(monkeypatch)


def only_failure(results, code, text):
    assert [r.status for r in results] == ["fail"], [(r.check_name, r.message) for r in results]
    assert results[0].check_name == f"check_dr_exercise:{code}"
    assert results[0].message == text


# ---- pass, not configured, settings ---------------------------------------------------------------

def test_full_pass_is_one_result_listing_every_value(env):
    results = env.run()

    assert len(results) == 1
    result = results[0]
    assert result.status == "pass"
    assert result.check_name == "dr_exercise"
    assert result.target_test_name == "Disaster recovery testing"
    assert result.message == f"{P} {RUN_ID} passed every criterion."
    assert result.evidence_description == f"{P} {RUN_ID}: record {KEY}"
    assert result.detail["exercise_id"] == RUN_ID
    assert result.detail["record_key"] == KEY
    assert result.detail["corroborated"] is True
    assert "warning" not in result.detail
    assert result.detail["pitr_rto_seconds"] == 1800
    assert result.detail["pitr_data_loss_seconds"] == 60
    assert result.detail["execution_status"] == "SUCCEEDED"
    assert result.detail["execution_states_entered"] == STATES
    assert result.detail["start_principal"] == START_ARN
    assert result.detail["live_services"]["example-cluster/example-service"]["images"] == [DIGEST]
    assert ("EventName", "StartExecution") in env.ct.calls
    assert ("EventName", "AssumeRole") in env.ct.calls
    for instance in INSTANCES.values():
        assert ("ResourceName", instance) in env.ct.calls


def test_not_configured_is_one_skipped_result(env):
    results = check_dr_exercise(FakeSession(env.clients), {})

    assert len(results) == 1
    assert results[0].status == "skipped"
    assert results[0].check_name == "dr_exercise"
    assert results[0].message == "dr_exercise is not configured"


@pytest.mark.parametrize("name", REQUIRED)
def test_missing_required_setting_fails(env, name):
    del env.cfg[name]

    results = env.run()

    only_failure(results, "settings", f"dr_exercise setting {name} is required")


def test_defaults_match_the_contract():
    assert dr_checks.DEFAULTS["evidence_prefix"] == "evidence/artifacts/dr-exercises/"
    assert dr_checks.DEFAULTS["window_days"] == 365
    assert dr_checks.DEFAULTS["warn_age_days"] == 120
    assert dr_checks.DEFAULTS["rpo_seconds_by_path"] == {"pitr": 300, "snapshot": 93600, "locked_copy": 93600}
    assert dr_checks.DEFAULTS["required_states"][0] == "Prepare"
    assert dr_checks.DEFAULTS["required_states"][-1] == "RecordEvidence"
    assert len(dr_checks.DEFAULTS["required_states"]) == 11


# ---- DR-1 -------------------------------------------------------------------------------------------

def test_dr1_no_record(env):
    env.records = []

    only_failure(env.run(), "DR-1", f"{P}: no exercise evidence found under {PREFIX}; the exercise has never run.")


def test_dr1_second_version(env):
    env.anomalies = [{"kind": "multiple_versions", "key": KEY, "count": 2}]

    only_failure(env.run(), "DR-1",
                 f"{P}: the evidence store holds 2 version(s) or a delete marker for {KEY}.")


def test_dr1_delete_marker(env):
    env.anomalies = [{"kind": "delete_marker", "key": KEY, "count": 1}]

    only_failure(env.run(), "DR-1",
                 f"{P}: the evidence store holds 1 version(s) or a delete marker for {KEY}.")


def test_dr1_unreadable_store_fails_closed(env):
    env.list_error = client_error("AccessDenied", "ListObjectVersions")

    only_failure(env.run(), "DR-1", f"{P} judge could not read the evidence store: AccessDenied. Failing closed.")


def test_dr1_newest_record_is_judged(env):
    older = {"key": f"{PREFIX}20260101/dr-20260101T000000Z-00000000.json", "version_id": "v0",
             "last_modified": BASE - timedelta(days=100), "is_latest": True, "size": 1}
    newer = {"key": KEY, "version_id": "v1", "last_modified": LAST_MODIFIED, "is_latest": True, "size": 1000}
    env.records = [older, newer]

    results = env.run()

    assert results[0].status == "pass"
    assert results[0].detail["record_key"] == KEY


# ---- DR-2 -------------------------------------------------------------------------------------------

def test_dr2_too_old(env):
    env.now = NOW + timedelta(days=400)

    only_failure(env.run(), "DR-2", f"{P}: newest exercise {RUN_ID} is 411 days old; the window is 365 days.")


def test_dr2_warning_past_warn_age_within_window(env):
    env.cfg["warn_age_days"] = 5

    result = env.run()[0]

    assert result.status == "pass"
    assert result.detail["corroborated"] is True
    assert result.detail["warning"] == "The newest exercise is 11 days old; the warning age is 5 days."


def test_dr2_in_window_has_no_warning(env):
    assert "warning" not in env.run()[0].detail


# ---- DR-3 -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("code,text", [
    ("no_checksum", "the evidence object has no retention or its checksum does not match."),
    ("checksum_mismatch", "the evidence object has no retention or its checksum does not match."),
    ("no_retention", "the evidence object has no retention or its checksum does not match."),
    ("retention_expired", "the evidence object's retention has expired."),
    ("not_json", "the record is malformed: not a JSON object."),
    ("too_large", "the evidence object is larger than a record may be."),
])
def test_dr3_integrity_errors(env, code, text):
    env.verify_error = code

    only_failure(env.run(), "DR-3", f"{P} {RUN_ID}: {text}")


@pytest.mark.parametrize("field,mutate", [
    ("schema_version", lambda d: d.update(schema_version=2)),
    ("kind", lambda d: d.update(kind="restore")),
    ("run_id", lambda d: d.update(run_id="dr-other")),
    ("result", lambda d: d.update(result="maybe")),
    ("started_at", lambda d: d.update(started_at="yesterday")),
    ("ended_at", lambda d: d.update(ended_at="not a time")),
    ("ended_at", lambda d: d.update(ended_at=ts(10 ** 8))),
    ("ended_at", lambda d: d.update(started_at=ts(-3 * 86400), ended_at=ts(-2 * 86400))),
    ("settings_sha256", lambda d: d.update(settings_sha256="xyz")),
    ("paths", lambda d: d.pop("paths")),
    ("trigger.mode", lambda d: d["trigger"].update(mode="bogus")),
    ("execution.execution_arn", lambda d: d["execution"].update(execution_arn=None)),
    ("approval_record_ids", lambda d: d.update(approval_record_ids="a.md")),
])
def test_dr3_malformed_record(env, field, mutate):
    mutate(env.doc)

    results = env.run()

    only_failure(results, "DR-3", f"{P}: record {RUN_ID} is malformed: {field}.")
    env.sfn.describe_execution.assert_not_called()
    assert env.ct.calls == []


def test_dr3_unreadable_object_fails_closed(env, monkeypatch):
    def boom(*args, **kwargs):
        raise client_error("NoSuchVersion", "HeadObject")

    monkeypatch.setattr(ev, "verify_record", boom)

    only_failure(env.run(), "DR-3", f"{P} judge could not read the evidence store: NoSuchVersion. Failing closed.")


def test_real_store_read_passes(env):
    env.use_real_store()

    result = env.run()[0]

    assert result.status == "pass"
    assert result.detail["retention_mode"] == "GOVERNANCE"
    assert result.detail["record_sha256"] == hashlib.sha256(
        json.dumps(env.doc, sort_keys=True).encode()).hexdigest()


def test_real_store_checksum_mismatch(env):
    env.use_real_store(checksum=base64.b64encode(hashlib.sha256(b"other").digest()).decode())

    only_failure(env.run(), "DR-3",
                 f"{P} {RUN_ID}: the evidence object has no retention or its checksum does not match.")


def test_real_store_without_retention(env):
    env.use_real_store(retention=False)

    only_failure(env.run(), "DR-3",
                 f"{P} {RUN_ID}: the evidence object has no retention or its checksum does not match.")


def test_real_store_second_version_is_an_anomaly(env):
    env.use_real_store(versions=2)

    only_failure(env.run(), "DR-1",
                 f"{P}: the evidence store holds 2 version(s) or a delete marker for {KEY}.")


# ---- DR-4 -------------------------------------------------------------------------------------------

def test_dr4_run_failed(env):
    env.doc.update(result="fail", failure={"step": "Application", "code": "x", "message": "app unhealthy"})

    only_failure(env.run(), "DR-4", f"{P}: run {RUN_ID} ended fail at state Application: app unhealthy.")


def test_dr4_scenario_failed(env):
    env.doc["scenarios"][1]["result"] = "fail"

    only_failure(env.run(), "DR-4", f"{P}: scenario instance_failure is fail.")


def test_dr4_scenario_not_run_and_not_accepted(env):
    env.doc["scenarios"][1]["result"] = "not_run"

    only_failure(env.run(), "DR-4", f"{P}: scenario instance_failure is not_run.")


def test_dr4_scenario_not_run_and_accepted_passes(env):
    env.doc["scenarios"][1]["result"] = "not_run"
    env.cfg["accepted_unexercised"] = ["instance_failure"]

    assert [r.status for r in env.run()] == ["pass"]


def test_dr4_scenario_missing(env):
    env.doc["scenarios"].pop()

    only_failure(env.run(), "DR-4", f"{P}: scenario complete_service_failure is missing.")


def test_dr4_required_path_not_run(env):
    env.doc["paths"]["snapshot"]["status"] = "not_run"

    only_failure(env.run(), "DR-4", f"{P}: path snapshot is not_run.")


def test_dr4_cleanup_not_verified(env):
    env.doc["cleanup"]["verified"] = False

    only_failure(env.run(), "DR-4", f"{P}: cleanup of run {RUN_ID} is not verified.")


def test_dr4_absence_listing_not_empty(env):
    env.doc["cleanup"]["absence_listing"] = ["example-dr-test-leftover"]

    only_failure(env.run(), "DR-4", f"{P}: cleanup left 1 resource(s) in the absence listing.")


# ---- DR-5 -------------------------------------------------------------------------------------------

def test_dr5_rto_over_target(env):
    entry = env.doc["paths"]["pitr"]
    entry["available_at"] = ts(600 + 90000)
    entry["rto_seconds"] = 90000

    only_failure(env.run(), "DR-5", f"{P}: pitr RTO 25 h exceeds 24 h.")


def test_dr5_recorded_rto_differs_from_timestamps(env):
    env.doc["paths"]["pitr"]["rto_seconds"] = 100

    only_failure(env.run(), "DR-5", f"{P}: pitr recorded RTO 100 s differs from its timestamps (1800 s).")


def test_dr5_pitr_data_older_than_rpo(env):
    entry = env.doc["paths"]["pitr"]
    entry["source_time"] = ts(600 - 1200)
    entry["data_loss_window_seconds"] = 1200

    only_failure(env.run(), "DR-5", f"{P}: pitr data older than the RPO by 15 minutes.")


def test_dr5_snapshot_data_older_than_its_rpo(env):
    entry = env.doc["paths"]["snapshot"]
    entry["source_time"] = ts(1200 - 95400)
    entry["data_loss_window_seconds"] = 95400

    only_failure(env.run(), "DR-5", f"{P}: snapshot data older than the RPO by 30 minutes.")


def test_dr5_recorded_data_loss_differs(env):
    env.doc["paths"]["pitr"]["data_loss_window_seconds"] = 5

    only_failure(env.run(), "DR-5",
                 f"{P}: pitr recorded data loss window 5 s differs from its timestamps (60 s).")


def test_dr5_availability_zone_unchanged(env):
    entry = env.doc["paths"]["pitr"]
    entry["target_az"] = entry["source_az"]
    entry["az_differs"] = False

    only_failure(env.run(), "DR-5", f"{P}: availability-zone path restored into the source's zone.")


def test_dr5_az_flag_contradicting_zones(env):
    entry = env.doc["paths"]["pitr"]
    entry["target_az"] = entry["source_az"]

    only_failure(env.run(), "DR-5", f"{P}: availability-zone path restored into the source's zone.")


def test_dr5_malformed_timestamp(env):
    env.doc["paths"]["pitr"]["available_at"] = "nope"

    only_failure(env.run(), "DR-5", f"{P}: pitr timestamps are missing or malformed.")


# ---- DR-6 -------------------------------------------------------------------------------------------

def test_dr6_failed_check_with_unknown_reason(env):
    env.doc["paths"]["pitr"]["validator"] = {
        "result": "fail", "checks": [{"name": "row_counts", "result": "fail", "reason": "stale_data"}]}

    only_failure(env.run(), "DR-6", f"{P}: pitr check row_counts failed: stale_data.")


def test_dr6_skipped_check_passes(env):
    env.doc["paths"]["snapshot"]["validator"]["checks"].append(
        {"name": "vector_search", "result": "skipped", "reason": "no_extension"})

    results = env.run()

    assert [r.status for r in results] == ["pass"]
    assert results[0].detail["snapshot_validator_checks"] == 2


def test_dr6_skipped_with_upgrade_failed_fails(env):
    env.doc["paths"]["pitr"]["validator"] = {
        "result": "fail", "checks": [{"name": "alembic", "result": "skipped", "reason": "upgrade_failed"}]}

    only_failure(env.run(), "DR-6", f"{P}: pitr check alembic failed: upgrade_failed.")


def test_dr6_malformed_check_entry_fails_closed(env):
    env.doc["paths"]["pitr"]["validator"] = {"result": "pass", "checks": ["oops"]}

    only_failure(env.run(), "DR-6", f"{P}: pitr check entry 0 failed: entry is malformed.")


def test_dr6_check_without_result_fails(env):
    env.doc["paths"]["pitr"]["validator"] = {"result": "pass", "checks": [{"name": "x"}]}

    only_failure(env.run(), "DR-6", f"{P}: pitr check x failed: None.")


def test_dr6_overall_verdict_fail_without_failing_check(env):
    env.doc["paths"]["pitr"]["validator"]["result"] = "fail"

    only_failure(env.run(), "DR-6", f"{P}: pitr check validator failed: result is fail.")


def test_dr6_missing_validator(env):
    del env.doc["paths"]["pitr"]["validator"]

    only_failure(env.run(), "DR-6", f"{P}: pitr check validator failed: validator output is missing.")


def test_dr6_dr_app_check_names_are_tolerated(env):
    env.doc["paths"]["pitr"]["validator"]["checks"].append(
        {"name": "http_get_health", "result": "pass", "reason": None,
         "values": {"path": "/health", "status_code": 200, "nonempty_json": True}})

    assert [r.status for r in env.run()] == ["pass"]


# ---- DR-7 -------------------------------------------------------------------------------------------

def test_dr7_app_status_not_pass(env):
    env.doc["app"]["status"] = "fail"

    only_failure(env.run(), "DR-7", f"{P}: application run status is fail.")


def test_dr7_target_never_healthy(env):
    env.doc["app"]["target_health"] = "unhealthy"

    only_failure(env.run(), "DR-7", f"{P}: target never healthy.")


def test_dr7_route_status(env):
    env.doc["app"]["checks"][0]["status_code"] = 500

    only_failure(env.run(), "DR-7", f"{P}: route /health returned 500.")


def test_dr7_route_empty_json(env):
    env.doc["app"]["checks"][0]["nonempty_json"] = False

    only_failure(env.run(), "DR-7", f"{P}: route /health returned an empty JSON body.")


def test_dr7_no_routes_checked(env):
    env.doc["app"]["checks"] = []

    only_failure(env.run(), "DR-7", f"{P}: no application route was checked.")


def test_dr7_checker_exit_code(env):
    env.doc["app"]["checker_exit_code"] = 1

    only_failure(env.run(), "DR-7", f"{P}: the checker exited 1.")


def test_dr7_checker_terminal_line(env):
    env.doc["app"]["checker_terminal_line"] = "::dr-result:: exit=1"

    only_failure(env.run(), "DR-7", f"{P}: the checker's terminal line is not '::dr-result:: exit=0'.")


def test_dr7_process_role(env):
    env.doc["app"]["process_role"] = "other-role"

    only_failure(env.run(), "DR-7", f"{P}: application process role is other-role, not media-worker.")


def test_dr7_static_keys(env):
    env.doc["app"]["static_keys_present"] = True

    only_failure(env.run(), "DR-7", f"{P}: the scratch application held static access keys.")


def test_dr7_production_secret(env):
    env.doc["app"]["secret_names_kept"] = ["POSTGRES_PASSWORD", "PROD_SECRET"]

    only_failure(env.run(), "DR-7", f"{P}: the scratch application held secret PROD_SECRET.")


# ---- DR-8 -------------------------------------------------------------------------------------------

def test_dr8_execution_status_differs(env):
    env.sfn.describe_execution.return_value["status"] = "FAILED"

    only_failure(env.run(), "DR-8", f"{P}: document says SUCCEEDED but execution history says FAILED.")


def test_dr8_execution_started_far_from_the_record(env):
    env.sfn.describe_execution.return_value["startDate"] = at(1000)

    only_failure(env.run(), "DR-8",
                 f"{P}: execution start 2026-11-20T10:16:40Z is 1000 seconds from the record's start.")


def test_dr8_other_state_machine(env):
    other = "arn:aws:states:region-1:111122223333:stateMachine:other-machine"
    env.sfn.describe_execution.return_value["stateMachineArn"] = other

    only_failure(env.run(), "DR-8", f"{P}: run {RUN_ID} executed state machine {other}, not example-dr-runner.")


def test_dr8_state_whose_last_event_is_a_failure_fails(env):
    env.sfn.get_execution_history.return_value = {
        "events": history(failure_after="Application", skip_exit=("Application",))}

    only_failure(env.run(), "DR-8", f"{P}: execution history shows TaskFailed in state Application.")


def test_dr8_retried_state_that_then_succeeded_passes(env):
    env.sfn.get_execution_history.return_value = {"events": history(failure_after="Application", retried=True)}

    assert env.run()[0].status == "pass"


def test_dr8_parallel_states_are_matched_by_name(env):
    events = history()

    assert {e["type"] for e in events} >= {"ParallelStateEntered", "ParallelStateExited", "TaskStateEntered"}
    env.sfn.get_execution_history.return_value = {"events": events}

    assert env.run()[0].status == "pass"


def test_dr8_state_that_is_only_entered_is_not_exited(env):
    env.sfn.get_execution_history.return_value = {"events": history(skip_exit=("PathPitr",))}

    only_failure(env.run(), "DR-8", f"{P}: execution history never exited state PathPitr.")


def test_dr8_inner_states_do_not_change_the_sequence_or_the_failure_state(env):
    env.sfn.get_execution_history.return_value = {
        "events": history(failure_after="PathSnapshot", skip_exit=("PathSnapshot",))}

    only_failure(env.run(), "DR-8", f"{P}: execution history shows TaskFailed in state PathSnapshot.")


def test_dr8_state_missing_from_history(env):
    states = [s for s in STATES if s != "Measure"]
    env.sfn.get_execution_history.return_value = {"events": history(states)}

    only_failure(env.run(), "DR-8",
                 f"{P}: execution history state sequence is {', '.join(states)}, expected {', '.join(STATES)}.")


def test_dr8_states_out_of_order(env):
    states = list(STATES)
    states[3], states[4] = states[4], states[3]
    env.sfn.get_execution_history.return_value = {"events": history(states)}

    only_failure(env.run(), "DR-8",
                 f"{P}: execution history state sequence is {', '.join(states)}, expected {', '.join(STATES)}.")


def test_dr8_state_never_exited(env):
    env.sfn.get_execution_history.return_value = {"events": history(skip_exit=("DeleteStack",))}

    only_failure(env.run(), "DR-8", f"{P}: execution history never exited state DeleteStack.")


def test_dr8_history_is_paged(env):
    events = history()
    env.sfn.get_execution_history.side_effect = [{"events": events[:5], "nextToken": "t"},
                                                 {"events": events[5:]}]

    assert env.run()[0].status == "pass"
    assert env.sfn.get_execution_history.call_args_list[1].kwargs["nextToken"] == "t"


def test_dr8_unauthorised_start_principal(env):
    other = "arn:aws:sts::111122223333:assumed-role/other-role/session-1"
    env.ct.events[("EventName", "StartExecution")] = [
        ct_event("StartExecution", at(10), arn=other, response={"executionArn": EXEC_ARN})]

    only_failure(env.run(), "DR-8", f"{P}: run {RUN_ID} was started by {other}, not an authorised principal.")


def test_dr8_manual_start_must_match_recorded_principal(env):
    recorded = "arn:aws:sts::111122223333:assumed-role/example-agent-role/other-session"
    env.doc["trigger"].update(mode="manual", principal_arn=recorded)

    only_failure(env.run(), "DR-8",
                 f"{P}: run {RUN_ID} was started by {START_ARN}, not by the recorded principal {recorded}.")


def test_dr8_manual_start_matching_recorded_principal_passes(env):
    env.doc["trigger"].update(mode="manual", principal_arn=START_ARN)

    assert [r.status for r in env.run()] == ["pass"]


def test_dr8_start_event_for_another_execution_does_not_count(env):
    env.ct.events[("EventName", "StartExecution")] = [
        ct_event("StartExecution", at(10), arn=START_ARN, response={"executionArn": "arn:other"})]

    only_failure(env.run(), "DR-8", f"{P}: no CloudTrail record of StartExecution for {EXEC_ARN}.")


def test_dr8_empty_patterns_skip_the_start_check(env):
    env.cfg["authorised_start_principal_patterns"] = []
    env.ct.events[("EventName", "StartExecution")] = []

    assert [r.status for r in env.run()] == ["pass"]
    assert ("EventName", "StartExecution") not in env.ct.calls


def test_dr8_no_recorder_assume_role(env):
    env.ct.events[("EventName", "AssumeRole")] = []

    only_failure(env.run(), "DR-8",
                 f"{P}: no CloudTrail record of AssumeRole by example-recorder-role within 300 seconds "
                 f"of record {RUN_ID}.")


def test_dr8_assume_role_too_far_from_the_record(env):
    env.ct.events[("EventName", "AssumeRole")] = [
        ct_event("AssumeRole", LAST_MODIFIED + timedelta(seconds=400), issuer="example-recorder-role")]

    only_failure(env.run(), "DR-8",
                 f"{P}: no CloudTrail record of AssumeRole by example-recorder-role within 300 seconds "
                 f"of record {RUN_ID}.")


def test_dr8_assume_role_by_another_role(env):
    env.ct.events[("EventName", "AssumeRole")] = [
        ct_event("AssumeRole", LAST_MODIFIED, issuer="some-other-role")]

    only_failure(env.run(), "DR-8",
                 f"{P}: no CloudTrail record of AssumeRole by example-recorder-role within 300 seconds "
                 f"of record {RUN_ID}.")


def test_dr8_unreadable_execution_fails_closed(env):
    env.sfn.describe_execution.side_effect = client_error("ExecutionDoesNotExist", "DescribeExecution")

    only_failure(env.run(), "DR-8",
                 f"{P} judge could not read AWS Step Functions and CloudTrail: ExecutionDoesNotExist. "
                 "Failing closed.")


# ---- DR-9 -------------------------------------------------------------------------------------------

def test_dr9_creation_event_missing(env):
    env.ct.events[("ResourceName", INSTANCES["pitr"])] = [env.deletion(3000)]

    only_failure(env.run(), "DR-9",
                 f"{P}: no CloudTrail record of RestoreDBInstanceToPointInTime or "
                 f"RestoreDBInstanceFromDBSnapshot for {INSTANCES['pitr']}.")


def test_dr9_deletion_event_missing(env):
    env.ct.events[("ResourceName", INSTANCES["snapshot"])] = [ct_event("RestoreDBInstanceFromDBSnapshot", at(1205))]

    only_failure(env.run(), "DR-9", f"{P}: no CloudTrail record of DeleteDBInstance for {INSTANCES['snapshot']}.")


def test_dr9_deletion_without_flags(env):
    env.ct.events[("ResourceName", INSTANCES["locked_copy"])] = [
        ct_event("RestoreDBInstanceFromDBSnapshot", at(1805)), env.deletion(3200, backups=False)]

    only_failure(env.run(), "DR-9",
                 f"{P}: DeleteDBInstance for {INSTANCES['locked_copy']} did not set skipFinalSnapshot and "
                 "deleteAutomatedBackups.")


def test_dr9_creation_far_from_the_recorded_request(env):
    env.ct.events[("ResourceName", INSTANCES["pitr"])] = [
        ct_event("RestoreDBInstanceToPointInTime", at(4600)), env.deletion(5000)]

    only_failure(env.run(), "DR-9",
                 f"{P}: creation of {INSTANCES['pitr']} was 4000 seconds from the recorded request.")


def test_dr9_instance_outlived_the_rto(env):
    env.ct.events[("ResourceName", INSTANCES["pitr"])] = [
        ct_event("RestoreDBInstanceToPointInTime", at(605)), env.deletion(605 + 90000)]

    only_failure(env.run(), "DR-9",
                 f"{P}: scratch instance {INSTANCES['pitr']} lived 90000 seconds; the limit is 86400.")


def test_dr9_instance_outside_the_scratch_prefix(env):
    env.doc["paths"]["pitr"]["scratch_instance_id"] = "production-db"

    only_failure(env.run(), "DR-9",
                 f"{P}: pitr scratch instance production-db does not start with example-dr-test-.")


# ---- DR-10 ------------------------------------------------------------------------------------------

def test_dr10_audit_did_not_pass(env):
    env.doc["audit"]["passed"] = False

    only_failure(env.run(), "DR-10", f"{P}: record {RUN_ID} audit did not pass.")


def test_dr10_audit_does_not_list_a_service(env):
    env.doc["audit"]["services"] = []

    only_failure(env.run(), "DR-10", f"{P}: record {RUN_ID} audit does not list example-cluster/example-service.")


def test_dr10_service_missing(env):
    env.ecs.describe_services.return_value = {"services": []}

    only_failure(env.run(), "DR-10", f"{P}: rebuildability regression: service example-service does not exist.")


def test_dr10_image_missing_from_the_registry(env):
    env.ecr.describe_images.side_effect = client_error("ImageNotFoundException", "DescribeImages")

    only_failure(env.run(), "DR-10",
                 f"{P}: rebuildability regression: example-service image {DIGEST} missing from the registry.")


def test_dr10_tagged_image_is_looked_up_by_tag(env):
    container = env.ecs.describe_task_definition.return_value["taskDefinition"]["containerDefinitions"][0]
    container["image"] = "111122223333.dkr.ecr.region-1.amazonaws.com/example-repo:release"

    assert env.run()[0].status == "pass"
    env.ecr.describe_images.assert_called_once_with(repositoryName="example-repo",
                                                    imageIds=[{"imageTag": "release"}])


def test_dr10_registry_permission_error_fails_closed(env):
    env.ecr.describe_images.side_effect = client_error("AccessDeniedException", "DescribeImages")

    only_failure(env.run(), "DR-10",
                 f"{P} judge could not read the live services, registry, secrets and log groups: "
                 "AccessDeniedException. Failing closed.")


def test_dr10_secret_missing(env):
    env.secrets.list_secrets.return_value = {"SecretList": []}

    only_failure(env.run(), "DR-10", f"{P}: example-service secret example/app does not exist.")


def test_dr10_secrets_are_listed_across_pages(env):
    env.secrets.list_secrets.side_effect = [
        {"SecretList": [{"ARN": "arn:aws:secretsmanager:region-1:111122223333:secret:unrelated-ZzZzZz"}],
         "NextToken": "n"},
        {"SecretList": [{"ARN": SECRET_ARN}]}]

    assert env.run()[0].status == "pass"
    assert env.secrets.list_secrets.call_args_list[1].kwargs == {"NextToken": "n"}


def test_dr10_log_group_missing(env):
    env.logs.describe_log_groups.return_value = {"logGroups": [{"logGroupName": "/example/app-other"}]}

    only_failure(env.run(), "DR-10", f"{P}: example-service log group /example/app does not exist.")


# ---- DR-11 ------------------------------------------------------------------------------------------

def tagged(arn, expires):
    return {"ResourceARN": arn, "Tags": [{"Key": "exercise:purpose", "Value": "dr-exercise"},
                                         {"Key": "exercise:expires", "Value": ev.iso(expires)}]}


def test_dr11_expired_tagged_resource_left(env):
    arn = "arn:aws:ec2:region-1:111122223333:instance/i-0123"
    env.tagging.get_resources.return_value = {"ResourceTagMappingList": [tagged(arn, NOW - timedelta(hours=7))]}

    only_failure(env.run(), "DR-11", f"{P}: resources left after the run: {arn}.")
    kwargs = env.tagging.get_resources.call_args.kwargs
    assert kwargs["TagFilters"] == [{"Key": "exercise:purpose", "Values": ["dr-exercise"]}]


def test_dr11_unexpired_tagged_resource_is_a_run_in_progress(env):
    arn = "arn:aws:ec2:region-1:111122223333:instance/i-0123"
    env.tagging.get_resources.return_value = {"ResourceTagMappingList": [tagged(arn, NOW + timedelta(hours=1))]}

    assert env.run()[0].status == "pass"


def test_dr11_tagged_resource_without_expiry_is_left(env):
    arn = "arn:aws:ec2:region-1:111122223333:instance/i-0123"
    env.tagging.get_resources.return_value = {"ResourceTagMappingList": [
        {"ResourceARN": arn, "Tags": [{"Key": "exercise:purpose", "Value": "dr-exercise"}]}]}

    only_failure(env.run(), "DR-11", f"{P}: resources left after the run: {arn}.")


def test_dr11_tagged_resources_are_paged(env):
    arn = "arn:aws:ec2:region-1:111122223333:instance/i-0456"
    env.tagging.get_resources.side_effect = [
        {"ResourceTagMappingList": [], "PaginationToken": "p"},
        {"ResourceTagMappingList": [tagged(arn, NOW - timedelta(hours=9))], "PaginationToken": ""}]

    only_failure(env.run(), "DR-11", f"{P}: resources left after the run: {arn}.")
    assert env.tagging.get_resources.call_args_list[1].kwargs["PaginationToken"] == "p"


def test_dr11_old_stack_left(env):
    env.cloudformation.list_stacks.return_value = {"StackSummaries": [
        {"StackName": "example-dr-run", "StackStatus": "DELETE_FAILED", "CreationTime": NOW - timedelta(hours=10)}]}

    only_failure(env.run(), "DR-11", f"{P}: resources left after the run: example-dr-run.")


def test_dr11_young_stack_and_deleted_stack_are_not_left(env):
    env.cloudformation.list_stacks.return_value = {"StackSummaries": [
        {"StackName": "example-dr-young", "StackStatus": "CREATE_COMPLETE", "CreationTime": NOW - timedelta(hours=1)},
        {"StackName": "example-dr-gone", "StackStatus": "DELETE_COMPLETE", "CreationTime": NOW - timedelta(days=3)},
        {"StackName": "unrelated-stack", "StackStatus": "CREATE_COMPLETE", "CreationTime": NOW - timedelta(days=3)}]}

    assert env.run()[0].status == "pass"


def test_dr11_scratch_instance_left(env):
    env.rds.describe_db_instances.return_value = {"DBInstances": [
        {"DBInstanceIdentifier": "example-dr-test-pitr-x"}, {"DBInstanceIdentifier": "example-prod-db"}]}

    only_failure(env.run(), "DR-11", f"{P}: resources left after the run: example-dr-test-pitr-x.")


def test_dr11_scratch_snapshot_left_in_either_snapshot_type(env):
    def snapshots(**kwargs):
        if kwargs["SnapshotType"] == "automated":
            return {"DBSnapshots": [{"DBSnapshotIdentifier": "rds:example-dr-test-pitr-x-2026",
                                     "DBInstanceIdentifier": "example-dr-test-pitr-x"}]}
        return {"DBSnapshots": [{"DBSnapshotIdentifier": "example-prod-snapshot",
                                 "DBInstanceIdentifier": "example-prod-db"}]}

    env.rds.describe_db_snapshots.side_effect = snapshots

    only_failure(env.run(), "DR-11", f"{P}: resources left after the run: rds:example-dr-test-pitr-x-2026.")


def test_dr11_snapshot_pages_use_the_marker(env):
    env.rds.describe_db_snapshots.side_effect = [
        {"DBSnapshots": [], "Marker": "m"}, {"DBSnapshots": []}, {"DBSnapshots": []}]

    assert env.run()[0].status == "pass"
    assert env.rds.describe_db_snapshots.call_args_list[1].kwargs == {"SnapshotType": "manual", "Marker": "m"}


def test_dr11_unreadable_inventory_fails_closed(env):
    env.cloudformation.list_stacks.side_effect = client_error("AccessDenied", "ListStacks")

    only_failure(env.run(), "DR-11",
                 f"{P} judge could not read the live resource inventory: AccessDenied. Failing closed.")


# ---- DR-12 ------------------------------------------------------------------------------------------

APPROVAL = {"repository": "example-governance", "branch": "main", "path": "decisions/20261120-approval.md"}


def test_dr12_gate_off_never_reads_approval_records(env):
    env.cfg["approval_records"] = [APPROVAL]
    env.codecommit.get_file.side_effect = client_error("FileDoesNotExistException", "GetFile")

    assert [r.status for r in env.run()] == ["pass"]
    env.codecommit.get_file.assert_not_called()


def test_dr12_gate_on_passes_when_records_resolve(env):
    env.cfg.update(require_approval_records=True, approval_records=[APPROVAL])
    env.doc["approval_record_ids"] = ["20261120-approval.md"]

    assert [r.status for r in env.run()] == ["pass"]
    env.codecommit.get_file.assert_called_once_with(
        repositoryName="example-governance", commitSpecifier="main", filePath="decisions/20261120-approval.md")


def test_dr12_missing_approval_record(env):
    env.cfg.update(require_approval_records=True, approval_records=[APPROVAL])
    env.codecommit.get_file.side_effect = client_error("FileDoesNotExistException", "GetFile")

    only_failure(env.run(), "DR-12", f"{P}: standing approval record decisions/20261120-approval.md not found.")


def test_dr12_record_cites_an_unknown_approval(env):
    env.cfg.update(require_approval_records=True, approval_records=[APPROVAL])
    env.doc["approval_record_ids"] = ["other.md"]

    only_failure(env.run(), "DR-12",
                 f"{P}: the record cites approval record other.md, which is not a standing approval.")


def test_dr12_unreadable_approval_source_fails_closed(env):
    env.cfg.update(require_approval_records=True, approval_records=[APPROVAL])
    env.codecommit.get_file.side_effect = client_error("AccessDeniedException", "GetFile")

    only_failure(env.run(), "DR-12",
                 f"{P} judge could not read the approval records: AccessDeniedException. Failing closed.")


# ---- pending and corroboration window ----------------------------------------------------------------

def test_pending_record_is_skipped_until_corroboration(env):
    env.now = LAST_MODIFIED + timedelta(seconds=600)

    results = env.run()

    assert len(results) == 1
    assert results[0].status == "skipped"
    assert results[0].check_name == "dr_exercise"
    assert results[0].message == f"{RUN_ID} recorded 10 minutes ago; AWS corroboration pending"
    env.sfn.describe_execution.assert_not_called()
    assert env.ct.calls == []
    env.ecs.describe_services.assert_called()
    env.rds.describe_db_instances.assert_called()


def test_pending_record_with_a_live_failure_fails(env):
    env.now = LAST_MODIFIED + timedelta(seconds=600)
    env.rds.describe_db_instances.return_value = {"DBInstances": [{"DBInstanceIdentifier": "example-dr-test-x"}]}

    only_failure(env.run(), "DR-11", f"{P}: resources left after the run: example-dr-test-x.")


def test_pending_record_with_a_record_failure_fails(env):
    env.now = LAST_MODIFIED + timedelta(seconds=600)
    env.doc["cleanup"]["verified"] = False

    only_failure(env.run(), "DR-4", f"{P}: cleanup of run {RUN_ID} is not verified.")


def test_record_past_the_corroboration_window_passes_uncorroborated(env):
    env.now = LAST_MODIFIED + timedelta(days=88)

    results = env.run()

    assert [r.status for r in results] == ["pass"]
    assert results[0].detail["corroborated"] is False
    assert "AWS job, execution and event records were not read" in results[0].detail["warning"]
    env.sfn.describe_execution.assert_not_called()
    env.sfn.get_execution_history.assert_not_called()
    assert env.ct.calls == []
    env.ecs.describe_services.assert_called()


def test_record_past_the_window_still_fails_a_live_criterion(env):
    env.now = LAST_MODIFIED + timedelta(days=88)
    env.secrets.list_secrets.return_value = {"SecretList": []}

    only_failure(env.run(), "DR-10", f"{P}: example-service secret example/app does not exist.")


def test_record_past_warn_age_carries_both_warnings(env):
    env.now = LAST_MODIFIED + timedelta(days=130)

    result = env.run()[0]

    assert result.status == "pass"
    assert result.detail["corroborated"] is False
    assert "The newest exercise is 130 days old; the warning age is 120 days." in result.detail["warning"]
    assert env.ct.calls == []


# ---- results never raise --------------------------------------------------------------------------

def test_no_failure_path_returns_an_error_status(env):
    env.sfn.describe_execution.side_effect = RuntimeError("boom")
    env.ecs.describe_services.side_effect = RuntimeError("boom")
    env.rds.describe_db_instances.side_effect = RuntimeError("boom")

    results = env.run()

    assert {r.status for r in results} == {"fail"}
    assert {r.check_name for r in results} == {
        "check_dr_exercise:DR-8", "check_dr_exercise:DR-10", "check_dr_exercise:DR-11"}


def test_session_that_cannot_make_a_client_fails_closed(env):
    class BrokenSession:
        def client(self, service, region_name=None):
            raise RuntimeError("no credentials")

    results = check_dr_exercise(BrokenSession(), env.settings)

    assert [r.status for r in results] == ["fail"]
    assert results[0].message == f"{P} judge could not read the evidence store: RuntimeError. Failing closed."
