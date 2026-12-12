"""Restore testing check (RS-1 to RS-14) against fake AWS clients; no network, no sleeping."""

import base64
import copy
import hashlib
import io
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from collectors.aws import exercise_evidence as ev
from collectors.aws.restore_checks import REQUIRED, check_restore_exercise

GIB = 2 ** 30
UTC = timezone.utc
RUN = "20261220-3fa91c0b"
KEY = f"evidence/artifacts/restore-tests/20261220/{RUN}.json"
SRC = "example-db"
VAULT = "example-vault"
PREFIX = "example-restore-test-"
INST_A = f"{PREFIX}a-{RUN}"
INST_B = f"{PREFIX}b-{RUN}"
RUNNER = "example-restore-runner-role"
OBJECT_KEY = f"runs/{RUN}/probe.bin"
RP_ARN = "arn:aws:rds:ca-example-1:111122223333:snapshot:rp-main"
H1 = "a" * 64
H2 = "b" * 64


def at(hour, minute, second=0, day=20):
    return datetime(2026, 12, day, hour, minute, second, tzinfo=UTC)


NOW = at(12, 0)
LAST_MODIFIED = at(10, 31)


def z(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def client_error(code, operation="Operation"):
    return ClientError({"Error": {"Code": code, "Message": "example"}}, operation)


def event(name, when, params, role=RUNNER):
    detail = {
        "eventName": name, "eventTime": z(when), "requestParameters": params,
        "userIdentity": {
            "type": "AssumedRole",
            "arn": f"arn:aws:sts::111122223333:assumed-role/{role}/session",
            "sessionContext": {"sessionIssuer": {"userName": role}},
        },
    }
    return {"EventName": name, "EventTime": when, "CloudTrailEvent": json.dumps(detail)}


def delete_params(instance):
    return {"dBInstanceIdentifier": instance, "skipFinalSnapshot": True, "deleteAutomatedBackups": True}


def make_doc():
    validator = {"result": "pass", "checks": [{"name": "row_counts", "result": "pass", "reason": None}]}
    return {
        "schema_version": 1, "kind": "restore", "run_id": RUN, "result": "pass", "failure": None,
        "started_at": z(at(9, 0)), "ended_at": z(at(10, 30)),
        "approval_record_ids": [],
        "source": {"db_identifier": SRC},
        "legs": {
            "backup_copy": {
                "status": "pass", "restore_job_id": "example-job-1", "recovery_point_arn": RP_ARN,
                "restore_requested_at": z(at(9, 5)), "restore_duration_seconds": 2700,
                "scratch_instance_id": INST_A, "scratch_allocated_gb": 100,
                "validator": copy.deepcopy(validator),
            },
            "pitr": {
                "status": "pass", "scratch_instance_id": INST_B, "scratch_allocated_gb": 100,
                "source_latest_restorable_time": z(at(9, 2)), "restore_requested_at": z(at(9, 6)),
                "validator": copy.deepcopy(validator),
            },
            "s3": {
                "status": "pass", "bucket": "example-scratch-bucket", "object_key": OBJECT_KEY,
                "version_ids": {"v1": "vid1", "v2": "vid2", "delete_marker": "vidm", "restored_current": "vid4"},
                "sha256_hex": {"v1": H1, "v2": H2, "restored_current": H1},
                "steps": [
                    {"name": name, "at": z(at(9, 20 + index)), "ok": True}
                    for index, name in enumerate(("put_v1", "put_v2", "delete", "restore_v1", "remove_marker"))
                ],
                "content_matches_original": True,
            },
        },
        "cleanup": {"verified": True, "remaining": []},
    }


class FakeSession:
    def __init__(self, clients):
        self.clients = clients
        self.requested = []

    def client(self, service, region_name=None):
        self.requested.append(service)
        return self.clients[service]


class Env:
    """Every fake AWS answer of one test; a test changes an attribute before it runs the check."""

    def __init__(self):
        self.last_modified = LAST_MODIFIED
        self.doc = make_doc()
        self.anomalies = []
        self.no_records = False
        self.list_error = None
        self.verify_error = None
        self.retention = {"Retention": {"Mode": "GOVERNANCE", "RetainUntilDate": NOW + timedelta(days=365)}}
        self.stored_checksum = None
        self.job = {
            "Status": "COMPLETED",
            "SourceResourceArn": f"arn:aws:rds:ca-example-1:111122223333:db:{SRC}",
            "BackupVaultArn": f"arn:aws:backup:ca-example-1:111122223333:backup-vault:{VAULT}",
            "CreatedResourceArn": f"arn:aws:rds:ca-example-1:111122223333:db:{INST_A}",
            "RecoveryPointArn": RP_ARN,
            "CreationDate": at(9, 5), "CompletionDate": at(9, 50),
            "RecoveryPointCreationDate": at(3, 0),
        }
        self.job_error = None
        self.points = [
            {"RecoveryPointArn": RP_ARN, "Status": "COMPLETED", "CreationDate": at(3, 0)},
            {"RecoveryPointArn": "rp-old", "Status": "COMPLETED", "CreationDate": at(3, 0, day=19)},
            {"RecoveryPointArn": "rp-partial", "Status": "PARTIAL", "CreationDate": at(8, 0)},
        ]
        self.vault_locked = True
        self.vault_error = None
        self.events = {
            INST_A: [event("RestoreDBInstanceFromDBSnapshot", at(9, 5, 30), {"dBInstanceIdentifier": INST_A}),
                     event("DeleteDBInstance", at(10, 20), delete_params(INST_A))],
            INST_B: [event("RestoreDBInstanceToPointInTime", at(9, 6, 10),
                           {"targetDBInstanceIdentifier": INST_B, "useLatestRestorableTime": True}),
                     event("DeleteDBInstance", at(10, 21), delete_params(INST_B))],
        }
        self.free = {INST_A: 40 * GIB, INST_B: 40 * GIB, SRC: 100 * GIB}
        self.retention_days = 14
        self.leftover_instances = []
        self.leftover_snapshots = []
        self.versioning = "Enabled"
        self.lifecycle_rules = [{"Status": "Enabled", "NoncurrentVersionExpiration": {"NoncurrentDays": 90}}]
        self.lifecycle_error = None
        self.versions = [
            {"Key": OBJECT_KEY, "VersionId": "vid1", "LastModified": at(9, 20), "IsLatest": False},
            {"Key": OBJECT_KEY, "VersionId": "vid2", "LastModified": at(9, 21), "IsLatest": False},
            {"Key": OBJECT_KEY, "VersionId": "vid4", "LastModified": at(9, 23), "IsLatest": True},
        ]
        self.markers = []
        self.s3 = MagicMock()
        self.backup = MagicMock()
        self.cloudtrail = MagicMock()
        self.cloudwatch = MagicMock()
        self.rds = MagicMock()
        self.codecommit = MagicMock()
        self.session = FakeSession({"s3": self.s3, "backup": self.backup, "cloudtrail": self.cloudtrail,
                                    "cloudwatch": self.cloudwatch, "rds": self.rds,
                                    "codecommit": self.codecommit})
        self._wire()

    def body(self):
        return json.dumps(self.doc, sort_keys=True).encode()

    def _wire(self):
        env = self

        def head_object(**kwargs):
            body = env.body()
            checksum = env.stored_checksum or base64.b64encode(hashlib.sha256(body).digest()).decode()
            return {"ContentLength": len(body), "ChecksumSHA256": checksum, "LastModified": env.last_modified}

        self.s3.head_object.side_effect = head_object
        self.s3.get_object.side_effect = lambda **kwargs: {"Body": io.BytesIO(env.body())}
        self.s3.get_object_retention.side_effect = lambda **kwargs: env.retention
        self.s3.get_bucket_versioning.side_effect = lambda **kwargs: {"Status": env.versioning}

        def lifecycle(**kwargs):
            if env.lifecycle_error:
                raise env.lifecycle_error
            return {"Rules": env.lifecycle_rules}

        self.s3.get_bucket_lifecycle_configuration.side_effect = lifecycle
        self.s3.list_object_versions.side_effect = lambda **kwargs: {
            "Versions": env.versions, "DeleteMarkers": env.markers, "IsTruncated": False}

        def describe_job(**kwargs):
            if env.job_error:
                raise env.job_error
            return dict(env.job)

        self.backup.describe_restore_job.side_effect = describe_job
        self.backup.list_recovery_points_by_backup_vault.side_effect = lambda **kwargs: {
            "RecoveryPoints": env.points}

        def describe_vault(**kwargs):
            if env.vault_error:
                raise env.vault_error
            return {"Locked": env.vault_locked}

        self.backup.describe_backup_vault.side_effect = describe_vault
        self.cloudtrail.lookup_events.side_effect = lambda **kwargs: {
            "Events": list(env.events.get(kwargs["LookupAttributes"][0]["AttributeValue"], []))}

        def metrics(**kwargs):
            identifier = kwargs["Dimensions"][0]["Value"]
            if identifier not in env.free:
                return {"Datapoints": []}
            return {"Datapoints": [{"Minimum": env.free[identifier] + GIB}, {"Minimum": env.free[identifier]}]}

        self.cloudwatch.get_metric_statistics.side_effect = metrics

        def describe_instances(**kwargs):
            source = {"DBInstanceIdentifier": SRC, "AllocatedStorage": 200,
                      "BackupRetentionPeriod": env.retention_days}
            if "DBInstanceIdentifier" in kwargs:
                return {"DBInstances": [source]}
            return {"DBInstances": [source] + [{"DBInstanceIdentifier": n} for n in env.leftover_instances]}

        def describe_snapshots(**kwargs):
            snapshots = [{"DBSnapshotIdentifier": "example-prod-snap", "DBInstanceIdentifier": SRC}]
            if kwargs.get("SnapshotType") == "manual":
                snapshots += [{"DBSnapshotIdentifier": n, "DBInstanceIdentifier": SRC}
                              for n in env.leftover_snapshots]
            return {"DBSnapshots": snapshots}

        self.rds.describe_db_instances.side_effect = describe_instances
        self.rds.describe_db_snapshots.side_effect = describe_snapshots


def make_env(monkeypatch, real_verify=False):
    env = Env()
    monkeypatch.setattr(ev, "now", lambda: NOW)
    monkeypatch.setattr(ev, "_sleep", lambda seconds: None)

    def fake_list(s3, bucket, prefix, pattern):
        if env.list_error:
            raise env.list_error
        if env.no_records:
            return [], list(env.anomalies)
        record = {"key": KEY, "version_id": "vid-record", "last_modified": env.last_modified,
                  "is_latest": True, "size": 100}
        return [record], list(env.anomalies)

    monkeypatch.setattr(ev, "list_records", fake_list)
    if not real_verify:
        def fake_verify(s3, bucket, key, version_id, **kwargs):
            if env.verify_error:
                raise env.verify_error
            return {"document": env.doc, "last_modified": env.last_modified, "sha256_hex": "c" * 64,
                    "retention_mode": "GOVERNANCE", "retain_until": NOW + timedelta(days=365), "size": 100}

        monkeypatch.setattr(ev, "verify_record", fake_verify)
    return env


@pytest.fixture
def env(monkeypatch):
    return make_env(monkeypatch)


@pytest.fixture
def real_env(monkeypatch):
    return make_env(monkeypatch, real_verify=True)


def make_settings(**overrides):
    block = {
        "evidence_bucket": "example-evidence-bucket", "source_db_identifier": SRC, "backup_vault": VAULT,
        "scratch_prefix": PREFIX, "restore_runner_role_name": RUNNER,
        "recorder_role_name": "example-recorder-role", "production_buckets": ["example-prod-bucket"],
    }
    block.update(overrides)
    return {"restore_exercise": block}


def run(env, **overrides):
    return check_restore_exercise(env.session, make_settings(**overrides))


def by_code(results):
    out = {}
    for result in results:
        out.setdefault(result.check_name.split(":")[-1], []).append(result.message)
    return out


def shift(env, last_modified):
    """Move the record's store time and its recorded run times together."""
    env.last_modified = last_modified
    env.doc["started_at"] = z(last_modified - timedelta(hours=2))
    env.doc["ended_at"] = z(last_modified - timedelta(minutes=1))


def only(results, code, text):
    assert by_code(results) == {code: [text]}


# ---- pass, skipped, settings ------------------------------------------------------------------

def test_full_pass_is_one_result_with_every_value_compared(env):
    results = run(env)

    assert len(results) == 1
    result = results[0]
    assert (result.check_name, result.status) == ("restore_exercise", "pass")
    assert result.target_test_name == "Restore testing"
    detail = result.detail
    assert detail["exercise_id"] == RUN
    assert detail["record_key"] == KEY
    assert detail["corroborated"] is True
    assert detail["backup_restore_job_id"] == "example-job-1"
    assert detail["backup_restore_job_status"] == "COMPLETED"
    assert detail["backup_restore_seconds"] == 2700
    assert detail["cloudtrail_backup_copy_instance"] == INST_A
    assert detail["pitr_lag_seconds"] == 250
    assert detail["scratch_resources_remaining"] == 0
    assert detail["pitr_storage_ratio"] == 0.6
    assert detail["database_backup_retention_days"] == 14
    assert detail["backup_vault_locked"] is True
    assert "warning" not in detail
    assert RUN in result.evidence_description and KEY in result.evidence_description
    assert env.backup.describe_restore_job.called
    assert env.cloudtrail.lookup_events.called
    assert env.cloudwatch.get_metric_statistics.called


def test_record_under_a_day_old_passes(env):
    results = run(env)

    assert results[0].status == "pass"
    assert results[0].detail["record_age_days"] == 0


def test_not_configured_is_one_skipped_result():
    results = check_restore_exercise(FakeSession({}), {})

    assert [(r.check_name, r.status, r.message) for r in results] == [
        ("restore_exercise", "skipped", "restore_exercise is not configured")]


@pytest.mark.parametrize("name", REQUIRED)
def test_missing_required_setting_fails(env, name):
    settings = make_settings()
    del settings["restore_exercise"][name]

    results = check_restore_exercise(env.session, settings)

    assert [(r.status, r.message) for r in results] == [("fail", f"restore_exercise setting {name} is required")]


# ---- RS-1, RS-2 -------------------------------------------------------------------------------

def test_rs1_no_record_fails(env):
    env.no_records = True

    only(run(env), "RS-1", "Restore exercise: no evidence under evidence/artifacts/restore-tests/. "
                           "The exercise has not run.")


def test_rs1_second_version_fails(env):
    env.anomalies = [{"kind": "multiple_versions", "key": KEY, "count": 2}]

    only(run(env), "RS-1", f"Restore exercise: the evidence store holds 2 version(s) or a delete marker for {KEY}.")


def test_rs1_delete_marker_fails(env):
    env.anomalies = [{"kind": "delete_marker", "key": KEY, "count": 1}]

    only(run(env), "RS-1", f"Restore exercise: the evidence store holds 1 version(s) or a delete marker for {KEY}.")


def test_rs1_unreadable_store_fails_closed(env):
    env.list_error = client_error("AccessDenied", "ListObjectVersions")

    only(run(env), "RS-1", "Restore exercise judge could not read the evidence store: AccessDenied. "
                           "Failing closed.")


def test_rs2_old_record_fails(env):
    shift(env, NOW - timedelta(days=100))

    only(run(env), "RS-2", f"Restore exercise: newest evidence {RUN} is 100 days old; the limit is 90 days.")


def test_rs2_record_inside_the_limit_passes(env):
    shift(env, NOW - timedelta(days=60))

    assert run(env)[0].status == "pass"


# ---- RS-3 -------------------------------------------------------------------------------------

@pytest.mark.parametrize("code,text", [
    ("no_retention", "the evidence object has no retention or its checksum does not match."),
    ("checksum_mismatch", "the evidence object has no retention or its checksum does not match."),
    ("no_checksum", "the evidence object has no retention or its checksum does not match."),
    ("retention_expired", "the evidence object's retention has expired."),
    ("not_json", "the record is malformed: not a JSON object."),
    ("too_large", "the evidence object is larger than a record may be."),
])
def test_rs3_integrity_errors_fail(env, code, text):
    env.verify_error = ev.RecordIntegrityError(code)

    only(run(env), "RS-3", f"Restore exercise {RUN}: {text}")


def test_rs3_unreadable_object_fails_closed(env):
    env.verify_error = client_error("AccessDenied", "GetObject")

    only(run(env), "RS-3", "Restore exercise judge could not read the evidence store: AccessDenied. "
                           "Failing closed.")


@pytest.mark.parametrize("field,change", [
    ("schema_version", {"schema_version": 2}),
    ("kind", {"kind": "dr"}),
    ("run_id", {"run_id": "other"}),
    ("started_at", {"started_at": "yesterday"}),
    ("ended_at", {"ended_at": z(NOW + timedelta(hours=1))}),
    ("ended_at", {"ended_at": z(LAST_MODIFIED - timedelta(days=2))}),
    ("result", {"result": "maybe"}),
    ("legs", {"legs": []}),
    ("approval_record_ids", {"approval_record_ids": "a.md"}),
])
def test_rs3_malformed_record_fails_and_content_is_not_judged(env, field, change):
    env.doc.update(change)
    env.doc.setdefault("failure", None)

    only(run(env), "RS-3", f"Restore exercise {RUN}: the record is malformed: {field}.")


def test_rs3_malformed_record_does_not_judge_content(env):
    env.doc["kind"] = "dr"
    env.doc["result"] = "fail"

    assert set(by_code(run(env))) == {"RS-3"}
    env.backup.describe_restore_job.assert_not_called()


def test_rs3_real_verification_passes(real_env):
    results = run(real_env)

    assert results[0].status == "pass"
    assert results[0].detail["record_retention_mode"] == "GOVERNANCE"


def test_rs3_real_verification_checksum_mismatch_fails(real_env):
    real_env.stored_checksum = base64.b64encode(hashlib.sha256(b"other").digest()).decode()

    only(run(real_env), "RS-3", f"Restore exercise {RUN}: the evidence object has no retention or its "
                                "checksum does not match.")


def test_rs3_real_verification_missing_retention_fails(real_env):
    real_env.retention = {}

    only(run(real_env), "RS-3", f"Restore exercise {RUN}: the evidence object has no retention or its "
                                "checksum does not match.")


# ---- RS-4 -------------------------------------------------------------------------------------

def test_rs4_failed_run_fails(env):
    env.doc["result"] = "fail"
    env.doc["failure"] = {"step": "leg_a", "code": "Boom", "message": "boom"}

    only(run(env), "RS-4", f"Restore exercise {RUN} failed at leg_a: boom.")


def test_rs4_leg_not_passing_fails(env):
    env.doc["legs"]["pitr"]["status"] = "fail"

    only(run(env), "RS-4", f"Restore exercise {RUN}: leg pitr is fail.")


def test_rs4_missing_required_leg_fails(env):
    del env.doc["legs"]["s3"]

    only(run(env), "RS-4", f"Restore exercise {RUN}: leg s3 is missing.")


def test_rs4_other_database_fails(env):
    env.doc["source"]["db_identifier"] = "other-db"

    only(run(env), "RS-4", f"Restore exercise {RUN}: the record's source database is other-db; the "
                           f"exercise covers {SRC}.")


def test_rs4_cleanup_not_verified_fails(env):
    env.doc["cleanup"] = {"verified": True, "remaining": ["example-leftover"]}

    only(run(env), "RS-4", f"Restore exercise {RUN}: cleanup left resources or is not verified.")


# ---- RS-5, RS-6 -------------------------------------------------------------------------------

def test_rs5_job_not_completed_fails(env):
    env.job["Status"] = "FAILED"

    only(run(env), "RS-5", f"Restore exercise {RUN}: AWS Backup restore job example-job-1 is FAILED; the "
                           "record claims COMPLETED.")


def test_rs5_job_missing_fails(env):
    env.job_error = client_error("ResourceNotFoundException", "DescribeRestoreJob")

    only(run(env), "RS-5", f"Restore exercise {RUN}: AWS Backup restore job example-job-1 is missing; the "
                           "record claims COMPLETED.")


def test_rs5_job_for_another_database_fails(env):
    env.job["SourceResourceArn"] = "arn:aws:rds:ca-example-1:111122223333:db:other-db"

    only(run(env), "RS-5", f"Restore exercise {RUN}: AWS Backup restore job example-job-1 does not match "
                           "the record: SourceResourceArn.")


def test_rs5_slow_restore_fails(env):
    env.job["CompletionDate"] = env.job["CreationDate"] + timedelta(seconds=90000)

    messages = by_code(run(env))["RS-5"]

    assert f"Restore exercise {RUN}: restore took 90000 seconds; the RTO is 86400." in messages
    assert (f"Restore exercise {RUN}: the record claims a restore of 2700 seconds; AWS Backup shows "
            "90000.") in messages


def test_rs5_unreadable_job_fails_closed(env):
    env.job_error = client_error("AccessDeniedException", "DescribeRestoreJob")

    only(run(env), "RS-5", "Restore exercise judge could not read AWS Backup: AccessDeniedException. "
                           "Failing closed.")


def test_rs6_old_recovery_point_fails(env):
    env.job["RecoveryPointCreationDate"] = env.job["CreationDate"] - timedelta(seconds=100000)

    only(run(env), "RS-6", f"Restore exercise {RUN}: the restored backup was 27.8 hours old; the limit "
                           "is 26 hours.")


def test_rs6_not_the_newest_recovery_point_fails(env):
    env.points.append({"RecoveryPointArn": "rp-new", "Status": "COMPLETED", "CreationDate": at(8, 0)})

    only(run(env), "RS-6", f"Restore exercise {RUN}: the restored backup is not among the newest "
                           "recovery points of the vault.")


# ---- RS-7, RS-8, RS-9 -------------------------------------------------------------------------

def test_rs7_missing_creation_event_fails(env):
    env.events[INST_A] = []

    only(run(env), "RS-7", f"Restore exercise {RUN}: no CloudTrail record of RestoreDBInstanceFromDBSnapshot "
                           f"for {INST_A}.")


def test_rs7_missing_delete_event_fails(env):
    env.events[INST_B] = env.events[INST_B][:1]

    only(run(env), "RS-7", f"Restore exercise {RUN}: no CloudTrail record of DeleteDBInstance for {INST_B}.")


def test_rs7_deleted_by_another_role_fails(env):
    env.events[INST_B][1] = event("DeleteDBInstance", at(10, 21), delete_params(INST_B),
                                  role="example-other-role")

    only(run(env), "RS-7", f"Restore exercise {RUN}: scratch instance {INST_B} was deleted by "
                           "example-other-role.")


def test_rs7_delete_without_skip_final_snapshot_fails(env):
    env.events[INST_A][1] = event("DeleteDBInstance", at(10, 20), {"dBInstanceIdentifier": INST_A,
                                                                    "skipFinalSnapshot": True})

    only(run(env), "RS-7", f"Restore exercise {RUN}: scratch instance {INST_A} was deleted without "
                           "skipFinalSnapshot and deleteAutomatedBackups.")


def test_rs7_creation_far_from_the_request_fails(env):
    env.events[INST_A][0] = event("RestoreDBInstanceFromDBSnapshot", at(9, 30), {"dBInstanceIdentifier": INST_A})

    only(run(env), "RS-7", f"Restore exercise {RUN}: the creation event of {INST_A} is 1500 seconds from "
                           "the recorded request.")


def test_rs7_long_lived_instance_fails(env):
    env.events[INST_A][1] = event("DeleteDBInstance", at(10, 20), delete_params(INST_A))

    messages = by_code(run(env, rto_seconds=4000))["RS-7"]

    assert f"Restore exercise {RUN}: scratch instance {INST_A} lived 4470 seconds; the RTO is 4000." in messages


def test_rs7_unreadable_cloudtrail_fails_closed(env):
    env.cloudtrail.lookup_events.side_effect = client_error("AccessDenied", "LookupEvents")

    only(run(env), "RS-7", "Restore exercise judge could not read CloudTrail: AccessDenied. Failing closed.")


def test_rs8_lag_over_the_rpo_fails(env):
    env.doc["legs"]["pitr"]["source_latest_restorable_time"] = z(at(8, 50))

    only(run(env), "RS-8", f"Restore exercise {RUN}: point-in-time lag was 970 seconds; the RPO is 300.")


def test_rs8_restore_not_to_the_latest_time_fails(env):
    env.events[INST_B][0] = event("RestoreDBInstanceToPointInTime", at(9, 6, 10),
                                  {"targetDBInstanceIdentifier": INST_B, "useLatestRestorableTime": False})

    only(run(env), "RS-8", f"Restore exercise {RUN}: the point-in-time restore of {INST_B} did not use the "
                           "latest restorable time.")


def test_rs9_restored_data_too_small_fails(env):
    env.free[INST_A] = 99 * GIB

    only(run(env), "RS-9", f"Restore exercise {RUN}: the restored data is 1.0% of production size.")


def test_rs9_no_metric_fails(env):
    del env.free[INST_B]

    only(run(env), "RS-9", f"Restore exercise {RUN}: no storage metric for {INST_B}; it did not run as an "
                           "instance.")


# ---- RS-10, RS-11, RS-12 ----------------------------------------------------------------------

def test_rs10_leftover_instance_fails(env):
    env.leftover_instances = [f"{PREFIX}a-old"]

    only(run(env), "RS-10", f"Restore exercise {RUN}: scratch resource {PREFIX}a-old still exists.")


def test_rs10_leftover_snapshot_fails(env):
    env.leftover_snapshots = [f"{PREFIX}snap"]

    only(run(env), "RS-10", f"Restore exercise {RUN}: scratch resource {PREFIX}snap still exists.")


def test_rs10_unreadable_rds_fails_closed(env):
    env.rds.describe_db_snapshots.side_effect = client_error("AccessDenied", "DescribeDBSnapshots")

    only(run(env), "RS-10", "Restore exercise judge could not read RDS: AccessDenied. Failing closed.")


def test_rs11_content_mismatch_fails(env):
    env.doc["legs"]["s3"]["sha256_hex"]["restored_current"] = H2
    env.doc["legs"]["s3"]["content_matches_original"] = False

    only(run(env), "RS-11", f"Restore exercise {RUN}: the S3 version restore did not return the original "
                            "content.")


RS11_TEXT = "the S3 version restore did not return the original content."


def rs11(env):
    only(run(env), "RS-11", f"Restore exercise {RUN}: {RS11_TEXT}")


def test_rs11_passes_from_the_record_without_listing_the_scratch_bucket(env):
    results = run(env)

    assert results[0].status == "pass"
    env.s3.list_object_versions.assert_not_called()


def test_rs11_restored_content_equal_to_the_second_version_fails(env):
    env.doc["legs"]["s3"]["sha256_hex"]["v2"] = H1

    rs11(env)


def test_rs11_a_failed_step_fails(env):
    env.doc["legs"]["s3"]["steps"][3]["ok"] = False

    rs11(env)


def test_rs11_a_missing_step_fails(env):
    del env.doc["legs"]["s3"]["steps"][2]

    rs11(env)


def test_rs11_steps_out_of_order_fail(env):
    steps = env.doc["legs"]["s3"]["steps"]
    steps[1]["at"], steps[2]["at"] = steps[2]["at"], steps[1]["at"]

    rs11(env)


def test_rs11_an_unparseable_step_time_fails(env):
    env.doc["legs"]["s3"]["steps"][0]["at"] = "yesterday"

    rs11(env)


def test_rs11_a_repeated_version_id_fails(env):
    env.doc["legs"]["s3"]["version_ids"]["restored_current"] = "vid1"

    rs11(env)


def test_rs11_a_missing_version_id_fails(env):
    env.doc["legs"]["s3"]["version_ids"]["delete_marker"] = None

    rs11(env)


def test_rs11_still_passes_when_the_scratch_objects_are_gone(env):
    env.versions = []
    env.markers = []

    assert run(env)[0].status == "pass"


def test_rs12_versioning_off_fails(env):
    env.versioning = "Suspended"

    only(run(env), "RS-12", "Restore exercise: bucket example-prod-bucket versioning is Suspended.")


def test_rs12_short_noncurrent_expiry_fails(env):
    env.lifecycle_rules = [{"Status": "Enabled", "NoncurrentVersionExpiration": {"NoncurrentDays": 7}}]

    only(run(env), "RS-12", "Restore exercise: bucket example-prod-bucket has a lifecycle rule that expires "
                            "noncurrent versions after 7 days; the limit is 30.")


def test_rs12_disabled_rule_and_missing_lifecycle_pass(env):
    env.lifecycle_rules = [{"Status": "Disabled", "NoncurrentVersionExpiration": {"NoncurrentDays": 7}}]
    assert run(env)[0].status == "pass"

    env.lifecycle_error = client_error("NoSuchLifecycleConfiguration", "GetBucketLifecycleConfiguration")
    assert run(env)[0].status == "pass"


def test_rs12_short_database_retention_fails(env):
    env.retention_days = 3

    only(run(env), "RS-12", "Restore exercise: database backup retention is 3 days; the limit is 7.")


def test_rs12_unlocked_vault_fails_when_required(env):
    env.vault_locked = False

    only(run(env), "RS-12", "Restore exercise: the backup vault is not locked.")
    assert run(env, require_vault_lock=False)[0].status == "pass"


def test_rs12_unreadable_vault_fails_closed(env):
    env.vault_error = client_error("AccessDeniedException", "DescribeBackupVault")

    only(run(env), "RS-12", "Restore exercise judge could not read AWS Backup: AccessDeniedException. "
                            "Failing closed.")


# ---- RS-13 ------------------------------------------------------------------------------------

GATE = {"require_approval_records": True,
        "approval_records": [{"repository": "example-repo", "branch": "main", "path": "decisions/a.md"}]}


def test_rs13_gate_off_reads_no_approval_records(env):
    env.doc["approval_record_ids"] = ["b.md"]

    results = run(env)

    assert results[0].status == "pass"
    assert "codecommit" not in env.session.requested


def test_rs13_gate_on_passes_when_records_resolve(env):
    env.doc["approval_record_ids"] = ["a.md"]

    assert run(env, **GATE)[0].status == "pass"
    env.codecommit.get_file.assert_called_once()


def test_rs13_missing_approval_record_fails(env):
    env.doc["approval_record_ids"] = ["a.md"]
    env.codecommit.get_file.side_effect = client_error("FileDoesNotExistException", "GetFile")

    only(run(env, **GATE), "RS-13", "Restore exercise: standing approval record decisions/a.md not found.")


def test_rs13_record_citing_an_unknown_approval_fails(env):
    env.doc["approval_record_ids"] = ["b.md"]

    only(run(env, **GATE), "RS-13", "Restore exercise: the record cites approval record b.md, which is not "
                                    "a standing approval.")


# ---- RS-14 ------------------------------------------------------------------------------------

def failing_validator(check):
    return {"result": "fail", "checks": [check]}


def test_rs14_failed_check_fails(env):
    env.doc["legs"]["backup_copy"]["validator"] = failing_validator(
        {"name": "row_counts", "result": "fail", "reason": "below_ratio"})

    only(run(env), "RS-14", f"Restore exercise {RUN}: validator check row_counts failed on leg backup_copy.")


def test_rs14_skipped_check_passes(env):
    env.doc["legs"]["pitr"]["validator"] = {
        "result": "pass", "extra": {"by_table": {"t": 1}},
        "checks": [{"name": "app_boot", "result": "skipped", "reason": "not_enabled", "values": {"n": 1}}]}

    assert run(env)[0].status == "pass"


def test_rs14_skipped_with_upgrade_failed_fails(env):
    env.doc["legs"]["pitr"]["validator"] = failing_validator(
        {"name": "schema", "result": "skipped", "reason": "upgrade_failed"})

    only(run(env), "RS-14", f"Restore exercise {RUN}: validator check schema failed on leg pitr.")


def test_rs14_unknown_reason_code_is_reported_in_the_detail(env):
    env.doc["legs"]["pitr"]["validator"] = failing_validator(
        {"name": "freshness", "result": "fail", "reason": "stale_data",
         "values": {"newest_activity_age_seconds_at_reference": 5}})

    results = run(env)

    only(results, "RS-14", f"Restore exercise {RUN}: validator check freshness failed on leg pitr.")
    assert results[0].detail["reason"] == "stale_data"


@pytest.mark.parametrize("validator,name", [
    ({"result": "pass", "checks": ["oops"]}, "entry 0"),
    ({"result": "pass", "checks": {"a": 1}}, "checks"),
    ({"result": "pass", "checks": [{"name": "x"}]}, "x"),
    ({"result": "pass", "checks": [{"name": "x", "result": 5, "reason": 7}]}, "x"),
    ({"result": "fail", "checks": []}, "verdict"),
    ("not a validator", "verdict"),
    (None, "verdict"),
])
def test_rs14_malformed_validator_fails_closed(env, validator, name):
    env.doc["legs"]["backup_copy"]["validator"] = validator

    only(run(env), "RS-14", f"Restore exercise {RUN}: validator check {name} failed on leg backup_copy.")


# ---- pending and corroboration window ---------------------------------------------------------

def test_young_record_is_pending(env):
    shift(env, NOW - timedelta(minutes=10))

    results = run(env)

    assert [(r.check_name, r.status) for r in results] == [("restore_exercise", "skipped")]
    assert results[0].message == f"{RUN} recorded 10 minutes ago; AWS corroboration pending"
    env.cloudtrail.lookup_events.assert_not_called()
    env.backup.describe_restore_job.assert_not_called()
    env.cloudwatch.get_metric_statistics.assert_not_called()
    env.s3.list_object_versions.assert_not_called()


def test_young_record_with_a_store_failure_fails_instead_of_pending(env):
    shift(env, NOW - timedelta(minutes=10))
    env.doc["result"] = "fail"
    env.doc["failure"] = {"step": "leg_a", "code": "Boom", "message": "boom"}

    results = run(env)

    assert [r.status for r in results] == ["fail"]
    assert results[0].message == f"Restore exercise {RUN} failed at leg_a: boom."


def test_young_record_with_a_live_failure_fails_instead_of_pending(env):
    shift(env, NOW - timedelta(minutes=10))
    env.leftover_instances = [f"{PREFIX}a-old"]

    only(run(env), "RS-10", f"Restore exercise {RUN}: scratch resource {PREFIX}a-old still exists.")


def test_record_past_the_corroboration_window_passes_uncorroborated(env):
    shift(env, NOW - timedelta(days=88))

    results = run(env)

    assert [(r.check_name, r.status) for r in results] == [("restore_exercise", "pass")]
    assert results[0].detail["corroborated"] is False
    assert "warning" in results[0].detail
    env.backup.describe_restore_job.assert_not_called()
    env.cloudtrail.lookup_events.assert_not_called()
    env.cloudwatch.get_metric_statistics.assert_not_called()
    env.rds.describe_db_instances.assert_called()
