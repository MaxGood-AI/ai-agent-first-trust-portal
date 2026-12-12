"""The shared evidence reading of the AWS exercise checks (collectors/aws/exercise_evidence.py)."""

import base64
import hashlib
import io
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from collectors.aws import exercise_evidence as ev

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
PREFIX = "evidence/artifacts/example/"
PATTERN = r"^evidence/artifacts/example/[0-9]{8}/[0-9]{8}-[0-9a-f]{8}\.json$"
BUCKET = "example-evidence-bucket"


class ClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code, "Message": code}}


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    sleeps = []
    monkeypatch.setattr(ev, "now", lambda: NOW)
    monkeypatch.setattr(ev, "_sleep", sleeps.append)
    monkeypatch.setattr(ev, "_monotonic", lambda: 1000.0 + len(sleeps) * 10)
    monkeypatch.setattr(ev, "_last_lookup", [0.0])
    return sleeps


def _version(key, version_id="v1", latest=True, when=NOW, size=10):
    return {"Key": key, "VersionId": version_id, "IsLatest": latest, "LastModified": when, "Size": size}


def _s3_listing(pages):
    s3 = MagicMock()
    s3.list_object_versions.side_effect = pages
    return s3


# ---- helpers ---------------------------------------------------------------------------------

def test_retry_waits_one_two_four_seconds_on_throttling_then_raises(clock):
    call = MagicMock(side_effect=[ClientError("Throttling"), ClientError("ThrottlingException"),
                                  ClientError("RequestLimitExceeded"), ClientError("TooManyRequestsException")])
    with pytest.raises(ClientError):
        ev.retry(call, a=1)
    assert clock == [1, 2, 4]
    assert call.call_count == 4


def test_retry_returns_after_a_throttle_and_does_not_retry_other_errors(clock):
    call = MagicMock(side_effect=[ClientError("Throttling"), "ok"])
    assert ev.retry(call) == "ok"
    other = MagicMock(side_effect=ClientError("AccessDenied"))
    with pytest.raises(ClientError):
        ev.retry(other)
    assert other.call_count == 1


def test_error_code_is_the_aws_code_or_the_class_name():
    assert ev.error_code(ClientError("AccessDenied")) == "AccessDenied"
    assert ev.error_code(ValueError("x")) == "ValueError"


def test_parse_time_accepts_only_whole_second_utc_strings():
    assert ev.parse_time("2026-06-01T12:00:00Z") == NOW
    for bad in ("2026-06-01T12:00:00+00:00", "2026-06-01", None, 5, "2026-13-01T12:00:00Z"):
        assert ev.parse_time(bad) is None


def test_principal_role_reads_the_issuer_or_the_assumed_role_arn():
    issuer = {"detail": {"userIdentity": {"sessionContext": {"sessionIssuer": {"userName": "example-role"}}}}}
    arn = {"detail": {"userIdentity": {"arn": "arn:aws:sts::111122223333:assumed-role/other-role/session"}}}
    assert ev.principal_role(issuer) == "example-role"
    assert ev.principal_role(arn) == "other-role"
    assert ev.principal_role({"detail": {}}) is None


# ---- list_records ----------------------------------------------------------------------------

def test_list_records_returns_one_record_per_matching_key_and_pages():
    key = "evidence/artifacts/example/20260601/20260601-0123abcd.json"
    s3 = _s3_listing([
        {"Versions": [], "IsTruncated": True, "NextKeyMarker": "k", "NextVersionIdMarker": "m"},
        {"Versions": [_version(key)], "IsTruncated": False},
    ])
    records, anomalies = ev.list_records(s3, BUCKET, PREFIX, PATTERN)
    assert anomalies == []
    assert [r["key"] for r in records] == [key]
    assert records[0]["last_modified"] == NOW and records[0]["version_id"] == "v1"
    assert s3.list_object_versions.call_args_list[1].kwargs["KeyMarker"] == "k"


def test_list_records_reports_second_versions_delete_markers_and_unexpected_keys():
    key = "evidence/artifacts/example/20260601/20260601-0123abcd.json"
    s3 = _s3_listing([{
        "Versions": [_version(key, "v2"), _version(key, "v1", latest=False),
                     _version("evidence/artifacts/example/stray.txt")],
        "DeleteMarkers": [{"Key": key, "VersionId": "d1", "IsLatest": False}],
        "IsTruncated": False,
    }])
    records, anomalies = ev.list_records(s3, BUCKET, PREFIX, PATTERN)
    assert [r["version_id"] for r in records] == ["v2"]
    kinds = {(a["kind"], a["key"]) for a in anomalies}
    assert kinds == {("multiple_versions", key), ("unexpected_key", "evidence/artifacts/example/stray.txt"),
                     ("delete_marker", key)}


# ---- verify_record ---------------------------------------------------------------------------

def _store(body=b'{"a": 1}', checksum=None, retention=None, size=None, checksum_type="FULL_OBJECT"):
    digest = hashlib.sha256(body).digest()
    s3 = MagicMock()
    head = {"ContentLength": len(body) if size is None else size, "LastModified": NOW,
            "ChecksumType": checksum_type}
    stored = base64.b64encode(digest).decode() if checksum is None else checksum
    if stored:
        head["ChecksumSHA256"] = stored
    s3.head_object.return_value = head
    s3.get_object.return_value = {"Body": io.BytesIO(body)}
    s3.get_object_retention.return_value = {"Retention": retention if retention is not None else {
        "Mode": "GOVERNANCE", "RetainUntilDate": NOW + timedelta(days=30)}}
    return s3, digest.hex()


def test_verify_record_returns_the_document_and_the_verified_values():
    s3, hexdigest = _store()
    result = ev.verify_record(s3, BUCKET, "k", "v1")
    assert result["document"] == {"a": 1}
    assert result["sha256_hex"] == hexdigest
    assert result["retention_mode"] == "GOVERNANCE"
    assert result["last_modified"] == NOW
    assert s3.head_object.call_args.kwargs["ChecksumMode"] == "ENABLED"


@pytest.mark.parametrize("kwargs, code", [
    ({"checksum": "AAAA"}, "checksum_mismatch"),
    ({"checksum": ""}, "no_checksum"),
    ({"checksum_type": "COMPOSITE"}, "no_checksum"),
    ({"retention": {}}, "no_retention"),
    ({"retention": {"Mode": "GOVERNANCE", "RetainUntilDate": NOW - timedelta(days=1)}}, "retention_expired"),
    ({"body": b"not json"}, "not_json"),
    ({"body": b"[1]"}, "not_json"),
    ({"size": ev.MAX_RECORD_BYTES + 1}, "too_large"),
])
def test_verify_record_fails_closed_with_a_code(kwargs, code):
    s3, _ = _store(**kwargs)
    with pytest.raises(ev.RecordIntegrityError) as raised:
        ev.verify_record(s3, BUCKET, "k", "v1")
    assert raised.value.code == code


def test_verify_record_for_an_artifact_does_not_parse_the_body():
    s3, hexdigest = _store(body=b"# markdown")
    result = ev.verify_record(s3, BUCKET, "k", "v1", parse_json=False)
    assert result["document"] is None and result["sha256_hex"] == hexdigest


def test_integrity_text_names_the_run():
    assert "no retention or its checksum does not match" in ev.integrity_text("Restore exercise", "r1", "no_checksum")
    assert "malformed" in ev.integrity_text("Restore exercise", "r1", "not_json")


# ---- lookup_events ---------------------------------------------------------------------------

def test_lookup_events_pages_parses_the_event_json_and_paces_calls(clock):
    cloudtrail = MagicMock()
    cloudtrail.lookup_events.side_effect = [
        {"Events": [{"EventName": "A", "CloudTrailEvent": json.dumps({"eventName": "A"})}], "NextToken": "t"},
        {"Events": [{"EventName": "B", "CloudTrailEvent": "not json"}]},
    ]
    events = ev.lookup_events(cloudtrail, "ResourceName", "example", NOW - timedelta(hours=1), NOW)
    assert [e["EventName"] for e in events] == ["A", "B"]
    assert events[0]["detail"] == {"eventName": "A"} and events[1]["detail"] == {}
    assert cloudtrail.lookup_events.call_args_list[1].kwargs["NextToken"] == "t"
    assert cloudtrail.lookup_events.call_args_list[0].kwargs["LookupAttributes"] == [
        {"AttributeKey": "ResourceName", "AttributeValue": "example"}]


# ---- approval records ------------------------------------------------------------------------

def _approval_session(side_effect=None):
    codecommit = MagicMock()
    if side_effect is not None:
        codecommit.get_file.side_effect = side_effect
    session = MagicMock()
    session.client.return_value = codecommit
    return session, codecommit


ENTRY = {"repository": "example-repo", "branch": "main", "path": "decisions/20260101-example.md"}


def test_approval_gate_off_reads_nothing():
    session, codecommit = _approval_session()
    assert ev.check_approval_records(session, {"require_approval_records": False, "approval_records": [ENTRY]},
                                     "Example", ["x"]) == []
    assert not codecommit.get_file.called


def test_approval_gate_on_passes_when_every_record_resolves_and_ids_match():
    session, codecommit = _approval_session()
    block = {"require_approval_records": True, "approval_records": [ENTRY]}
    assert ev.check_approval_records(session, block, "Example", ["20260101-example.md"]) == []
    assert codecommit.get_file.call_args.kwargs == {
        "repositoryName": "example-repo", "commitSpecifier": "main", "filePath": ENTRY["path"]}


def test_approval_gate_on_fails_for_a_missing_file_and_an_unknown_id():
    session, _ = _approval_session(ClientError("FileDoesNotExistException"))
    block = {"require_approval_records": True, "approval_records": [ENTRY]}
    texts = ev.check_approval_records(session, block, "Example", ["other.md"])
    assert texts[0] == "Example: standing approval record decisions/20260101-example.md not found."
    assert any("other.md" in text for text in texts)


def test_approval_gate_propagates_an_unreadable_source():
    session, _ = _approval_session(ClientError("AccessDeniedException"))
    block = {"require_approval_records": True, "approval_records": [ENTRY]}
    with pytest.raises(ClientError):
        ev.check_approval_records(session, block, "Example", [])


# ---- run_check -------------------------------------------------------------------------------

DEFAULTS = {"limit": 5}
EXERCISE = ev.RESTORE


_CONFIGURED = object()


def _run(judge, settings=_CONFIGURED, required=("evidence_bucket",)):
    if settings is _CONFIGURED:
        settings = {"restore_exercise": {"evidence_bucket": BUCKET}}
    return ev.run_check(EXERCISE, MagicMock(), settings, DEFAULTS, list(required), judge)


def _judge_passing(ctx):
    ctx.exercise_id = "20260601-0123abcd"
    ctx.record_key = "evidence/artifacts/example/20260601/20260601-0123abcd.json"
    ctx.set_record_time(NOW - timedelta(days=2))
    ctx.note("compared", 7)
    assert ctx.setting("limit") == 5
    assert ctx.setting("corroboration_delay_seconds") == 1800


def test_not_configured_is_skipped_with_no_target_test():
    for settings in ({}, {"restore_exercise": None}, None):
        results = _run(_judge_passing, settings)
        assert [(r.status, r.message, r.target_test_name) for r in results] == [
            ("skipped", "restore_exercise is not configured", None)]


def test_a_missing_required_setting_is_a_fail_per_setting():
    results = _run(_judge_passing, {"restore_exercise": {"other": 1}}, required=("evidence_bucket", "backup_vault"))
    assert [r.status for r in results] == ["fail", "fail"]
    assert results[0].message == "restore_exercise setting evidence_bucket is required"
    assert results[1].message == "restore_exercise setting backup_vault is required"
    assert results[0].target_test_name == "Restore testing"


def test_a_settings_value_that_is_not_an_object_is_a_fail():
    results = _run(_judge_passing, {"restore_exercise": ["x"]})
    assert [r.status for r in results] == ["fail"]


def test_all_criteria_passing_gives_one_pass_with_the_values_compared():
    results = _run(_judge_passing)
    assert len(results) == 1
    result = results[0]
    assert (result.check_name, result.status, result.target_test_name) == (
        "restore_exercise", "pass", "Restore testing")
    assert result.detail["compared"] == 7 and result.detail["corroborated"] is True
    assert "20260601-0123abcd" in result.evidence_description
    assert "warning" not in result.detail


def test_each_failed_criterion_is_one_fail_and_there_is_no_pass():
    def judge(ctx):
        _judge_passing(ctx)
        ctx.fail("RS-2", "Restore exercise: too old.", days=100)
        ctx.fail("RS-4", "Restore exercise: leg failed.")
    results = _run(judge)
    assert [(r.check_name, r.status, r.message) for r in results] == [
        ("check_restore_exercise:RS-2", "fail", "Restore exercise: too old."),
        ("check_restore_exercise:RS-4", "fail", "Restore exercise: leg failed.")]
    assert results[0].detail["days"] == 100


def test_an_unreadable_criterion_fails_closed_and_the_others_still_run():
    def judge(ctx):
        _judge_passing(ctx)

        def unreadable():
            raise ClientError("AccessDenied")

        ctx.criterion("RS-5", "the AWS Backup restore job", unreadable)
        ctx.criterion("RS-6", "the recovery points", lambda: ctx.fail("RS-6", "Restore exercise: stale."))
    results = _run(judge)
    assert [r.check_name for r in results] == ["check_restore_exercise:RS-5", "check_restore_exercise:RS-6"]
    assert results[0].message == ("Restore exercise judge could not read the AWS Backup restore job: "
                                  "AccessDenied. Failing closed.")


def test_an_exception_in_the_judge_is_a_fail_and_never_an_error():
    def judge(ctx):
        raise RuntimeError("boom")
    results = _run(judge)
    assert [r.status for r in results] == ["fail"]
    assert "Failing closed." in results[0].message


def test_a_record_younger_than_the_delay_is_pending_unless_something_failed():
    def young(ctx):
        _judge_passing(ctx)
        ctx.set_record_time(NOW - timedelta(minutes=10))
    results = _run(young)
    assert [r.status for r in results] == ["skipped"]
    assert results[0].message == "20260601-0123abcd recorded 10 minutes ago; AWS corroboration pending"

    def young_and_failed(ctx):
        young(ctx)
        ctx.fail("RS-2", "Restore exercise: too old.")
    assert [r.status for r in _run(young_and_failed)] == ["fail"]


def test_corroboration_criteria_run_only_inside_the_window():
    calls = []

    def judge(ctx):
        _judge_passing(ctx)
        ctx.set_record_time(NOW - timedelta(days=ctx.block["age_days"]))
        ctx.corroboration("RS-5", "AWS", lambda: calls.append("read"))
    inside = _run(judge, {"restore_exercise": {"evidence_bucket": BUCKET, "age_days": 84}})
    assert calls == ["read"] and inside[0].detail["corroborated"] is True
    outside = _run(judge, {"restore_exercise": {"evidence_bucket": BUCKET, "age_days": 88}})
    assert calls == ["read"]
    assert outside[0].status == "pass" and outside[0].detail["corroborated"] is False
    assert "corroboration window" in outside[0].detail["warning"]


def test_a_record_younger_than_a_day_is_judged_normally_after_the_delay():
    def judge(ctx):
        _judge_passing(ctx)
        ctx.set_record_time(NOW - timedelta(hours=3))
    assert [r.status for r in _run(judge)] == ["pass"]
