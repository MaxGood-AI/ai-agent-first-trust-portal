"""Access key rotation checks of the AWS collector: the age rule settings and the events rule."""

import uuid
from datetime import date, datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import boto3
import pytest
from moto import mock_aws

from app.models import AuditLog, CollectorConfig, TeamMember, db
from collectors.aws import AWSCollector
from collectors.aws.iam_checks import (
    check_access_key_age_for,
    check_access_key_rotation_events,
)
from tests.conftest import reset_database

ON = {"access_key_rotation_events": True, "region": "us-east-1"}


@pytest.fixture
def app_ctx(shared_app):
    app = shared_app
    with app.app_context():
        reset_database()
        yield app
        db.session.remove()


def _session():
    return boto3.Session(region_name="us-east-1", aws_access_key_id="testing", aws_secret_access_key="testing")


def _member(name="Pat Example", email="pat@example.com", **fields):
    member = TeamMember(id=str(uuid.uuid4()), name=name, email=email, role=fields.pop("role", "human"), **fields)
    db.session.add(member)
    db.session.commit()
    return member


def _role_change(member, old, new, when):
    db.session.add(AuditLog(table_name="team_members", record_id=member.id, action="UPDATE",
                            old_values={"job_role": old}, new_values={"job_role": new}, changed_at=when))
    db.session.commit()


def _user(iam, name="svc", email=None, tag="trust-portal:person"):
    iam.create_user(UserName=name)
    if email:
        iam.tag_user(UserName=name, Tags=[{"Key": tag, "Value": email}])
    return iam.create_access_key(UserName=name)["AccessKey"]["AccessKeyId"]


def _guardduty(findings, detectors=("d1",)):
    client = MagicMock()
    client.list_detectors.return_value = {"DetectorIds": list(detectors)}
    client.list_findings.return_value = {"FindingIds": [f["Id"] for f in findings]}
    client.get_findings.return_value = {"Findings": findings}
    return client


def _finding(key_id=None, user=None, type_="UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration",
             updated=None, archived=False, resource="AccessKey"):
    updated = updated or datetime.now(timezone.utc) + timedelta(days=1)
    return {"Id": uuid.uuid4().hex, "Type": type_, "UpdatedAt": updated.isoformat(),
            "Service": {"Archived": archived},
            "Resource": {"ResourceType": resource,
                         "AccessKeyDetails": {"AccessKeyId": key_id, "UserName": user}}}


def _run(findings=None, settings=ON, detectors=("d1",)):
    session = _session()
    real_client = session.client
    gd = _guardduty(findings or [], detectors)

    def client(service, **kwargs):
        return gd if service == "guardduty" else real_client(service, **kwargs)

    with patch.object(type(session), "client", side_effect=client):
        return check_access_key_rotation_events(session, settings)


def _statuses(results):
    return {r.check_name.split(":", 1)[-1]: r.status for r in results}


# ---- the age rule -------------------------------------------------------------------------

@mock_aws
def test_age_rule_defaults_to_90_days():
    iam = boto3.client("iam", region_name="us-east-1")
    _user(iam)
    with patch("collectors.aws.iam_checks.datetime") as clock:
        clock.now.return_value = datetime.now(timezone.utc) + timedelta(days=91)
        results = check_access_key_age_for(_session(), {})
    assert [r.status for r in results] == ["fail"]


@mock_aws
def test_age_rule_uses_configured_days():
    iam = boto3.client("iam", region_name="us-east-1")
    _user(iam)
    with patch("collectors.aws.iam_checks.datetime") as clock:
        clock.now.return_value = datetime.now(timezone.utc) + timedelta(days=91)
        assert [r.status for r in check_access_key_age_for(_session(), {"access_key_max_age_days": 365})] == ["pass"]


@mock_aws
@pytest.mark.parametrize("value", [None, 0])
def test_age_rule_off_produces_no_results(value):
    iam = boto3.client("iam", region_name="us-east-1")
    _user(iam)
    assert check_access_key_age_for(_session(), {"access_key_max_age_days": value}) == []


@mock_aws
def test_events_check_is_off_by_default(app_ctx):
    iam = boto3.client("iam", region_name="us-east-1")
    _user(iam)
    assert check_access_key_rotation_events(_session(), {}) == []
    assert check_access_key_rotation_events(_session(), {"access_key_rotation_events": False}) == []


# ---- the events rule ----------------------------------------------------------------------

@mock_aws
def test_person_in_place_and_no_finding_passes_with_name_not_email(app_ctx):
    _member()
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="Pat@Example.com")
    results = _run()
    assert _statuses(results) == {key: "pass"}
    assert "Pat Example" in results[0].message and "pat@example.com" not in results[0].message.lower()
    assert results[0].target_test_name == "Access key rotation"
    assert results[0].check_name == f"iam_access_key_rotation_events:{key}"


@mock_aws
def test_no_person_tag_fails(app_ctx):
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam)
    assert _statuses(_run()) == {key: "fail"}


@mock_aws
def test_unknown_email_fails(app_ctx):
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="nobody@example.com")
    assert _statuses(_run()) == {key: "fail"}


@mock_aws
def test_custom_person_tag(app_ctx):
    _member()
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com", tag="owner-email")
    assert _statuses(_run(settings={**ON, "access_key_person_tag": "owner-email"})) == {key: "pass"}
    assert _statuses(_run()) == {key: "fail"}


@mock_aws
def test_left_by_end_date_fails(app_ctx):
    _member(end_date=date.today() - timedelta(days=1))
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    results = _run()
    assert _statuses(results) == {key: "fail"} and "left" in results[0].message


@mock_aws
def test_end_date_today_has_not_left(app_ctx):
    _member(end_date=date.today())
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    assert _statuses(_run()) == {key: "pass"}


@mock_aws
def test_inactive_member_fails(app_ctx):
    _member(is_active=False)
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    assert _statuses(_run()) == {key: "fail"}


@mock_aws
def test_role_change_after_key_creation_fails(app_ctx):
    member = _member(job_role="admin")
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    _role_change(member, "engineer", "admin", datetime.now(timezone.utc) + timedelta(hours=1))
    results = _run()
    assert _statuses(results) == {key: "fail"} and "job role" in results[0].message


@mock_aws
def test_role_change_before_key_creation_passes(app_ctx):
    member = _member(job_role="admin")
    _role_change(member, "engineer", "admin", datetime.now(timezone.utc) - timedelta(days=2))
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    assert _statuses(_run()) == {key: "pass"}


@mock_aws
def test_first_assignment_is_not_a_role_change(app_ctx):
    member = _member(job_role="admin")
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    for empty in (None, ""):
        _role_change(member, empty, "admin", datetime.now(timezone.utc) + timedelta(hours=1))
    assert _statuses(_run()) == {key: "pass"}


@mock_aws
def test_keyed_digests_compare_as_job_roles(app_ctx):
    member = _member()
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    _role_change(member, "hmac-sha256:aaa", "hmac-sha256:bbb", datetime.now(timezone.utc) + timedelta(hours=1))
    assert _statuses(_run()) == {key: "fail"}


@mock_aws
def test_compromise_finding_after_creation_fails_by_key_id_or_user(app_ctx):
    _member()
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, "one", email="pat@example.com")
    other = _user(iam, "two", email="pat@example.com")
    results = _run([_finding(key_id=key), _finding(user="two")])
    assert _statuses(results) == {key: "fail", other: "fail"}


@mock_aws
def test_finding_before_creation_passes(app_ctx):
    _member()
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    old = _finding(key_id=key, updated=datetime.now(timezone.utc) - timedelta(days=3))
    assert _statuses(_run([old])) == {key: "pass"}


@mock_aws
def test_archived_policy_and_other_resource_findings_are_ignored(app_ctx):
    _member()
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    findings = [_finding(key_id=key, archived=True), _finding(key_id=key, type_="Policy:IAMUser/RootCredentialUsage"),
                _finding(key_id=key, resource="Instance"), _finding(key_id="AKIAOTHER", user="other")]
    assert _statuses(_run(findings)) == {key: "pass"}


@mock_aws
def test_sample_findings_are_ignored(app_ctx):
    _member()
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    as_object = _finding(key_id=key)
    as_object["Service"]["AdditionalInfo"] = {"sample": True}
    as_value = _finding(user="svc")
    as_value["Service"]["AdditionalInfo"] = {"Value": '{"sample":true}', "Type": "default"}
    assert _statuses(_run([as_object, as_value])) == {key: "pass"}
    real = _finding(key_id=key)
    real["Service"]["AdditionalInfo"] = {"Value": '{"sample":false}', "Type": "default"}
    assert _statuses(_run([real])) == {key: "fail"}


@mock_aws
def test_no_detector_is_an_error_not_a_pass(app_ctx):
    _member()
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    results = _run(detectors=())
    assert _statuses(results) == {key: "error"} and "not enabled" in results[0].message


@mock_aws
def test_guardduty_failure_is_an_error(app_ctx):
    _member()
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    session = _session()
    real_client = session.client
    gd = MagicMock()
    gd.list_detectors.side_effect = RuntimeError("denied")
    with patch.object(type(session), "client",
                      side_effect=lambda s, **k: gd if s == "guardduty" else real_client(s, **k)):
        results = check_access_key_rotation_events(session, ON)
    assert _statuses(results) == {key: "error"}


@mock_aws
def test_personnel_failure_wins_over_missing_guardduty(app_ctx):
    _member(is_active=False)
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam, email="pat@example.com")
    assert _statuses(_run(detectors=())) == {key: "fail"}


@mock_aws
def test_inactive_key_is_not_judged(app_ctx):
    iam = boto3.client("iam", region_name="us-east-1")
    key = _user(iam)
    iam.update_access_key(UserName="svc", AccessKeyId=key, Status="Inactive")
    results = _run()
    assert [r.status for r in results] == ["pass"] and results[0].check_name == "iam_access_key_rotation_events"


@mock_aws
def test_no_users_is_one_pass(app_ctx):
    assert [r.status for r in _run()] == ["pass"]


@mock_aws
def test_collector_dispatches_settings(app_ctx):
    iam = boto3.client("iam", region_name="us-east-1")
    _user(iam)
    config = CollectorConfig(id=str(uuid.uuid4()), name="aws", enabled=True, credential_mode="task_role",
                             config={"region": "us-east-1", "access_key_max_age_days": None})
    resolver = MagicMock()
    resolver.resolve.return_value = MagicMock(boto_session=_session())
    results = AWSCollector(config=config, resolver=resolver).run()
    assert not [r for r in results if r.check_name.startswith("iam_access_key_age")]
    assert not [r for r in results if r.check_name.startswith("iam_access_key_rotation_events")]


@mock_aws
def test_missing_table_error_is_reported(app_ctx):
    with patch("collectors.aws.iam_checks._load_people", side_effect=RuntimeError("boom")):
        results = check_access_key_rotation_events(_session(), ON)
    assert [r.status for r in results] == ["error"]
