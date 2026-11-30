"""Per-person compliance, round 3: the dataset loader, rollup ownership and the submission budget.

Each test asserts the fixed behaviour of one finding:

- R1: the loader refuses rule values of the wrong type and an unknown ``pass_rule``; the rollup
  and the reconcile skip a requirement that raises; a test no requirement feeds any more
  returns to pending.
- R2: a test the rollup owns takes no result, type, control or deletion from any API writer.
- R5: one pending submission per item, a per-person budget, and a rollup of only the tests the
  submission's requirement feeds.
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from app.config import TestConfig
from app.models import Control, PersonObligation, PersonRequirement, PersonSubmission, TestRecord, db
from app.services import people_rollup
from app.services import people_service as service
from app.services import team_service
from app.services.evidence_import import import_dataset_file
from tests.people_support import REQUIREMENTS, add_policy, add_tests, load_requirements, make_world, obligation

FILE = {"file_base64": "SGVsbG8=", "file_name": "n.txt", "file_mime_type": "text/plain"}


@pytest.fixture
def app_ctx():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        load_requirements()
        add_tests()
        add_policy()
        app.people = make_world()
        service.reconcile()
        db.session.commit()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app_ctx):
    return app_ctx.test_client()


def h(member):
    return {"X-API-Key": member.issued_api_key}


def hr_a():
    return db.session.get(TestRecord, "t-HR-A")


def approve(requirement_id, skip=()):
    """Approve one item per person for ``requirement_id`` (as that person's reviewer)."""
    for ob in PersonObligation.query.filter_by(requirement_id=requirement_id).all():
        if ob.member_id in skip:
            continue
        now = datetime.now(timezone.utc)
        sub = PersonSubmission(id=f"s-{uuid.uuid4()}", obligation_id=ob.id, submitted_by=ob.member_id,
                               submitted_at=now, kind="file", review_status="pending")
        db.session.add(sub)
        db.session.flush()
        sub.review_status, sub.reviewed_by, sub.reviewed_at = "approved", ob.member_id, now
    db.session.flush()
    service.reconcile()
    db.session.commit()


def agent(app_ctx, name="Bot"):
    return team_service.create_member(name, f"{name.lower()}@example.com", "agent", actor=team_service.OPERATOR)


# --------------------------------------------------------------------------
# R1: the loader, isolation and orphaned tests
# --------------------------------------------------------------------------

@pytest.mark.parametrize("patch, message", [
    ({"policy_slugs": [{}]}, "policy_slugs must be a list of text values"),
    ({"policy_slugs": "all"}, "policy_slugs must be a list of text values"),
    ({"systems_by_role": {"sales": "crm"}}, "systems_by_role must map each job role to a list"),
    ({"systems_by_role": {"sales": [1]}}, "systems_by_role must map each job role to a list"),
    ({"applies_to": {"job_roles": "sales"}}, "applies_to.job_roles must be a list of text values"),
    ({"applies_to": {"person_roles": ["boss"]}}, "applies_to.person_roles must be a list"),
    ({"fields": [{"key": "a", "type": "choice", "choices": "x"}]}, "fields[].choices must be a list"),
    ({"fields": [{"key": "a", "type": "blob"}]}, "fields[].type must be one of"),
    ({"fields": [{"key": 5}]}, "fields[].key must be text"),
    ({"fields": [{"key": "a", "required": "yes"}]}, "fields[].required must be true or false"),
    ({"statement": ["x"]}, "statement must be text"),
    ({"test": {"control_id_short": 5}}, "test.control_id_short must be text"),
    ({"test": {"control_id_short": "X", "name": 3}}, "test.name must be text"),
    ({"test": {"control_id_short": "X", "per_system": "yes"}}, "test.per_system must be true or false"),
    ({"pass_rule": "anything"}, "pass_rule must be one of all_applicable_current"),
    ({"pass_rule": None}, "pass_rule must be one of all_applicable_current"),
])
def test_the_loader_refuses_a_rule_value_of_the_wrong_type(app_ctx, patch, message):
    result = import_dataset_file("people-requirements", "people-requirements.json",
                                 [{"id": "bad", "name": "Bad", **patch}])
    assert result.skipped == 1 and result.created == 0
    assert message in result.errors[0]
    assert db.session.get(PersonRequirement, "bad") is None


def test_a_refused_item_leaves_the_stored_requirement_unchanged(app_ctx):
    approve("nda")
    assert hr_a().execution_outcome == "success"
    counts = load_requirements([dict(r, pass_rule="anything") if r["id"] == "nda" else r for r in REQUIREMENTS])
    assert counts.skipped == 1
    assert "pass_rule" not in db.session.get(PersonRequirement, "nda").rules


def _poison(feeds):
    """A requirement stored with a rule document no loader would accept (a past or direct write)."""
    db.session.add(PersonRequirement(
        id="poison", name="Poison", phase="ongoing", kind="attestation", active=True,
        config={"subject": "policy_set", "policy_slugs": [{}], "test": {"control_id_short": feeds}}))
    db.session.commit()


def test_a_failing_requirement_is_skipped_by_the_rollup_and_the_reconcile(app_ctx):
    approve("nda")
    assert hr_a().execution_outcome == "success"
    _poison("NOPE")
    team_service.create_member("New Hire", "new@example.com", "member",
                               person={"job_role": "sales", "start_date": "2025-01-01"},
                               actor=team_service.OPERATOR)
    counts = service.reconcile(now=datetime.now(timezone.utc) + timedelta(days=30))  # must not raise
    db.session.commit()
    assert counts["skipped_requirements"] == 1
    db.session.expire_all()
    assert hr_a().execution_outcome == "failure"  # the new hire's NDA reached the test
    result = people_rollup.rollup(datetime.now(timezone.utc) + timedelta(days=31))  # must not raise
    assert result["written"] >= 0


def test_a_failing_requirement_fails_the_tests_it_feeds_and_stops_nothing_else(app_ctx):
    approve("nda")
    db.session.add(PersonRequirement(
        id="poison", name="Poison", phase="ongoing", kind="attestation", active=True,
        config={"subject": "policy_set", "policy_slugs": [{}], "test": {"control_id_short": "HR-A"}}))
    db.session.commit()
    team_service.create_member("New Hire", "new@example.com", "member",
                               person={"job_role": "sales", "start_date": "2025-01-01"},
                               actor=team_service.OPERATOR)
    result = people_rollup.rollup(datetime.now(timezone.utc) + timedelta(days=30))
    db.session.commit()
    db.session.expire_all()
    assert result["failed"] == 1
    assert hr_a().execution_outcome == "failure"  # HR-A fails closed: poison feeds it
    assert "requirement poison could not be evaluated" in hr_a().finding
    assert db.session.get(TestRecord, "t-HR-B").finding  # every other test is computed


def test_a_selector_change_fails_the_old_test_that_no_requirement_feeds_any_more(app_ctx):
    approve("nda")
    assert hr_a().execution_outcome == "success"
    load_requirements([dict(r, test={"control_id_short": "HR-A", "name": "Renamed"}) if r["id"] == "nda" else r
                       for r in REQUIREMENTS])
    service.reconcile(now=datetime.now(timezone.utc) + timedelta(days=30))
    db.session.commit()
    db.session.expire_all()
    test = hr_a()
    assert test.execution_outcome == "failure"
    assert test.finding.startswith("requirement nda could not be evaluated (it matches no test)")


def test_an_unknown_pass_rule_returns_the_test_to_pending(app_ctx):
    approve("nda")
    requirement = db.session.get(PersonRequirement, "nda")
    requirement.config = dict(requirement.config, pass_rule="anything")
    db.session.commit()
    service.reconcile(now=datetime.now(timezone.utc) + timedelta(days=30))
    db.session.commit()
    db.session.expire_all()
    assert hr_a().execution_outcome is None and hr_a().status == "pending"


def test_a_test_a_human_admin_set_not_applicable_is_not_cleared_or_written(app_ctx):
    approve("nda")
    test = hr_a()
    test.status = "not_applicable"
    db.session.commit()
    service.reconcile(now=datetime.now(timezone.utc) + timedelta(days=30))
    db.session.commit()
    db.session.expire_all()
    assert hr_a().status == "not_applicable"


# --------------------------------------------------------------------------
# R2: a rollup-owned test takes nothing from an API writer
# --------------------------------------------------------------------------

def _failing_hr_a():
    people_rollup.rollup(datetime.now(timezone.utc) + timedelta(days=2))
    db.session.commit()
    assert hr_a().execution_outcome == "failure"


def test_an_agent_cannot_record_an_execution_on_a_rollup_test(client, app_ctx):
    bot = agent(app_ctx)
    _failing_hr_a()
    response = client.post("/api/tests/t-HR-A/record-execution", headers=h(bot),
                           json={"outcome": "success", "finding": "4 of 4 applicable items current"})
    assert response.status_code == 409
    db.session.expire_all()
    assert hr_a().execution_outcome == "failure"


def test_a_batch_cannot_record_an_execution_on_a_rollup_test(client, app_ctx):
    bot = agent(app_ctx)
    _failing_hr_a()
    response = client.post("/api/tests/batch-record-execution", headers=h(bot),
                           json={"executions": [{"test_id": "t-HR-A", "outcome": "success"}]})
    body = response.get_json()
    assert body["failed"] == 1 and body["succeeded"] == 0
    db.session.expire_all()
    assert hr_a().execution_outcome == "failure"


@pytest.mark.parametrize("change", [
    {"status": "not_applicable"}, {"status": "passed"}, {"test_type": "auto_assessment"},
    {"control_id": "c-HR-B"}, {"execution_outcome": "success"}, {"name": "Other"},
    {"finding": "4 of 4 applicable items current"}, {"comment": "mine"},
])
def test_an_agent_cannot_change_a_rollup_test(client, app_ctx, change):
    bot = agent(app_ctx)
    _failing_hr_a()
    before = {key: getattr(hr_a(), key) for key in change}
    response = client.put("/api/tests/t-HR-A", headers=h(bot), json=change)
    assert response.status_code == 409, response.get_data(as_text=True)
    db.session.expire_all()
    assert {key: getattr(hr_a(), key) for key in change} == before


def test_a_human_who_is_not_a_compliance_admin_cannot_set_a_rollup_test_not_applicable(client, app_ctx):
    manager = app_ctx.people["manager"]
    _failing_hr_a()
    response = client.put("/api/tests/t-HR-A", headers=h(manager), json={"status": "not_applicable"})
    assert response.status_code == 409
    db.session.expire_all()
    assert hr_a().status != "not_applicable"


def test_a_human_compliance_admin_sets_a_rollup_test_not_applicable_and_the_rollup_respects_it(client, app_ctx):
    admin = app_ctx.people["admin"]
    _failing_hr_a()
    response = client.put("/api/tests/t-HR-A", headers=h(admin), json={"status": "not_applicable"})
    assert response.status_code == 200, response.get_data(as_text=True)
    people_rollup.rollup(datetime.now(timezone.utc) + timedelta(days=3))
    db.session.commit()
    db.session.expire_all()
    assert hr_a().status == "not_applicable"
    # the admin may restore it; it is not freed for any other writer
    response = client.put("/api/tests/t-HR-A", headers=h(admin), json={"status": "pending"})
    assert response.status_code == 200
    response = client.put("/api/tests/t-HR-A", headers=h(admin), json={"execution_outcome": "success"})
    assert response.status_code == 409


def test_a_rollup_test_cannot_be_deleted_through_the_api(client, app_ctx):
    admin = app_ctx.people["admin"]
    bot = agent(app_ctx)
    _failing_hr_a()
    for member in (bot, admin):
        assert client.delete("/api/tests/t-HR-A", headers=h(member)).status_code == 409
    assert db.session.get(TestRecord, "t-HR-A") is not None


def test_an_unrelated_column_of_a_rollup_test_and_other_tests_stay_writable(client, app_ctx):
    bot = agent(app_ctx)
    _failing_hr_a()
    assert client.put("/api/tests/t-HR-A", headers=h(bot), json={"question": "Is it current?"}).status_code == 200
    db.session.add(Control(id="c-free", name="Free", category="security", control_id_short="FREE-A"))
    db.session.add(TestRecord(id="t-free", control_id="c-free", name="Free", test_type="self_assessment",
                              status="pending"))
    db.session.commit()
    assert client.post("/api/tests/t-free/record-execution", headers=h(bot),
                       json={"outcome": "success"}).status_code == 200
    assert client.put("/api/tests/t-free", headers=h(bot), json={"status": "not_applicable"}).status_code == 200
    assert client.delete("/api/tests/t-free", headers=h(bot)).status_code == 200


def test_a_test_the_rollup_wrote_stays_owned_when_no_requirement_feeds_it(app_ctx):
    approve("nda")
    test = hr_a()
    assert test.comment == people_rollup.COMMENT
    assert people_rollup.owns(test)
    db.session.get(PersonRequirement, "nda").active = False
    db.session.commit()
    assert people_rollup.owns(test)


# --------------------------------------------------------------------------
# R5: one pending submission, a per-person budget, a narrow rollup
# --------------------------------------------------------------------------

def _post(client, member, item, body=None):
    return client.post(f"/api/me/obligations/{item.id}/submissions", headers=h(member),
                       json=body or {"accepted": True, "fields": {"account_email": "a@example.com"}})


def test_a_second_submission_for_an_item_waits_for_the_first_review(client, app_ctx):
    sales, manager = app_ctx.people["sales"], app_ctx.people["manager"]
    item = obligation(sales, "mfa", "crm")
    first = _post(client, sales, item)
    assert first.status_code == 201 and first.get_json()["submission"]["review_status"] == "pending"
    again = _post(client, sales, item)
    assert again.status_code == 409
    assert PersonSubmission.query.filter_by(obligation_id=item.id).count() == 1
    review = client.post(f"/api/submissions/{first.get_json()['submission']['id']}/review", headers=h(manager),
                         json={"decision": "reject", "note": "wrong account"})
    assert review.status_code == 200
    assert _post(client, sales, item).status_code == 201


def test_a_person_may_have_one_pending_submission_for_each_item(client, app_ctx):
    engineer = app_ctx.people["engineer"]
    first = _post(client, engineer, obligation(engineer, "mfa", "git"))
    second = _post(client, engineer, obligation(engineer, "mfa", "cloud"))
    assert first.status_code == 201 and second.status_code == 201


def test_the_daily_submission_count_is_limited(app_ctx, monkeypatch):
    engineer = app_ctx.people["engineer"]
    monkeypatch.setattr(service, "MAX_SUBMISSIONS_PER_DAY", 2)
    data = {"accepted": True, "fields": {"account_email": "a@example.com"}}
    service.submit(engineer, engineer, obligation(engineer, "mfa", "git"), data)
    service.submit(engineer, engineer, obligation(engineer, "mfa", "cloud"), data)
    with pytest.raises(service.PeopleError) as caught:
        service.submit(engineer, engineer, obligation(engineer, "policies", "policies"), {"accepted": True})
    assert caught.value.status == 429
    assert PersonSubmission.query.filter_by(submitted_by=engineer.id).count() == 2


def test_the_daily_file_bytes_are_limited(app_ctx, monkeypatch):
    sales = app_ctx.people["sales"]
    monkeypatch.setattr(service, "MAX_SUBMISSION_BYTES_PER_DAY", 4)
    with pytest.raises(service.PeopleError) as caught:
        service.submit(sales, sales, obligation(sales, "nda"), {"accepted": True, **FILE})  # 5 bytes
    assert caught.value.status == 429
    assert PersonSubmission.query.count() == 0


def test_the_total_file_bytes_of_a_person_are_limited(app_ctx, monkeypatch):
    sales, manager = app_ctx.people["sales"], app_ctx.people["manager"]
    monkeypatch.setattr(service, "MAX_SUBMISSION_BYTES_TOTAL", 8)
    item = obligation(sales, "nda")
    first = service.submit(sales, sales, item, {"accepted": True, **FILE})
    service.review(manager, first, "reject", "unreadable")
    db.session.commit()
    with pytest.raises(service.PeopleError) as caught:
        service.submit(sales, sales, item, {"accepted": True, **FILE})
    assert caught.value.status == 429


def test_the_budget_counts_only_the_submitters_own_submissions(app_ctx, monkeypatch):
    sales, engineer = app_ctx.people["sales"], app_ctx.people["engineer"]
    monkeypatch.setattr(service, "MAX_SUBMISSIONS_PER_DAY", 1)
    service.submit(sales, sales, obligation(sales, "mfa", "crm"),
                   {"accepted": True, "fields": {"account_email": "a@example.com"}})
    service.submit(engineer, engineer, obligation(engineer, "mfa", "git"),
                   {"accepted": True, "fields": {"account_email": "b@example.com"}})
    assert PersonSubmission.query.count() == 2


def _record_requirements(monkeypatch):
    seen = []
    original = people_rollup._requirement_entries

    def recorder(service_module, requirement, *args, **kwargs):
        seen.append(requirement.id)
        return original(service_module, requirement, *args, **kwargs)

    monkeypatch.setattr(people_rollup, "_requirement_entries", recorder)
    return seen


def test_a_submission_rolls_up_only_the_tests_its_requirement_feeds(app_ctx, monkeypatch):
    sales = app_ctx.people["sales"]
    seen = _record_requirements(monkeypatch)
    service.submit(sales, sales, obligation(sales, "nda"), {"accepted": True, **FILE})
    assert seen == ["nda"]


def test_a_scoped_rollup_still_counts_every_requirement_that_feeds_the_same_test(app_ctx, monkeypatch):
    sales = app_ctx.people["sales"]
    load_requirements(REQUIREMENTS + [dict(REQUIREMENTS[0], id="nda2", name="Second agreement")])
    service.reconcile()
    db.session.commit()
    seen = _record_requirements(monkeypatch)
    submission = service.submit(sales, sales, obligation(sales, "nda"), {"accepted": True, **FILE})
    service.review(app_ctx.people["manager"], submission, "approve")
    assert set(seen) == {"nda", "nda2"}
    # nda2 is still outstanding for everyone, so the shared test cannot pass
    assert hr_a().execution_outcome != "success"


def test_the_scoped_rollup_gives_the_same_result_as_the_full_one(app_ctx):
    sales, manager = app_ctx.people["sales"], app_ctx.people["manager"]
    submission = service.submit(sales, sales, obligation(sales, "nda"), {"accepted": True, **FILE})
    service.review(manager, submission, "approve")
    db.session.commit()
    scoped = (hr_a().execution_outcome, hr_a().finding)
    people_rollup.rollup(datetime.now(timezone.utc))
    db.session.commit()
    assert (hr_a().execution_outcome, hr_a().finding) == scoped

