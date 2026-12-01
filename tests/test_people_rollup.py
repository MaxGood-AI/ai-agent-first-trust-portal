"""Rolling per-person items up into the tests: counts only, diff-only, per system."""

import base64
from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from app.config import TestConfig
from app.models import Evidence, PersonRequirement, TestRecord, db
from app.services import people_rollup
from app.services import people_service as service
from tests.people_support import REQUIREMENTS, add_policy, add_tests, load_requirements, make_world, obligation


@pytest.fixture
def world():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        load_requirements()
        add_tests()
        add_policy()
        people = make_world()
        service.reconcile()
        db.session.commit()
        yield people
        db.session.remove()
        db.drop_all()


def undated(finding):
    """The finding without its ``last run`` date, which is the run's UTC date (today, or yesterday when the
    rollup ran before midnight UTC and this check after it)."""
    counts, _, day = (finding or "").rpartition("; last run ")
    today = datetime.now(timezone.utc).date()
    assert day in {today.isoformat(), (today - timedelta(days=1)).isoformat()}, finding
    return counts


def approve(world, member, requirement_id, subject="", **data):
    item = obligation(member, requirement_id, subject)
    submission = service.submit(member, member, item, {"accepted": True, **data})
    if submission.review_status == "pending":
        service.review(world["admin"], submission, "approve")
    db.session.commit()
    return item


def nda_file():
    return {"file_base64": base64.b64encode(b"x").decode(), "file_name": "n.pdf", "file_mime_type": "application/pdf"}


def test_a_late_item_fails_the_test_and_a_complete_set_passes_it(world):
    test = db.session.get(TestRecord, "t-HR-A")
    # the items are due on the start date (2026-01-01): everyone is overdue
    assert (test.execution_outcome, test.status) == ("failure", "failed")
    assert undated(test.finding) == "0 of 4 applicable items current; 4 overdue"
    for key in ("admin", "manager", "sales", "engineer"):
        approve(world, world[key], "nda", **nda_file())
    db.session.refresh(test)
    assert (test.execution_outcome, test.status, test.evidence_status) == ("success", "passed", "submitted")
    assert undated(test.finding) == "4 of 4 applicable items current (1 self-attested)"
    assert test.comment == people_rollup.COMMENT
    assert test.due_at is None


def test_findings_and_evidence_never_name_people(world):
    approve(world, world["sales"], "nda", **nda_file())
    texts = [t.finding or "" for t in TestRecord.query.all()] + [e.description or "" for e in Evidence.query.all()]
    names = ("Ada", "Max", "Sam", "Eve", "example.com")
    assert not any(name in text for text in texts for name in names)
    evidence = Evidence.query.filter_by(collector_name=people_rollup.COLLECTOR_NAME).all()
    assert evidence and all(e.evidence_type == "automated" and e.file_data is None for e in evidence)


def test_a_rollup_of_unchanged_data_writes_nothing(world):
    approve(world, world["sales"], "nda", **nda_file())
    test = db.session.get(TestRecord, "t-HR-A")
    executed = test.last_executed_at
    before_evidence = Evidence.query.count()
    result = people_rollup.rollup()
    db.session.commit()
    assert result["written"] == 0
    assert Evidence.query.count() == before_evidence
    assert db.session.get(TestRecord, "t-HR-A").last_executed_at == executed


def test_per_system_requirements_feed_the_test_of_their_system(world):
    approve(world, world["sales"], "mfa", "crm", fields={"account_email": "s@example.com"})
    crm = db.session.get(TestRecord, "t-AUTH-A-crm")
    git = db.session.get(TestRecord, "t-AUTH-A-git")
    assert (crm.execution_outcome, undated(crm.finding)) == ("success", "1 of 1 applicable items current")
    assert crm.due_at is not None
    expected = "0 of 1 applicable items current; 1 not yet due"
    assert (git.execution_outcome, undated(git.finding)) == (None, expected)
    assert (git.status, git.evidence_status) == ("pending", "missing")
    cloud = db.session.get(TestRecord, "t-AUTH-A-cloud")
    approve(world, world["engineer"], "mfa", "cloud", fields={"account_email": "e@example.com"})
    db.session.refresh(cloud)
    assert cloud.execution_outcome == "success"


def test_not_yet_due_and_pending_items_do_not_fail_the_test(world):
    sales = world["sales"]
    sales.start_date = (datetime.now(timezone.utc) + timedelta(days=30)).date()
    engineer = world["engineer"]
    engineer.start_date = sales.start_date
    db.session.commit()
    # new obligations (a person added now) are due at the start date, so not overdue
    service.apply_person_fields(sales, {"systems": ["crm", "git"]})
    db.session.flush()
    service.reconcile()
    db.session.commit()
    git = db.session.get(TestRecord, "t-AUTH-A-git")
    expected = "0 of 2 applicable items current; 2 not yet due"
    assert (git.execution_outcome, undated(git.finding)) == (None, expected)
    submission = service.submit(sales, sales, obligation(sales, "mfa", "crm"),
                                {"accepted": True, "fields": {"account_email": "s@example.com"}})
    assert submission.review_status == "pending"
    crm = db.session.get(TestRecord, "t-AUTH-A-crm")
    assert undated(crm.finding) == "0 of 1 applicable items current; 1 awaiting review"
    assert crm.execution_outcome is None and crm.status == "pending"


def test_expiry_turns_a_passing_test_to_failure(world):
    for key in ("admin", "manager", "sales", "engineer"):
        approve(world, world[key], "policies", "policies")
    test = db.session.get(TestRecord, "t-HR-B")
    assert test.execution_outcome == "success"
    add_policy("p2", "1.0", effective=datetime.now(timezone.utc) - timedelta(days=40))
    service.reconcile()
    db.session.commit()
    db.session.refresh(test)
    assert test.execution_outcome == "success"  # the deadline is 30 days after the later of change and acknowledgement
    service.reconcile(datetime.now(timezone.utc) + timedelta(days=31))
    db.session.commit()
    db.session.refresh(test)
    assert test.execution_outcome == "failure" and "4 overdue" in test.finding


def test_no_applicable_item_leaves_a_test_nobody_fed_alone(world):
    test = db.session.get(TestRecord, "t-IT-A")
    test.execution_outcome, test.finding, test.comment = "success", "set by a person", "recorded by a person"
    items = [dict(r, applies_to={"job_roles": ["nobody"]}) if r["id"] == "device" else r for r in REQUIREMENTS]
    load_requirements(items)
    service.reconcile()
    db.session.commit()
    db.session.refresh(test)
    assert (test.execution_outcome, test.finding) == ("success", "set by a person")


def test_no_applicable_item_returns_a_fed_test_to_pending(world):
    test = db.session.get(TestRecord, "t-IT-A")
    test.execution_outcome, test.status, test.execution_status = "success", "passed", "completed"
    items = [dict(r, applies_to={"job_roles": ["nobody"]}) if r["id"] == "device" else r for r in REQUIREMENTS]
    load_requirements(items)
    service.reconcile()
    db.session.commit()
    db.session.refresh(test)
    assert test.execution_outcome is None and test.status == "pending"
    assert test.finding.startswith("no applicable items as of ")


def test_auto_assessment_and_not_applicable_tests_are_never_written(world):
    hr_a = db.session.get(TestRecord, "t-HR-A")
    hr_a.test_type = "auto_assessment"
    hr_a.execution_outcome = hr_a.comment = None  # a test the rollup never wrote
    db.session.commit()
    service.reconcile()
    db.session.commit()
    db.session.refresh(hr_a)
    assert hr_a.execution_outcome is None
    hr_a.test_type, hr_a.status = "self_assessment", "not_applicable"
    db.session.commit()
    service.reconcile()
    db.session.commit()
    db.session.refresh(hr_a)
    assert hr_a.execution_outcome is None


def test_two_requirements_can_feed_one_test_and_a_departed_person_drops_out(world):
    items = [dict(r) for r in REQUIREMENTS]
    for item in items:
        if item["id"] == "device":
            item["test"] = {"control_id_short": "HR-A"}
    load_requirements(items)
    service.reconcile()
    db.session.commit()
    test = db.session.get(TestRecord, "t-HR-A")
    assert test.finding.startswith("0 of 8 applicable items current")
    world["engineer"].is_active = False
    db.session.commit()
    service.reconcile()
    db.session.commit()
    db.session.refresh(test)
    assert test.finding.startswith("0 of 6 applicable items current")


def test_unsupported_pass_rule_is_refused_by_the_loader(world):
    """A pushed requirement with an unknown pass rule is skipped; the stored rule stands, never a pass."""
    items = [dict(r, pass_rule="majority") if r["id"] == "nda" else r for r in REQUIREMENTS]
    load_requirements(items)
    requirement = db.session.get(PersonRequirement, "nda")
    assert requirement.rules.get("pass_rule", "all_applicable_current") == "all_applicable_current"
    test = db.session.get(TestRecord, "t-HR-A")
    test.execution_outcome = None
    db.session.commit()
    service.reconcile()
    db.session.commit()
    db.session.refresh(test)
    assert test.execution_outcome == "failure"
