"""Per-person compliance, round 4: the tests-dataset sync, savepoints, fail-closed isolation, join names.

Each test asserts the fixed behaviour of one review finding:

- F1: a sync of ``tests.json`` leaves the columns the rollup writes alone on a test the rollup owns, and
  the rollup owns a ``COMMENT`` test whatever its type.
- F2: the people pages and API confirm that a committed submission exists before they report success.
- F3: a requirement that cannot be evaluated fails the tests it feeds; a stored requirement the loader
  would refuse is caught by the reconcile and the rollup.
- F4: renaming the control id or system short name a selector joins on is refused (409) unless a human
  compliance admin does it, and an orphaned test of an active requirement fails.
- F6: a submitter makes at most 100 submissions in any 24 hours.
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from app.config import TestConfig
from app.models import Control, PersonRequirement, PersonSubmission, System, TeamMember, TestRecord, db
from app.services import people_rollup
from app.services import people_service as service
from app.services import team_service
from app.services.evidence_import import import_dataset_file
from tests.people_support import add_policy, add_tests, load_requirements, make_world, obligation

LATER = timedelta(days=30)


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


def h(member):
    return {"X-API-Key": member.issued_api_key}


def hr_a():
    return db.session.get(TestRecord, "t-HR-A")


def fail_hr_a():
    """Overdue items make the NDA test fail (a stored, rollup-written result)."""
    people_rollup.rollup(datetime.now(timezone.utc) + LATER)
    db.session.commit()
    db.session.expire_all()
    assert hr_a().execution_outcome == "failure"


def agent(name="Bot"):
    return team_service.create_member(name, f"{name.lower()}@example.com", "agent", actor=team_service.OPERATOR)


def poison(requirement_id="poison", control="HR-A", **rules):
    """A stored requirement no loader would accept (stored by an earlier release or written directly)."""
    config = {"subject": "once", "test": {"control_id_short": control}}
    config.update(rules)
    db.session.add(PersonRequirement(id=requirement_id, name="Poison", phase="ongoing", kind="attestation",
                                     active=True, config=config))
    db.session.commit()


# --------------------------------------------------------------------------
# F1: a tests.json sync takes nothing of a rollup-owned test
# --------------------------------------------------------------------------

def _import_tests(item):
    result = import_dataset_file("tests", "tests.json", [item])
    db.session.commit()
    db.session.expire_all()
    return result


def test_a_tests_sync_cannot_take_over_a_rollup_test(app_ctx):
    fail_hr_a()
    result = _import_tests({"id": "t-HR-A", "control_id": "c-HR-A", "name": "Test HR-A",
                            "test_type": "auto_assessment", "status": "success", "question": "Asked by the sync"})
    assert result.updated == 1
    test = hr_a()
    assert (test.test_type, test.status, test.execution_outcome) == ("self_assessment", "failed", "failure")
    assert test.comment == people_rollup.COMMENT
    assert test.question == "Asked by the sync"  # the other columns still import
    people_rollup.rollup(datetime.now(timezone.utc) + 3 * LATER)
    db.session.commit()
    db.session.expire_all()
    assert hr_a().execution_outcome == "failure"


def test_a_tests_sync_keeps_the_rollup_columns_of_a_status_only_change(app_ctx):
    fail_hr_a()
    finding = hr_a().finding
    _import_tests({"id": "t-HR-A", "control_id": "c-HR-A", "name": "Test HR-A", "test_type": "self_assessment",
                   "status": "success", "comment": "mine", "finding": "all good"})
    assert (hr_a().status, hr_a().comment, hr_a().finding) == ("failed", people_rollup.COMMENT, finding)


def test_a_tests_sync_still_creates_and_updates_an_unowned_test(app_ctx):
    _import_tests({"id": "t-new", "control_id": "c-HR-A", "name": "New", "test_type": "auto_assessment",
                   "status": "success"})
    created = db.session.get(TestRecord, "t-new")
    assert (created.test_type, created.status) == ("auto_assessment", "passed")
    _import_tests({"id": "t-new", "control_id": "c-HR-A", "name": "New", "test_type": "auto_assessment",
                   "status": "failure"})
    assert db.session.get(TestRecord, "t-new").status == "failed"


def test_the_rollup_owns_a_comment_test_whatever_its_type(app_ctx):
    test = hr_a()
    test.test_type, test.comment = "auto_assessment", people_rollup.COMMENT
    db.session.commit()
    assert people_rollup.owns(test)
    assert people_rollup.write_refusal(test, {"status": "passed"}, agent()) == people_rollup.OWNED_MESSAGE


def test_a_comment_test_whose_type_changed_is_failed_and_returned_to_its_type(app_ctx):
    fail_hr_a()
    test = hr_a()
    test.test_type = "auto_assessment"  # a write that bypassed the API and the sync
    db.session.commit()
    people_rollup.rollup(datetime.now(timezone.utc) + LATER)
    db.session.commit()
    db.session.expire_all()
    assert hr_a().test_type == "self_assessment"
    assert hr_a().execution_outcome == "failure"
    assert "requirement nda could not be evaluated" in hr_a().finding


# --------------------------------------------------------------------------
# F2: a database error is isolated in a savepoint; success is confirmed
# --------------------------------------------------------------------------

def test_a_savepoint_rolls_back_only_the_failed_requirement(app_ctx):
    marker = Control(id="c-marker", name="Marker", category="security", control_id_short="MARK-A")

    def action():
        db.session.add(marker)
        db.session.flush()
        raise RuntimeError("boom")

    ok, error = people_rollup.guarded(action)
    assert ok is False and isinstance(error, RuntimeError)
    assert db.session.get(Control, "c-marker") is None
    assert people_rollup.guarded(lambda: 7) == (True, 7)


def test_confirm_stored_refuses_a_missing_submission(app_ctx):
    with pytest.raises(service.PeopleError) as caught:
        service.confirm_stored("never-stored")
    assert caught.value.status == 503


def _lose_commits(monkeypatch):
    """A commit that keeps nothing, the way a silent rollback does."""
    monkeypatch.setattr(db.session, "commit", db.session.rollback)


def test_the_page_does_not_report_a_submission_the_commit_lost(app_ctx, monkeypatch):
    from tests.conftest import login

    sales = app_ctx.people["sales"]
    item_id = obligation(sales, "nda").id
    browser = app_ctx.test_client()
    login(browser, sales)
    _lose_commits(monkeypatch)
    response = browser.post(f"/me/items/{item_id}/submit",
                            data={"accepted": "true", "file": (__import__("io").BytesIO(b"Hello"), "n.txt")},
                            content_type="multipart/form-data")
    monkeypatch.undo()
    assert response.status_code == 302
    with browser.session_transaction() as sess:
        flashes = [tuple(flash) for flash in sess.get("_flashes", [])]
    assert ("success", "Submitted. Thank you.") not in flashes
    assert any(category == "error" and "not saved" in message for category, message in flashes), flashes
    assert PersonSubmission.query.filter_by(obligation_id=item_id).count() == 0


def test_the_api_does_not_answer_success_for_a_submission_the_commit_lost(app_ctx, monkeypatch):
    sales = app_ctx.people["sales"]
    item_id = obligation(sales, "nda").id
    _lose_commits(monkeypatch)
    response = app_ctx.test_client().post(
        f"/api/me/obligations/{item_id}/submissions", headers=h(sales),
        json={"accepted": True, "file_base64": "SGVsbG8=", "file_name": "n.txt", "file_mime_type": "text/plain"})
    monkeypatch.undo()
    assert response.status_code == 503
    assert PersonSubmission.query.filter_by(obligation_id=item_id).count() == 0


# --------------------------------------------------------------------------
# F3: fail closed
# --------------------------------------------------------------------------

def test_a_stored_selector_name_list_fails_its_tests_and_stops_nothing_else(app_ctx):
    poison(test={"control_id_short": "HR-A", "name": ["x"]})
    counts = service.reconcile(now=datetime.now(timezone.utc) + LATER)  # must not raise
    db.session.commit()
    db.session.expire_all()
    assert counts["skipped_requirements"] == 1
    assert counts["rollup"]["failed"] == 1
    assert hr_a().execution_outcome == "failure"
    assert hr_a().finding.startswith("requirement poison could not be evaluated; last run ")
    assert db.session.get(TestRecord, "t-HR-B").finding  # every other test is computed


def test_a_scoped_rollup_and_a_submission_survive_a_faulty_stored_requirement(app_ctx):
    poison(test={"control_id_short": "HR-A", "name": ["x"]})
    sales = app_ctx.people["sales"]
    item = obligation(sales, "mfa", "crm")
    response = app_ctx.test_client().post(
        f"/api/me/obligations/{item.id}/submissions", headers=h(sales),
        json={"accepted": True, "fields": {"account_email": "a@example.com"}})
    assert response.status_code == 201, response.get_data(as_text=True)
    assert PersonSubmission.query.filter_by(obligation_id=item.id).count() == 1


def test_the_reconcile_revalidates_a_stored_requirement(app_ctx):
    poison("typed", control="HR-B", policy_slugs=[{}])
    counts = service.reconcile()
    assert counts["skipped_requirements"] == 1
    db.session.commit()
    db.session.expire_all()
    assert db.session.get(TestRecord, "t-HR-B").execution_outcome == "failure"
    assert "requirement typed could not be evaluated" in db.session.get(TestRecord, "t-HR-B").finding


def test_a_requirement_that_cannot_name_its_tests_fails_the_orphaned_test(app_ctx):
    fail_hr_a()
    requirement = db.session.get(PersonRequirement, "nda")
    requirement.config = dict(requirement.config, test={"control_id_short": ["HR-A"]})
    db.session.commit()
    people_rollup.rollup(datetime.now(timezone.utc) + LATER)
    db.session.commit()
    db.session.expire_all()
    assert hr_a().execution_outcome == "failure"
    assert "requirement nda could not be evaluated" in hr_a().finding


def test_a_repaired_requirement_returns_its_tests_to_their_computed_result(app_ctx):
    poison(test={"control_id_short": "HR-A", "name": ["x"]})
    people_rollup.rollup(datetime.now(timezone.utc) + LATER)
    db.session.commit()
    db.session.get(PersonRequirement, "poison").active = False
    db.session.commit()
    people_rollup.rollup(datetime.now(timezone.utc) + LATER)
    db.session.commit()
    db.session.expire_all()
    assert "could not be evaluated" not in (hr_a().finding or "")


def test_a_database_error_in_one_requirement_is_rolled_back_with_its_savepoint(app_ctx, monkeypatch):
    original = people_rollup._requirement_entries

    def entries(service_module, requirement, *args, **kwargs):
        if requirement.id == "policies":
            raise RuntimeError("simulated failure")
        return original(service_module, requirement, *args, **kwargs)

    monkeypatch.setattr(people_rollup, "_requirement_entries", entries)
    result = people_rollup.rollup(datetime.now(timezone.utc) + LATER)
    db.session.commit()
    assert result["failed"] == 1
    assert db.session.get(TestRecord, "t-HR-B").execution_outcome == "failure"
    assert "requirement policies could not be evaluated" in db.session.get(TestRecord, "t-HR-B").finding
    assert hr_a().finding  # the others are computed


# --------------------------------------------------------------------------
# F4: the names a selector joins on
# --------------------------------------------------------------------------

def test_an_agent_cannot_rename_a_control_a_selector_names(app_ctx):
    bot = agent()
    fail_hr_a()
    client = app_ctx.test_client()
    response = client.put("/api/controls/c-HR-A", headers=h(bot), json={"control_id_short": "HR-A-OLD"})
    assert response.status_code == 409
    assert db.session.get(Control, "c-HR-A").control_id_short == "HR-A"
    assert client.put("/api/controls/c-HR-A", headers=h(bot), json={"name": "Renamed"}).status_code == 200
    assert client.put("/api/controls/c-HR-A", headers=h(bot), json={"control_id_short": "HR-A"}).status_code == 200


def test_a_human_compliance_admin_renames_a_control_a_selector_names(app_ctx):
    admin = app_ctx.people["admin"]
    response = app_ctx.test_client().put("/api/controls/c-HR-A", headers=h(admin),
                                         json={"control_id_short": "HR-A-NEW"})
    assert response.status_code == 200
    assert db.session.get(Control, "c-HR-A").control_id_short == "HR-A-NEW"


def test_a_control_no_selector_names_is_renamed_by_an_agent(app_ctx):
    db.session.add(Control(id="c-free", name="Free", category="security", control_id_short="FREE-A"))
    db.session.commit()
    response = app_ctx.test_client().put("/api/controls/c-free", headers=h(agent()),
                                         json={"control_id_short": "FREE-B"})
    assert response.status_code == 200


def test_an_agent_cannot_rename_a_system_a_per_system_test_uses(app_ctx):
    bot = agent()
    response = app_ctx.test_client().put("/api/systems/s-git", headers=h(bot), json={"short_name": "git2"})
    assert response.status_code == 409
    assert db.session.get(System, "s-git").short_name == "git"
    assert app_ctx.test_client().put("/api/systems/s-git", headers=h(bot),
                                     json={"name": "Git host"}).status_code == 200


def test_an_agent_cannot_rename_a_system_a_person_uses(app_ctx):
    db.session.add(System(id="s-lab", name="Lab", short_name="lab"))
    sales = app_ctx.people["sales"]
    sales.systems = ["lab"]
    db.session.commit()
    bot = agent()
    client = app_ctx.test_client()
    assert client.put("/api/systems/s-lab", headers=h(bot), json={"short_name": "lab2"}).status_code == 409
    assert client.put("/api/systems/s-lab", headers=h(app_ctx.people["admin"]),
                      json={"short_name": "lab2"}).status_code == 200


def test_an_unused_system_is_renamed_by_an_agent(app_ctx):
    db.session.add(System(id="s-spare", name="Spare", short_name="spare"))
    db.session.commit()
    assert app_ctx.test_client().put("/api/systems/s-spare", headers=h(agent()),
                                     json={"short_name": "spare2"}).status_code == 200


def test_an_orphaned_test_of_an_active_requirement_fails_instead_of_clearing(app_ctx):
    fail_hr_a()
    db.session.get(Control, "c-HR-A").control_id_short = "HR-A-OLD"  # a rename that bypassed the API
    db.session.commit()
    people_rollup.rollup(datetime.now(timezone.utc) + LATER)
    db.session.commit()
    db.session.expire_all()
    assert hr_a().execution_outcome == "failure"
    assert hr_a().finding.startswith("requirement nda could not be evaluated (it matches no test)")


def test_an_orphaned_test_of_a_deactivated_requirement_returns_to_pending(app_ctx):
    fail_hr_a()
    db.session.get(PersonRequirement, "nda").active = False
    db.session.commit()
    people_rollup.rollup(datetime.now(timezone.utc) + LATER)
    db.session.commit()
    db.session.expire_all()
    assert hr_a().execution_outcome is None and hr_a().status == "pending"


# --------------------------------------------------------------------------
# F6: the daily submission count
# --------------------------------------------------------------------------

def test_the_daily_submission_count_is_100(app_ctx):
    assert service.MAX_SUBMISSIONS_PER_DAY == 100
    assert service.MAX_SUBMISSION_BYTES_PER_DAY == 30 * 1024 * 1024
    assert service.MAX_SUBMISSION_BYTES_TOTAL == 200 * 1024 * 1024


def test_the_hundred_and_first_submission_in_a_day_is_refused(app_ctx):
    sales = app_ctx.people["sales"]
    item = obligation(sales, "nda")
    now = datetime.now(timezone.utc)
    for index in range(service.MAX_SUBMISSIONS_PER_DAY - 1):
        db.session.add(PersonSubmission(id=f"s-{uuid.uuid4()}", obligation_id=item.id, submitted_by=sales.id,
                                        submitted_at=now - timedelta(hours=1), kind="file",
                                        review_status="approved", reviewed_by=sales.id, reviewed_at=now))
    db.session.commit()
    data = {"accepted": True, "file_base64": "SGVsbG8=", "file_name": "n.txt", "file_mime_type": "text/plain"}
    service.submit(sales, sales, item, data)  # the 100th is accepted
    db.session.commit()
    sub = PersonSubmission.query.filter_by(obligation_id=item.id, review_status="pending").one()
    sub.review_status, sub.reviewed_by, sub.reviewed_at = "approved", sales.id, now
    db.session.commit()
    with pytest.raises(service.PeopleError) as caught:
        service.submit(sales, sales, item, data)
    assert caught.value.status == 429
    db.session.rollback()
    assert db.session.get(TeamMember, sales.id) is not None


# --------------------------------------------------------------------------
# Round 2: the identity of an owned test, deletes, dataset syncs and logging
# --------------------------------------------------------------------------

def _name_selector():
    requirement = db.session.get(PersonRequirement, "nda")
    requirement.config = dict(requirement.config, test={"control_id_short": "HR-A", "name": "Test HR-A"})
    db.session.commit()


def _later_rollup(days=3):
    people_rollup.rollup(datetime.now(timezone.utc) + timedelta(days=days))
    db.session.commit()
    db.session.expire_all()


def test_a_tests_sync_cannot_rename_an_owned_test(app_ctx):
    _name_selector()
    fail_hr_a()
    _import_tests({"id": "t-HR-A", "control_id": "c-HR-A", "name": "Renamed"})
    assert hr_a().name == "Test HR-A"
    _later_rollup()
    assert hr_a().execution_outcome == "failure"


def test_a_tests_sync_cannot_move_an_owned_test_to_another_control(app_ctx):
    fail_hr_a()
    _import_tests({"id": "t-HR-A", "control_id": "c-HR-B", "name": "Test HR-A"})
    assert hr_a().control_id == "c-HR-A"
    _later_rollup()
    assert hr_a().execution_outcome == "failure"


def test_a_tests_sync_cannot_move_a_per_system_test_to_another_system(app_ctx):
    _later_rollup(60)
    _import_tests({"id": "t-AUTH-A-crm", "control_id": "c-AUTH-A", "name": "MFA", "system": {"id": "s-git"}})
    assert db.session.get(TestRecord, "t-AUTH-A-crm").system_id == "s-crm"


def test_an_owned_test_renamed_behind_the_api_fails_instead_of_clearing(app_ctx):
    _name_selector()
    fail_hr_a()
    hr_a().name = "Renamed"
    db.session.commit()
    _later_rollup()
    assert hr_a().execution_outcome == "failure"
    assert "it matches no test" in hr_a().finding


def test_a_per_system_test_whose_system_is_gone_fails_instead_of_clearing(app_ctx):
    _later_rollup(60)
    test = db.session.get(TestRecord, "t-AUTH-A-crm")
    assert test.execution_outcome == "failure"
    test.system_id = None
    db.session.commit()
    _later_rollup(61)
    test = db.session.get(TestRecord, "t-AUTH-A-crm")
    assert test.execution_outcome == "failure" and "it matches no test" in test.finding


def test_an_agent_cannot_delete_a_system_or_control_the_rollup_joins_on(app_ctx):
    bot = agent()
    client = app_ctx.test_client()
    assert client.delete("/api/systems/s-crm", headers=h(bot)).status_code == 409
    assert client.delete("/api/controls/c-HR-A", headers=h(bot)).status_code == 409
    assert db.session.get(System, "s-crm") is not None and db.session.get(Control, "c-HR-A") is not None
    db.session.add(System(id="s-spare", name="Spare", short_name="spare"))
    db.session.commit()
    assert client.delete("/api/systems/s-spare", headers=h(bot)).status_code == 200


def test_a_systems_sync_keeps_the_short_name_of_a_system_in_use(app_ctx):
    _later_rollup(60)
    import_dataset_file("systems", "systems.json", [{"id": "s-crm", "name": "CRM host", "short_name": "crm-new"}])
    db.session.add(System(id="s-spare", name="Spare", short_name="spare"))
    db.session.commit()
    import_dataset_file("systems", "systems.json", [{"id": "s-spare", "name": "Spare", "short_name": "spare2"}])
    db.session.commit()
    db.session.expire_all()
    assert db.session.get(System, "s-crm").short_name == "crm"
    assert db.session.get(System, "s-crm").name == "CRM host"
    assert db.session.get(System, "s-spare").short_name == "spare2"
    _later_rollup(61)
    assert db.session.get(TestRecord, "t-AUTH-A-crm").execution_outcome == "failure"


def test_a_controls_sync_keeps_the_control_id_a_requirement_names(app_ctx):
    fail_hr_a()
    import_dataset_file("controls", "controls.json", [{"id": "c-HR-A", "name": "Renamed control",
                                                       "category": "security", "control_id_short": "HR-A2"}])
    db.session.commit()
    db.session.expire_all()
    assert db.session.get(Control, "c-HR-A").control_id_short == "HR-A"
    assert db.session.get(Control, "c-HR-A").name == "Renamed control"
    _later_rollup()
    assert hr_a().execution_outcome == "failure"


def test_an_inactive_requirement_with_a_faulty_document_is_logged_below_error(app_ctx, caplog):
    import logging

    requirement = db.session.get(PersonRequirement, "nda")
    requirement.active = False
    requirement.config = dict(requirement.config, subject="nonsense")
    db.session.commit()
    with caplog.at_level(logging.DEBUG, logger="app.services.people_rollup"):
        _later_rollup()
    records = [r for r in caplog.records if "could not be evaluated" in r.getMessage()]
    assert records and all(r.levelno <= logging.WARNING for r in records)
