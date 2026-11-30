"""Per-person compliance: reconcile, submissions, reviews and freshness."""

import base64
from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from app.config import TestConfig
from app.models import PersonObligation, PersonSubmission, TeamMember, db
from app.services import people_service as service
from app.services import team_service
from tests.people_support import (STATEMENT, REQUIREMENTS, add_policy, add_tests, load_requirements, make_world,
                                  obligation)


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


def accept(**extra):
    return {"accepted": True, **extra}


def pdf():
    return {"file_base64": base64.b64encode(b"%PDF-1.4 test").decode(), "file_name": "nda.pdf",
            "file_mime_type": "application/pdf"}


def keys(member):
    return sorted((o.requirement_id, o.subject_key) for o in PersonObligation.query.filter_by(member_id=member.id)
                  if o.status != "not_applicable")


def test_reconcile_creates_items_by_job_role(world):
    assert keys(world["sales"]) == [("check-identity", ""), ("device", "primary-device"), ("mfa", "crm"),
                                    ("nda", ""), ("policies", "policies")]
    assert keys(world["engineer"]) == [("ai-review", ""), ("check-identity", ""), ("device", "primary-device"),
                                       ("mfa", "cloud"), ("mfa", "git"), ("nda", ""), ("policies", "policies")]
    # no offboarding items before an end date
    assert all(r != "offboard" for r, _ in keys(world["sales"]))


def test_reconcile_is_idempotent_and_writes_only_differences(world):
    again = service.reconcile()
    assert (again["created"], again["closed"], again["updated"]) == (0, 0, 0)


def test_explicit_systems_override_the_role_default_and_close_removed_items(world):
    sales = world["sales"]
    service.apply_person_fields(sales, {"systems": ["git", "crm"]})
    counts = service.reconcile()
    assert ("mfa", "git") in keys(sales)
    assert counts["created"] == 1
    service.apply_person_fields(sales, {"systems": ["crm"]})
    counts = service.reconcile()
    assert counts["closed"] == 1 and ("mfa", "git") not in keys(sales)


def test_end_date_adds_offboarding_items_due_24_hours_later(world):
    sales = world["sales"]
    service.apply_person_fields(sales, {"end_date": "2026-12-31"})
    service.reconcile()
    item = obligation(sales, "offboard")
    assert item.due_at.replace(tzinfo=timezone.utc) == datetime(2027, 1, 1, tzinfo=timezone.utc)


def test_a_person_submission_waits_for_the_manager(world):
    sales, manager = world["sales"], world["manager"]
    item = obligation(sales, "mfa", "crm")
    submission = service.submit(sales, sales, item, accept(fields={"account_email": "sam@example.com"}))
    db.session.commit()
    assert submission.review_status == "pending"
    assert item.status == "pending_review"
    assert submission.statement_sha256 and submission.statement == STATEMENT
    service.review(manager, submission, "approve", "ok")
    db.session.commit()
    assert item.status == "satisfied" and item.current_submission_id == submission.id
    assert item.satisfied_until.replace(tzinfo=timezone.utc) == submission.valid_until.replace(tzinfo=timezone.utc)


def test_nobody_reviews_their_own_submission(world):
    manager, sales = world["manager"], world["sales"]
    item = obligation(sales, "mfa", "crm")
    submission = service.submit(manager, sales, item, accept(fields={"account_email": "a@example.com"}))
    assert submission.review_status == "pending"
    with pytest.raises(service.PeopleError) as exc:
        service.review(manager, submission, "approve")
    assert exc.value.status == 403
    service.review(world["admin"], submission, "approve")
    assert submission.review_status == "approved"


def test_a_sole_admin_is_self_attested_and_flagged(world):
    admin = world["admin"]
    item = obligation(admin, "nda")
    submission = service.submit(admin, admin, item, accept(**pdf()))
    assert submission.review_status == "self_attested"
    assert item.status == "satisfied"
    assert service.evaluate(item, item.requirement, admin)["self_attested"] is True


def test_a_second_admin_reviews_an_admin(world):
    second = team_service.create_member("Bo Admin", "bo@example.com", "human", is_compliance_admin=True, actor=team_service.OPERATOR)
    admin = world["admin"]
    submission = service.submit(admin, admin, obligation(admin, "nda"), accept(**pdf()))
    assert submission.review_status == "pending"
    service.review(second, submission, "approve")
    assert submission.review_status == "approved"


def test_the_top_manager_submitting_for_a_report_is_self_attested(world):
    admin, engineer = world["admin"], world["engineer"]
    submission = service.submit(admin, engineer, obligation(engineer, "ai-review"), accept())
    assert submission.review_status == "self_attested"


def test_admin_records_are_hidden_from_managers_and_people(world):
    sales = world["sales"]
    item = obligation(sales, "check-identity")
    for actor in (sales, world["manager"]):
        assert all(row["requirement_id"] != "check-identity" for row in service.obligations_for(actor, sales))
        with pytest.raises(service.PeopleError) as exc:
            service.submit(actor, sales, item, {"fields": {"outcome": "pass"}})
        assert exc.value.status == 404
    submission = service.submit(world["admin"], sales, item, {"fields": {"outcome": "pass", "method": "id card"}})
    assert submission.review_status == "approved" and item.status == "satisfied"
    assert any(row["requirement_id"] == "check-identity"
               for row in service.obligations_for(world["admin"], sales))


def test_an_admin_records_their_own_check_as_self_attested(world):
    admin = world["admin"]
    submission = service.submit(admin, admin, obligation(admin, "check-identity"), {"fields": {"outcome": "pass"}})
    assert submission.review_status == "self_attested"


def test_validation_of_submissions(world):
    sales = world["sales"]
    mfa = obligation(sales, "mfa", "crm")
    with pytest.raises(service.PeopleError, match="accepted must be true"):
        service.submit(sales, sales, mfa, {"fields": {"account_email": "a@b.c"}})
    with pytest.raises(service.PeopleError, match="'account_email' is required"):
        service.submit(sales, sales, mfa, accept())
    with pytest.raises(service.PeopleError, match="unknown field"):
        service.submit(sales, sales, mfa, accept(fields={"account_email": "a@b.c", "extra": "x"}))
    with pytest.raises(service.PeopleError, match="at most"):
        service.submit(sales, sales, mfa, accept(fields={"account_email": "x" * 1001}))
    with pytest.raises(service.PeopleError, match="fields must be an object"):
        service.submit(sales, sales, mfa, accept(fields=["x"]))
    device = obligation(sales, "device", "primary-device")
    with pytest.raises(service.PeopleError, match="one of: macos, linux"):
        service.submit(sales, sales, device, accept(fields={"os": "beos"}))
    nda = obligation(sales, "nda")
    with pytest.raises(service.PeopleError, match="a file is required"):
        service.submit(sales, sales, nda, accept())
    with pytest.raises(service.PeopleError, match="not valid base64"):
        service.submit(sales, sales, nda, accept(file_base64="!!!"))
    with pytest.raises(service.PeopleError, match="image .* PDF or plain text"):
        service.submit(sales, sales, nda, accept(file_base64=base64.b64encode(b"x").decode(),
                                                 file_mime_type="application/zip"))
    with pytest.raises(service.PeopleError, match="empty"):
        service.submit(sales, sales, nda, accept(file_base64="", upload=type("U", (), {
            "filename": "a.pdf", "mimetype": "application/pdf", "read": lambda self, n=-1: b""})()))
    big = type("U", (), {"filename": "a.pdf", "mimetype": "application/pdf",
                         "read": lambda self, n=-1: b"x" * (service.MAX_FILE_BYTES + 1)})()
    with pytest.raises(service.PeopleError) as exc:
        service.submit(sales, sales, nda, accept(upload=big))
    assert exc.value.status == 413
    with pytest.raises(service.PeopleError, match="http"):
        service.submit(sales, sales, nda, accept(url="javascript:alert(1)", **pdf()))
    stored = service.submit(sales, sales, nda, accept(**{**pdf(), "file_name": "../../etc/passwd.pdf"}))
    assert stored.file_name == "passwd.pdf"


def test_other_people_cannot_submit_or_see(world):
    engineer, sales = world["engineer"], world["sales"]
    item = obligation(sales, "mfa", "crm")
    with pytest.raises(service.PeopleError) as exc:
        service.submit(engineer, sales, item, accept(fields={"account_email": "a@b.c"}))
    assert exc.value.status == 404
    with pytest.raises(service.PeopleError):
        service.obligations_for(engineer, sales)
    assert service.obligation_for(engineer, item.id) is None


def test_review_rules(world):
    sales, manager, admin = world["sales"], world["manager"], world["admin"]
    item = obligation(sales, "mfa", "crm")
    submission = service.submit(sales, sales, item, accept(fields={"account_email": "a@b.c"}))
    with pytest.raises(service.PeopleError, match="'approve' or 'reject'"):
        service.review(manager, submission, "maybe")
    with pytest.raises(service.PeopleError, match="needs a note"):
        service.review(manager, submission, "reject", " ")
    with pytest.raises(service.PeopleError, match="at most"):
        service.review(manager, submission, "approve", "x" * 2001)
    with pytest.raises(service.PeopleError) as exc:
        service.review(world["engineer"], submission, "approve")
    assert exc.value.status == 404
    with pytest.raises(service.PeopleError) as exc:
        service.review(sales, submission, "approve")
    assert exc.value.status == 403
    service.review(manager, submission, "reject", "wrong account")
    assert item.status == "rejected"
    with pytest.raises(service.PeopleError) as exc:
        service.review(admin, submission, "approve")
    assert exc.value.status == 409
    service.submit(sales, sales, item, accept(fields={"account_email": "right@b.c"}))
    assert item.status == "pending_review"


def test_admin_approver_items_need_an_admin(world):
    # a requirement approved by an admin only: the manager cannot review it
    items = [dict(r) for r in REQUIREMENTS]
    items[0]["approver"] = "admin"
    load_requirements(items)
    sales, manager = world["sales"], world["manager"]
    item = obligation(sales, "nda")
    submission = service.submit(sales, sales, item, accept(**pdf()))
    with pytest.raises(service.PeopleError) as exc:
        service.review(manager, submission, "approve")
    assert exc.value.status == 403
    assert [q["submission"]["id"] for q in service.review_queue(manager)] == []
    assert [q["submission"]["id"] for q in service.review_queue(world["admin"])] == [submission.id]


def test_freshness_renewal_and_expiry(world):
    sales, manager = world["sales"], world["manager"]
    item = obligation(sales, "mfa", "crm")
    submission = service.submit(sales, sales, item, accept(fields={"account_email": "a@b.c"}))
    service.review(manager, submission, "approve")
    later = datetime.now(timezone.utc) + timedelta(days=366)
    state = service.evaluate(item, item.requirement, sales, later)
    assert state["status"] == "expired" and service.is_overdue(state, later)
    counts = service.reconcile(later)
    assert counts["updated"] >= 1 and item.status == "expired"
    near = datetime.now(timezone.utc) + timedelta(days=364)
    assert service.evaluate(item, item.requirement, sales, near)["status"] == "satisfied"


def test_a_requirement_without_renewal_never_lapses(world):
    sales = world["sales"]
    item = obligation(sales, "nda")
    submission = service.submit(sales, sales, item, accept(**pdf()))
    service.review(world["manager"], submission, "approve")
    far = datetime.now(timezone.utc) + timedelta(days=5000)
    state = service.evaluate(item, item.requirement, sales, far)
    assert state["status"] == "satisfied" and state["satisfied_until"] is None


def test_policy_set_acknowledgement_lapses_30_days_after_a_change(world):
    sales, manager = world["sales"], world["manager"]
    item = obligation(sales, "policies", "policies")
    submission = service.submit(sales, sales, item, accept())
    service.review(manager, submission, "approve")
    assert submission.fields["policies"] == [{"id": "p1", "title": "Policy p1", "version": "1.0"}]
    assert len(submission.fields["policy_digest"]) == 64
    assert item.status == "satisfied"
    published = datetime.now(timezone.utc) + timedelta(days=1)
    add_policy("p2", "1.0", effective=published)
    state = service.evaluate(item, item.requirement, sales)
    assert state["satisfied_until"].replace(microsecond=0) == (published + timedelta(days=30)).replace(microsecond=0)
    assert service.evaluate(item, item.requirement, sales, published + timedelta(days=29))["status"] == "satisfied"
    assert service.evaluate(item, item.requirement, sales, published + timedelta(days=31))["status"] == "expired"
    # a new version of a policy already acknowledged also needs re-acknowledgement
    add_policy("p1", "1.1", effective=published + timedelta(days=40))
    deadline = service.evaluate(item, item.requirement, sales)["satisfied_until"]
    assert deadline.replace(microsecond=0) == (published + timedelta(days=30)).replace(microsecond=0)


def test_policy_filter_and_no_policies(world):
    item = obligation(world["sales"], "policies", "policies")
    assert service.policy_state({"policy_slugs": ["p1"]})["policies"][0]["id"] == "p1"
    assert service.policy_state({"policy_slugs": ["zzz"]})["policies"] == []
    assert service.subject_keys(item.requirement, world["sales"], []) == ["policies"]


def test_devices(world):
    sales = world["sales"]
    service.add_device(sales, sales, "work laptop")
    db.session.commit()
    assert ("device", "work laptop") in keys(sales)
    service.add_device(world["manager"], sales, "work laptop")  # idempotent
    for bad in ("", "  ", "x" * 81, "bad/name"):
        with pytest.raises(service.PeopleError, match="label must be"):
            service.add_device(sales, sales, bad)
    with pytest.raises(service.PeopleError) as exc:
        service.add_device(world["engineer"], sales, "laptop")
    assert exc.value.status == 404
    manager = world["manager"]
    manager.job_role = "lead"
    # a person to whom no per-device requirement applies
    items = [dict(r, applies_to={"job_roles": ["nobody"]}) if r["id"] == "device" else r for r in REQUIREMENTS]
    load_requirements(items)
    with pytest.raises(service.PeopleError) as exc:
        service.add_device(sales, sales, "other")
    assert exc.value.status == 409


def test_waived_and_closed_items_refuse_submissions(world):
    sales = world["sales"]
    item = obligation(sales, "mfa", "crm")
    item.status = "waived"
    db.session.commit()
    with pytest.raises(service.PeopleError) as exc:
        service.submit(sales, sales, item, accept(fields={"account_email": "a@b.c"}))
    assert exc.value.status == 409
    assert service.reconcile()["updated"] == 0 and item.status == "waived"


def test_person_field_validation(world):
    sales = world["sales"]
    for data, message in [
        ({"job_role": "Bad Role"}, "job_role must be"),
        ({"manager_id": "missing"}, "manager_id must name"),
        ({"manager_id": world["manager"].id}, "own manager"),
        ({"start_date": "tomorrow"}, "YYYY-MM-DD"),
        ({"start_date": "2026-05-01", "end_date": "2026-04-01"}, "end_date cannot be before"),
        ({"systems": "git"}, "systems must be a list"),
        ({"systems": ["bad system"]}, "systems must be a list"),
    ]:
        with pytest.raises(service.PeopleError, match=message):
            service.apply_person_fields(world["manager"] if message == "own manager" else sales, data)
        db.session.rollback()
    # the chain manager -> admin exists, so making admin a report of manager is a cycle
    with pytest.raises(service.PeopleError, match="own manager"):
        service.apply_person_fields(world["admin"], {"manager_id": world["manager"].id})
    agent = team_service.create_member("Bot", "bot@example.com", "agent", actor=team_service.OPERATOR)
    with pytest.raises(service.PeopleError, match="only human and member"):
        service.apply_person_fields(agent, {"job_role": "x"})


def test_create_member_rules(world):
    with pytest.raises(ValueError, match="cannot be a compliance admin"):
        team_service.create_member("M", "m@example.com", "member", is_compliance_admin=True, actor=team_service.OPERATOR)
    with pytest.raises(service.PeopleError):
        team_service.create_member("M", "m@example.com", "member", person={"job_role": "BAD"}, actor=team_service.OPERATOR)
    db.session.rollback()
    assert TeamMember.query.filter_by(email="m@example.com").count() == 0


def test_views_and_exports(world):
    admin, manager, sales = world["admin"], world["manager"], world["sales"]
    assert [p.name for p in service.people_visible_to(admin)] == ["Ada Admin", "Eve Engineer", "Max Manager",
                                                                  "Sam Sales"]
    assert {p.name for p in service.people_visible_to(manager)} == {"Max Manager", "Sam Sales"}
    assert [p.name for p in service.people_visible_to(sales)] == ["Sam Sales"]
    assert service.people_visible_to(None) == []
    matrix = service.compliance_matrix(admin)
    assert matrix["totals"]["total"] > 0 and "mfa" in matrix["requirements"]
    manager_matrix = service.compliance_matrix(manager)
    assert "check-identity" not in manager_matrix["requirements"]
    rows = service.export_rows(admin)
    assert rows and {"person", "requirement", "status", "self_attested"} <= set(rows[0])
    with pytest.raises(service.PeopleError):
        service.export_rows(manager)
    assert service.known_job_roles() == ["engineer", "sales"]
    assert service.person_dict(sales, include_key_state=True)["has_usable_key"] is True
    assert "api_key" not in service.person_dict(sales)


def test_file_download_rules_are_in_scope_helpers(world):
    sales = world["sales"]
    submission = service.submit(sales, sales, obligation(sales, "nda"), accept(**pdf()))
    assert submission.file_data.startswith(b"%PDF")
    assert service.submission_dict(submission)["has_file"] is True
    assert "file_data" not in service.submission_dict(submission)
    assert PersonSubmission.query.count() == 1
