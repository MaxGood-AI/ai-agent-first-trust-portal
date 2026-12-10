"""Erasing a person who never started: the service, the API and the person page."""

from datetime import datetime, timedelta, timezone

import pytest

from app.models import PeopleKeyClaim, PersonObligation, PersonSubmission, TeamMember, db
from app.models.team_member import ERASED_NAME
from app.services import people_erasure, people_rollup, team_service
from app.services import people_service as service
from tests.conftest import login, reset_database
from tests.people_support import add_policy, add_tests, load_requirements, make_world


@pytest.fixture
def app_ctx(shared_app):
    app = shared_app
    with app.app_context():
        reset_database()
        load_requirements()
        add_tests()
        add_policy()
        app.people = make_world()
        service.reconcile()
        db.session.commit()
        yield app
        db.session.remove()


@pytest.fixture
def client(app_ctx):
    return app_ctx.test_client()


def headers(member):
    return {"X-API-Key": member.issued_api_key}


def newcomer(app_ctx, deactivated=True, role="member"):
    """A person who was added, never opened a key link, and (by default) is deactivated."""
    person = team_service.create_member(
        "Nora Newcomer", "nora@example.com", role, company="Acme", actor=team_service.OPERATOR, issue_key=False,
        person={"job_role": "sales", "start_date": "2026-01-01", "end_date": "2026-12-31", "systems": ["crm"],
                "manager_id": app_ctx.people["manager"].id})
    person_id = person.id
    if deactivated:
        team_service.deactivate_member(person_id, actor=app_ctx.people["admin"])
    return db.session.get(TeamMember, person_id)


def reason(app_ctx, person):
    return people_erasure.refusal(app_ctx.people["admin"], person)


def test_erasure_replaces_the_personal_columns_and_keeps_the_account_deactivated(client, app_ctx):
    person = newcomer(app_ctx)
    person_id = person.id
    item = PersonObligation.query.filter_by(member_id=person_id).first()
    item.waiver_reason = "Nora asked for this"
    item.status = "waived"
    db.session.commit()
    response = client.post(f"/api/people/{person_id}/erase", headers=headers(app_ctx.people["admin"]))
    assert response.status_code == 200
    body = response.get_json()
    assert body["erased"] is True and body["changed"]["team_members"] == 1
    assert body["changed"]["person_obligations"] == 1
    assert "Nora" not in response.get_data(as_text=True) and "nora@" not in response.get_data(as_text=True)
    db.session.expire_all()
    person = db.session.get(TeamMember, person_id)
    assert person.name == ERASED_NAME
    assert person.email == f"removed-{person_id[:8]}@removed.invalid" and person.is_erased
    assert (person.company, person.manager_id, person.job_role, person.start_date, person.end_date,
            person.systems) == (None, None, None, None, None, None)
    assert not person.is_active and not person.has_usable_key
    assert PersonObligation.query.filter_by(member_id=person_id, waiver_reason="Nora asked for this").count() == 0
    assert PersonObligation.query.filter_by(member_id=person_id, waiver_reason="Removed").count() == 1
    assert PersonObligation.query.filter_by(member_id=person_id).count() > 0  # nothing is deleted


def test_the_rollup_is_unaffected_by_an_erasure(client, app_ctx):
    person = newcomer(app_ctx)
    person_id = person.id
    before = people_rollup.rollup()
    assert client.post(f"/api/people/{person_id}/erase", headers=headers(app_ctx.people["admin"])).status_code == 200
    after = people_rollup.rollup()
    assert after["written"] == 0, (before, after)
    assert db.session.get(TeamMember, person_id).is_erased


def test_each_refusal_is_a_409_and_changes_nothing(client, app_ctx):
    people = app_ctx.people
    admin = people["admin"]
    active = newcomer(app_ctx, deactivated=False)
    assert "deactivate" in reason(app_ctx, active)
    assert "never erases themselves" in people_erasure.refusal(admin, admin)
    assert "compliance admin" in reason(app_ctx, admin)
    agent = team_service.create_member("Bot", "bot@example.com", "agent", actor=team_service.OPERATOR)
    assert "person account" in reason(app_ctx, agent)
    keyed = people["sales"]
    keyed.is_active = False
    db.session.commit()
    assert "holds a key" in reason(app_ctx, keyed)

    person = newcomer(app_ctx)
    claim = PeopleKeyClaim(id="c1", member_id=person.id, token_hash="a" * 64, kind="issue", delivery="email",
                           created_by=admin.id, expires_at=datetime.now(timezone.utc) + timedelta(days=1))
    db.session.add(claim)
    db.session.commit()
    claim.claimed_at = claim.created_at
    db.session.commit()
    assert "claimed a key link" in reason(app_ctx, person)
    claim.claimed_at = None
    db.session.commit()
    assert reason(app_ctx, person) is None

    item = PersonObligation.query.filter_by(member_id=person.id).first()
    submission = PersonSubmission(id="s1", obligation_id=item.id, submitted_by=admin.id, kind="attestation")
    db.session.add(submission)
    db.session.commit()
    assert "submitted" in reason(app_ctx, person)
    submission.obligation_id = PersonObligation.query.filter_by(member_id=people["engineer"].id).first().id
    submission.submitted_by = person.id
    db.session.commit()
    assert "submitted" in reason(app_ctx, person)
    submission.submitted_by, submission.reviewed_by = admin.id, person.id
    db.session.commit()
    assert "person_submissions.reviewed_by" in reason(app_ctx, person)
    submission.reviewed_by = None
    db.session.commit()
    people["engineer"].manager_id = person.id
    db.session.commit()
    assert "team_members.manager_id" in reason(app_ctx, person)
    people["engineer"].manager_id = admin.id
    db.session.commit()
    assert reason(app_ctx, person) is None

    for who, expected in ((active, "deactivate"), (admin, "erases themselves")):
        response = client.post(f"/api/people/{who.id}/erase", headers=headers(admin))
        assert response.status_code == 409 and expected in response.get_json()["error"]
    db.session.expire_all()
    assert db.session.get(TeamMember, active.id).name == "Nora Newcomer"


def test_an_erased_person_is_not_erased_twice(client, app_ctx):
    person = newcomer(app_ctx)
    h = headers(app_ctx.people["admin"])
    assert client.post(f"/api/people/{person.id}/erase", headers=h).status_code == 200
    again = client.post(f"/api/people/{person.id}/erase", headers=h)
    assert again.status_code == 409 and "already erased" in again.get_json()["error"]


def test_a_row_naming_the_person_in_any_other_column_refuses(app_ctx):
    person = newcomer(app_ctx)
    from app.models import DecisionLogSession

    db.session.add(DecisionLogSession(id="d1", submitted_by=person.id))
    db.session.commit()
    assert "refers to the person" in reason(app_ctx, person)


def test_403_for_a_non_human_admin_a_manager_and_404_for_an_unknown_id(client, app_ctx):
    person = newcomer(app_ctx)
    agent = team_service.create_member("Bot", "bot@example.com", "agent", is_compliance_admin=False,
                                       actor=team_service.OPERATOR)
    for who in (agent, app_ctx.people["manager"], app_ctx.people["engineer"]):
        assert client.post(f"/api/people/{person.id}/erase", headers=headers(who)).status_code == 403
    assert client.post("/api/people/nope/erase", headers=headers(app_ctx.people["admin"])).status_code == 404
    assert client.post(f"/api/people/{app_ctx.people['admin'].id}/erase",
                       headers=headers(app_ctx.people["admin"])).status_code == 409
    assert not db.session.get(TeamMember, person.id).is_erased


def test_the_service_refuses_an_agent_actor(app_ctx):
    person = newcomer(app_ctx)
    agent_admin = team_service.create_member("Bot", "bot@example.com", "agent", actor=team_service.OPERATOR)
    agent_admin.is_compliance_admin = True
    db.session.commit()
    with pytest.raises(team_service.AccountPermissionError):
        people_erasure.erase(person.id, actor=agent_admin)
    with pytest.raises(team_service.AccountPermissionError):
        people_erasure.erase(person.id, actor=None)


def test_the_person_page_offers_erase_only_for_a_deactivated_person(client, app_ctx):
    admin = app_ctx.people["admin"]
    active = newcomer(app_ctx, deactivated=False)
    person = newcomer(app_ctx)
    login(client, admin)
    assert b"Erase person" not in client.get(f"/team/{active.id}").data
    page = client.get(f"/team/{person.id}")
    assert b"Erase person" in page.data and b"data-confirm" in page.data and b"audit log keeps its history" in page.data
    refused = client.post(f"/admin/people/{active.id}/erase", follow_redirects=True)
    assert b"Not erased: deactivate the person first" in refused.data
    done = client.post(f"/admin/people/{person.id}/erase", follow_redirects=True)
    assert done.status_code == 200 and b"The person is erased" in done.data and b"Removed person" in done.data
    assert b"Nora" not in done.data and b"Erase person</button>" not in done.data
    assert b"Edit person" not in done.data
    assert client.post("/admin/people/nope/erase").status_code == 302
    assert b"Removed person" in client.get("/admin/people").data


def test_the_erase_button_is_hidden_from_a_manager(client, app_ctx):
    person = newcomer(app_ctx)
    login(client, app_ctx.people["manager"])
    assert client.post(f"/admin/people/{person.id}/erase").status_code in (302, 403)
    assert not db.session.get(TeamMember, person.id).is_erased
