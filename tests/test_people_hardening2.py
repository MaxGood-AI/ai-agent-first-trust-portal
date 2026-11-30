"""Per-person compliance, second hardening round: account management needs a human compliance
admin on every path, member keys live in their own column, nobody manages their own items, the
rollup counts people, and the daily reconcile. Each test refuses an exploit a red-team probe
demonstrated against the previous round."""

import re
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.config import TestConfig
from app.models import PersonObligation, PersonSubmission, TeamMember, TestRecord, db
from app.models.team_member import hash_api_key
from app.services import people_permissions as perms
from app.services import people_rollup, scheduler
from app.services import people_service as service
from app.services import team_service
from tests.people_support import add_policy, add_tests, load_requirements, make_world, obligation

KEY_RE = re.compile(r'<code class="issued-key-value">([^<]+)</code>')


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


def h(member_or_key):
    key = member_or_key if isinstance(member_or_key, str) else member_or_key.issued_api_key
    return {"X-API-Key": key}


def agent_admin():
    return team_service.create_member("Bot", "bot@example.com", "agent", is_compliance_admin=True, actor=team_service.OPERATOR)


def second_admin():
    return team_service.create_member("Bea Second", "bea@example.com", "human", is_compliance_admin=True,
                                      person={"job_role": "owner"}, actor=team_service.OPERATOR)


def approve_all(requirement_id):
    for ob in PersonObligation.query.filter_by(requirement_id=requirement_id).all():
        now = datetime.now(timezone.utc)
        sub = PersonSubmission(id=f"s-{ob.id}", obligation_id=ob.id, submitted_by=ob.member_id,
                               submitted_at=now, kind="file", review_status="pending")
        db.session.add(sub)
        db.session.flush()
        sub.review_status, sub.reviewed_by, sub.reviewed_at = "approved", ob.member_id, now
    db.session.flush()
    service.reconcile()
    db.session.commit()


# --- N1, M2, M1: account management is for a human compliance admin ---

def test_an_agent_admin_cannot_mint_a_human_admin_in_the_team_page(client, app_ctx):
    agent = agent_admin()
    before = TeamMember.query.count()
    page = client.post("/admin/team", headers=h(agent),
                       data={"name": "Sock Puppet", "email": "sock@example.com", "role": "human",
                             "is_compliance_admin": "on"})
    assert page.status_code == 403 and not KEY_RE.search(page.get_data(as_text=True))
    page = client.post("/admin/team", headers=h(agent),
                       data={"name": "Plain", "email": "plain@example.com", "role": "human"})
    assert page.status_code == 403
    page = client.post("/admin/team", headers=h(agent),
                       data={"name": "Mem", "email": "mem@example.com", "role": "member"})
    assert page.status_code == 403
    assert TeamMember.query.count() == before


def test_an_agent_admin_manages_agent_and_client_accounts_only(client, app_ctx):
    agent, sales = agent_admin(), app_ctx.people["sales"]
    other = client.post("/admin/team", headers=h(agent),
                        data={"name": "Bot Two", "email": "bot2@example.com", "role": "agent"})
    assert other.status_code == 200 and KEY_RE.search(other.get_data(as_text=True))
    assert client.post("/admin/team", headers=h(agent), data={
        "name": "Cli", "email": "cli@example.com", "role": "client"}).status_code == 200
    bot2 = TeamMember.query.filter_by(email="bot2@example.com").one()
    assert client.post(f"/admin/team/{bot2.id}/regenerate-key", headers=h(agent)).status_code == 200
    assert client.post(f"/admin/team/{bot2.id}/deactivate", headers=h(agent)).status_code == 302
    for person in (sales, app_ctx.people["admin"], app_ctx.people["manager"]):
        assert client.post(f"/admin/team/{person.id}/regenerate-key", headers=h(agent)).status_code == 403
        assert client.post(f"/admin/team/{person.id}/deactivate", headers=h(agent)).status_code == 403
        assert db.session.get(TeamMember, person.id).is_active
    assert client.get("/api/me/obligations", headers=h(sales)).status_code == 200  # the old key still works


def test_no_route_sets_the_compliance_admin_flag(client, app_ctx):
    admin = app_ctx.people["admin"]
    page = client.post("/admin/team", headers=h(admin), data={
        "name": "Second", "email": "second@example.com", "role": "human", "is_compliance_admin": "on"})
    assert page.status_code == 403 and not KEY_RE.search(page.get_data(as_text=True))
    assert TeamMember.query.filter_by(email="second@example.com").count() == 0
    with pytest.raises(team_service.AccountPermissionError):
        team_service.create_member("A", "a@example.com", "agent", is_compliance_admin=True, actor=admin)
    # the operator path (CLI, bootstrap) still creates admins
    assert team_service.create_member("Op", "op@example.com", "human", is_compliance_admin=True, actor=team_service.OPERATOR).is_compliance_admin


def test_an_admin_cannot_approve_their_own_item_through_a_key_they_minted(client, app_ctx):
    """The M1 probe: mint or re-key a second admin, or the admin's own manager, then approve."""
    admin, manager = app_ctx.people["admin"], app_ctx.people["manager"]
    other = second_admin()
    assert client.post(f"/api/people/{other.id}/api-key", headers=h(admin)).status_code == 403
    assert client.post(f"/admin/people/{other.id}/api-key", headers={**h(admin), "Accept": "application/json"}
                       ).status_code == 403
    assert client.post(f"/admin/team/{other.id}/regenerate-key", headers=h(admin)).status_code == 403
    admin.manager_id = manager.id  # the operator names the admin's manager
    db.session.commit()
    assert client.post(f"/api/people/{manager.id}/api-key", headers=h(admin)).status_code == 403
    assert client.post(f"/admin/team/{manager.id}/regenerate-key", headers=h(admin)).status_code == 403
    assert db.session.get(TeamMember, other.id).key_digest == hash_api_key(other.issued_api_key)
    assert client.get("/api/me/obligations", headers=h(other)).status_code == 200  # nothing was re-keyed


def test_a_human_admin_rekeys_people_who_cannot_review_them_and_themselves(client, app_ctx):
    admin, sales = app_ctx.people["admin"], app_ctx.people["sales"]
    assert client.post(f"/api/people/{sales.id}/api-key", headers=h(admin)).status_code == 200
    assert client.post(f"/api/people/{admin.id}/api-key", headers=h(admin)).status_code == 200
    # the operator path re-keys any account
    other = second_admin()
    assert team_service.regenerate_key(other.id, actor=team_service.OPERATOR).issued_api_key


def test_an_agent_admin_cannot_deactivate_or_edit_a_person_in_any_route(client, app_ctx):
    agent, sales = agent_admin(), app_ctx.people["sales"]
    assert client.put(f"/api/people/{sales.id}", headers=h(agent), json={"job_role": "x"}).status_code == 403
    assert client.post(f"/admin/people/{sales.id}", headers={**h(agent), "Accept": "application/json"},
                       data={"job_role": "x"}).status_code == 403
    assert db.session.get(TeamMember, sales.id).job_role == "sales"


# --- H2: a member key is invisible to every release that reads only api_key_hash ---

def test_a_member_key_lives_in_its_own_column_and_an_old_release_cannot_find_it(app_ctx):
    sales = app_ctx.people["sales"]
    digest = hash_api_key(sales.issued_api_key)
    row = db.session.get(TeamMember, sales.id)
    assert row.member_key_hash == digest and row.api_key_hash is None
    # the previous release's lookup (find_by_api_key of 0ffeecd) and its role gate
    old_lookup = TeamMember.query.filter_by(api_key_hash=digest, is_active=True).first()
    assert old_lookup is None
    assert team_service.find_by_api_key(sales.issued_api_key).id == sales.id
    human = app_ctx.people["admin"]
    assert db.session.get(TeamMember, human.id).member_key_hash is None
    assert TeamMember.query.filter_by(api_key_hash=hash_api_key(human.issued_api_key)).count() == 1


def test_an_older_release_cannot_re_key_a_member_row(app_ctx):
    """The old release's regenerate-key writes api_key_hash: the database refuses it for a member."""
    sales = db.session.get(TeamMember, app_ctx.people["sales"].id)
    sales.api_key_hash = hash_api_key("planted-key")
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()
    human = db.session.get(TeamMember, app_ctx.people["admin"].id)
    human.member_key_hash = hash_api_key("planted-key")
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_a_member_digest_in_the_wrong_column_authenticates_nobody(app_ctx):
    admin = app_ctx.people["admin"]
    assert team_service.find_by_api_key(admin.issued_api_key).id == admin.id
    assert team_service.find_by_api_key("not-a-key") is None


def test_revoking_member_keys_clears_the_member_column(app_ctx):
    sales, admin = app_ctx.people["sales"], app_ctx.people["admin"]
    assert team_service.revoke_member_keys() == 2
    row = db.session.get(TeamMember, sales.id)
    assert row.member_key_hash is None and row.api_key_hash is None and not row.has_usable_key
    assert team_service.find_by_api_key(sales.issued_api_key) is None
    assert team_service.find_by_api_key(admin.issued_api_key).id == admin.id


def test_a_regenerated_member_key_stays_in_the_member_column(app_ctx):
    sales = app_ctx.people["sales"]
    member = team_service.regenerate_key(sales.id, actor=team_service.OPERATOR)
    row = db.session.get(TeamMember, sales.id)
    assert row.api_key_hash is None and row.member_key_hash == hash_api_key(member.issued_api_key)


# --- N2: nobody manages their own items ---

def test_an_admin_cannot_waive_restore_or_remove_their_own_items(client, app_ctx):
    admin = app_ctx.people["admin"]
    item = obligation(admin, "policies", "policies")
    r = client.post(f"/api/people/{admin.id}/obligations/{item.id}/waive", headers=h(admin), json={"reason": "n/a"})
    assert r.status_code == 403
    assert db.session.get(PersonObligation, item.id).status != "waived"
    other = second_admin()
    assert client.post(f"/api/people/{admin.id}/obligations/{item.id}/waive", headers=h(other),
                       json={"reason": "approved by another admin"}).status_code == 200
    assert client.post(f"/api/people/{admin.id}/obligations/{item.id}/restore", headers=h(admin),
                       json={"reason": "undo"}).status_code == 403
    assert db.session.get(PersonObligation, item.id).status == "waived"
    r = client.post(f"/api/people/{admin.id}/devices/primary-device/remove", headers=h(admin),
                    json={"reason": "gone"})
    assert r.status_code == 403
    assert obligation(admin, "device", "primary-device").status != "not_applicable"


def test_an_admin_cannot_change_their_own_job_role_systems_manager_or_dates(client, app_ctx):
    admin = app_ctx.people["admin"]
    for body in ({"job_role": "other"}, {"systems": []}, {"end_date": "2030-01-01"},
                 {"start_date": "2020-01-01"}):
        r = client.put(f"/api/people/{admin.id}", headers=h(admin), json=body)
        assert r.status_code == 403, body
    row = db.session.get(TeamMember, admin.id)
    assert (row.job_role, row.systems, row.end_date) == ("owner", None, None)
    # a value that does not change is not a change
    assert client.put(f"/api/people/{admin.id}", headers=h(admin), json={"job_role": "owner"}).status_code == 200
    # another human admin makes the change
    other = second_admin()
    assert client.put(f"/api/people/{admin.id}", headers=h(other), json={"job_role": "lead"}).status_code == 200


# --- N3, M4(d): the rollup counts people ---

def test_a_new_hire_in_the_team_page_lowers_a_passing_test(client, app_ctx):
    approve_all("nda")
    assert db.session.get(TestRecord, "t-HR-A").execution_outcome == "success"
    admin = app_ctx.people["admin"]
    page = client.post("/admin/team", headers=h(admin), data={
        "name": "New Hire", "email": "new@example.com", "role": "member", "start_date": "2025-01-01"})
    assert page.status_code == 200
    hire = TeamMember.query.filter_by(email="new@example.com").one()
    assert PersonObligation.query.filter_by(member_id=hire.id).count() > 0  # items exist at once
    assert db.session.get(TestRecord, "t-HR-A").execution_outcome != "success"


def test_the_rollup_counts_a_person_without_items_as_outstanding(app_ctx):
    approve_all("nda")
    hire = TeamMember(id="late-hire", name="Late", email="late@example.com", role="member",
                      start_date=datetime(2025, 1, 1).date())
    hire.set_key_digest(hash_api_key("k-late"))
    db.session.add(hire)
    db.session.commit()
    assert PersonObligation.query.filter_by(member_id=hire.id).count() == 0
    people_rollup.rollup(datetime.now(timezone.utc) + timedelta(days=30))
    db.session.commit()
    test = db.session.get(TestRecord, "t-HR-A")
    assert test.execution_outcome != "success" and "of 5 applicable" in test.finding


def test_deactivating_in_the_team_page_creates_the_offboarding_item(client, app_ctx):
    admin, sales = app_ctx.people["admin"], app_ctx.people["sales"]
    assert client.post(f"/admin/team/{sales.id}/deactivate", headers=h(admin)).status_code == 302
    row = db.session.get(TeamMember, sales.id)
    assert not row.is_active and row.end_date is not None
    item = obligation(sales, "offboard")
    assert item.status == "open" and item.due_at is not None


def test_a_deactivated_persons_open_offboarding_item_fails_its_test_when_due(app_ctx):
    from app.models import Control
    from tests.people_support import REQUIREMENTS

    db.session.add(Control(id="c-HR-D", name="Offboarding", category="security", control_id_short="HR-D"))
    db.session.add(TestRecord(id="t-HR-D", control_id="c-HR-D", name="Test HR-D", test_type="self_assessment",
                              status="pending"))
    db.session.commit()
    load_requirements([dict(r, test={"control_id_short": "HR-D"}) if r["id"] == "offboard" else r
                       for r in REQUIREMENTS])
    service.reconcile()
    db.session.commit()
    assert db.session.get(TestRecord, "t-HR-D").finding is None  # nobody has left
    team_service.deactivate_member(app_ctx.people["sales"].id, actor=team_service.OPERATOR)
    people_rollup.rollup(datetime.now(timezone.utc) + timedelta(days=3))
    db.session.commit()
    test = db.session.get(TestRecord, "t-HR-D")
    assert test.execution_outcome == "failure" and "1 overdue" in test.finding


def test_waiving_every_item_returns_a_passed_test_to_pending(client, app_ctx):
    other = second_admin()
    approve_all("nda")
    assert db.session.get(TestRecord, "t-HR-A").execution_outcome == "success"
    for ob in PersonObligation.query.filter_by(requirement_id="nda").all():
        waiver = app_ctx.people["admin"] if ob.member_id == other.id else other  # never one's own item
        r = client.post(f"/api/people/{ob.member_id}/obligations/{ob.id}/waive", headers=h(waiver),
                        json={"reason": "x"})
        assert r.status_code == 200, r.get_json()
    test = db.session.get(TestRecord, "t-HR-A")
    assert test.execution_outcome is None and test.status == "pending"
    assert test.finding.startswith("no applicable items as of ")


def test_a_deactivated_requirement_returns_its_test_to_pending(app_ctx):
    from app.models import PersonRequirement

    approve_all("nda")
    assert db.session.get(TestRecord, "t-HR-A").execution_outcome == "success"
    db.session.get(PersonRequirement, "nda").active = False
    db.session.commit()
    service.reconcile()
    db.session.commit()
    test = db.session.get(TestRecord, "t-HR-A")
    assert test.execution_outcome is None and test.finding.startswith("no applicable items as of ")


# --- M4(c): the scheduler runs reconcile daily ---

def test_the_scheduler_registers_a_daily_reconcile(app_ctx):
    try:
        service.register()
        task = next(t for t in scheduler.periodic_tasks() if t.name == "people_reconcile")
        assert task.interval == 24 * 60 * 60
    finally:
        scheduler.unregister_periodic("people_reconcile")


def test_the_periodic_reconcile_runs_the_rollup(app_ctx):
    approve_all("nda")
    test = db.session.get(TestRecord, "t-HR-A")
    test.finding = "stale; last run 2000-01-01"
    db.session.commit()
    service._periodic_reconcile(app_ctx)
    assert db.session.get(TestRecord, "t-HR-A").finding.endswith(datetime.now(timezone.utc).date().isoformat())


def test_start_background_registers_the_reconcile(app_ctx, monkeypatch):
    class Fake:
        def __init__(self, app):
            pass

        def start(self):
            pass

    monkeypatch.setattr(scheduler, "SchedulerService", Fake)
    monkeypatch.setattr(scheduler, "_service", None)
    try:
        scheduler.start_background(app_ctx)
        assert "people_reconcile" in {t.name for t in scheduler.periodic_tasks()}
    finally:
        scheduler.unregister_periodic("people_reconcile")
        scheduler._service = None


# --- N4, N5, N6, N7, N8 ---

def test_a_removed_device_stays_removed_with_its_waiver_fields(client, app_ctx):
    admin, sales = app_ctx.people["admin"], app_ctx.people["sales"]
    r = client.post(f"/api/people/{sales.id}/devices/primary-device/remove", headers=h(admin),
                    json={"reason": "lost laptop"})
    assert r.status_code == 200
    service.reconcile()
    db.session.commit()
    ob = obligation(sales, "device", "primary-device")
    assert ob.status == "not_applicable" and ob.waiver_reason == "lost laptop" and ob.waived_by == admin.id
    assert db.session.get(TestRecord, "t-IT-A") is not None
    # the member cannot re-open the removed label either
    again = client.post("/api/me/devices", headers=h(sales), json={"label": "primary-device"})
    assert again.status_code == 409
    assert client.post("/api/me/devices", headers=h(sales), json={"label": "new-laptop"}).status_code == 201


def test_may_review_refuses_a_missing_subject():
    from types import SimpleNamespace

    requirement = SimpleNamespace(rules={})
    assert not perms.may_review(SimpleNamespace(id="a"), perms.ADMIN_SCOPE, requirement,
                                SimpleNamespace(submitted_by="b"), None)


def test_the_team_page_shows_job_roles_only_to_a_human_admin(client, app_ctx):
    agent, admin = agent_admin(), app_ctx.people["admin"]
    for member, visible in ((agent, False), (admin, True)):
        page = client.get("/admin/team", headers={**h(member), "Accept": "text/html"}).get_data(as_text=True)
        assert ("Job role" in page) is visible
        assert ("sales" in page) is visible
        assert ("Manager (people only)" in page) is visible


# --- the account-change check fails closed ---

def test_account_changes_without_an_actor_are_refused(app_ctx):
    import inspect

    sales = app_ctx.people["sales"]
    for function in (team_service.create_member, team_service.deactivate_member, team_service.regenerate_key):
        assert inspect.signature(function).parameters["actor"].default is inspect.Parameter.empty
    before = TeamMember.query.count()
    with pytest.raises(TypeError):
        team_service.create_member("N", "n@example.com", "agent")
    with pytest.raises(TypeError):
        team_service.deactivate_member(sales.id)
    with pytest.raises(TypeError):
        team_service.regenerate_key(sales.id)
    with pytest.raises(team_service.AccountPermissionError):
        team_service.create_member("N", "n@example.com", "agent", actor=None)
    with pytest.raises(team_service.AccountPermissionError):
        team_service.deactivate_member(sales.id, actor=None)
    with pytest.raises(team_service.AccountPermissionError):
        team_service.regenerate_key(sales.id, actor=None)
    with pytest.raises(TypeError):
        team_service.authorize_account_change()
    with pytest.raises(team_service.AccountPermissionError):
        team_service.authorize_account_change(None)
    row = db.session.get(TeamMember, sales.id)
    assert TeamMember.query.count() == before and row.is_active
    assert row.member_key_hash == hash_api_key(sales.issued_api_key)
