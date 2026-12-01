"""Per-person compliance hardening: audit-log access, role default-deny, self-review, admin routes,
device limits and waivers, strict rollup, offboarding, file names and member-key revocation."""

import base64
import csv
import io
from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from app.config import TestConfig
from app.models import AuditLog, PersonObligation, TeamMember, TestRecord, db
from app.services import people_permissions as perms
from app.services import people_service as service
from app.services import team_service
from tests.people_support import (REQUIREMENTS, add_policy, add_tests, load_requirements, make_world, obligation)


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


def headers(member):
    return {"X-API-Key": member.issued_api_key}


def audit(table, values, record="r1"):
    db.session.add(AuditLog(table_name=table, record_id=record, action="INSERT", new_values=values,
                            changed_at=datetime.now(timezone.utc)))
    db.session.commit()


def agent_and_human():
    agent = team_service.create_member("Bot", "bot@example.com", "agent", actor=team_service.OPERATOR)
    human = team_service.create_member("Hal Human", "hal@example.com", "human", actor=team_service.OPERATOR)
    return agent, human


# --- H1: the audit log never carries personal data to anyone but a human compliance admin ---

def test_audit_log_hides_person_tables_from_agents_and_plain_humans(client, app_ctx):
    audit("person_submissions", {"fields": {"outcome": "fail"}, "review_note": "reason"})
    audit("person_obligations", {"member_id": "x", "requirement_id": "check-identity"})
    audit("person_requirements", {"id": "check-identity"})
    audit("controls", {"name": "kept"})
    audit("team_members", {"name": "N", "manager_id": "m", "job_role": "j", "systems": ["a"],
                           "start_date": "2026-01-01", "end_date": None})
    agent, human = agent_and_human()
    for who in (agent, human):
        for table in ("person_submissions", "person_obligations", "person_requirements"):
            assert client.get(f"/api/audit-log?table={table}", headers=headers(who)).get_json() == []
        rows = client.get("/api/audit-log?limit=200", headers=headers(who)).get_json()
        assert {r["table_name"] for r in rows} == {"controls", "team_members"}
        team = next(r for r in rows if r["table_name"] == "team_members")
        assert team["new_values"] == {"name": "N"}
    admin_rows = client.get("/api/audit-log?table=person_submissions", headers=headers(app_ctx.people["admin"]))
    assert len(admin_rows.get_json()) == 1
    admin_team = client.get("/api/audit-log?table=team_members&record_id=r1", headers=headers(
        app_ctx.people["admin"])).get_json()
    assert admin_team[0]["new_values"]["job_role"] == "j"


def test_the_admin_audit_page_hides_person_data_from_an_agent_admin(client, app_ctx):
    audit("person_submissions", {"fields": {"outcome": "fail-secret"}})
    audit("team_members", {"name": "N", "job_role": "role-secret"})
    agent = team_service.create_member("Bot", "bot@example.com", "agent", is_compliance_admin=True, actor=team_service.OPERATOR)
    page = client.get("/admin/audit-log", headers=headers(agent)).get_data(as_text=True)
    assert "fail-secret" not in page and "role-secret" not in page
    human_page = client.get("/admin/audit-log", headers=headers(app_ctx.people["admin"])).get_data(as_text=True)
    assert "fail-secret" in human_page


# --- H2: a role the portal does not know is refused ---

def test_an_unknown_role_is_refused_everywhere(client, app_ctx):
    agent, human = agent_and_human()
    human.role = "contractor"
    db.session.commit()
    for path in ("/api/tests", "/api/audit-log", "/api/me/obligations", "/api/people"):
        response = client.get(path, headers=headers(human))
        assert response.status_code == 403, path


def test_revoking_member_keys_leaves_other_roles_alone(client, app_ctx):
    people = app_ctx.people
    keys = {k: v.issued_api_key for k, v in people.items()}
    assert team_service.revoke_member_keys() == 2
    for name in ("sales", "engineer"):
        member = db.session.get(TeamMember, people[name].id)
        assert member.api_key_hash is None and member.key_rotation_required
        assert client.get("/api/me/obligations", headers={"X-API-Key": keys[name]}).status_code == 401
    assert client.get("/api/people", headers={"X-API-Key": keys["admin"]}).status_code == 200
    assert team_service.revoke_member_keys() == 0


# --- M1: nobody approves an item about themselves ---

def test_a_reviewer_never_approves_an_item_about_themselves(client, app_ctx):
    people = app_ctx.people
    admin, manager = people["admin"], people["manager"]
    second = team_service.create_member("Bea Admin", "bea@example.com", "human", is_compliance_admin=True, actor=team_service.OPERATOR)
    item = obligation(manager, "nda")
    # the admin (manager's manager) submits on the manager's behalf; the manager cannot approve it
    submission = service.submit(admin, manager, item, {"accepted": True, "file_base64": "SGVsbG8=",
                                                       "file_name": "n.txt", "file_mime_type": "text/plain"})
    assert submission.review_status == "pending"
    response = client.post(f"/api/submissions/{submission.id}/review", headers=headers(manager),
                           json={"decision": "approve"})
    assert response.status_code == 403
    assert all(q["person"]["id"] != manager.id for q in service.review_queue(manager))
    # an admin who is the subject cannot approve it either; another admin can
    third = team_service.create_member("Cy Admin", "cy@example.com", "human", is_compliance_admin=True, actor=team_service.OPERATOR)
    own = obligation(admin, "nda")
    pending = service.submit(second, admin, own, {"accepted": True, "file_base64": "SGVsbG8=",
                                                  "file_name": "n.txt", "file_mime_type": "text/plain"})
    assert pending.review_status == "pending"
    db.session.commit()
    assert client.post(f"/api/submissions/{pending.id}/review", headers=headers(admin),
                       json={"decision": "approve"}).status_code == 403
    assert client.post(f"/api/submissions/{pending.id}/review", headers=headers(second),
                       json={"decision": "approve"}).status_code == 403  # the submitter
    assert client.post(f"/api/submissions/{pending.id}/review", headers=headers(third),
                       json={"decision": "approve"}).status_code == 200


def test_nobody_changes_their_own_manager(client, app_ctx):
    admin = app_ctx.people["admin"]
    boss = team_service.create_member("Bo Boss", "bo@example.com", "human", actor=team_service.OPERATOR)
    response = client.put(f"/api/people/{admin.id}", headers=headers(admin), json={"manager_id": boss.id})
    assert response.status_code == 403
    assert client.put(f"/api/people/{admin.id}", headers=headers(admin), json={"job_role": "owner"}).status_code == 200


# --- M2: the people-admin routes need a human compliance admin ---

def test_an_agent_admin_cannot_manage_people(client, app_ctx):
    people = app_ctx.people
    agent = team_service.create_member("Bot", "bot@example.com", "agent", is_compliance_admin=True, actor=team_service.OPERATOR)
    h = headers(agent)
    sales = people["sales"]
    assert client.post("/api/people", headers=h, json={"name": "x", "email": "x@e.com"}).status_code == 403
    assert client.put(f"/api/people/{sales.id}", headers=h, json={"job_role": "x"}).status_code == 403
    assert client.post(f"/api/people/{sales.id}/api-key", headers=h).status_code == 403
    assert client.get("/api/people/requirements", headers=h).status_code == 403
    assert client.post("/api/people/reconcile", headers=h).status_code == 403
    assert client.get("/api/people/export", headers=h).status_code == 403
    assert client.get("/admin/people", headers={**h, "Accept": "application/json"}).status_code == 403
    assert client.post(f"/admin/people/{sales.id}/api-key", headers={**h, "Accept": "application/json"}
                       ).status_code == 403
    # the previous key still works: the refused request issued nothing
    assert client.get("/api/me/obligations", headers=headers(sales)).status_code == 200


def test_an_agent_admin_cannot_create_a_person_in_the_team_page(client, app_ctx):
    agent = team_service.create_member("Bot", "bot@example.com", "agent", is_compliance_admin=True, actor=team_service.OPERATOR)
    before = TeamMember.query.count()
    client.post("/admin/team", headers=headers(agent),
                data={"name": "N", "email": "n@e.com", "role": "member", "job_role": "sales"})
    assert TeamMember.query.count() == before


def test_the_export_and_the_key_page_work_for_a_human_admin(client, app_ctx):
    admin, sales = app_ctx.people["admin"], app_ctx.people["sales"]
    export = client.get("/api/people/export", headers=headers(admin))
    assert export.status_code == 200
    assert list(csv.DictReader(io.StringIO(export.get_data(as_text=True))))
    page = client.post(f"/admin/people/{sales.id}/api-key", headers=headers(admin))
    assert page.status_code == 200
    assert db.session.get(TeamMember, sales.id).key_digest is None  # no key: a single-use link instead
    assert b"issued-key-value" in page.data and b"/people/claim#" in page.data


# --- M3: device limits, removal and waivers ---

def test_devices_are_capped_per_person(client, app_ctx):
    sales = app_ctx.people["sales"]
    for n in range(service.DEFAULT_MAX_DEVICES - 1):
        assert client.post("/api/me/devices", headers=headers(sales), json={"label": f"d{n}"}).status_code == 201
    over = client.post("/api/me/devices", headers=headers(sales), json={"label": "one-too-many"})
    assert over.status_code == 409 and "at most" in over.get_json()["error"]
    again = client.post("/api/me/devices", headers=headers(sales), json={"label": "d0"})
    assert again.status_code == 201  # an existing label is not a new device


def test_the_device_limit_is_a_rule_of_the_requirement(app_ctx):
    items = [dict(r, max_devices=2) if r["id"] == "device" else r for r in REQUIREMENTS]
    load_requirements(items)
    sales = app_ctx.people["sales"]
    service.add_device(sales, sales, "second")
    db.session.commit()
    with pytest.raises(service.PeopleError) as caught:
        service.add_device(sales, sales, "third")
    assert caught.value.status == 409


def test_adding_a_device_does_not_recompute_other_people(app_ctx, monkeypatch):
    sales = app_ctx.people["sales"]
    monkeypatch.setattr(service, "reconcile", lambda *a, **k: pytest.fail("a full reconcile ran"))
    service.add_device(sales, sales, "tablet")
    db.session.commit()
    assert obligation(sales, "device", "tablet").status == "open"


def test_an_admin_removes_a_device_with_a_reason(client, app_ctx):
    admin, sales = app_ctx.people["admin"], app_ctx.people["sales"]
    client.post("/api/me/devices", headers=headers(sales), json={"label": "old laptop"})
    url = f"/api/people/{sales.id}/devices/old%20laptop/remove"
    assert client.post(url, headers=headers(sales), json={"reason": "r"}).status_code == 403
    assert client.post(url, headers=headers(admin), json={}).status_code == 400
    removed = client.post(url, headers=headers(admin), json={"reason": "lost"})
    assert removed.status_code == 200 and removed.get_json()["devices"] == ["primary-device"]
    closed = obligation(sales, "device", "old laptop")
    assert (closed.status, closed.waiver_reason, closed.waived_by) == ("not_applicable", "lost", admin.id)
    assert client.post(f"/api/people/{sales.id}/devices/nope/remove", headers=headers(admin),
                       json={"reason": "x"}).status_code == 404
    assert client.post(f"/api/people/nope/devices/x/remove", headers=headers(admin),
                       json={"reason": "x"}).status_code == 404


def test_an_admin_waives_and_restores_an_item_with_a_reason(client, app_ctx):
    admin, sales, manager = app_ctx.people["admin"], app_ctx.people["sales"], app_ctx.people["manager"]
    item = obligation(sales, "nda")
    waive = f"/api/people/{sales.id}/obligations/{item.id}/waive"
    restore = f"/api/people/{sales.id}/obligations/{item.id}/restore"
    assert client.post(waive, headers=headers(manager), json={"reason": "r"}).status_code == 403
    assert client.post(waive, headers=headers(admin), json={}).status_code == 400
    assert client.post(f"/api/people/{sales.id}/obligations/nope/waive", headers=headers(admin),
                       json={"reason": "r"}).status_code == 404
    waived = client.post(waive, headers=headers(admin), json={"reason": "not needed for this role"})
    assert waived.status_code == 200 and waived.get_json()["status"] == "waived"
    assert db.session.get(PersonObligation, item.id).waiver_reason == "not needed for this role"
    assert client.post(waive, headers=headers(admin), json={"reason": "again"}).status_code == 409
    service.reconcile()
    db.session.commit()
    assert db.session.get(PersonObligation, item.id).status == "waived"
    assert "4 applicable" not in (db.session.get(TestRecord, "t-HR-A").finding or "")
    assert client.post(restore, headers=headers(admin), json={}).status_code == 400
    restored = client.post(restore, headers=headers(admin), json={"reason": "needed after all"})
    assert restored.status_code == 200 and restored.get_json()["status"] != "waived"
    assert client.post(restore, headers=headers(admin), json={"reason": "x"}).status_code == 409


# --- M4: the rollup is strict ---

def test_a_test_passes_only_when_every_applicable_person_is_current(app_ctx):
    for person in TeamMember.query.all():
        person.start_date = (datetime.now(timezone.utc) + timedelta(days=30)).date()
    db.session.commit()
    for item in PersonObligation.query.all():
        db.session.delete(item)
    db.session.commit()
    service.reconcile()
    db.session.commit()
    test = db.session.get(TestRecord, "t-HR-A")
    assert test.execution_outcome is None and test.status == "pending" and test.evidence_status == "missing"
    assert "0 of 4 applicable items current; 4 not yet due" in test.finding
    assert "last run" in test.finding


def test_a_departed_persons_offboarding_item_still_counts_until_satisfied(app_ctx):
    sales = app_ctx.people["sales"]
    sales.end_date = (datetime.now(timezone.utc) - timedelta(days=5)).date()
    db.session.commit()
    service.reconcile()
    db.session.commit()
    sales.is_active = False
    db.session.commit()
    from app.services import people_rollup

    items = [dict(r, test={"control_id_short": "HR-A"}) if r["id"] == "offboard" else r for r in REQUIREMENTS]
    load_requirements(items)
    service.reconcile()
    db.session.commit()
    test = db.session.get(TestRecord, "t-HR-A")
    assert test.execution_outcome == "failure" and "overdue" in test.finding
    people_rollup.rollup()
    assert obligation(sales, "offboard").status != "satisfied"


# --- L2: file names and content types ---

def test_stored_file_names_are_clean(app_ctx):
    sales = app_ctx.people["sales"]
    nda = obligation(sales, "nda")
    submission = service.submit(sales, sales, nda, {
        "accepted": True, "file_base64": base64.b64encode(b"%PDF-1.4").decode(),
        "file_name": "../../etc/pass\r\nwd<>.html", "file_mime_type": "application/pdf"})
    assert "\r" not in submission.file_name and "\n" not in submission.file_name
    assert "/" not in submission.file_name and submission.file_name.endswith(".pdf")


def test_file_names_and_types_are_made_safe():
    assert service.safe_file_name("a\r\nb.png", "image/png") == "ab.png"
    assert service.safe_file_name("x.exe", "application/pdf") == "x.exe.pdf"
    assert service.safe_file_name("", None) == "evidence"
    assert service.safe_file_name("C:\\dir\\f.txt", "text/plain") == "f.txt"
    assert service.safe_file_mime("text/html") == "application/octet-stream"
    assert service.safe_file_mime("application/pdf") == "application/pdf"


def test_a_stored_download_with_bad_metadata_is_served_safely(client, app_ctx):
    sales = app_ctx.people["sales"]
    nda = obligation(sales, "nda")
    submission = service.submit(sales, sales, nda, {
        "accepted": True, "file_base64": base64.b64encode(b"<html>").decode(),
        "file_name": "n.txt", "file_mime_type": "text/plain"})
    submission.file_name, submission.file_mime_type = "evil\r\nname.html", "text/html"
    db.session.commit()
    response = client.get(f"/api/me/submissions/{submission.id}/file", headers=headers(sales))
    assert response.status_code == 200 and response.mimetype == "application/octet-stream"
    assert "attachment" in response.headers["Content-Disposition"]
    assert "\n" not in response.headers["Content-Disposition"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_audit_values_helper_keeps_other_tables():
    admin_like = type("A", (), {})()
    assert perms.audit_values_for(admin_like, "controls", {"a": 1}) == {"a": 1}
    assert perms.audit_values_for(admin_like, "team_members", None) is None


def test_only_a_human_admin_regenerates_person_keys_in_the_team_page(client, app_ctx):
    people = app_ctx.people
    agent = team_service.create_member("Bot", "bot@example.com", "agent", is_compliance_admin=True, actor=team_service.OPERATOR)
    other_agent = team_service.create_member("Bot2", "bot2@example.com", "agent", actor=team_service.OPERATOR)
    for name in ("admin", "manager", "sales"):
        target = people[name]
        before = db.session.get(TeamMember, target.id).api_key_hash
        response = client.post(f"/admin/team/{target.id}/regenerate-key", headers=headers(agent))
        assert response.status_code == 403
        assert db.session.get(TeamMember, target.id).api_key_hash == before
    assert client.post(f"/admin/team/{other_agent.id}/regenerate-key", headers=headers(agent)).status_code == 200
    sales = people["sales"]
    assert client.post(f"/admin/team/{sales.id}/regenerate-key", headers=headers(people["admin"])).status_code == 200
