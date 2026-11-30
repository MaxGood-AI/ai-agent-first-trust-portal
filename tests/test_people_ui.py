"""The browser pages of per-person compliance."""

import io

import pytest

from app import create_app
from app.config import TestConfig
from app.models import PersonSubmission, db
from app.services import people_service as service
from tests.conftest import login, raw_client
from tests.people_support import add_policy, add_tests, load_requirements, make_world, obligation

HTML = {"Accept": "text/html"}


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


def test_login_page_and_sign_in(client, app_ctx):
    sales = app_ctx.people["sales"]
    assert client.get("/people/login").status_code == 200
    assert b"expired" in client.get("/people/login?error=invalid").data
    assert b"not available" in client.get("/people/login?error=forbidden").data
    bad = client.post("/people/login", data={"api_key": "nope"})
    assert bad.status_code == 401 and b"Invalid or inactive" in bad.data
    assert client.post("/people/login", data={"api_key": ""}).status_code == 401
    agent_key = __import__("app.services.team_service", fromlist=["x"]).create_member(
        "Bot", "bot@example.com", "agent", actor=__import__('app.services.team_service', fromlist=['x']).OPERATOR).issued_api_key
    assert client.post("/people/login", data={"api_key": agent_key}).status_code == 401
    ok = client.post("/people/login", data={"api_key": sales.issued_api_key})
    assert ok.status_code == 302 and ok.headers["Location"].endswith("/me")
    page = client.get("/me")
    assert page.status_code == 200 and b"My compliance items" in page.data
    assert page.headers["Cache-Control"] == "no-store"
    assert b"Identity check" not in page.data


def test_the_login_budget_is_limited(client, app_ctx):
    for _ in range(10):
        client.post("/people/login", data={"api_key": "bad"})
    assert client.post("/people/login", data={"api_key": "bad"}).status_code == 429


def test_unauthenticated_pages_go_to_the_people_login(client):
    for path in ("/me", "/team", "/admin/people"):
        response = client.get(path, headers=HTML)
        assert response.status_code == 302 and "/people/login" in response.headers["Location"], path


def test_member_pages_and_forms(client, app_ctx):
    sales = app_ctx.people["sales"]
    login(client, sales)
    page = client.get("/me")
    assert b"Confidentiality agreement" in page.data and b"csrf_token" in page.data
    nda = obligation(sales, "nda")
    response = client.post(f"/me/items/{nda.id}/submit", data={
        "accepted": "true", "file": (io.BytesIO(b"%PDF-1.4"), "n.pdf", "application/pdf")},
        content_type="multipart/form-data")
    assert response.status_code == 302
    submission = PersonSubmission.query.one()
    assert submission.file_name == "n.pdf"
    assert client.get(f"/me/files/{submission.id}").status_code == 200
    assert b"pending review" in client.get("/me").data
    mfa = obligation(sales, "mfa", "crm")
    client.post(f"/me/items/{mfa.id}/submit", data={"accepted": "true", "field_account_email": "s@example.com"})
    assert PersonSubmission.query.count() == 2
    client.post(f"/me/items/{mfa.id}/submit", data={"accepted": "true"})
    assert PersonSubmission.query.count() == 2  # the missing field is refused
    assert b"is required" in client.get("/me").data
    client.post("/me/items/nope/submit", data={})
    assert b"Item not found" in client.get("/me").data
    assert client.post("/me/devices", data={"label": "tablet"}).status_code == 302
    assert b"tablet" in client.get("/me").data
    client.post("/me/devices", data={"label": "bad/name"})
    assert b"label must be" in client.get("/me").data
    assert client.get("/me/files/nope").status_code == 302


def test_a_member_cannot_open_manager_or_admin_pages_or_foreign_files(client, app_ctx):
    people = app_ctx.people
    sales, engineer = people["sales"], people["engineer"]
    nda = obligation(engineer, "nda")
    service.submit(engineer, engineer, nda, {"accepted": True, "file_base64": "eA==",
                                             "file_mime_type": "text/plain"})
    db.session.commit()
    sid = PersonSubmission.query.one().id
    login(client, sales)
    for path in ("/team", f"/team/{engineer.id}", "/admin/people", "/team/files/" + sid):
        response = client.get(path, headers=HTML)
        assert response.status_code == 302 and "/people/login" in response.headers["Location"], path
    client.get(f"/me/files/{sid}")
    assert client.get(f"/me/files/{sid}").status_code == 302
    assert client.post("/team/review", data={"submission_id": sid, "decision": "approve"}).status_code == 403


def test_manager_pages_review_and_submit_for_a_report(client, app_ctx):
    people = app_ctx.people
    sales, manager, engineer = people["sales"], people["manager"], people["engineer"]
    submission = service.submit(sales, sales, obligation(sales, "mfa", "crm"),
                                {"accepted": True, "fields": {"account_email": "s@example.com"}})
    db.session.commit()
    login(client, manager)
    team = client.get("/team")
    assert b"Sam Sales" in team.data and b"Eve Engineer" not in team.data and submission.id.encode() in team.data
    page = client.get(f"/team/{sales.id}")
    assert page.status_code == 200 and b"Identity check" not in page.data and b"Edit person" not in page.data
    assert client.get(f"/team/{engineer.id}").status_code == 302
    assert client.get("/team/nope").status_code == 302
    assert client.get("/me").status_code == 200
    nda = obligation(sales, "nda")
    client.post(f"/team/{sales.id}/items/{nda.id}/submit", data={"accepted": "true",
                "file": (io.BytesIO(b"x"), "n.txt", "text/plain")}, content_type="multipart/form-data")
    assert PersonSubmission.query.count() == 2
    assert client.post(f"/team/{engineer.id}/items/x/submit", data={}).status_code == 302
    client.post(f"/team/{sales.id}/devices", data={"label": "desk"})
    assert client.post(f"/team/{engineer.id}/devices", data={"label": "desk"}).status_code == 302
    sid = [s.id for s in PersonSubmission.query if s.file_name][0]
    assert client.get(f"/team/files/{sid}").status_code == 200
    assert client.post("/team/review", data={}).status_code == 302
    client.post("/team/review", data={"submission_id": [submission.id, "missing"], "decision": "approve",
                                      "next": "/team"})
    assert db.session.get(PersonSubmission, submission.id).review_status == "approved"
    client.post("/team/review", data={"submission_id": submission.id, "decision": "approve"})
    assert b"already reviewed" in client.get("/team").data
    assert client.post(f"/admin/people/{sales.id}", data={}).status_code in (302, 403)


def test_admin_pages_edit_and_issue_key(client, app_ctx):
    people = app_ctx.people
    admin, sales, manager = people["admin"], people["sales"], people["manager"]
    login(client, admin)
    page = client.get("/admin/people")
    assert page.status_code == 200 and b"Review queue" in page.data and b"Matrix" in page.data
    assert b"id=\"people-totals\"" in page.data
    team = client.get("/team")
    assert b"Eve Engineer" in team.data
    person = client.get(f"/team/{sales.id}")
    assert b"Edit person" in person.data and b"Identity check" in person.data
    client.post(f"/admin/people/{sales.id}", data={"job_role": "engineer", "manager_id": manager.id,
                                                   "start_date": "2026-02-02", "systems": "git, cloud"})
    assert sales.job_role == "engineer" and sales.systems == ["cloud", "git"]
    client.post(f"/admin/people/{sales.id}", data={"job_role": "BAD"})
    assert b"job_role must be" in client.get(f"/team/{sales.id}").data
    client.post("/admin/people/nope", data={})
    assert client.post("/admin/people/nope/api-key").status_code == 302
    issued = client.post(f"/admin/people/{sales.id}/api-key")
    assert issued.status_code == 200 and b"issued-key-value" in issued.data and b"shown only once" in issued.data
    assert b"issued-key-value" not in client.get(f"/team/{sales.id}").data
    reconciled = client.post("/admin/people/reconcile")
    assert reconciled.status_code == 302
    assert b"Reconciled" in client.get("/admin/people").data
    record = obligation(sales, "check-identity")
    client.post(f"/team/{sales.id}/items/{record.id}/submit", data={"field_outcome": "pass"})
    assert PersonSubmission.query.filter_by(obligation_id=record.id).one().review_status == "approved"


def test_forms_need_a_csrf_token(app_ctx):
    client = raw_client(app_ctx)
    login(client, app_ctx.people["sales"], csrf_token="real")
    assert client.post("/me/devices", data={"label": "tablet"}).status_code == 400
    assert client.post("/me/devices", data={"label": "tablet", "csrf_token": "real"}).status_code == 302
    assert client.post("/people/logout", data={"csrf_token": "real"}).status_code == 302
    assert client.get("/me", headers=HTML).status_code == 302


def test_the_admin_team_form_creates_people(client, app_ctx):
    admin, manager = app_ctx.people["admin"], app_ctx.people["manager"]
    login(client, admin)
    page = client.get("/admin/team")
    assert b"Member (self-service" in page.data and b"engineer" in page.data
    created = client.post("/admin/team", data={"name": "Una New", "email": "una@example.com", "role": "member",
                                               "job_role": "sales", "manager_id": manager.id,
                                               "start_date": "2026-03-01"})
    assert created.status_code == 200 and b"issued-key-value" in created.data
    from app.models import TeamMember

    una = TeamMember.query.filter_by(email="una@example.com").one()
    assert (una.role, una.job_role, una.manager_id) == ("member", "sales", manager.id)
    assert client.post("/admin/team", data={"name": "X", "email": "x@e.com", "role": "member",
                                            "is_compliance_admin": "on"}).status_code == 403
    assert client.post("/admin/team", data={"name": "X", "email": "x@e.com", "role": "member",
                                            "job_role": "BAD"}).status_code == 302
    assert client.post("/admin/team", data={"name": "X", "email": "x@e.com", "role": "wizard"}).status_code == 302
    assert TeamMember.query.filter_by(email="x@e.com").count() == 0
    assert b"People Compliance" in client.get("/admin/").data


def test_a_member_without_requirements_sees_an_empty_page(client, app_ctx):
    from app.models import PersonRequirement

    PersonRequirement.query.update({"active": False})
    db.session.commit()
    login(client, app_ctx.people["sales"])
    assert b"No items yet" in client.get("/me").data
    login(client, app_ctx.people["admin"])
    assert client.get("/admin/people").status_code == 200


def test_agents_have_no_me_page(client, app_ctx):
    from app.services import team_service

    agent = team_service.create_member("Bot", "bot@example.com", "agent", is_compliance_admin=True, actor=team_service.OPERATOR)
    login(client, agent)
    response = client.get("/me")
    assert response.status_code == 302 and "/admin/" in response.headers["Location"]
    assert client.get("/team").status_code == 302
