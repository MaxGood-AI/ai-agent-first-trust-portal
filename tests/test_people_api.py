"""The per-person compliance API: member default-deny, scopes, submissions, reviews and exports."""

import base64
import csv
import io

import pytest

from app import create_app
from app.auth import MEMBER_ALLOWED_ENDPOINTS
from app.config import TestConfig
from app.models import PersonObligation, PersonSubmission, db
from app.services import people_service as service
from tests.people_support import (add_policy, add_tests, load_requirements, make_world, obligation)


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


def items(client, member, path="/api/me/obligations"):
    response = client.get(path, headers=headers(member))
    assert response.status_code == 200, response.get_json()
    return {(i["requirement_id"], i["subject_key"]): i for i in response.get_json()["items"]}


def pdf():
    return {"file_base64": base64.b64encode(b"%PDF-1.4").decode(), "file_name": "a.pdf",
            "file_mime_type": "application/pdf"}


def test_a_member_key_reaches_only_its_own_items(client, app_ctx):
    sales = app_ctx.people["sales"]
    mine = items(client, sales)
    assert ("nda", "") in mine and ("check-identity", "") not in mine
    for path in ("/api/tests", "/api/controls", "/api/evidence", "/api/policies", "/api/people",
                 "/api/people/compliance", "/api/audit-log", "/api/evidence-documents", "/api/compliance-score",
                 "/api/evidence/anything/download"):
        assert client.get(path, headers=headers(sales)).status_code == 403, path
    assert client.post("/api/tests", json={"name": "x", "control_id": "c"}, headers=headers(sales)).status_code == 403
    assert client.post("/api/evidence/batch-submit", json={}, headers=headers(sales)).status_code == 403
    assert client.get("/admin/team", headers={**headers(sales), "Accept": "application/json"}).status_code == 403
    allowed = {rule.endpoint for rule in app_ctx.url_map.iter_rules()
               if rule.endpoint.startswith("people_api.me_") or rule.endpoint in
               {"people.me", "people.me_submit", "people.me_device", "people.me_file"}}
    assert allowed <= MEMBER_ALLOWED_ENDPOINTS
    assert all(e.startswith("people") for e in MEMBER_ALLOWED_ENDPOINTS)


def test_member_submits_own_item_and_manager_reviews(client, app_ctx):
    people = app_ctx.people
    sales, manager = people["sales"], people["manager"]
    item = items(client, sales)[("mfa", "crm")]
    assert item["status"] == "open" and item["fields"][0]["key"] == "account_email"
    response = client.post(f"/api/me/obligations/{item['id']}/submissions", headers=headers(sales),
                           json={"accepted": True, "fields": {"account_email": "s@example.com"}})
    assert response.status_code == 201
    body = response.get_json()
    assert body["submission"]["review_status"] == "pending" and body["obligation"]["status"] == "pending_review"
    assert client.get("/api/people/review-queue", headers=headers(sales)).status_code == 403  # a member key
    queue = client.get("/api/people/review-queue", headers=headers(manager)).get_json()["queue"]
    assert [q["submission"]["id"] for q in queue] == [body["submission"]["id"]]
    assert client.post(f"/api/submissions/{body['submission']['id']}/review", headers=headers(sales),
                       json={"decision": "approve"}).status_code == 403
    reviewed = client.post(f"/api/submissions/{body['submission']['id']}/review", headers=headers(manager),
                           json={"decision": "approve", "note": "ok"})
    assert reviewed.status_code == 200 and reviewed.get_json()["obligation"]["status"] == "satisfied"
    assert items(client, sales)[("mfa", "crm")]["status"] == "satisfied"


def test_review_errors(client, app_ctx):
    people = app_ctx.people
    sales, manager, engineer = people["sales"], people["manager"], people["engineer"]
    item = items(client, sales)[("mfa", "crm")]
    posted = client.post(f"/api/me/obligations/{item['id']}/submissions", headers=headers(sales),
                         json={"accepted": True, "fields": {"account_email": "s@example.com"}})
    sid = posted.get_json()["submission"]["id"]
    review = f"/api/submissions/{sid}/review"
    assert client.post("/api/submissions/nope/review", headers=headers(manager), json={}).status_code == 404
    assert client.post(review, headers=headers(manager)).status_code == 400
    assert client.post(review, headers=headers(manager), json={"decision": "reject"}).status_code == 400
    assert client.post(review, headers=headers(engineer), json={"decision": "approve"}).status_code in (403, 404)
    assert client.post(review, headers=headers(manager), json={"decision": "reject", "note": "no"}).status_code == 200
    assert client.post(review, headers=headers(manager), json={"decision": "approve"}).status_code == 409


def test_submission_errors(client, app_ctx):
    sales = app_ctx.people["sales"]
    mine = items(client, sales)
    mfa = mine[("mfa", "crm")]
    url = f"/api/me/obligations/{mfa['id']}/submissions"
    assert client.post(url, headers=headers(sales), json={"fields": {}}).status_code == 400
    assert client.post(url, headers=headers(sales), data="x").status_code == 400
    assert client.post("/api/me/obligations/nope/submissions", headers=headers(sales), json={}).status_code == 404
    hidden = obligation(sales, "check-identity")
    assert client.post(f"/api/me/obligations/{hidden.id}/submissions", headers=headers(sales),
                       json={"fields": {"outcome": "pass"}}).status_code == 404
    other = obligation(app_ctx.people["engineer"], "nda")
    assert client.post(f"/api/me/obligations/{other.id}/submissions", headers=headers(sales),
                       json={"accepted": True, **pdf()}).status_code == 404


def stranger():
    """A human who manages nobody and is no admin."""
    from app.services import team_service

    return team_service.create_member("Hal Human", "hal@example.com", "human", actor=team_service.OPERATOR)


def test_multipart_upload_and_file_download_scopes(client, app_ctx):
    people = app_ctx.people
    sales, manager, engineer, admin = (people[k] for k in ("sales", "manager", "engineer", "admin"))
    nda = items(client, sales)[("nda", "")]
    response = client.post(f"/api/me/obligations/{nda['id']}/submissions", headers=headers(sales),
                           data={"accepted": "true", "file": (io.BytesIO(b"%PDF-1.4 hello"), "../nda.pdf",
                                                              "application/pdf")},
                           content_type="multipart/form-data")
    assert response.status_code == 201, response.get_json()
    sid = response.get_json()["submission"]["id"]
    own = client.get(f"/api/me/submissions/{sid}/file", headers=headers(sales))
    assert own.status_code == 200 and own.data == b"%PDF-1.4 hello"
    assert own.mimetype == "application/pdf" and "attachment" in own.headers["Content-Disposition"]
    assert "nda.pdf" in own.headers["Content-Disposition"]
    assert client.get(f"/api/submissions/{sid}/file", headers=headers(manager)).status_code == 200
    assert client.get(f"/api/submissions/{sid}/file", headers=headers(admin)).status_code == 200
    assert client.get(f"/api/submissions/{sid}/file", headers=headers(engineer)).status_code == 403  # member key
    assert client.get(f"/api/submissions/{sid}/file", headers=headers(stranger())).status_code == 404
    assert client.get(f"/api/me/submissions/{sid}/file", headers=headers(engineer)).status_code == 404
    assert client.get(f"/api/me/submissions/{sid}/file", headers=headers(manager)).status_code == 404
    assert client.get("/api/me/submissions/nope/file", headers=headers(sales)).status_code == 404


def test_multipart_fields_json_and_bad_json(client, app_ctx):
    sales = app_ctx.people["sales"]
    mfa = items(client, sales)[("mfa", "crm")]
    url = f"/api/me/obligations/{mfa['id']}/submissions"
    ok = client.post(url, headers=headers(sales), data={"accepted": "true", "fields": '{"account_email": "s@e.com"}'})
    assert ok.status_code == 201
    bad = client.post(url, headers=headers(sales), data={"accepted": "true", "fields": "{not json"})
    assert bad.status_code == 400


def test_manager_scope_over_people(client, app_ctx):
    people = app_ctx.people
    sales, manager, engineer = people["sales"], people["manager"], people["engineer"]
    listing = client.get("/api/people", headers=headers(manager)).get_json()["people"]
    assert {p["name"] for p in listing} == {"Max Manager", "Sam Sales"}
    assert all("api_key" not in p and "has_usable_key" not in p for p in listing)
    assert client.get(f"/api/people/{sales.id}/obligations", headers=headers(manager)).status_code == 200
    assert client.get(f"/api/people/{engineer.id}/obligations", headers=headers(manager)).status_code == 404
    assert client.get(f"/api/people/{sales.id}/obligations", headers=headers(engineer)).status_code == 403
    assert client.get(f"/api/people/{sales.id}/obligations", headers=headers(stranger())).status_code == 404
    assert client.get("/api/people/nope/obligations", headers=headers(manager)).status_code == 404
    seen = items(client, manager, f"/api/people/{sales.id}/obligations")
    assert ("check-identity", "") not in seen
    nda = seen[("nda", "")]
    on_behalf = client.post(f"/api/people/{sales.id}/obligations/{nda['id']}/submissions", headers=headers(manager),
                            json={"accepted": True, **pdf()})
    assert on_behalf.status_code == 201
    assert on_behalf.get_json()["submission"]["review_status"] == "pending"  # the admin reviews a manager's submission
    assert client.post(f"/api/people/{engineer.id}/obligations/x/submissions", headers=headers(manager),
                       json={}).status_code == 404
    admin_queue = client.get("/api/people/review-queue", headers=headers(people["admin"])).get_json()["queue"]
    assert len(admin_queue) == 1
    assert client.get("/api/people/review-queue", headers=headers(manager)).get_json()["queue"] == []


def test_admin_only_endpoints_refuse_everyone_else(client, app_ctx):
    people = app_ctx.people
    sales = people["sales"]
    for who in ("manager", "engineer"):
        h = headers(people[who])
        assert client.post("/api/people", headers=h, json={"name": "x", "email": "x@e.com"}).status_code == 403
        assert client.put(f"/api/people/{sales.id}", headers=h, json={}).status_code == 403
        assert client.post(f"/api/people/{sales.id}/api-key", headers=h).status_code == 403
        assert client.get("/api/people/requirements", headers=h).status_code == 403
        assert client.post("/api/people/reconcile", headers=h).status_code == 403
        assert client.get("/api/people/export", headers=h).status_code == 403


def claim_key(link):
    """Claim a single-use link (as the person's browser does) and return the key."""
    from tests.conftest import raw_client

    token = link.split("#", 1)[1]
    response = raw_client(link_app()).post("/people/claim", json={"token": token})
    assert response.status_code == 200
    return response.get_json()["api_key"]


def link_app():
    from flask import current_app

    return current_app._get_current_object()


def test_admin_creates_and_updates_people(client, app_ctx):
    admin, manager = app_ctx.people["admin"], app_ctx.people["manager"]
    h = headers(admin)
    created = client.post("/api/people", headers=h, json={
        "name": "Nia New", "email": "nia@example.com", "job_role": "engineer", "manager_id": manager.id,
        "start_date": "2026-03-01", "systems": ["git"]})
    assert created.status_code == 201
    body = created.get_json()
    assert body["role"] == "member" and "api_key" not in body and body["systems"] == ["git"]
    assert body["key_link"]["delivery"] == "link" and body["key_link"]["link"].count("/people/claim#") == 1
    first_key = claim_key(body["key_link"]["link"])
    new_key = {"X-API-Key": first_key}
    mine = items(client, type("K", (), {"issued_api_key": first_key}))
    assert ("mfa", "git") in mine and ("mfa", "cloud") not in mine
    assert client.get("/api/me/obligations", headers=new_key).status_code == 200
    for payload, status in [({}, 400), ({"name": "a"}, 400), ({"name": "a", "email": "b@e.c", "role": "agent"}, 400),
                            ({"name": "a", "email": "b@e.c", "job_role": "BAD"}, 400),
                            ({"name": "a", "email": "b@e.c", "role": "human", "manager_id": "zzz"}, 400)]:
        assert client.post("/api/people", headers=h, json=payload).status_code == status
    assert client.post("/api/people", headers=h, data="x").status_code == 400
    updated = client.put(f"/api/people/{body['id']}", headers=h, json={"job_role": "sales", "systems": None})
    assert updated.status_code == 200 and updated.get_json()["job_role"] == "sales"
    assert ("mfa", "crm") in items(client, type("K", (), {"issued_api_key": first_key}))
    assert client.put(f"/api/people/{body['id']}", headers=h, json={"manager_id": body["id"]}).status_code == 400
    assert client.put("/api/people/nope", headers=h, json={}).status_code == 404
    assert client.put(f"/api/people/{body['id']}", headers=h, data="x").status_code == 400
    rekey = client.post(f"/api/people/{body['id']}/api-key", headers=h)
    assert rekey.status_code == 200 and "api_key" not in rekey.get_json()
    assert rekey.get_json()["key_link"]["link"].count("/people/claim#") == 1
    assert client.get("/api/me/obligations", headers=new_key).status_code == 401
    assert client.post("/api/people/nope/api-key", headers=h).status_code == 404


def test_compliance_requirements_reconcile_and_export(client, app_ctx):
    people = app_ctx.people
    admin, manager = people["admin"], people["manager"]
    matrix = client.get("/api/people/compliance", headers=headers(admin)).get_json()
    assert matrix["totals"]["total"] > 0
    assert "check-identity" in {r["id"] for r in matrix["requirements"]}
    managed = client.get("/api/people/compliance", headers=headers(manager)).get_json()
    assert "check-identity" not in {r["id"] for r in managed["requirements"]}
    assert {p["person"]["name"] for p in managed["people"]} == {"Max Manager", "Sam Sales"}
    reqs = client.get("/api/people/requirements", headers=headers(admin)).get_json()["requirements"]
    assert {r["id"] for r in reqs} >= {"nda", "mfa", "policies"}
    reconcile = client.post("/api/people/reconcile", headers=headers(admin))
    assert reconcile.status_code == 200 and reconcile.get_json()["created"] == 0
    export = client.get("/api/people/export", headers=headers(admin))
    assert export.status_code == 200 and export.mimetype == "text/csv"
    rows = list(csv.DictReader(io.StringIO(export.get_data(as_text=True))))
    assert rows and {"person", "requirement", "status", "self_attested"} <= set(rows[0])
    assert PersonSubmission.query.count() == 0


def test_csv_cells_that_look_like_formulas_are_neutralised(client, app_ctx):
    from app.routes.people_api import _csv_cell

    assert _csv_cell("=1+1") == "'=1+1" and _csv_cell("@x") == "'@x" and _csv_cell(None) == ""
    assert _csv_cell("plain") == "plain"


def test_devices_api(client, app_ctx):
    sales, manager = app_ctx.people["sales"], app_ctx.people["manager"]
    assert client.get("/api/me/devices", headers=headers(sales)).get_json() == {"devices": ["primary-device"]}
    added = client.post("/api/me/devices", headers=headers(sales), json={"label": "tablet"})
    assert added.status_code == 201 and added.get_json()["devices"] == ["primary-device", "tablet"]
    assert client.post("/api/me/devices", headers=headers(sales), json={"label": "bad/label"}).status_code == 400
    assert client.post("/api/me/devices", headers=headers(sales), data="x").status_code == 400
    desk = client.post(f"/api/people/{sales.id}/devices", headers=headers(manager), json={"label": "desk"})
    assert desk.status_code == 201
    assert client.post(f"/api/people/{sales.id}/devices", headers=headers(stranger()),
                       json={"label": "d"}).status_code == 404
    assert client.post("/api/people/nope/devices", headers=headers(manager), json={"label": "d"}).status_code == 404
    assert PersonObligation.query.filter_by(member_id=sales.id, requirement_id="device").count() == 3


def test_agents_and_clients_hold_no_items(client, app_ctx):
    from app.services import team_service

    agent = team_service.create_member("Bot", "bot@example.com", "agent", actor=team_service.OPERATOR)
    reviewer = team_service.create_member("Reviewer", "rev@example.com", "client", actor=team_service.OPERATOR)
    assert client.get("/api/me/obligations", headers=headers(agent)).status_code == 403
    assert client.get("/api/people", headers=headers(agent)).get_json() == {"people": []}
    assert client.get("/api/people", headers=headers(reviewer)).status_code == 403
    assert client.get("/api/me/obligations", headers=headers(reviewer)).status_code == 403


def test_every_people_route_is_documented_and_hidden_from_clients(app_ctx):
    from app.auth import CLIENT_ALLOWED_ENDPOINTS

    checked = 0
    for rule in app_ctx.url_map.iter_rules():
        if rule.endpoint.startswith("people_api."):
            doc = app_ctx.view_functions[rule.endpoint].__doc__ or ""
            assert "---" in doc and "responses:" in doc and "tags:" in doc, rule.rule
            assert rule.endpoint not in CLIENT_ALLOWED_ENDPOINTS
            checked += 1
    assert checked >= 18
    paths = app_ctx.test_client().get("/apispec_1.json").get_json()["paths"]
    assert {"/me/obligations", "/people", "/people/{person_id}", "/submissions/{submission_id}/review",
            "/people/export"} <= set(paths)
