"""Tests for CRUD API routes."""

import pytest

from app import create_app
from app.config import TestConfig
from app.models import db, Control, System
from app.services import team_service


@pytest.fixture
def app():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def auth_headers(app):
    with app.app_context():
        member = team_service.create_member("API User", "api@test.com", "human", actor=team_service.OPERATOR)
        return {"X-API-Key": member.issued_api_key}


def test_crud_list_controls(client, auth_headers, app):
    with app.app_context():
        c = Control(id="ctrl-1", name="Test", category="security")
        db.session.add(c)
        db.session.commit()

    resp = client.get("/api/controls", headers=auth_headers)
    # Note: the original /api/controls route exists too; CRUD registers
    # on the same path. Both return lists. Let's just verify it works.
    assert resp.status_code == 200


def test_crud_create_and_get_system(client, auth_headers):
    resp = client.post("/api/systems", json={
        "name": "New System",
        "short_name": "new-sys",
        "provider": "AWS",
    }, headers=auth_headers)
    assert resp.status_code == 201
    data = resp.get_json()
    assert data["name"] == "New System"
    assert data["id"]  # auto-generated

    # Get by ID
    resp2 = client.get(f"/api/systems/{data['id']}", headers=auth_headers)
    assert resp2.status_code == 200
    assert resp2.get_json()["name"] == "New System"


def test_crud_update_system(client, auth_headers, app):
    with app.app_context():
        s = System(id="sys-upd", name="Old Name", short_name="old")
        db.session.add(s)
        db.session.commit()

    resp = client.put("/api/systems/sys-upd", json={"name": "New Name"}, headers=auth_headers)
    assert resp.status_code == 200
    assert resp.get_json()["name"] == "New Name"


def test_crud_delete_system(client, auth_headers, app):
    with app.app_context():
        s = System(id="sys-del", name="Delete Me")
        db.session.add(s)
        db.session.commit()

    resp = client.delete("/api/systems/sys-del", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.get_json()["deleted"] == "sys-del"

    resp2 = client.get("/api/systems/sys-del", headers=auth_headers)
    assert resp2.status_code == 404


def test_crud_get_404(client, auth_headers):
    resp = client.get("/api/systems/nonexistent", headers=auth_headers)
    assert resp.status_code == 404


def test_crud_create_missing_required(client, auth_headers):
    resp = client.post("/api/systems", json={"short_name": "no-name"}, headers=auth_headers)
    assert resp.status_code == 400
    assert "Missing required field: name" in resp.get_json()["error"]


def test_crud_requires_auth(client):
    resp = client.get("/api/systems")
    assert resp.status_code == 401


GDPR_REF = {"referenceId": "Art. 28", "description": "Processor"}
ISO_REF = {"referenceId": "A.5.19", "description": "Information security in supplier relationships"}


def test_control_framework_references_round_trip(client, auth_headers):
    resp = client.post("/api/controls", json={
        "name": "Supplier control", "category": "security",
        "gdpr_references": [GDPR_REF], "iso27001_references": [ISO_REF],
    }, headers=auth_headers)
    assert resp.status_code == 201
    body = resp.get_json()
    assert body["gdpr_references"] == [GDPR_REF]
    assert body["iso27001_references"] == [ISO_REF]

    resp = client.put(f"/api/controls/{body['id']}", json={
        "gdpr_references": [{"referenceId": "Art. 5(1)(e)", "description": "Storage limitation"}],
        "iso27001_references": None,
    }, headers=auth_headers)
    assert resp.status_code == 200
    assert resp.get_json()["gdpr_references"][0]["referenceId"] == "Art. 5(1)(e)"
    assert resp.get_json()["iso27001_references"] is None


@pytest.mark.parametrize("field", ["gdpr_references", "iso27001_references"])
@pytest.mark.parametrize("bad", [
    "Art. 28",
    {"referenceId": "Art. 28", "description": "x"},
    ["Art. 28"],
    [{"description": "no id"}],
    [{"referenceId": "", "description": "empty id"}],
    [{"referenceId": "   ", "description": "blank id"}],
    [{"referenceId": 28, "description": "numeric id"}],
    [{"referenceId": "Art. 28", "description": 5}],
    [{"referenceId": "Art. 28"}],
    [{"referenceId": "A" * 51, "description": "long id"}],
    [{"referenceId": "Art. 28", "description": "d" * 501}],
    [GDPR_REF] * 51,
])
def test_control_framework_references_reject_invalid_values(client, auth_headers, field, bad):
    created = client.post("/api/controls", json={"name": "C", "category": "security", field: bad},
                          headers=auth_headers)
    assert created.status_code == 400
    assert field in created.get_json()["error"]

    ok = client.post("/api/controls", json={"name": "C2", "category": "security"}, headers=auth_headers)
    updated = client.put(f"/api/controls/{ok.get_json()['id']}", json={field: bad}, headers=auth_headers)
    assert updated.status_code == 400


def test_control_framework_references_accept_fifty_items(client, auth_headers):
    refs = [{"referenceId": f"Art. {n}", "description": "d"} for n in range(50)]
    resp = client.post("/api/controls", json={"name": "C", "category": "security", "gdpr_references": refs},
                       headers=auth_headers)
    assert resp.status_code == 201
