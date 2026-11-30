"""Tests for issuing, listing, revoking and re-issuing compliance report access keys."""

from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from app.config import TestConfig
from app.models import db, TeamMember
from app.services import team_service
from tests.conftest import login


@pytest.fixture
def app_ctx():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app_ctx):
    return app_ctx.test_client()


@pytest.fixture
def admin(app_ctx):
    return team_service.create_member("Admin", "admin@example.com", "human",
                                      is_compliance_admin=True, actor=team_service.OPERATOR)


@pytest.fixture
def admin_client(client, admin):
    login(client, admin)
    return client


def _future(days=30):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")


def _issue(client, **overrides):
    data = {"name": "Rita Reviewer", "email": "rita@acme.com", "company": "Acme Corp", "expires_at": _future()}
    data.update(overrides)
    return client.post("/admin/report-access", data=data)


def _reviewer(email="rita@acme.com"):
    return TeamMember.query.filter_by(email=email).one()


def _key_from(response):
    body = response.get_data(as_text=True)
    return body.split('class="issued-key-value">')[1].split("</code>")[0]


def test_report_access_page_requires_admin(client):
    assert client.get("/admin/report-access").status_code in (302, 401)


def test_report_access_page_renders_for_admin(admin_client):
    response = admin_client.get("/admin/report-access")
    assert response.status_code == 200
    assert b"Compliance Report Access Keys" in response.data
    assert b"No compliance report access key has been issued" in response.data


def test_dashboard_links_to_report_access(admin_client):
    assert b"/admin/report-access" in admin_client.get("/admin/").data


def test_issue_creates_client_reviewer_and_shows_key_once(admin_client):
    response = _issue(admin_client)
    assert response.status_code == 200
    key = _key_from(response)
    assert key
    assert b"/admin/client-login" in response.data
    reviewer = _reviewer()
    assert reviewer.role == "client"
    assert reviewer.company == "Acme Corp"
    assert reviewer.expires_at is not None
    assert reviewer.key_digest != key  # stored only as a hash
    assert key.encode() not in admin_client.get("/admin/report-access").data


def test_issue_requires_name_and_email(admin_client):
    response = _issue(admin_client, name="")
    assert response.status_code == 302
    assert TeamMember.query.filter_by(role="client").count() == 0


def test_issue_rejects_invalid_and_past_expiry(admin_client):
    assert _issue(admin_client, expires_at="31/12/2030").status_code == 302
    assert _issue(admin_client, expires_at="2020-01-01").status_code == 302
    assert TeamMember.query.filter_by(role="client").count() == 0


def test_issued_key_signs_in_and_opens_report(admin_client, app_ctx):
    key = _key_from(_issue(admin_client))
    reviewer = app_ctx.test_client()
    response = reviewer.post("/admin/client-login", data={"api_key": key})
    assert response.status_code == 302
    assert "/admin/report" in response.headers["Location"]
    assert reviewer.get("/admin/report").status_code == 200


def test_list_shows_company_expiry_and_status(admin_client):
    _issue(admin_client)
    page = admin_client.get("/admin/report-access").get_data(as_text=True)
    assert "Rita Reviewer" in page
    assert "Acme Corp" in page
    assert _future() in page
    assert "Active" in page


def test_expired_key_is_listed_expired_and_refused(admin_client, app_ctx):
    key = _key_from(_issue(admin_client))
    reviewer = _reviewer()
    reviewer.expires_at = datetime(2020, 1, 1, tzinfo=timezone.utc)
    db.session.commit()
    assert team_service.report_access_status(reviewer) == "expired"
    assert "Expired" in admin_client.get("/admin/report-access").get_data(as_text=True)
    response = app_ctx.test_client().post("/admin/client-login", data={"api_key": key})
    assert response.status_code == 401
    assert b"expired" in response.data.lower()


def test_revoke_ends_access_and_lists_revoked(admin_client, app_ctx):
    key = _key_from(_issue(admin_client))
    reviewer_client = app_ctx.test_client()
    reviewer_client.post("/admin/client-login", data={"api_key": key})
    reviewer = _reviewer()
    response = admin_client.post(f"/admin/report-access/{reviewer.id}/revoke")
    assert response.status_code == 302
    db.session.refresh(reviewer)
    assert not reviewer.has_usable_key
    assert team_service.report_access_status(reviewer) == "revoked"
    assert "Revoked" in admin_client.get("/admin/report-access").get_data(as_text=True)
    assert reviewer_client.get("/admin/report").status_code in (302, 401)
    refused = app_ctx.test_client().post("/admin/client-login", data={"api_key": key})
    assert refused.status_code == 401


def test_reissue_gives_new_key_and_old_key_stops(admin_client, app_ctx):
    old_key = _key_from(_issue(admin_client))
    reviewer = _reviewer()
    admin_client.post(f"/admin/report-access/{reviewer.id}/revoke")
    response = admin_client.post(f"/admin/report-access/{reviewer.id}/reissue", data={"expires_at": _future(60)})
    assert response.status_code == 200
    new_key = _key_from(response)
    assert new_key != old_key
    db.session.refresh(reviewer)
    assert team_service.report_access_status(reviewer) == "active"
    assert app_ctx.test_client().post("/admin/client-login", data={"api_key": old_key}).status_code == 401
    assert app_ctx.test_client().post("/admin/client-login", data={"api_key": new_key}).status_code == 302


def test_reissue_without_date_keeps_expiry(admin_client):
    _issue(admin_client)
    reviewer = _reviewer()
    before = reviewer.expires_at
    admin_client.post(f"/admin/report-access/{reviewer.id}/reissue", data={})
    db.session.refresh(reviewer)
    assert reviewer.expires_at == before


def test_revoke_and_reissue_apply_to_client_reviewers_only(admin_client, admin):
    assert admin_client.post(f"/admin/report-access/{admin.id}/revoke").status_code == 302
    assert admin_client.post(f"/admin/report-access/{admin.id}/reissue").status_code == 302
    db.session.refresh(admin)
    assert admin.has_usable_key


def test_agent_admin_may_issue_keys(client, app_ctx):
    agent = team_service.create_member("Agent Admin", "agent@example.com", "agent",
                                       is_compliance_admin=True, actor=team_service.OPERATOR)
    login(client, agent)
    assert _issue(client).status_code == 200


def test_non_admin_cannot_issue_keys(client, app_ctx):
    agent = team_service.create_member("Plain Agent", "plain@example.com", "agent", actor=team_service.OPERATOR)
    login(client, agent)
    assert _issue(client).status_code in (302, 403)
    assert TeamMember.query.filter_by(role="client").count() == 0


def test_client_cannot_open_report_access_page(app_ctx, client):
    reviewer = team_service.create_member("Rita", "rita@acme.com", "client", actor=team_service.OPERATOR)
    response = client.get("/admin/report-access", headers={"X-API-Key": reviewer.issued_api_key})
    assert response.status_code == 403
