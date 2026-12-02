"""Tests for portal and API routes."""

import pytest

from app import create_app
from app.config import TestConfig
from app.models import db, Control, Policy, TestRecord, Vendor
from app.services import team_service


@pytest.fixture
def admin_member(app_ctx):
    return team_service.create_member("Admin", "admin@example.com", "human",
                                      is_compliance_admin=True, actor=team_service.OPERATOR)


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
def member(app_ctx):
    return team_service.create_member("Test", "test@example.com", "human", actor=team_service.OPERATOR)


def _auth(member):
    return {"X-API-Key": member.issued_api_key}


# --- Public portal routes (no auth) ---

def test_portal_index(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"Trust Portal" in resp.data


def test_portal_policies(client):
    resp = client.get("/policies")
    assert resp.status_code == 200
    assert b"Policy Library" in resp.data


def test_portal_controls(client):
    resp = client.get("/controls")
    assert resp.status_code == 200
    assert b"SOC 2 Controls" in resp.data


def test_portal_controls_expand_to_details_tests_and_references(app_ctx, client):
    with app_ctx.app_context():
        db.session.add(Control(
            id="ctl-expand", name="Expandable control", category="security",
            control_id_short="SEC-9", description="Encrypts data at rest.",
            soc2_references=[{"referenceId": "CC6.1", "description": "Logical access"}],
            iso27001_references=[{"referenceId": "A.8.24", "description": "Use of cryptography"}],
            gdpr_references=[{"referenceId": "Art. 32", "description": "Security of processing"}],
        ))
        db.session.add_all([
            TestRecord(id="t-pass", control_id="ctl-expand", name="Encryption enabled",
                       status="passed", test_type="auto_assessment"),
            TestRecord(id="t-fail", control_id="ctl-expand", name="Keys rotated",
                       status="failed", test_type="auto_assessment"),
            TestRecord(id="t-na", control_id="ctl-expand", name="Legacy check",
                       status="not_applicable", test_type="self_assessment"),
        ])
        db.session.commit()

    html = client.get("/controls").get_data(as_text=True)
    assert '<details class="control-item">' in html
    assert "SEC-9" in html and "Expandable control" in html
    assert "1 of 2 tests passing" in html
    assert "Encrypts data at rest." in html
    assert "CC6.1" in html and "A.8.24" in html and "Art. 32" in html
    assert 'title="Use of cryptography"' in html
    assert "Encryption enabled" in html and "Keys rotated" in html
    assert 'href="/controls/ctl-expand"' in html


def test_portal_controls_escape_control_text(app_ctx, client):
    with app_ctx.app_context():
        db.session.add(Control(id="ctl-xss", name="<script>alert(1)</script>", category="security",
                               description="<b>bold</b>"))
        db.session.commit()
    html = client.get("/controls").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html and "&lt;b&gt;bold&lt;/b&gt;" in html


def test_portal_status(client):
    resp = client.get("/status")
    assert resp.status_code == 200
    assert b"Compliance Status" in resp.data


def test_portal_policy_detail(app_ctx, client):
    with app_ctx.app_context():
        p = Policy(id="pol-detail", title="Test Policy", category="security", status="approved")
        db.session.add(p)
        db.session.commit()

    resp = client.get("/policies/pol-detail")
    assert resp.status_code == 200
    assert b"Test Policy" in resp.data


def test_portal_draft_policy_is_not_public(app_ctx, client):
    with app_ctx.app_context():
        db.session.add(Policy(id="pol-draft", title="Draft Policy", category="security", status="draft"))
        db.session.commit()
    assert client.get("/policies/pol-draft").status_code == 404


def test_portal_policy_never_reads_server_files(app_ctx, client, tmp_path):
    secret = tmp_path / "secret.md"
    secret.write_text("# TOP SECRET SERVER FILE")
    with app_ctx.app_context():
        db.session.add(Policy(id="pol-file", title="File Policy", category="security",
                              status="approved", file_path=str(secret)))
        db.session.commit()
    resp = client.get("/policies/pol-file")
    assert resp.status_code == 200
    assert b"TOP SECRET" not in resp.data
    assert b"not available" in resp.data


def test_portal_policy_detail_404(client):
    resp = client.get("/policies/nonexistent")
    assert resp.status_code == 404


def test_portal_systems(client):
    resp = client.get("/systems")
    assert resp.status_code == 200
    assert b"System Inventory" in resp.data


def test_portal_vendors(client):
    resp = client.get("/vendors")
    assert resp.status_code == 200
    assert b"Vendor Inventory" in resp.data


def _add_vendors(app_ctx):
    with app_ctx.app_context():
        db.session.add_all([
            Vendor(id="v-sub", name="Zeta Hosting", status="active", is_subprocessor=True,
                   purpose="Hosts customer data", locations=[{"label": "Canada", "value": "ca"}]),
            Vendor(id="v-sub2", name="Alpha Mail", status="active", is_subprocessor=True),
            Vendor(id="v-plain", name="Plain Vendor", status="active", is_subprocessor=False),
            Vendor(id="v-old", name="Retired Processor", status="inactive", is_subprocessor=True),
        ])
        db.session.commit()


def test_subprocessors_page_is_public_and_lists_only_active_flagged_vendors(app_ctx, client):
    _add_vendors(app_ctx)
    resp = client.get("/subprocessors")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Zeta Hosting" in html and "Hosts customer data" in html and "Canada" in html
    assert "Plain Vendor" not in html
    assert "Retired Processor" not in html
    assert html.index("Alpha Mail") < html.index("Zeta Hosting")
    assert "process personal data on behalf of the organization's customers" in html


def test_subprocessors_page_shows_empty_state(client):
    resp = client.get("/subprocessors")
    assert resp.status_code == 200
    assert b"No sub-processors are currently listed." in resp.data
    assert b"<table>" not in resp.data


def test_subprocessors_link_in_navigation_and_on_vendors_page(client):
    assert b'href="/subprocessors"' in client.get("/").data
    assert b'href="/subprocessors"' in client.get("/vendors").data


def test_subprocessors_page_follows_the_vendors_section(client, admin_member):
    client.put("/api/settings", headers=_auth(admin_member), json={"public_sections": ["overview"]})
    assert client.get("/subprocessors").status_code == 404
    assert b'href="/subprocessors"' not in client.get("/").data


def test_portal_risks_is_private_until_published(client, admin_member):
    assert client.get("/risks").status_code == 404
    client.put("/api/settings", headers=_auth(admin_member),
               json={"public_sections": ["overview", "risks"]})
    resp = client.get("/risks")
    assert resp.status_code == 200
    assert b"Risk Register" in resp.data


def test_portal_control_detail(app_ctx, client):
    with app_ctx.app_context():
        c = Control(id="ctrl-det", name="Detail Test", category="security")
        db.session.add(c)
        db.session.commit()

    resp = client.get("/controls/ctrl-det")
    assert resp.status_code == 200
    assert b"Detail Test" in resp.data


def test_portal_control_detail_404(client):
    resp = client.get("/controls/nonexistent")
    assert resp.status_code == 404


# --- Public API routes (no auth) ---

def test_api_health(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "ok"
    assert data["service"] == "trust-portal"
    assert data["database"] == "connected"


def test_swagger_ui_accessible(client):
    resp = client.get("/api/docs/")
    assert resp.status_code == 200


# --- Authenticated API routes ---

def test_api_compliance_score_empty(client, member):
    resp = client.get("/api/compliance-score", headers=_auth(member))
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["overall_score"] == 0


def test_api_gaps_empty(client, member):
    resp = client.get("/api/gaps", headers=_auth(member))
    assert resp.status_code == 200
    assert resp.get_json() == []


def test_api_controls_empty(client, member):
    resp = client.get("/api/controls", headers=_auth(member))
    assert resp.status_code == 200
    assert resp.get_json() == []


def test_api_decision_log_sessions_empty(client, member):
    resp = client.get("/api/decision-log/sessions", headers=_auth(member))
    assert resp.status_code == 200
    assert resp.get_json() == {"items": [], "page": 1, "per_page": 100, "total": 0, "pages": 0}


def test_portal_index_shows_privacy_category(app_ctx, client):
    """Privacy category appears on home page when privacy controls exist."""
    with app_ctx.app_context():
        ctrl = Control(id="priv-portal", name="Privacy Control", category="privacy", state="adopted")
        db.session.add(ctrl)
        tr = TestRecord(id="priv-portal-t", control_id="priv-portal", name="Privacy Test",
                        status="passed", evidence_status="submitted")
        db.session.add(tr)
        db.session.commit()

    resp = client.get("/")
    assert resp.status_code == 200
    assert b"privacy" in resp.data


def test_status_page_shows_control_id(app_ctx, client):
    """Status page should display control_id_short alongside control name."""
    with app_ctx.app_context():
        ctrl = Control(id="ctrl-status-id", name="MFA Enforcement",
                       category="security", state="adopted",
                       control_id_short="SEC-42")
        db.session.add(ctrl)
        tr = TestRecord(id="test-status-id", control_id="ctrl-status-id",
                        name="MFA Test", status="passed", evidence_status="submitted")
        db.session.add(tr)
        db.session.commit()

    resp = client.get("/status")
    assert resp.status_code == 200
    assert b"SEC-42" in resp.data


# --- Admin navigation regression tests ---


def test_evidence_page_has_back_to_dashboard(client, admin_member):
    """Evidence management page must have a back-to-dashboard link."""
    resp = client.get("/admin/evidence",
                      headers={"X-API-Key": admin_member.issued_api_key})
    assert resp.status_code == 200
    assert b"Back to Dashboard" in resp.data


def test_team_page_has_back_to_dashboard(client, admin_member):
    """Team members page must have a back-to-dashboard link."""
    resp = client.get("/admin/team",
                      headers={"X-API-Key": admin_member.issued_api_key})
    assert resp.status_code == 200
    assert b"Back to Dashboard" in resp.data


def test_audit_log_page_has_back_to_dashboard(client, admin_member):
    """Audit log page must have a back-to-dashboard link."""
    resp = client.get("/admin/audit-log",
                      headers={"X-API-Key": admin_member.issued_api_key})
    assert resp.status_code == 200
    assert b"Back to Dashboard" in resp.data


def test_settings_page_has_back_to_dashboard(client, admin_member):
    """Settings page must have a back-to-dashboard link."""
    resp = client.get("/admin/settings",
                      headers={"X-API-Key": admin_member.issued_api_key})
    assert resp.status_code == 200
    assert b"Back to Dashboard" in resp.data


def test_dashboard_has_all_quick_action_links(client, admin_member):
    """Dashboard must link to evidence, team, audit log, and settings."""
    resp = client.get("/admin/",
                      headers={"X-API-Key": admin_member.issued_api_key})
    assert resp.status_code == 200
    assert b"evidence" in resp.data.lower()
    assert b"team" in resp.data.lower()
    assert b"audit-log" in resp.data
    assert b"settings" in resp.data.lower()


def test_team_page_links_to_report_access_keys(client, admin_member):
    """Reviewers' keys are issued on the compliance report access keys page, linked from Team Members."""
    resp = client.get("/admin/team",
                      headers={"X-API-Key": admin_member.issued_api_key})
    assert resp.status_code == 200
    assert b'value="client"' not in resp.data
    assert b'href="/admin/report-access"' in resp.data


def test_footer_has_legal_link(client):
    """Every page footer must have a link to /legal."""
    resp = client.get("/")
    assert b"/legal" in resp.data


def test_navigation_has_ai_transparency(client):
    """Navigation must have AI Transparency link."""
    resp = client.get("/")
    assert b"ai-transparency" in resp.data


# --- Policy slugs ---

def _add_policy(pid, title, status="approved", slug=None):
    db.session.add(Policy(id=pid, title=title, category="security", status=status,
                          other_data={"slug": slug} if slug else {}))
    db.session.commit()


def test_portal_policy_slug_serves_approved_policy(app_ctx, client):
    _add_policy("11111111-1111-4111-8111-111111111111", "Privacy Policy", slug="privacy-policy")
    resp = client.get("/policies/privacy-policy")
    assert resp.status_code == 200
    assert b"Privacy Policy" in resp.data
    assert client.get("/policies/11111111-1111-4111-8111-111111111111").status_code == 200


def test_portal_policy_slug_of_unapproved_policy_is_404(app_ctx, client):
    _add_policy("pol-s-draft", "Draft", status="draft", slug="draft-policy")
    assert client.get("/policies/draft-policy").status_code == 404
    assert client.get("/policies/unknown-slug").status_code == 404


def test_portal_policy_duplicate_slug_serves_neither(app_ctx, client):
    _add_policy("pol-dup-1", "One", slug="shared")
    _add_policy("pol-dup-2", "Two", slug="shared")
    assert client.get("/policies/shared").status_code == 404
    assert client.get("/policies/pol-dup-1").status_code == 200


def test_portal_policy_duplicate_slug_with_unapproved_row_serves_the_approved_one(app_ctx, client):
    _add_policy("pol-dup-3", "Three", slug="shared-two")
    _add_policy("pol-dup-4", "Four", status="draft", slug="shared-two")
    assert client.get("/policies/shared-two").status_code == 200


def test_policy_library_links_to_slug_or_id(app_ctx, client):
    _add_policy("pol-lib-1", "Slugged", slug="slugged-policy")
    _add_policy("pol-lib-2", "Plain")
    body = client.get("/policies").data
    assert b'href="/policies/slugged-policy"' in body
    assert b'href="/policies/pol-lib-1"' not in body
    assert b'href="/policies/pol-lib-2"' in body


def test_portal_control_detail_shows_each_framework_reference_list(app_ctx, client):
    with app_ctx.app_context():
        db.session.add(Control(
            id="ctrl-fw", name="Framework Test", category="security",
            soc2_references=[{"referenceId": "CC6.1", "description": "Logical access"}],
            iso27001_references=[{"referenceId": "A.5.19", "description": "Supplier relationships"}],
            gdpr_references=[{"referenceId": "Art. 28", "description": "Processor"}],
        ))
        db.session.commit()

    page = client.get("/controls/ctrl-fw").data.decode()
    assert "<h2>SOC 2</h2>" in page and "CC6.1" in page
    assert "<h2>ISO/IEC 27001:2022 Annex A</h2>" in page and "A.5.19" in page
    assert "<h2>GDPR</h2>" in page and "Art. 28" in page


def test_portal_control_detail_hides_empty_framework_reference_lists(app_ctx, client):
    with app_ctx.app_context():
        db.session.add(Control(
            id="ctrl-fw2", name="Only GDPR", category="privacy",
            gdpr_references=[{"referenceId": "Art. 5(1)(e)", "description": "Storage limitation"}],
            iso27001_references=[],
        ))
        db.session.commit()

    page = client.get("/controls/ctrl-fw2").data.decode()
    assert "<h2>GDPR</h2>" in page
    assert "<h2>SOC 2</h2>" not in page
    assert "ISO/IEC 27001:2022 Annex A" not in page
