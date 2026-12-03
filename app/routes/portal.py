"""Public trust portal routes — client-facing compliance status.

Each page belongs to a public section (``settings_service.PUBLIC_SECTIONS``);
a page whose section is not published answers 404. By default every section
except the risk register is published. Control names appear only while the
``controls`` section is published: without it, ``/status`` shows each
category's totals and a policy page lists no linked controls.
"""

import functools
import logging
import os

from flask import Blueprint, Response, render_template, abort, redirect, request

from app.models import db, Control, System, Vendor, Policy, TestRecord, RiskRegister
from app.security import is_http_url, render_markdown
from app.services import compliance_engine

logger = logging.getLogger(__name__)

portal_bp = Blueprint("portal", __name__)


def public_section(key):
    """Decorator: the page answers 404 unless the public section ``key`` is published."""
    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            from app.services.settings_service import section_enabled

            if not section_enabled(key):
                abort(404)
            return view(*args, **kwargs)
        return wrapped
    return decorator


IMMUTABLE_CACHE = "public, max-age=31536000, immutable"
SHORT_CACHE = "public, max-age=300"


def _cacheable(response, version):
    """Cache ``response`` for a year when the request's ``v`` is ``version``, else for five minutes."""
    response.headers["Cache-Control"] = IMMUTABLE_CACHE if request.args.get("v") == version else SHORT_CACHE
    return response


@portal_bp.route("/theme.css")
def theme_stylesheet():
    """The portal's theme stylesheet: every design token at its effective value, then the theme CSS.

    Public on every page, with no sign-in or setup requirement. A ``v`` query value equal to the
    served body's version (``portal.theme_css_url``) is cached for a year; any other request for five minutes.
    """
    from app.models.portal_settings import PortalSettings
    from app.services import theme

    row = db.session.get(PortalSettings, 1)
    body = theme.theme_css_body(row.theme_tokens if row else None, row.theme_css if row else None)
    response = Response(body, content_type="text/css; charset=utf-8")
    return _cacheable(response, theme.version_of(body))


@portal_bp.route("/logo")
def logo():
    """The stored logo image, served with the media type its bytes show; 404 when no valid logo is set.

    Public, cached like ``/theme.css`` (``v`` is the first 12 hex characters of the logo's SHA-256).
    """
    from app.models.portal_settings import PortalSettings
    from app.services import theme

    row = db.session.get(PortalSettings, 1)
    if row is None or not row.logo_sha256 or not row.logo_data:
        abort(404)
    data = bytes(row.logo_data)
    try:
        media_type = theme.sniff_logo(data)
    except theme.ThemeError:
        abort(404)
    response = Response(data, content_type=media_type)
    return _cacheable(response, row.logo_sha256[:12])


@portal_bp.route("/")
@public_section("overview")
def index():
    """Trust portal landing page showing overall compliance posture."""
    controls = Control.query.all()
    policies = Policy.query.filter_by(status="approved").all()

    compliance_score = compliance_engine.calculate_overall_score()

    categories = {}
    for category in compliance_engine.TSC_CATEGORIES:
        control_count, cat_passed, cat_total = compliance_engine.category_counts(category)
        categories[category] = {
            "controls": control_count,
            "total_tests": cat_total,
            "passed_tests": cat_passed,
            "score": compliance_engine.percentage(cat_passed, cat_total),
        }

    return render_template(
        "portal/index.html",
        total_controls=len(controls),
        total_policies=len(policies),
        compliance_score=compliance_score,
        categories=categories,
    )


@portal_bp.route("/policies")
@public_section("policies")
def policies():
    """List all approved policies."""
    approved_policies = Policy.query.filter_by(status="approved").order_by(Policy.category, Policy.title).all()
    return render_template("portal/policies.html", policies=approved_policies)


@portal_bp.route("/policies/<policy_id>")
@public_section("policies")
def policy_detail(policy_id):
    """Display a single approved policy, addressed by id or by its optional slug.

    The value is resolved as an id first, then as the slug of an approved
    policy; a slug shared by several approved policies answers 404. The page
    renders the current version synced from the governance git source. A
    policy whose synced file was deleted from the repository is shown as
    retired, with no document. Its linked controls are listed only while the
    controls section is published."""
    from app.services.settings_service import section_enabled

    policy = db.session.get(Policy, policy_id)
    if policy is None:
        matches = [row for row in Policy.query.filter_by(status="approved") if row.slug == policy_id]
        policy = matches[0] if len(matches) == 1 else None
    if not policy or policy.status != "approved":
        abort(404)

    from app.services.governance_docs import policy_document_state

    document_state, document = policy_document_state(policy)
    html_content = render_markdown(document.body) if document else None
    linked_controls = list(policy.controls) if section_enabled("controls") else []
    return render_template("portal/policy_detail.html", policy=policy, html_content=html_content,
                           document=document, document_state=document_state,
                           linked_controls=linked_controls)


@portal_bp.route("/controls")
@public_section("controls")
def controls():
    """List all controls grouped by TSC category; each expands in place to its
    description, framework references and tests, with a link to its page."""
    all_controls = Control.query.order_by(Control.category, Control.name).all()
    grouped = {}
    for control in all_controls:
        grouped.setdefault(control.category, []).append(control)
    tests_by_control = {}
    if all_controls:
        control_tests = (TestRecord.query
                         .filter(TestRecord.control_id.in_([c.id for c in all_controls]))
                         .order_by(TestRecord.name).all())
        for test in control_tests:
            tests_by_control.setdefault(test.control_id, []).append(test)
    test_summary = {
        control_id: (sum(1 for t in tests if t.status == "passed"),
                     len(compliance_engine.applicable_tests(tests)))
        for control_id, tests in tests_by_control.items()
    }
    return render_template("portal/controls.html", grouped_controls=grouped,
                           tests_by_control=tests_by_control, test_summary=test_summary)


@portal_bp.route("/status")
@public_section("status")
def status():
    """Detailed compliance status by category: per control while the controls
    section is published, otherwise category totals only (no control names)."""
    from app.services.settings_service import section_enabled

    categories = {}
    for category in compliance_engine.TSC_CATEGORIES:
        cat_controls = Control.query.filter_by(category=category).all()
        control_data = []
        for control in cat_controls:
            tests = TestRecord.query.filter_by(control_id=control.id).all()
            control_data.append({
                "control": control,
                "tests": tests,
                "passed": sum(1 for t in tests if t.status == "passed"),
                "total": len(compliance_engine.applicable_tests(tests)),
            })
        categories[category] = control_data
    return render_template("portal/status.html", categories=categories,
                           show_controls=section_enabled("controls"))


@portal_bp.route("/controls/<control_id>")
@public_section("controls")
def control_detail(control_id):
    """Display a single control with its tests and its linked approved policies
    (listed only while the policies section is published)."""
    from app.services.settings_service import section_enabled

    control = db.session.get(Control, control_id)
    if not control:
        abort(404)

    tests = TestRecord.query.filter_by(control_id=control.id).all()
    linked_policies = []
    if section_enabled("policies"):
        linked_policies = sorted((p for p in control.policies if p.status == "approved"),
                                 key=lambda p: (p.title or "").lower())
    return render_template("portal/control_detail.html", control=control, tests=tests,
                           linked_policies=linked_policies)


@portal_bp.route("/systems")
@public_section("systems")
def systems():
    """List all systems in the inventory."""
    all_systems = System.query.order_by(System.name).all()
    return render_template("portal/systems.html", systems=all_systems)


@portal_bp.route("/vendors")
@public_section("vendors")
def vendors():
    """List all vendors."""
    all_vendors = Vendor.query.order_by(Vendor.name).all()
    return render_template("portal/vendors.html", vendors=all_vendors)


@portal_bp.route("/subprocessors")
@public_section("vendors")
def subprocessors():
    """List the active vendors that are sub-processors of customers' personal data."""
    listed = (Vendor.query.filter(Vendor.is_subprocessor.is_(True), Vendor.status == "active")
              .order_by(Vendor.name).all())
    return render_template("portal/subprocessors.html", vendors=listed)


@portal_bp.route("/risks")
@public_section("risks")
def risks():
    """List risk register entries (private unless an admin publishes the section)."""
    all_risks = RiskRegister.query.order_by(RiskRegister.risk_score.desc().nullslast()).all()
    return render_template("portal/risks.html", risks=all_risks)


def _default_markdown(name):
    path = os.path.join(os.path.dirname(__file__), "..", "templates", "portal", name)
    with open(path, encoding="utf-8") as handle:
        return handle.read()


@portal_bp.route("/legal")
@public_section("legal")
def legal():
    """Privacy policy, terms of use, and accessibility statement."""
    from app.services.settings_service import get_portal_settings
    settings = get_portal_settings()

    if is_http_url(settings.get("legal_external_url")):
        return redirect(settings["legal_external_url"])

    content_md = settings.get("legal_content_md") or _default_markdown("legal_default.md")
    return render_template("portal/legal.html", content=render_markdown(content_md))


@portal_bp.route("/ai-transparency")
@public_section("ai_transparency")
def ai_transparency():
    """AI-driven compliance transparency statement."""
    from app.services.settings_service import get_portal_settings
    settings = get_portal_settings()

    content_md = settings.get("ai_transparency_md") or _default_markdown("ai_transparency_default.md")
    from app.services.public_tables import latest_public_tables
    return render_template("portal/ai_transparency.html", content=render_markdown(content_md),
                           tables=latest_public_tables("ai_transparency"))
