"""Browser pages for per-person compliance.

- ``/people/login``: a person (human or member) signs in once with their API key.
- ``/me``: the signed-in person's own items; submit evidence, add a device.
- ``/team`` and ``/team/<person_id>``: a manager's direct reports, their items and the
  review queue; a compliance admin sees every person here.
- ``/admin/people``: compliance admins' roster, matrix of people by item and review queue.

Every access decision comes from ``app.services.people_permissions``; these views only
render it. Forms carry the CSRF token (``csrf_field``).
"""

import logging

from flask import Blueprint, Response, flash, g, redirect, render_template, request, url_for

from app.auth import login_session, logout_session, require_api_key, require_people_admin
from app.models import db, PersonObligation, PersonRequirement, PersonSubmission, TeamMember
from app.routes.people_api import submission_data
from app.security import safe_next_url
from app.services import people_permissions as perms
from app.services import people_service as service
from app.services import rate_limit, team_service

people_bp = Blueprint("people", __name__)
logger = logging.getLogger(__name__)


@people_bp.route("/people/login", methods=["GET", "POST"])
def login():
    """Sign in with an API key (any person account); the session carries only the member id."""
    next_url = safe_next_url(request.values.get("next"), url_for("people.me"))
    if request.method == "POST":
        if not rate_limit.consume("login"):
            return render_template("people/login.html", error="Too many failed attempts. Try again later.",
                                   next_url=next_url), 429
        api_key = request.form.get("api_key", "").strip()
        member = team_service.find_by_api_key(api_key) if api_key else None
        if not member or not member.is_person or member.is_expired:
            return render_template("people/login.html", error="Invalid or inactive API key.",
                                   next_url=next_url), 401
        rate_limit.reset("login")
        login_session(member)
        return redirect(next_url)
    error = "Your session has expired. Sign in again." if request.args.get("error") == "invalid" else None
    if request.args.get("error") == "forbidden":
        error = "That page is not available to your account."
    return render_template("people/login.html", error=error, next_url=next_url)


@people_bp.route("/people/logout", methods=["POST"])
def logout():
    """End the browser session and revoke every session of its member."""
    logout_session()
    return redirect(url_for("people.login"))


def _report_error(exc):
    flash(str(exc), "error")


@people_bp.route("/me")
@require_api_key
def me():
    """The signed-in person's items grouped by phase."""
    actor = g.current_team_member
    if not actor.is_person:
        flash("This account holds no per-person items.", "error")
        return redirect(url_for("admin.dashboard") if actor.is_compliance_admin else url_for("people.login"))
    items = service.obligations_for(actor, actor)
    return render_template("people/me.html", person=actor, items=items, scope=perms.scope(actor, actor),
                           submit_url="people.me_submit", device_url="people.me_device",
                           file_url="people.me_file", target=None)


@people_bp.route("/me/items/<obligation_id>/submit", methods=["POST"])
@require_api_key
def me_submit(obligation_id):
    """Submit evidence for the signed-in person's own item."""
    return _submit_form(g.current_team_member, obligation_id, url_for("people.me"))


@people_bp.route("/me/devices", methods=["POST"])
@require_api_key
def me_device():
    """Add a device to the signed-in person's per-device items."""
    return _device_form(g.current_team_member, url_for("people.me"))


@people_bp.route("/me/files/<submission_id>")
@require_api_key
def me_file(submission_id):
    """Download a file the signed-in person submitted."""
    return _file(submission_id, own_only=True)


def _submit_form(subject, obligation_id, back):
    obligation = service.obligation_for(subject, obligation_id)
    if obligation is None:
        flash("Item not found.", "error")
        return redirect(back)
    try:
        data = submission_data()
        for spec in (db.session.get(PersonRequirement, obligation.requirement_id).rules.get("fields") or []):
            value = request.form.get(f"field_{spec['key']}", "")
            if value:
                data.setdefault("fields", {})
                data["fields"] = dict(data["fields"] or {}, **{spec["key"]: value})
        submission_id = service.submit(g.current_team_member, subject, obligation, data).id
        db.session.commit()
        service.confirm_stored(submission_id)
        flash("Submitted. Thank you.", "success")
    except service.PeopleError as exc:
        db.session.rollback()
        _report_error(exc)
    return redirect(back)


def _device_form(subject, back):
    try:
        service.add_device(g.current_team_member, subject, request.form.get("label"))
        db.session.commit()
        flash("Device added.", "success")
    except service.PeopleError as exc:
        db.session.rollback()
        _report_error(exc)
    return redirect(back)


def _file(submission_id, own_only=False):
    submission = db.session.get(PersonSubmission, submission_id)
    if submission is None or not submission.file_data:
        flash("File not found.", "error")
        return redirect(url_for("people.me"))
    obligation = db.session.get(PersonObligation, submission.obligation_id)
    subject = db.session.get(TeamMember, obligation.member_id)
    requirement = db.session.get(PersonRequirement, obligation.requirement_id)
    actor = g.current_team_member
    actor_scope = perms.scope(actor, subject)
    if not actor_scope.download or not perms.may_see_requirement(actor_scope, requirement) \
            or (own_only and subject.id != actor.id):
        flash("File not found.", "error")
        return redirect(url_for("people.me"))
    logger.info("person_file_download", extra={"submission_id": submission.id, "member_id": actor.id,
                                               "subject_id": subject.id})
    response = Response(submission.file_data, mimetype=submission.file_mime_type or "application/octet-stream")
    response.headers.set("Content-Disposition", "attachment", filename=submission.file_name or submission.id)
    return response


# --------------------------------------------------------------------------
# Managers and admins
# --------------------------------------------------------------------------

def _require_human():
    actor = g.current_team_member
    if actor.role != "human":
        return redirect(url_for("people.me"))
    return None


@people_bp.route("/team")
@require_api_key
def team():
    """A manager's direct reports with their item counts, and the review queue."""
    denied = _require_human()
    if denied:
        return denied
    actor = g.current_team_member
    reports = [p for p in service.people_visible_to(actor) if p.id != actor.id]
    rows = []
    for person in reports:
        counts = {}
        for item in service.obligations_for(actor, person):
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        rows.append({"person": person, "counts": counts})
    return render_template("people/team.html", rows=rows, queue=service.review_queue(actor),
                           is_admin=perms.is_admin(actor))


@people_bp.route("/team/<person_id>")
@require_api_key
def person(person_id):
    """One person's items for their manager or an admin, with the submit forms."""
    denied = _require_human()
    if denied:
        return denied
    actor = g.current_team_member
    subject = db.session.get(TeamMember, person_id)
    actor_scope = perms.scope(actor, subject)
    if subject is None or not actor_scope.view:
        flash("Person not found.", "error")
        return redirect(url_for("people.team"))
    items = service.obligations_for(actor, subject)
    managers = [m for m in TeamMember.query.filter_by(role="human", is_active=True).order_by(TeamMember.name)
                if m.id != subject.id] if actor_scope.manage else []
    return render_template("people/person.html", person=subject, items=items, scope=actor_scope,
                           managers=managers, job_roles=service.known_job_roles(),
                           issued_key=None, queue=[q for q in service.review_queue(actor)
                                                   if q["person"]["id"] == subject.id])


@people_bp.route("/team/<person_id>/items/<obligation_id>/submit", methods=["POST"])
@require_api_key
def person_submit(person_id, obligation_id):
    """Submit evidence for a person's item (their manager or an admin)."""
    subject = db.session.get(TeamMember, person_id)
    if subject is None or not perms.scope(g.current_team_member, subject).submit:
        flash("Person not found.", "error")
        return redirect(url_for("people.team"))
    return _submit_form(subject, obligation_id, url_for("people.person", person_id=person_id))


@people_bp.route("/team/<person_id>/devices", methods=["POST"])
@require_api_key
def person_device(person_id):
    """Add a device to a person's per-device items (their manager or an admin)."""
    subject = db.session.get(TeamMember, person_id)
    if subject is None or not perms.scope(g.current_team_member, subject).submit:
        flash("Person not found.", "error")
        return redirect(url_for("people.team"))
    return _device_form(subject, url_for("people.person", person_id=person_id))


@people_bp.route("/team/files/<submission_id>")
@require_api_key
def person_file(submission_id):
    """Download a submission's file (the person's manager or an admin)."""
    return _file(submission_id)


@people_bp.route("/team/review", methods=["POST"])
@require_api_key
def review():
    """Approve or reject one or more pending submissions."""
    actor = g.current_team_member
    ids = request.form.getlist("submission_id")
    decision = request.form.get("decision")
    note = request.form.get("note", "")
    back = safe_next_url(request.form.get("next"), url_for("people.team"))
    if not ids:
        flash("Select at least one submission.", "error")
        return redirect(back)
    done = 0
    for submission_id in ids:
        submission = db.session.get(PersonSubmission, submission_id)
        if submission is None:
            continue
        try:
            service.review(actor, submission, decision, note)
            db.session.commit()
            done += 1
        except service.PeopleError as exc:
            db.session.rollback()
            _report_error(exc)
    if done:
        flash(f"Reviewed {done} submission(s).", "success")
    return redirect(back)


@people_bp.route("/admin/people")
@require_api_key
@require_people_admin
def admin_people():
    """Roster, matrix of people by item, totals and the review queue (compliance admins)."""
    actor = g.current_team_member
    matrix = service.compliance_matrix(actor)
    return render_template("people/admin_people.html", matrix=matrix, queue=service.review_queue(actor),
                           requirements=PersonRequirement.query.count())


@people_bp.route("/admin/people/reconcile", methods=["POST"])
@require_api_key
@require_people_admin
def admin_reconcile():
    """Recompute every person's items and roll the tests up."""
    counts = service.reconcile()
    db.session.commit()
    flash(f"Reconciled: {counts['created']} item(s) created, {counts['closed']} closed, "
          f"{counts['updated']} updated.", "success")
    return redirect(url_for("people.admin_people"))


@people_bp.route("/admin/people/<person_id>", methods=["POST"])
@require_api_key
@require_people_admin
def admin_update_person(person_id):
    """Update a person's job role, manager, dates and systems."""
    subject = db.session.get(TeamMember, person_id)
    if subject is None or not subject.is_person:
        flash("Person not found.", "error")
        return redirect(url_for("people.admin_people"))
    data = {key: request.form.get(key, "").strip() or None
            for key in ("job_role", "manager_id", "start_date", "end_date")}
    systems = request.form.get("systems", "").strip()
    data["systems"] = [s for s in systems.replace(",", " ").split()] if systems else None
    try:
        service.apply_person_fields(subject, data, actor=g.current_team_member)
        db.session.flush()
        service.reconcile()
        db.session.commit()
        flash(f"Updated {subject.name}.", "success")
    except service.PeopleError as exc:
        db.session.rollback()
        _report_error(exc)
    return redirect(url_for("people.person", person_id=person_id))


@people_bp.route("/admin/people/<person_id>/api-key", methods=["POST"])
@require_api_key
@require_people_admin
def admin_issue_key(person_id):
    """Issue a person a new API key; the page shows it once, in the response body only."""
    subject = db.session.get(TeamMember, person_id)
    if subject is None or not subject.is_person:
        flash("Person not found.", "error")
        return redirect(url_for("people.admin_people"))
    try:
        member = team_service.regenerate_key(person_id, actor=g.current_team_member)
    except team_service.AccountPermissionError as exc:
        flash(str(exc), "error")
        return redirect(url_for("people.person", person_id=person_id)), 403
    issued_key = member.issued_api_key  # shown once, below, whatever else fails
    actor = g.current_team_member
    actor_scope = perms.scope(actor, member)
    managers = [m for m in TeamMember.query.filter_by(role="human", is_active=True).order_by(TeamMember.name)
                if m.id != member.id]
    try:
        items = service.obligations_for(actor, member)
    except service.PeopleError:
        logger.exception("listing items after issuing a key failed")
        items = []
    return render_template("people/person.html", person=member, items=items,
                           scope=actor_scope, managers=managers, job_roles=service.known_job_roles(),
                           issued_key=issued_key, queue=[])
