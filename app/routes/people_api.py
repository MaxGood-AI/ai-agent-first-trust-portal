"""API routes for per-person compliance.

Self (``/api/me/*``): a person's own items; the only ``/api/*`` routes a ``member`` key
may call (``app.auth.MEMBER_ALLOWED_ENDPOINTS``).

People (``/api/people*``, ``/api/submissions/*``): a manager reads and submits for direct
reports and reviews their submissions; a compliance admin does all of that for everyone
and also manages the roster, the requirements view, reconcile, the export and API keys.
Every access rule is decided by ``app.services.people_permissions`` (see its docstring for
the full matrix); the routes only translate its answers into HTTP statuses. Personnel
data is never served to ``client`` keys or public pages.
"""

import csv
import io
import logging

from flask import Blueprint, Response, g, jsonify, request

from app.auth import require_api_key, require_people_admin
from app.models import db, PersonObligation, PersonRequirement, PersonSubmission, TeamMember
from app.request_limits import loads_limited
from app.services import people_erasure
from app.services import people_keylinks as keylinks
from app.services import people_permissions as perms
from app.services import people_service as service
from app.services import team_service

people_api_bp = Blueprint("people_api", __name__)
logger = logging.getLogger(__name__)
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _actor():
    return g.current_team_member


def _error(exc):
    return jsonify({"error": str(exc)}), getattr(exc, "status", 400)


def _person_or_404(person_id):
    person = db.session.get(TeamMember, person_id)
    if person is None or not person.is_person:
        return None
    return person


def _json_body():
    """The request's JSON object, or None when it has none or is not an object."""
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def submission_data():
    """The submission fields of a JSON or multipart request."""
    if request.is_json:
        data = _json_body()
        if data is None:
            raise service.PeopleError("a JSON object is required")
        return data
    form = request.form
    fields = form.get("fields")
    if fields:
        try:
            fields = loads_limited(fields)
        except ValueError:
            raise service.PeopleError("fields must be a JSON object") from None
    return {"accepted": form.get("accepted", "").lower() in ("true", "on", "1", "yes"),
            "url": form.get("url"), "fields": fields or None, "upload": request.files.get("file")}


def _submit(subject, obligation_id):
    obligation = service.obligation_for(subject, obligation_id)
    if obligation is None:
        return jsonify({"error": "Item not found"}), 404
    try:
        submission = service.submit(_actor(), subject, obligation, submission_data())
        submission_id = submission.id
        db.session.commit()
        service.confirm_stored(submission_id)
    except service.PeopleError as exc:
        db.session.rollback()
        return _error(exc)
    requirement = db.session.get(PersonRequirement, obligation.requirement_id)
    return jsonify({
        "submission": service.submission_dict(submission),
        "obligation": service.obligation_dict(perms.scope(_actor(), subject), obligation, requirement, subject),
    }), 201


def _file_response(submission_id, subject_check):
    submission = db.session.get(PersonSubmission, submission_id)
    if submission is None or not submission.file_data:
        return jsonify({"error": "File not found"}), 404
    obligation = db.session.get(PersonObligation, submission.obligation_id)
    subject = db.session.get(TeamMember, obligation.member_id)
    requirement = db.session.get(PersonRequirement, obligation.requirement_id)
    actor_scope = perms.scope(_actor(), subject)
    if not actor_scope.download or not perms.may_see_requirement(actor_scope, requirement) \
            or not subject_check(subject):
        return jsonify({"error": "File not found"}), 404
    logger.info("person_file_download", extra={"submission_id": submission.id, "member_id": _actor().id,
                                               "subject_id": subject.id})
    response = Response(submission.file_data, mimetype=service.safe_file_mime(submission.file_mime_type))
    response.headers.set("Content-Disposition", "attachment", filename=service.safe_file_name(submission.file_name))
    response.headers.set("X-Content-Type-Options", "nosniff")
    return response


# --------------------------------------------------------------------------
# Self
# --------------------------------------------------------------------------

@people_api_bp.route("/me/obligations")
@require_api_key
def me_obligations():
    """List the signed-in person's own compliance items.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    responses:
      200:
        description: The person and their items (onboarding first), each with its live status,
          due date, statement text, answer fields and submissions. Items only an admin may see are left out.
        content:
          application/json:
            schema:
              type: object
              properties:
                person:
                  type: object
                items:
                  type: array
                  items:
                    type: object
      401:
        description: Missing or invalid API key
      403:
        description: The key belongs to an account that holds no per-person items
    """
    actor = _actor()
    if not actor.is_person:
        return jsonify({"error": "This account holds no per-person items"}), 403
    return jsonify({"person": service.person_dict(actor), "items": service.obligations_for(actor, actor)})


@people_api_bp.route("/me/obligations/<obligation_id>/submissions", methods=["POST"])
@require_api_key
def me_submit(obligation_id):
    """Submit evidence for one of the signed-in person's own items.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: obligation_id
        in: path
        required: true
        schema:
          type: string
    requestBody:
      required: true
      content:
        application/json:
          schema:
            type: object
            properties:
              accepted:
                type: boolean
                description: True when the person accepts the item's statement (required when it has one)
              fields:
                type: object
                description: Answers keyed by the item's field keys
              url:
                type: string
                description: An http(s) link (required for link items)
              file_base64:
                type: string
                description: A base64 file of at most 10 MiB (PNG, JPEG, GIF, WebP, PDF or plain text)
              file_name:
                type: string
              file_mime_type:
                type: string
        multipart/form-data:
          schema:
            type: object
            properties:
              accepted:
                type: string
              fields:
                type: string
                description: JSON object of answers
              url:
                type: string
              file:
                type: string
                format: binary
    responses:
      201:
        description: The new submission and the item's updated state. The submission is pending until
          another person reviews it, or approved at once and flagged self_attested when nobody else can.
      400:
        description: Invalid answers, a missing statement acceptance, file or link
      401:
        description: Missing or invalid API key
      404:
        description: No such item for this person
      409:
        description: The item is waived or no longer applies
      413:
        description: The file is larger than 10 MiB
    """
    return _submit(_actor(), obligation_id)


@people_api_bp.route("/me/submissions/<submission_id>/file")
@require_api_key
def me_submission_file(submission_id):
    """Download the file of one of the signed-in person's own submissions.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: submission_id
        in: path
        required: true
        schema:
          type: string
    responses:
      200:
        description: The uploaded file, as an attachment
      401:
        description: Missing or invalid API key
      404:
        description: No such file among this person's own submissions
    """
    actor = _actor()
    return _file_response(submission_id, lambda subject: subject.id == actor.id)


@people_api_bp.route("/me/devices")
@require_api_key
def me_devices():
    """List the signed-in person's devices (the labels of their per-device items).
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    responses:
      200:
        description: Device labels
        content:
          application/json:
            schema:
              type: object
              properties:
                devices:
                  type: array
                  items:
                    type: string
      401:
        description: Missing or invalid API key
    """
    return jsonify({"devices": _devices(_actor())})


def _devices(subject):
    return service.device_labels(subject)


def _add_device(subject):
    data = _json_body() or {}
    try:
        service.add_device(_actor(), subject, data.get("label"))
        db.session.commit()
    except service.PeopleError as exc:
        db.session.rollback()
        return _error(exc)
    return jsonify({"devices": _devices(subject)}), 201


@people_api_bp.route("/me/devices", methods=["POST"], endpoint="me_add_device")
@require_api_key
def me_add_device():
    """Add a device to the signed-in person's per-device items.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    requestBody:
      required: true
      content:
        application/json:
          schema:
            type: object
            required:
              - label
            properties:
              label:
                type: string
                description: A name for the device, 1 to 80 letters, digits, spaces, '.', '_' or '-'
    responses:
      201:
        description: The person's device labels
      400:
        description: Invalid label
      401:
        description: Missing or invalid API key
      409:
        description: No device requirement applies to this person, or the person holds the most devices allowed
    """
    return _add_device(_actor())


# --------------------------------------------------------------------------
# People (managers and admins)
# --------------------------------------------------------------------------

@people_api_bp.route("/people")
@require_api_key
def list_people():
    """List the people the caller may see: everyone for an admin, direct reports for a manager.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    responses:
      200:
        description: People (no keys), each with the number of items by status
        content:
          application/json:
            schema:
              type: object
              properties:
                people:
                  type: array
                  items:
                    type: object
      401:
        description: Missing or invalid API key
    """
    actor = _actor()
    people = []
    for person in service.people_visible_to(actor):
        data = service.person_dict(person, include_key_state=perms.is_admin(actor))
        counts = {}
        for item in service.obligations_for(actor, person):
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        data["items_by_status"] = counts
        people.append(data)
    return jsonify({"people": people})


@people_api_bp.route("/people", methods=["POST"])
@require_api_key
@require_people_admin
def create_person():
    """Add a person (admin): creates the account and issues its API key, shown once.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    requestBody:
      required: true
      content:
        application/json:
          schema:
            type: object
            required:
              - name
              - email
            properties:
              name:
                type: string
              email:
                type: string
              role:
                type: string
                enum: [human, member]
                default: member
                description: member = self-service (own items only); human = also reads and writes compliance data
              job_role:
                type: string
              manager_id:
                type: string
              start_date:
                type: string
                format: date
              end_date:
                type: string
                format: date
              systems:
                type: array
                items:
                  type: string
                description: System short names; omit to use the job role's default list
    responses:
      201:
        description: >-
          The person and `key_link`, the status of the single-use key link emailed to the person (delivery,
          state, sent_at, expires_at; `link` holds the link, once, only when no email is set up). The response
          never holds a key: the person claims it from the link.
      400:
        description: Invalid input
      401:
        description: Missing or invalid API key
      403:
        description: Admin access required
    """
    data = _json_body()
    if data is None:
        return jsonify({"error": "Request body required"}), 400
    name, email = str(data.get("name") or "").strip(), str(data.get("email") or "").strip()
    role = data.get("role") or "member"
    if not name or not email or len(name) > 255 or len(email) > 255:
        return jsonify({"error": "name and email are required (at most 255 characters each)"}), 400
    if role not in ("human", "member"):
        return jsonify({"error": "role must be 'human' or 'member'"}), 400
    person = {key: data[key] for key in ("job_role", "manager_id", "start_date", "end_date", "systems")
              if key in data}
    problem = keylinks.delivery_problem(email)  # before anything is created
    if problem:
        return jsonify({"error": problem}), 409
    try:
        member = team_service.create_member(name, email, role, person=person, actor=_actor(), issue_key=False)
    except team_service.AccountPermissionError as exc:
        db.session.rollback()
        return jsonify({"error": str(exc)}), 403
    except ValueError as exc:
        db.session.rollback()
        return _error(exc)
    result = service.person_dict(member)
    result["key_link"] = keylinks.api_status(keylinks.issue_and_deliver(member, actor=_actor()))
    return jsonify(result), 201


@people_api_bp.route("/people/<person_id>", methods=["PUT"])
@require_api_key
@require_people_admin
def update_person(person_id):
    """Update a person's job role, manager, dates or systems (admin).
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: person_id
        in: path
        required: true
        schema:
          type: string
    requestBody:
      required: true
      content:
        application/json:
          schema:
            type: object
            properties:
              job_role:
                type: string
              manager_id:
                type: string
                nullable: true
              start_date:
                type: string
                format: date
                nullable: true
              end_date:
                type: string
                format: date
                nullable: true
              systems:
                type: array
                nullable: true
                items:
                  type: string
    responses:
      200:
        description: The updated person; the person's items are reconciled
      400:
        description: Invalid input
      401:
        description: Missing or invalid API key
      403:
        description: Admin access required
      404:
        description: No such person
      409:
        description: >-
          The change to `end_date` is refused (nothing changed): the person is a usable compliance admin,
          the change sets or brings forward the end of their access (23:59:59 UTC on the End date), and no
          other durable admin (a usable admin whose access never ends or ends more than 30 days away) would
          remain. Extending an End date is never refused.
    """
    person = _person_or_404(person_id)
    if person is None:
        return jsonify({"error": "Person not found"}), 404
    data = _json_body()
    if data is None:
        return jsonify({"error": "Request body required"}), 400
    try:
        service.apply_person_fields(person, data, actor=_actor())
        db.session.flush()
        service.reconcile()
        db.session.commit()
    except service.PeopleError as exc:
        db.session.rollback()
        return _error(exc)
    except team_service.LastAdminError as exc:
        db.session.rollback()
        return jsonify({"error": str(exc)}), 409
    return jsonify(service.person_dict(person))


@people_api_bp.route("/people/<person_id>/api-key", methods=["POST"])
@require_api_key
@require_people_admin
def issue_person_key(person_id):
    """Send a person a single-use key link (admin); the previous key stops working at once.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: person_id
        in: path
        required: true
        schema:
          type: string
    responses:
      200:
        description: >-
          The status of the emailed single-use key link (`key_link`: delivery, state, sent_at, expires_at;
          `link` holds the link, once, only when no email is set up). Never a key. A human compliance admin's
          claim also needs the previous key.
      401:
        description: Missing or invalid API key
      403:
        description: Human compliance admin access required, or the person is another human compliance
          admin or the caller's own manager (re-keyed only with `python -m cli regenerate-key`)
      404:
        description: No such person
    """
    person = _person_or_404(person_id)
    if person is None:
        return jsonify({"error": "Person not found"}), 404
    problem = keylinks.delivery_problem(person.email)  # before the current key is deactivated
    if problem:
        return jsonify({"error": problem}), 409
    try:
        result = keylinks.issue_and_deliver(person, actor=_actor())
    except team_service.AccountPermissionError as exc:
        db.session.rollback()
        return jsonify({"error": str(exc)}), 403
    except keylinks.KeyLinkError as exc:
        db.session.rollback()
        return jsonify({"error": str(exc)}), exc.status
    return jsonify({"id": person.id, "key_link": keylinks.api_status(result)})


@people_api_bp.route("/people/<person_id>/erase", methods=["POST"])
@require_api_key
@require_people_admin
def erase_person(person_id):
    """Erase a person who never started (human compliance admin).
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: person_id
        in: path
        required: true
        schema:
          type: string
    responses:
      200:
        description: >-
          The person's name and email are replaced for good (name `Removed person`, email
          `removed-<first 8 characters of the id>@removed.invalid`) and their job role, manager, dates, systems
          and company cleared; the account stays deactivated and keyless, and the audit log keeps its history.
          The body is `{"id", "erased": true, "changed": {table: rows changed}}`: counts only, never values.
      401:
        description: Missing or invalid API key
      403:
        description: Human compliance admin access required
      404:
        description: No such person
      409:
        description: >-
          Refused with a one-line `error`, nothing changed. The person must be a deactivated person account
          that is not the caller, not a compliance admin and not already erased; they must never have started
          (no key held, no key link claimed, nothing submitted by them or on their items, nothing reviewed or
          waived by them, nobody managed by them) and no row other than their own items, key links issued for
          them, reminder episodes and access notices may refer to them.
    """
    try:
        changed = people_erasure.erase(person_id, actor=_actor())
    except team_service.AccountPermissionError as exc:
        return jsonify({"error": str(exc)}), 403
    except people_erasure.ErasureRefused as exc:
        return jsonify({"error": str(exc)}), 409
    if changed is None:
        return jsonify({"error": "Person not found"}), 404
    return jsonify({"id": person_id, "erased": True, "changed": changed})


@people_api_bp.route("/people/<person_id>/obligations")
@require_api_key
def person_obligations(person_id):
    """List one person's items (the person, their manager or an admin).
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: person_id
        in: path
        required: true
        schema:
          type: string
    responses:
      200:
        description: The person and their items with live status and submissions; items only an
          admin may see are left out for a manager
      401:
        description: Missing or invalid API key
      404:
        description: No such person, or outside the caller's scope
    """
    person = _person_or_404(person_id)
    if person is None or not perms.scope(_actor(), person).view:
        return jsonify({"error": "Person not found"}), 404
    return jsonify({"person": service.person_dict(person), "items": service.obligations_for(_actor(), person)})


@people_api_bp.route("/people/<person_id>/obligations/<obligation_id>/submissions", methods=["POST"])
@require_api_key
def submit_for_person(person_id, obligation_id):
    """Submit evidence for a person's item (the person's manager or an admin).
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: person_id
        in: path
        required: true
        schema:
          type: string
      - name: obligation_id
        in: path
        required: true
        schema:
          type: string
    requestBody:
      required: true
      content:
        application/json:
          schema:
            type: object
            properties:
              accepted:
                type: boolean
              fields:
                type: object
              url:
                type: string
              file_base64:
                type: string
              file_name:
                type: string
              file_mime_type:
                type: string
        multipart/form-data:
          schema:
            type: object
            properties:
              accepted:
                type: string
              fields:
                type: string
              url:
                type: string
              file:
                type: string
                format: binary
    responses:
      201:
        description: The new submission (pending review by someone other than the submitter) and the item's state
      400:
        description: Invalid answers
      401:
        description: Missing or invalid API key
      403:
        description: Admin-only item
      404:
        description: No such person or item, or outside the caller's scope
      409:
        description: The item is waived or no longer applies
      413:
        description: The file is larger than 10 MiB
    """
    person = _person_or_404(person_id)
    if person is None or not perms.scope(_actor(), person).submit:
        return jsonify({"error": "Person not found"}), 404
    return _submit(person, obligation_id)


@people_api_bp.route("/people/<person_id>/devices", methods=["POST"])
@require_api_key
def add_person_device(person_id):
    """Add a device to a person's per-device items (the person's manager or an admin).
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: person_id
        in: path
        required: true
        schema:
          type: string
    requestBody:
      required: true
      content:
        application/json:
          schema:
            type: object
            required:
              - label
            properties:
              label:
                type: string
    responses:
      201:
        description: The person's device labels
      400:
        description: Invalid label
      401:
        description: Missing or invalid API key
      404:
        description: No such person, or outside the caller's scope
      409:
        description: No device requirement applies to this person, or the person holds the most devices allowed
    """
    person = _person_or_404(person_id)
    if person is None or not perms.scope(_actor(), person).submit:
        return jsonify({"error": "Person not found"}), 404
    return _add_device(person)


@people_api_bp.route("/people/<person_id>/devices/<label>/remove", methods=["POST"])
@require_api_key
@require_people_admin
def remove_person_device(person_id, label):
    """Remove a person's device from their per-device items, with a reason (admin).
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: person_id
        in: path
        required: true
        schema:
          type: string
      - name: label
        in: path
        required: true
        schema:
          type: string
    requestBody:
      required: true
      content:
        application/json:
          schema:
            type: object
            required:
              - reason
            properties:
              reason:
                type: string
                description: Why the device is removed (kept with the change in the audit log)
    responses:
      200:
        description: The person's remaining device labels
      400:
        description: A reason is required
      401:
        description: Missing or invalid API key
      403:
        description: Human compliance admin access required
      404:
        description: No such person or device
    """
    person = _person_or_404(person_id)
    if person is None:
        return jsonify({"error": "Person not found"}), 404
    data = _json_body() or {}
    try:
        service.remove_device(_actor(), person, label, data.get("reason"))
        db.session.commit()
    except service.PeopleError as exc:
        db.session.rollback()
        return _error(exc)
    return jsonify({"devices": _devices(person)})


def _waive(person_id, obligation_id, waive):
    person = _person_or_404(person_id)
    if person is None:
        return jsonify({"error": "Person not found"}), 404
    obligation = service.obligation_for(person, obligation_id)
    if obligation is None:
        return jsonify({"error": "Item not found"}), 404
    data = _json_body() or {}
    try:
        service.waive_obligation(_actor(), person, obligation, data.get("reason"), waive=waive)
        db.session.commit()
    except service.PeopleError as exc:
        db.session.rollback()
        return _error(exc)
    requirement = db.session.get(PersonRequirement, obligation.requirement_id)
    return jsonify(service.obligation_dict(perms.scope(_actor(), person), obligation, requirement, person))


@people_api_bp.route("/people/<person_id>/obligations/<obligation_id>/waive", methods=["POST"])
@require_api_key
@require_people_admin
def waive_person_obligation(person_id, obligation_id):
    """Waive a person's item with a reason (admin): it is no longer required or counted in the tests.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: person_id
        in: path
        required: true
        schema:
          type: string
      - name: obligation_id
        in: path
        required: true
        schema:
          type: string
    requestBody:
      required: true
      content:
        application/json:
          schema:
            type: object
            required:
              - reason
            properties:
              reason:
                type: string
    responses:
      200:
        description: The waived item
      400:
        description: A reason is required
      401:
        description: Missing or invalid API key
      403:
        description: Human compliance admin access required
      404:
        description: No such person or item
      409:
        description: The item is already waived or closed
    """
    return _waive(person_id, obligation_id, True)


@people_api_bp.route("/people/<person_id>/obligations/<obligation_id>/restore", methods=["POST"])
@require_api_key
@require_people_admin
def restore_person_obligation(person_id, obligation_id):
    """Restore a waived item with a reason (admin): it is required and counted again.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: person_id
        in: path
        required: true
        schema:
          type: string
      - name: obligation_id
        in: path
        required: true
        schema:
          type: string
    requestBody:
      required: true
      content:
        application/json:
          schema:
            type: object
            required:
              - reason
            properties:
              reason:
                type: string
    responses:
      200:
        description: The restored item
      400:
        description: A reason is required
      401:
        description: Missing or invalid API key
      403:
        description: Human compliance admin access required
      404:
        description: No such person or item
      409:
        description: The item is not waived
    """
    return _waive(person_id, obligation_id, False)


@people_api_bp.route("/submissions/<submission_id>/file")
@require_api_key
def submission_file(submission_id):
    """Download a submission's file (the person, their manager or an admin).
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: submission_id
        in: path
        required: true
        schema:
          type: string
    responses:
      200:
        description: The uploaded file, as an attachment
      401:
        description: Missing or invalid API key
      404:
        description: No such file, or outside the caller's scope
    """
    return _file_response(submission_id, lambda subject: True)


@people_api_bp.route("/submissions/<submission_id>/review", methods=["POST"])
@require_api_key
def review_submission(submission_id):
    """Approve or reject a pending submission (the person's manager or an admin, never its submitter).
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    parameters:
      - name: submission_id
        in: path
        required: true
        schema:
          type: string
    requestBody:
      required: true
      content:
        application/json:
          schema:
            type: object
            required:
              - decision
            properties:
              decision:
                type: string
                enum: [approve, reject]
              note:
                type: string
                description: Required when rejecting
    responses:
      200:
        description: The reviewed submission and the item's updated state
      400:
        description: Invalid decision, or a rejection without a note
      401:
        description: Missing or invalid API key
      403:
        description: The caller may not review this submission (own submission, or an admin-approved item)
      404:
        description: No such submission, or outside the caller's scope
      409:
        description: Already reviewed
    """
    submission = db.session.get(PersonSubmission, submission_id)
    data = _json_body()
    if submission is None:
        return jsonify({"error": "Submission not found"}), 404
    if data is None:
        return jsonify({"error": "Request body required"}), 400
    try:
        service.review(_actor(), submission, data.get("decision"), data.get("note"))
        db.session.commit()
    except service.PeopleError as exc:
        db.session.rollback()
        return _error(exc)
    obligation = db.session.get(PersonObligation, submission.obligation_id)
    subject = db.session.get(TeamMember, obligation.member_id)
    requirement = db.session.get(PersonRequirement, obligation.requirement_id)
    return jsonify({
        "submission": service.submission_dict(submission),
        "obligation": service.obligation_dict(perms.scope(_actor(), subject), obligation, requirement, subject),
    })


@people_api_bp.route("/people/review-queue")
@require_api_key
def review_queue():
    """List the pending submissions the caller may review, oldest first.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    responses:
      200:
        description: Pending submissions with the person and item each belongs to
        content:
          application/json:
            schema:
              type: object
              properties:
                queue:
                  type: array
                  items:
                    type: object
      401:
        description: Missing or invalid API key
    """
    return jsonify({"queue": service.review_queue(_actor())})


@people_api_bp.route("/people/compliance")
@require_api_key
def people_compliance():
    """Matrix of people by requirement with item statuses, and totals (admin: everyone; manager: reports).
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    responses:
      200:
        description: Totals, the requirements shown, and for each person their items by requirement
        content:
          application/json:
            schema:
              type: object
              properties:
                totals:
                  type: object
                requirements:
                  type: array
                  items:
                    type: object
                people:
                  type: array
                  items:
                    type: object
      401:
        description: Missing or invalid API key
    """
    matrix = service.compliance_matrix(_actor())
    return jsonify({
        "totals": matrix["totals"],
        "requirements": [{"id": r.id, "name": r.name, "phase": r.phase} for r in matrix["requirements"].values()],
        "people": [{"person": service.person_dict(p),
                    "items": {rid: [{"id": i["id"], "subject_key": i["subject_key"], "status": i["status"],
                                     "overdue": i["overdue"], "due_at": i["due_at"],
                                     "self_attested": i["self_attested"]} for i in items]
                              for rid, items in matrix["cells"].get(p.id, {}).items()}}
                   for p in matrix["people"]],
    })


@people_api_bp.route("/people/requirements")
@require_api_key
@require_people_admin
def list_requirements():
    """List the per-person requirements imported from the people-requirements dataset (admin).
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    responses:
      200:
        description: Requirements with their rule documents
        content:
          application/json:
            schema:
              type: object
              properties:
                requirements:
                  type: array
                  items:
                    type: object
      401:
        description: Missing or invalid API key
      403:
        description: Admin access required
    """
    return jsonify({"requirements": [
        {"id": r.id, "name": r.name, "phase": r.phase, "kind": r.kind, "active": r.active, "rules": r.rules}
        for r in PersonRequirement.query.order_by(PersonRequirement.id).all()]})


@people_api_bp.route("/people/reconcile", methods=["POST"])
@require_api_key
@require_people_admin
def reconcile_people():
    """Recompute every person's items from the roster and requirements, and roll the tests up (admin).
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    responses:
      200:
        description: Counts of items created, closed and updated, and of tests written
      401:
        description: Missing or invalid API key
      403:
        description: Admin access required
    """
    counts = service.reconcile()
    db.session.commit()
    return jsonify(counts)


@people_api_bp.route("/people/remind", methods=["POST"])
@require_api_key
@require_people_admin
def remind_people():
    """Run the escalating compliance reminders and the access end notices now (admin); ``dry_run`` reports without sending.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    requestBody:
      required: false
      content:
        application/json:
          schema:
            type: object
            properties:
              dry_run:
                type: boolean
                description: Report who would get what; nothing is sent, claimed or recorded.
    responses:
      200:
        description: >-
          The run report, with the state of each channel (email, Discord), the number of recipients,
          episodes started and ended, each email (recipient id, name, step, counts, status), the hourly
          Discord post (names, counts, status) and `access_notices`: one entry per person and notice handled
          in the run (`person_id`, `name`, `end_date`, `notice` 1 for seven days before the End date or 2 for
          the day before, `recipients` count, `status` sent, failed, deferred, partial or would_send).
          Names and counts only; never addresses or item contents.
      400:
        description: The body is not a JSON object, or dry_run is not a boolean
      401:
        description: Missing or invalid API key
      403:
        description: Admin access required
    """
    from app.services import people_reminders

    data = request.get_json(silent=True) if request.get_data().strip() else {}
    if not isinstance(data, dict):
        return jsonify({"error": "The body must be a JSON object"}), 400
    dry_run = data.get("dry_run", False)
    if not isinstance(dry_run, bool):
        return jsonify({"error": "dry_run must be true or false"}), 400
    report = people_reminders.run(dry_run=dry_run)
    return jsonify(report)


@people_api_bp.route("/people/rekey", methods=["POST"])
@require_api_key
@require_people_admin
def rekey_people():
    """Run the yearly re-keying now (admin); ``dry_run`` reports who would be re-keyed and writes nothing.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    requestBody:
      required: false
      content:
        application/json:
          schema:
            type: object
            properties:
              dry_run:
                type: boolean
                description: Report the ids and count of the people who would be re-keyed; nothing is written or sent.
    responses:
      200:
        description: >-
          Counts (rekeyed, email_failures, skipped, errors, expired) or, for a dry run, would_rekey and the
          people's ids. Never addresses or tokens.
      400:
        description: The body is not a JSON object, or dry_run is not a boolean
      401:
        description: Missing or invalid API key
      403:
        description: Human compliance admin access required
    """
    data = request.get_json(silent=True) if request.get_data().strip() else {}
    if not isinstance(data, dict):
        return jsonify({"error": "The body must be a JSON object"}), 400
    dry_run = data.get("dry_run", False)
    if not isinstance(dry_run, bool):
        return jsonify({"error": "dry_run must be true or false"}), 400
    return jsonify(keylinks.yearly_rekey(dry_run=dry_run))


def _csv_cell(value):
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(CSV_FORMULA_PREFIXES) else text


@people_api_bp.route("/people/export")
@require_api_key
@require_people_admin
def export_people():
    """Export every item's status as CSV for an auditor (admin). No files and no free-text answers.
    ---
    tags:
      - People
    security:
      - ApiKeyAuth: []
    responses:
      200:
        description: CSV, one row per item
        content:
          text/csv:
            schema:
              type: string
      401:
        description: Missing or invalid API key
      403:
        description: Admin access required
    """
    try:
        rows = service.export_rows(_actor())
    except service.PeopleError as exc:
        return _error(exc)
    buffer = io.StringIO()
    columns = list(rows[0]) if rows else ["person", "email", "requirement", "status"]
    writer = csv.writer(buffer)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_csv_cell(row.get(column)) for column in columns])
    logger.info("people_export", extra={"member_id": _actor().id, "rows": len(rows)})
    response = Response(buffer.getvalue(), mimetype="text/csv")
    response.headers.set("Content-Disposition", "attachment", filename="people-compliance.csv")
    return response
