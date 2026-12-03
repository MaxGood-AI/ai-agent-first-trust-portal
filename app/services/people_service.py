"""Per-person compliance: people, obligations, submissions and reviews.

Model
-----
- A *person* is a ``team_members`` row of role ``human`` or ``member`` (agents and
  clients have no per-person items). ``manager_id``, ``job_role``, ``start_date``,
  ``end_date`` and ``systems`` place the person; the roster lives only in the database.
- A *requirement* (``person_requirements``, loaded from the ``people-requirements``
  dataset) says what must be done, by whom, how often and which test it feeds.
- An *obligation* (``person_obligations``) is one requirement for one person and one
  *subject*: ``''`` for a requirement that applies once, a system short name
  (``per_system``), a device label (``per_device``) or ``policies`` (``policy_set``).
  :func:`reconcile` creates and closes obligations from the roster and the dataset.
- A *submission* (``person_submissions``) is evidence for an obligation. It is
  append-only: a resubmission adds a row. A submission is ``pending`` until another
  person reviews it. When nobody else can review it (the submitter is the only
  compliance admin, or the person's top manager) it is approved at once as
  ``self_attested`` and stays flagged. ``admin_record`` items are recorded by an admin
  and approved by that record (``self_attested`` when the admin records the admin's own).

Freshness is computed from dates (:func:`evaluate`), never trusted from the stored
status: a submission is valid for ``renew.every_days`` from its submission date, and an
acknowledgement of the approved policies lapses ``renew.on_policy_change_days`` after
a policy was added or changed since the acknowledgement. :func:`reconcile` writes only
real differences and then rolls the result up into the tests (``people_rollup``).

Every function takes the acting member as an argument and checks it with
``people_permissions``; the routes hold no access rules.
"""

import base64
import binascii
import logging
import hashlib
import os
import re
import uuid
from datetime import date, datetime, time, timedelta, timezone

from sqlalchemy.orm import defer

from app.models import (db, Policy, PersonObligation, PersonRequirement, PersonSubmission, TeamMember)
from app.models.team_member import PERSON_ROLES
from app.security import is_http_url
from app.services import people_permissions as perms

logger = logging.getLogger(__name__)
PRIMARY_DEVICE = "primary-device"
POLICIES_SUBJECT = "policies"
DEFAULT_POLICY_CHANGE_DAYS = 30
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_FIELD_CHARS = 1000
MAX_NOTE_CHARS = 2000
MAX_SYSTEMS = 100
# A person holds at most this many devices unless the per_device requirement sets ``max_devices``.
DEFAULT_MAX_DEVICES = 10
MAX_WAIVER_REASON_CHARS = 2000
# A person's submission budget (fixed): at most this many submissions and this many file bytes in any
# 24 hours, and this many file bytes in all, because submissions are evidence and are never deleted.
MAX_SUBMISSIONS_PER_DAY = 100
MAX_SUBMISSION_BYTES_PER_DAY = 30 * 1024 * 1024
MAX_SUBMISSION_BYTES_TOTAL = 200 * 1024 * 1024
FILE_EXTENSIONS = {
    "image/png": (".png",), "image/jpeg": (".jpg", ".jpeg"), "image/gif": (".gif",), "image/webp": (".webp",),
    "application/pdf": (".pdf",), "text/plain": (".txt",),
}
ALLOWED_FILE_TYPES = frozenset({
    "image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf", "text/plain",
})
JOB_ROLE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SYSTEM_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
DEVICE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$")
# Statuses :func:`reconcile` leaves alone.
FROZEN_STATUSES = ("waived",)
# The review note of a failed check (an ``admin_record`` whose ``outcome`` is ``fail``).
FAILED_CHECK_NOTE = "Check failed"


class PeopleError(ValueError):
    """A request the people features refuse; ``status`` is the HTTP status the API answers."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


# --------------------------------------------------------------------------
# Time helpers
# --------------------------------------------------------------------------

def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value):
    """``value`` as an aware UTC datetime (SQLite returns naive ones); None stays None."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return datetime.combine(value, time.min, tzinfo=timezone.utc)


def parse_date(value, label="date"):
    """A ``YYYY-MM-DD`` string (or date) as a date; None for None or an empty string."""
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return datetime.strptime(str(value), "%Y-%m-%d").date()
    except ValueError:
        raise PeopleError(f"{label} must be a date in the form YYYY-MM-DD") from None


# --------------------------------------------------------------------------
# People
# --------------------------------------------------------------------------

def _clean_systems(value):
    if value is None:
        return None
    if not isinstance(value, list) or len(value) > MAX_SYSTEMS or not all(
            isinstance(item, str) and SYSTEM_PATTERN.match(item) for item in value):
        raise PeopleError("systems must be a list of system short names")
    return sorted(set(value))


def _clean_job_role(value):
    if value in (None, ""):
        return None
    if not isinstance(value, str) or not JOB_ROLE_PATTERN.match(value):
        raise PeopleError("job_role must be lowercase letters, digits, '-' or '_' (at most 64 characters)")
    return value


def _check_manager(member, manager_id):
    """Validate ``manager_id`` for ``member`` (None clears it); returns the id."""
    if manager_id in (None, ""):
        return None
    manager = db.session.get(TeamMember, manager_id)
    if manager is None or not manager.is_active or manager.role != "human":
        raise PeopleError("manager_id must name an active human team member")
    if member is not None:
        seen = set()
        node = manager
        while node is not None and node.id not in seen:
            if node.id == member.id:
                raise PeopleError("a person cannot be their own manager, directly or through a chain")
            seen.add(node.id)
            node = db.session.get(TeamMember, node.manager_id) if node.manager_id else None
    return manager.id


def apply_person_fields(member, data, partial=True, actor=None):
    """Validate and apply the people fields in ``data`` to ``member`` (no commit).

    Recognised keys: ``job_role``, ``manager_id``, ``start_date``, ``end_date``, ``systems``.
    Only keys present in ``data`` change (``partial``), except that a new person takes all.
    ``actor`` is the person making the change: nobody changes their own job role, systems,
    manager or dates (403; another human compliance admin does). Raises :class:`PeopleError`
    on invalid input; nothing is applied then. Changing the ``end_date`` of an existing person
    (``partial``) raises ``team_service.LastAdminError`` (nothing applied) when it would end a usable
    admin's access within the durable-admin margin and no other durable admin would remain.
    """
    if not member.is_person:
        raise PeopleError("only human and member accounts hold per-person items")
    new = {}
    if "job_role" in data or not partial:
        new["job_role"] = _clean_job_role(data.get("job_role"))
    if "manager_id" in data or not partial:
        new["manager_id"] = _check_manager(member, data.get("manager_id"))
    if "start_date" in data or not partial:
        new["start_date"] = parse_date(data.get("start_date"), "start_date")
    if "end_date" in data or not partial:
        new["end_date"] = parse_date(data.get("end_date"), "end_date")
    if "systems" in data or not partial:
        new["systems"] = _clean_systems(data.get("systems"))
    start = new.get("start_date", member.start_date)
    end = new.get("end_date", member.end_date)
    if start and end and end < start:
        raise PeopleError("end_date cannot be before start_date")
    if actor is not None and actor.id == member.id:
        changed = sorted(name for name, value in new.items() if value != getattr(member, name))
        if changed:
            raise PeopleError(f"you cannot change your own {', '.join(changed)}: another human "
                              "compliance admin does", 403)
    if partial and "end_date" in new and new["end_date"] != member.end_date:
        _check_end_date_keeps_admin(member, new["end_date"])
    for name, value in new.items():
        setattr(member, name, value)


def _check_end_date_keeps_admin(member, end_date) -> None:
    """Raise ``team_service.LastAdminError`` when setting ``member.end_date`` to ``end_date`` would leave
    the portal without a durable admin (see ``team_service``); applies nothing."""
    from app.services import team_service  # team_service imports this module

    team_service.lock_admin_membership()
    if not team_service.is_usable_admin(member):
        return
    before = member.access_ends_at
    after = member.access_ends_at_with(end_date)
    if after is None or (before is not None and after >= before):
        return  # no end of access, or a later one: extending is never refused
    if after > datetime.now(timezone.utc) + team_service.DURABLE_ADMIN_MARGIN:
        return  # the member stays a durable admin
    if any(other.id != member.id and team_service.is_durable_admin(other)
           for other in team_service.usable_admins()):
        return
    raise team_service.LastAdminError(
        f"{member.name}'s End date cannot be set to {end_date.isoformat()}: the portal keeps its last "
        "active compliance admin, and no other admin with a usable API key and no end of access (or "
        "one more than 30 days away) would remain. Add or re-key such an admin first.")


def known_job_roles() -> list:
    """The job role keys the active requirements mention (a suggestion list for forms)."""
    roles = set()
    for requirement in PersonRequirement.query.filter_by(active=True).all():
        rules = requirement.rules
        roles.update((rules.get("applies_to") or {}).get("job_roles") or [])
        roles.update((rules.get("systems_by_role") or {}).keys())
    return sorted(role for role in roles if isinstance(role, str) and JOB_ROLE_PATTERN.match(role))


def person_dict(member, include_key_state=False) -> dict:
    """A person as the API returns it (never a key or a key digest)."""
    manager = db.session.get(TeamMember, member.manager_id) if member.manager_id else None
    data = {
        "id": member.id, "name": member.name, "email": member.email, "role": member.role,
        "is_active": member.is_active, "is_compliance_admin": member.is_compliance_admin,
        "job_role": member.job_role, "manager_id": member.manager_id,
        "manager_name": manager.name if manager else None,
        "start_date": member.start_date.isoformat() if member.start_date else None,
        "end_date": member.end_date.isoformat() if member.end_date else None,
        "systems": member.systems,
    }
    if include_key_state:
        data["has_usable_key"] = member.has_usable_key
    return data


def people_visible_to(actor):
    """The persons ``actor`` may view: everyone for an admin, the direct reports (and self) for a manager,
    only self for a member."""
    if not perms.acts(actor):
        return []
    people = TeamMember.query.filter(TeamMember.role.in_(PERSON_ROLES)).order_by(TeamMember.name).all()
    return [person for person in people if perms.scope(actor, person).view]


# --------------------------------------------------------------------------
# Applicability and subjects
# --------------------------------------------------------------------------

def policy_state(rules) -> dict:
    """The approved policies a ``policy_set`` obligation covers now.

    ``{"policies": [{id, title, version, changed_at}], "digest": sha256}``; ``changed_at`` is the
    policy's effective date, else its approval date, else its last update.
    """
    wanted = set(rules.get("policy_slugs") or [])
    policies = []
    for policy in Policy.query.filter_by(status="approved").order_by(Policy.id).all():
        if wanted and not ({policy.slug, policy.id, policy.short_name} & wanted):
            continue
        changed = policy.effective_date or policy.approved_at or policy.updated_at or policy.created_at
        policies.append({"id": policy.id, "title": policy.title, "version": policy.version or "",
                         "changed_at": as_utc(changed)})
    digest = hashlib.sha256("\n".join(sorted(f"{p['id']}@{p['version']}" for p in policies))
                            .encode("utf-8")).hexdigest()
    return {"policies": policies, "digest": digest}


def applies(requirement, member) -> bool:
    """True when ``requirement`` is active and covers ``member``'s role and job role.

    A person who has left (deactivated, or past their End date or Access Expires date: ``has_left``) is
    covered by an offboarding requirement only (once they have an ``end_date``); a person whose access
    continues by every requirement the roles select.
    """
    if not requirement.active or not member.is_person:
        return False
    if member.has_left:
        if requirement.phase != "offboarding" or member.end_date is None:
            return False
    selector = requirement.rules.get("applies_to") or {}
    person_roles = selector.get("person_roles") or list(PERSON_ROLES)
    if member.role not in person_roles:
        return False
    job_roles = selector.get("job_roles") or []
    if job_roles and member.job_role not in job_roles:
        return False
    if requirement.phase == "offboarding" and member.end_date is None:
        return False
    return True


def removed_by_admin(obligation) -> bool:
    """True for an item an admin closed (device removal): it stays closed, with its waiver fields."""
    return obligation.status == "not_applicable" and obligation.waived_by is not None


def subject_keys(requirement, member, existing) -> list:
    """The subject keys of ``member``'s obligations for ``requirement``.

    ``existing`` lists the member's obligations for it already stored (device labels persist).
    """
    rules = requirement.rules
    subject = rules.get("subject") or "once"
    if subject == "once":
        return [""]
    if subject == "per_system":
        if member.systems is not None:
            return list(member.systems)
        return list((rules.get("systems_by_role") or {}).get(member.job_role or "", []))
    if subject == "per_device":
        devices = [o.subject_key for o in existing if o.status != "not_applicable"]
        if devices:
            return devices
        # An admin removed every device: none is required until the person adds one.
        return [] if any(removed_by_admin(o) for o in existing) else [PRIMARY_DEVICE]
    if subject == "policy_set":
        return [POLICIES_SUBJECT] if policy_state(rules)["policies"] else []
    return []


# --------------------------------------------------------------------------
# Freshness
# --------------------------------------------------------------------------

def valid_until(requirement, submitted_at):
    """The end of a submission's validity under ``requirement``'s renewal rule (None: never lapses)."""
    days = (requirement.rules.get("renew") or {}).get("every_days")
    return submitted_at + timedelta(days=days) if days else None


def _policy_deadline(requirement, submission, current):
    """The deadline to re-acknowledge after a policy change since ``submission``, or None."""
    fields = submission.fields if isinstance(submission.fields, dict) else {}
    known = {(p.get("id"), p.get("version")) for p in fields.get("policies") or []}
    added = [p for p in current["policies"] if (p["id"], p["version"]) not in known]
    if not added:
        return None
    window = (requirement.rules.get("renew") or {}).get("on_policy_change_days") or DEFAULT_POLICY_CHANGE_DAYS
    submitted = as_utc(submission.submitted_at)
    dates = [p["changed_at"] for p in added if p["changed_at"]]
    changed = max(min(dates), submitted) if dates else submitted  # the first change starts the clock
    return changed + timedelta(days=window)


def initial_due(requirement, member, obligation):
    """When an obligation with no approved submission is due, or None."""
    due = requirement.rules.get("due") or {}
    if requirement.phase == "offboarding":
        if member.end_date is None:
            return None
        return as_utc(member.end_date) + timedelta(hours=due.get("hours_after_end", 24))
    anchor = as_utc(obligation.created_at) or now_utc()
    if member.start_date:
        anchor = max(anchor, as_utc(member.start_date))
    return anchor + timedelta(days=due.get("days_after_start", 0))


def evaluate(obligation, requirement, member, now=None, current_policies=None) -> dict:
    """The live state of an obligation, computed from its submissions and the date.

    Returns ``status``, ``due_at``, ``satisfied_until``, ``current_submission_id``,
    ``pending_submission_id``, ``self_attested`` and ``check_failed`` (the latest submission is a failed
    check: it counts as failing while the person is active, due or not). A ``waived`` obligation keeps its status.
    """
    now = now or now_utc()
    # The freshness rule needs no file bytes: they stay in the database.
    submissions = sorted(obligation.submissions.options(defer(PersonSubmission.file_data)).all(),
                         key=lambda s: as_utc(s.submitted_at))
    approved = [s for s in submissions if s.is_approved]
    latest_approved = approved[-1] if approved else None
    until = None
    if latest_approved is not None:
        until = as_utc(latest_approved.valid_until)
        if (requirement.rules.get("subject") or "once") == "policy_set":
            deadline = _policy_deadline(requirement, latest_approved,
                                        current_policies or policy_state(requirement.rules))
            if deadline is not None:
                until = deadline if until is None else min(until, deadline)
    pending = next((s for s in reversed(submissions) if s.review_status == "pending"), None)
    latest = submissions[-1] if submissions else None
    check_failed = is_failed_check(latest)
    if obligation.status in FROZEN_STATUSES:
        status = obligation.status
    elif check_failed:
        status = "rejected"  # a failed check keeps the item open, whatever was approved before it
    elif latest_approved is not None and (until is None or until > now):
        status = "satisfied"
    elif latest is not None and latest.review_status == "pending":
        status = "pending_review"
    elif latest is not None and latest.review_status == "rejected":
        status = "rejected"
    elif latest_approved is not None:
        status = "expired"
    else:
        status = "open"
    if latest_approved is not None:
        due = until
    else:
        due = initial_due(requirement, member, obligation)
    return {
        "status": status,
        "due_at": due,
        "satisfied_until": until if latest_approved else None,
        "current_submission_id": latest_approved.id if latest_approved else None,
        "pending_submission_id": pending.id if pending else None,
        "self_attested": bool(latest_approved and latest_approved.review_status == "self_attested"),
        "check_failed": check_failed,
    }


def is_failed_check(submission) -> bool:
    """True for an ``admin_record`` submission whose ``outcome`` field is ``fail``: a failed check."""
    return bool(submission is not None and submission.kind == "admin_record"
                and isinstance(submission.fields, dict)
                and str(submission.fields.get("outcome") or "").strip().lower() == "fail")


def is_overdue(state, now=None) -> bool:
    """True when an obligation is not satisfied and its due date has passed."""
    now = now or now_utc()
    return state["status"] in ("open", "rejected", "expired", "pending_review") and bool(
        state["due_at"] and state["due_at"] <= now)


# --------------------------------------------------------------------------
# Reconcile
# --------------------------------------------------------------------------

def _same(a, b) -> bool:
    return as_utc(a) == as_utc(b) if isinstance(a, (datetime, date)) or isinstance(b, (datetime, date)) else a == b


def reconcile(now=None, rollup=True, person=None) -> dict:
    """Create and close obligations from the roster and the requirements, refresh their
    stored state, and roll the result up into the tests. Writes only real differences;
    the caller commits. Returns counts (``created``, ``closed``, ``updated``, ``rollup``).

    ``person`` limits the work to one person (after a change to that person); the rollup always
    covers every test. An item an admin closed (a removed device) or waived keeps its status and
    its waiver fields. A deactivated person with an ``end_date`` gets their offboarding items.
    """
    now = now or now_utc()
    requirements = PersonRequirement.query.filter_by(active=True).order_by(PersonRequirement.id).all()
    if person is not None:
        people = [person] if person.is_person else []
        obligations = PersonObligation.query.filter_by(member_id=person.id).all() if people else []
    else:
        people = TeamMember.query.filter(TeamMember.role.in_(PERSON_ROLES)).all()
        people = [m for m in people if m.is_active or m.end_date is not None]
        obligations = PersonObligation.query.all()
    stored = {}
    for obligation in obligations:
        stored.setdefault((obligation.member_id, obligation.requirement_id), []).append(obligation)
    policies_cache = {}
    counts = {"created": 0, "closed": 0, "updated": 0}

    def policies_for(requirement):
        if requirement.id not in policies_cache:
            policies_cache[requirement.id] = policy_state(requirement.rules)
        return policies_cache[requirement.id]

    broken = set()  # requirements that could not be applied: logged once, skipped for everyone

    def reconcile_one(member, requirement):
        existing = stored.get((member.id, requirement.id), [])
        wanted = subject_keys(requirement, member, existing) if applies(requirement, member) else []
        by_key = {o.subject_key: o for o in existing}
        fresh = set()
        for key in wanted:
            if key not in by_key:
                obligation = PersonObligation(id=str(uuid.uuid4()), member_id=member.id,
                                              requirement_id=requirement.id, subject_key=key,
                                              status="open", created_at=now)
                db.session.add(obligation)
                db.session.flush()
                by_key[key] = obligation
                fresh.add(key)
                counts["created"] += 1
        for key, obligation in by_key.items():
            if key not in wanted:
                # Items of a person who has left (deactivated or past their end date) outside the
                # offboarding phase stay as they are.
                if not member.has_left and obligation.status not in ("not_applicable",) + FROZEN_STATUSES:
                    obligation.status = "not_applicable"
                    counts["closed"] += 1
                continue
            if obligation.status == "not_applicable":
                if removed_by_admin(obligation):
                    continue
                obligation.status = "open"
            state = evaluate(obligation, requirement, member, now, policies_for(requirement))
            changes = {"status": state["status"], "due_at": state["due_at"],
                       "satisfied_until": state["satisfied_until"],
                       "current_submission_id": state["current_submission_id"]}
            if any(not _same(getattr(obligation, name), value) for name, value in changes.items()):
                for name, value in changes.items():
                    setattr(obligation, name, value)
                if key not in fresh:
                    counts["updated"] += 1

    from app.services import people_rollup

    db.session.flush()
    for requirement in requirements:
        before = dict(counts)

        def reconcile_requirement(requirement=requirement):
            problems = people_rollup.evaluation_problems(requirement.rules)
            if problems:
                raise ValueError("; ".join(problems))
            for member in people:
                reconcile_one(member, requirement)

        # Each requirement runs in a savepoint: a fault in one (a rule document the loader would
        # refuse, or a database error) rolls back only its own work, and the rollup fails the tests
        # it feeds.
        if not people_rollup.guarded(reconcile_requirement,
                                      logging.ERROR if requirement.active else logging.WARNING)[0]:
            broken.add(requirement.id)
            counts.update(before)
            logger.error("people_reconcile: requirement %s skipped; its rule document cannot be applied",
                         requirement.id)
    counts["skipped_requirements"] = len(broken)
    # Obligations of a requirement that is no longer active stay as they are; the rollup returns
    # the tests it fed to pending when no applicable item remains.
    db.session.flush()
    if rollup:
        counts["rollup"] = people_rollup.rollup(now)
    return counts


RECONCILE_INTERVAL_SECONDS = 24 * 60 * 60


def _periodic_reconcile(app) -> None:  # noqa: ARG001 - periodic task signature
    """The scheduler leader's daily reconcile: lapsed items reach the tests without any other trigger."""
    try:
        counts = reconcile()
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    logger.info("people_reconcile created=%s closed=%s updated=%s", counts["created"], counts["closed"],
                counts["updated"])


def register() -> None:
    """Register the daily reconcile with the scheduler leader (it runs as soon as a process gains
    leadership, then every 24 hours; each finding's ``last run`` date is its date)."""
    from app.services.scheduler import register_periodic

    register_periodic("people_reconcile", RECONCILE_INTERVAL_SECONDS, _periodic_reconcile)


# --------------------------------------------------------------------------
# Submissions
# --------------------------------------------------------------------------

def obligation_for(subject, obligation_id):
    """The obligation ``obligation_id`` of ``subject``, or None."""
    obligation = db.session.get(PersonObligation, obligation_id)
    return obligation if obligation is not None and obligation.member_id == subject.id else None


def _validated_fields(requirement, data):
    """The structured answers of a submission, checked against the requirement's field list."""
    specs = requirement.rules.get("fields") or []
    supplied = data.get("fields") if isinstance(data.get("fields"), dict) else {}
    if data.get("fields") is not None and not isinstance(data.get("fields"), dict):
        raise PeopleError("fields must be an object")
    cleaned = {}
    for spec in specs:
        key = spec["key"]
        value = supplied.get(key)
        if isinstance(value, str):
            value = value.strip()
        if value in (None, ""):
            if spec.get("required"):
                raise PeopleError(f"field '{key}' is required")
            continue
        if not isinstance(value, str) or len(value) > MAX_FIELD_CHARS:
            raise PeopleError(f"field '{key}' must be text of at most {MAX_FIELD_CHARS} characters")
        kind = spec.get("type") or "text"
        if kind == "date":
            parse_date(value, f"field '{key}'")
        elif kind == "choice" and value not in (spec.get("choices") or []):
            raise PeopleError(f"field '{key}' must be one of: {', '.join(spec.get('choices') or [])}")
        cleaned[key] = value
    unknown = sorted(set(supplied) - {spec["key"] for spec in specs})
    if unknown:
        raise PeopleError(f"unknown field(s): {', '.join(unknown)}")
    return cleaned


def _file_from(data):
    """``(name, mime, bytes)`` from an upload (``data['upload']``) or base64 JSON, or ``(None, None, None)``."""
    upload = data.get("upload")
    if upload is not None and getattr(upload, "filename", ""):
        content = upload.read(MAX_FILE_BYTES + 1)
        name, mime = upload.filename, upload.mimetype or "application/octet-stream"
    elif data.get("file_base64"):
        try:
            content = base64.b64decode(str(data["file_base64"]), validate=True)
        except (binascii.Error, ValueError):
            raise PeopleError("file_base64 is not valid base64") from None
        name, mime = data.get("file_name") or "evidence", data.get("file_mime_type") or "application/octet-stream"
    else:
        return None, None, None
    if len(content) > MAX_FILE_BYTES:
        raise PeopleError(f"a file may be at most {MAX_FILE_BYTES // (1024 * 1024)} MiB", 413)
    if not content:
        raise PeopleError("the file is empty")
    mime = str(mime).split(";")[0].strip().lower()
    if mime not in ALLOWED_FILE_TYPES:
        raise PeopleError("the file must be an image (PNG, JPEG, GIF, WebP), a PDF or plain text")
    return safe_file_name(name, mime), mime, content


def safe_file_name(name, mime=None) -> str:
    """A stored or served file name: no path parts, no control characters, at most 255
    characters, and (when ``mime`` is given) an extension that matches its content type."""
    name = os.path.basename(str(name or "").replace("\\", "/"))
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '"<>|:*?').strip(" .") or "evidence"
    extensions = FILE_EXTENSIONS.get(mime)
    if extensions and not name.lower().endswith(extensions):
        name = f"{name[:255 - len(extensions[0])]}{extensions[0]}"
    return name[:255]


def safe_file_mime(mime) -> str:
    """The content type a file is served with: an allowed upload type, else a generic download."""
    return mime if mime in ALLOWED_FILE_TYPES else "application/octet-stream"


def possible_reviewers(requirement, subject, submitter):
    """Active human people other than ``submitter`` who could review a submission for ``subject``."""
    candidates = {}
    for person in TeamMember.query.filter_by(is_compliance_admin=True, is_active=True, role="human").all():
        if perms.is_admin(person):
            candidates[person.id] = person
    if (requirement.rules.get("approver") or "manager") == "manager" and subject.manager_id:
        manager = db.session.get(TeamMember, subject.manager_id)
        if manager is not None and perms.scope(manager, subject).review:
            candidates[manager.id] = manager
    candidates.pop(submitter.id, None)
    candidates.pop(subject.id, None)  # nobody reviews an item about themselves
    return list(candidates.values())


def _check_submission_limits(actor, obligation, size):
    """Refuse a submission that would break the one-pending rule or the submitter's budget.

    One submission per obligation awaits review at a time (409). ``actor`` (the submitter) may
    make at most ``MAX_SUBMISSIONS_PER_DAY`` submissions and add ``MAX_SUBMISSION_BYTES_PER_DAY``
    bytes of files in any 24 hours, and ``MAX_SUBMISSION_BYTES_TOTAL`` bytes of files in all (429):
    submissions are never deleted. The audit-chain lock is taken first, so parallel requests
    check and insert one after the other.
    """
    from sqlalchemy import func

    from app.services import audit_chain

    audit_chain.lock_audit_chain(db.session)
    if db.session.query(PersonSubmission.id).filter(
            PersonSubmission.obligation_id == obligation.id,
            PersonSubmission.review_status == "pending").first() is not None:
        raise PeopleError("a submission for this item is awaiting review; wait for its review", 409)
    size_sum = func.coalesce(func.sum(func.length(PersonSubmission.file_data)), 0)
    day_start = now_utc() - timedelta(days=1)
    mine = PersonSubmission.submitted_by == actor.id
    count, day_bytes = db.session.query(func.count(PersonSubmission.id), size_sum).filter(
        mine, PersonSubmission.submitted_at >= day_start).one()
    if count >= MAX_SUBMISSIONS_PER_DAY or day_bytes + size > MAX_SUBMISSION_BYTES_PER_DAY:
        raise PeopleError("too many submissions in the last 24 hours; try again later", 429)
    total_bytes = db.session.query(size_sum).filter(mine).scalar()
    if total_bytes + size > MAX_SUBMISSION_BYTES_TOTAL:
        raise PeopleError("the files you submitted reach the most the portal keeps for one person; "
                          "ask a compliance admin", 429)


def submit(actor, subject, obligation, data) -> PersonSubmission:
    """Record ``actor``'s submission for ``subject``'s ``obligation`` (the caller commits).

    ``data`` holds ``accepted`` (the statement was accepted), ``fields``, ``url`` and
    a file (``upload`` or ``file_base64``/``file_name``/``file_mime_type``). Raises
    :class:`PeopleError` (403 when the actor lacks the scope, 400 on invalid input).
    """
    requirement = db.session.get(PersonRequirement, obligation.requirement_id)
    actor_scope = perms.scope(actor, subject)
    if not actor_scope.view or not perms.may_see_requirement(actor_scope, requirement):
        raise PeopleError("not found", 404)
    if requirement.kind == "orientation":
        raise PeopleError("the security awareness orientation is completed by the person in the portal's "
                          "orientation page", 409)
    if not perms.may_submit(actor_scope, requirement):
        raise PeopleError("this item can only be recorded by a compliance admin", 403)
    if obligation.status in ("not_applicable", "waived"):
        raise PeopleError(f"this item is {obligation.status.replace('_', ' ')}", 409)
    rules = requirement.rules
    statement = rules.get("statement")
    if statement and requirement.kind != "admin_record" and data.get("accepted") is not True:
        raise PeopleError("accepted must be true: the statement must be accepted")
    fields = _validated_fields(requirement, data)
    url = (data.get("url") or "").strip() or None
    name, mime, content = _file_from(data)
    _check_submission_limits(actor, obligation, len(content or b""))
    if requirement.kind == "link" and not url:
        raise PeopleError("a link is required")
    if requirement.kind == "file" and content is None:
        raise PeopleError("a file is required")
    if url is not None and (not is_http_url(url) or len(url) > 1000):
        raise PeopleError("url must be an http(s) URL of at most 1000 characters")
    if requirement.kind == "admin_record" and not fields:
        raise PeopleError("a record needs its fields")
    if (rules.get("subject") or "once") == "policy_set":
        state = policy_state(rules)
        fields["policies"] = [{"id": p["id"], "title": p["title"], "version": p["version"]}
                              for p in state["policies"]]
        fields["policy_digest"] = state["digest"]
    now = now_utc()
    submission = PersonSubmission(
        id=str(uuid.uuid4()), obligation_id=obligation.id, submitted_by=actor.id, submitted_at=now,
        kind=requirement.kind, statement=statement if statement else None,
        statement_sha256=hashlib.sha256(statement.encode("utf-8")).hexdigest() if statement else None,
        fields=fields or None, url=url, file_name=name, file_mime_type=mime, file_data=content,
        review_status="pending", valid_until=valid_until(requirement, now))
    db.session.add(submission)
    db.session.flush()  # a row always enters pending (the database refuses any other INSERT)
    if requirement.kind == "admin_record":
        if is_failed_check(submission):
            submission.review_status, submission.review_note = "rejected", FAILED_CHECK_NOTE
        else:
            submission.review_status = "self_attested" if actor.id == subject.id else "approved"
        submission.reviewed_by, submission.reviewed_at = actor.id, now
    elif not possible_reviewers(requirement, subject, actor):
        submission.review_status = "self_attested"
        submission.reviewed_by, submission.reviewed_at = actor.id, now
        submission.review_note = "Approved by its submitter: no other person can review this item."
    db.session.flush()
    refresh(obligation, subject, requirement)
    return submission


def confirm_stored(submission_id) -> None:
    """Raise :class:`PeopleError` (503) unless the committed submission ``submission_id`` exists.

    Called after the commit and before success is reported: a commit that did not keep the row
    must never be answered as a success.
    """
    stored = db.session.query(PersonSubmission.id).filter(PersonSubmission.id == submission_id).first()
    if stored is None:
        raise PeopleError("the submission was not saved; please try again", 503)


def review(actor, submission, decision, note=None):
    """Approve or reject a pending ``submission`` (the caller commits)."""
    obligation = db.session.get(PersonObligation, submission.obligation_id)
    subject = db.session.get(TeamMember, obligation.member_id)
    requirement = db.session.get(PersonRequirement, obligation.requirement_id)
    actor_scope = perms.scope(actor, subject)
    if not actor_scope.view or not perms.may_see_requirement(actor_scope, requirement):
        raise PeopleError("not found", 404)
    if decision not in ("approve", "reject"):
        raise PeopleError("decision must be 'approve' or 'reject'")
    if submission.review_status != "pending":
        raise PeopleError("this submission was already reviewed", 409)
    if not perms.may_review(actor, actor_scope, requirement, submission, subject):
        raise PeopleError("you cannot review this submission", 403)
    if note is not None and (not isinstance(note, str) or len(note) > MAX_NOTE_CHARS):
        raise PeopleError(f"note must be text of at most {MAX_NOTE_CHARS} characters")
    if decision == "reject" and not (note or "").strip():
        raise PeopleError("a rejection needs a note that says why")
    submission.review_status = "approved" if decision == "approve" else "rejected"
    submission.reviewed_by = actor.id
    submission.reviewed_at = now_utc()
    submission.review_note = (note or "").strip() or None
    db.session.flush()
    refresh(obligation, subject, requirement)
    return submission


def refresh(obligation, subject, requirement) -> dict:
    """Store ``obligation``'s live state and roll the tests up (after a submission or review)."""
    state = evaluate(obligation, requirement, subject)
    obligation.status = state["status"]
    obligation.due_at = state["due_at"]
    obligation.satisfied_until = state["satisfied_until"]
    obligation.current_submission_id = state["current_submission_id"]
    db.session.flush()
    from app.services import people_rollup

    people_rollup.rollup(now_utc(), requirement_ids={requirement.id})
    return state


def _per_device_requirements(subject):
    return [r for r in PersonRequirement.query.filter_by(active=True).order_by(PersonRequirement.id).all()
            if (r.rules.get("subject") or "once") == "per_device" and applies(r, subject)]


def device_labels(subject) -> list:
    """The labels of ``subject``'s devices that are still open to compliance."""
    labels = set()
    for obligation in PersonObligation.query.filter_by(member_id=subject.id).all():
        requirement = db.session.get(PersonRequirement, obligation.requirement_id)
        if requirement is not None and (requirement.rules.get("subject") == "per_device") \
                and obligation.status != "not_applicable":
            labels.add(obligation.subject_key)
    return sorted(labels)


def add_device(actor, subject, label) -> PersonObligation:
    """Add a device ``label`` for ``subject`` to every ``per_device`` requirement that applies (the caller commits).

    A person holds at most ``max_devices`` (a ``per_device`` requirement's rule, default
    ``DEFAULT_MAX_DEVICES``). Only the new items are evaluated, then the tests are rolled up;
    nobody else's items are recomputed.
    """
    actor_scope = perms.scope(actor, subject)
    if not actor_scope.submit:
        raise PeopleError("not found", 404)
    label = (label or "").strip() if isinstance(label, str) else ""
    if not DEVICE_PATTERN.match(label):
        raise PeopleError("label must be 1 to 80 letters, digits, spaces, '.', '_' or '-'")
    requirements = _per_device_requirements(subject)
    if not requirements:
        raise PeopleError("no device requirement applies to this person", 409)
    # Serialise this person's device changes: the count below and the insert are one step, so
    # parallel requests cannot together exceed the limit (a no-op outside PostgreSQL).
    from app.services import audit_chain

    audit_chain.lock_audit_chain(db.session)
    db.session.query(TeamMember).filter(TeamMember.id == subject.id).with_for_update().one()
    limit = min([r.rules.get("max_devices") or DEFAULT_MAX_DEVICES for r in requirements])
    if any(removed_by_admin(o) for o in PersonObligation.query.filter_by(member_id=subject.id,
                                                                          subject_key=label).all()):
        raise PeopleError("an admin removed a device with this label; use another label", 409)
    if label not in device_labels(subject) and len(device_labels(subject)) >= limit:
        raise PeopleError(f"a person may have at most {limit} devices; ask a compliance admin to remove one", 409)
    created = None
    for requirement in requirements:
        existing = PersonObligation.query.filter_by(member_id=subject.id, requirement_id=requirement.id,
                                                    subject_key=label).first()
        if existing is None:
            existing = PersonObligation(id=str(uuid.uuid4()), member_id=subject.id,
                                        requirement_id=requirement.id, subject_key=label, status="open",
                                        created_at=now_utc())
            db.session.add(existing)
            db.session.flush()
        elif existing.status == "not_applicable":
            existing.status = "open"  # closed by reconcile (not by an admin): the device is back
        else:
            created = created or existing
            continue
        state = evaluate(existing, requirement, subject)
        existing.status, existing.due_at = state["status"], state["due_at"]
        created = created or existing
    db.session.flush()
    from app.services import people_rollup

    people_rollup.rollup(now_utc(), requirement_ids={r.id for r in requirements})
    return created


def _waiver_reason(reason):
    if not isinstance(reason, str) or not reason.strip():
        raise PeopleError("a reason is required")
    if len(reason) > MAX_WAIVER_REASON_CHARS:
        raise PeopleError(f"reason must be text of at most {MAX_WAIVER_REASON_CHARS} characters")
    return reason.strip()


def waive_obligation(actor, subject, obligation, reason, waive=True) -> PersonObligation:
    """Waive ``obligation`` (or restore a waived one) with a reason; compliance admins only (the caller commits).

    A waived item is neither required nor counted in the tests. The reason, the admin and the
    time are stored on the item and the change is audited like any other.
    """
    if not perms.scope(actor, subject).manage:
        raise PeopleError("not found", 404)
    if actor.id == subject.id:
        raise PeopleError("you cannot waive or restore your own items: another human compliance admin does", 403)
    requirement = db.session.get(PersonRequirement, obligation.requirement_id)
    if waive:
        if obligation.status in ("waived", "not_applicable"):
            raise PeopleError(f"this item is already {obligation.status.replace('_', ' ')}", 409)
        obligation.waiver_reason = _waiver_reason(reason)
        obligation.waived_by, obligation.waived_at = actor.id, now_utc()
        obligation.status = "waived"
    else:
        if obligation.status != "waived":
            raise PeopleError("this item is not waived", 409)
        _waiver_reason(reason)
        obligation.waiver_reason = obligation.waived_by = obligation.waived_at = None
        obligation.status = "open"
    db.session.flush()
    refresh(obligation, subject, requirement)
    return obligation


def remove_device(actor, subject, label, reason) -> list:
    """Close every item of ``subject``'s device ``label`` as not applicable, with a reason; admins only
    (the caller commits). Returns the closed obligations."""
    if not perms.scope(actor, subject).manage:
        raise PeopleError("not found", 404)
    if actor.id == subject.id:
        raise PeopleError("you cannot remove your own devices: another human compliance admin does", 403)
    reason = _waiver_reason(reason)
    closed = []
    for obligation in PersonObligation.query.filter_by(member_id=subject.id, subject_key=label).all():
        requirement = db.session.get(PersonRequirement, obligation.requirement_id)
        if requirement is None or (requirement.rules.get("subject") or "once") != "per_device" \
                or obligation.status == "not_applicable":
            continue
        obligation.waiver_reason, obligation.waived_by, obligation.waived_at = reason, actor.id, now_utc()
        obligation.status = "not_applicable"
        closed.append(obligation)
    if not closed:
        raise PeopleError("no such device", 404)
    db.session.flush()
    from app.services import people_rollup

    people_rollup.rollup(now_utc(), requirement_ids={o.requirement_id for o in closed})
    return closed


# --------------------------------------------------------------------------
# Views
# --------------------------------------------------------------------------

def submission_dict(submission) -> dict:
    """A submission as the API returns it (the file only as a name; contents through the download route)."""
    return {
        "id": submission.id, "submitted_by": submission.submitted_by,
        "submitted_at": as_utc(submission.submitted_at).isoformat(), "kind": submission.kind,
        "fields": submission.fields, "url": submission.url, "file_name": submission.file_name,
        "has_file": bool(submission.file_name), "review_status": submission.review_status,
        "self_attested": submission.review_status == "self_attested",
        "reviewed_by": submission.reviewed_by,
        "reviewed_at": as_utc(submission.reviewed_at).isoformat() if submission.reviewed_at else None,
        "review_note": submission.review_note,
        "valid_until": as_utc(submission.valid_until).isoformat() if submission.valid_until else None,
        "statement_sha256": submission.statement_sha256,
    }


def obligation_dict(actor_scope, obligation, requirement, subject, now=None, with_submissions=True,
                    policies=None):
    """One obligation as the API returns it, with its live state; None when the scope may not see it."""
    if not perms.may_see_requirement(actor_scope, requirement):
        return None
    now = now or now_utc()
    state = evaluate(obligation, requirement, subject, now, policies)
    rules = requirement.rules
    data = {
        "id": obligation.id, "requirement_id": requirement.id, "name": requirement.name,
        "phase": requirement.phase, "kind": requirement.kind, "subject": rules.get("subject") or "once",
        "subject_key": obligation.subject_key, "statement": rules.get("statement"),
        "fields": rules.get("fields") or [], "status": state["status"],
        "due_at": state["due_at"].isoformat() if state["due_at"] else None,
        "satisfied_until": state["satisfied_until"].isoformat() if state["satisfied_until"] else None,
        "overdue": is_overdue(state, now), "self_attested": state["self_attested"],
        "approver": rules.get("approver") or "manager",
        "visibility": rules.get("visibility") or "person_and_manager",
        "can_submit": perms.may_submit(actor_scope, requirement) and requirement.kind != "orientation"
        and obligation.status not in ("not_applicable", "waived"),
        "check_failed": state["check_failed"],
    }
    if with_submissions:
        data["submissions"] = [submission_dict(s) for s in
                               sorted(obligation.submissions.all(), key=lambda s: as_utc(s.submitted_at),
                                      reverse=True)]
    return data


def obligations_for(actor, subject, include_closed=False):
    """``subject``'s obligations visible to ``actor``, as dicts ordered by phase and name."""
    actor_scope = perms.scope(actor, subject)
    if not actor_scope.view:
        raise PeopleError("not found", 404)
    now = now_utc()
    rows = []
    policies = {}
    for obligation in PersonObligation.query.filter_by(member_id=subject.id).all():
        if obligation.status == "not_applicable" and not include_closed:
            continue
        requirement = db.session.get(PersonRequirement, obligation.requirement_id)
        if requirement is None or not requirement.active:
            continue
        if requirement.id not in policies:
            policies[requirement.id] = policy_state(requirement.rules)
        data = obligation_dict(actor_scope, obligation, requirement, subject, now,
                               policies=policies[requirement.id])
        if data is not None:
            rows.append(data)
    order = {"onboarding": 0, "ongoing": 1, "offboarding": 2}
    rows.sort(key=lambda r: (order.get(r["phase"], 3), r["name"], r["subject_key"]))
    return rows


def review_queue(actor) -> list:
    """Pending submissions ``actor`` may review: each as ``{submission, person, item}`` dicts, oldest first."""
    queue = []
    pending = PersonSubmission.query.filter_by(review_status="pending").order_by(PersonSubmission.submitted_at).all()
    for submission in pending:
        obligation = db.session.get(PersonObligation, submission.obligation_id)
        subject = db.session.get(TeamMember, obligation.member_id)
        requirement = db.session.get(PersonRequirement, obligation.requirement_id)
        actor_scope = perms.scope(actor, subject)
        if not perms.may_review(actor, actor_scope, requirement, submission, subject):
            continue
        submitter = db.session.get(TeamMember, submission.submitted_by)
        queue.append({
            "submission": submission_dict(submission),
            "person": {"id": subject.id, "name": subject.name},
            "item": {"id": obligation.id, "name": requirement.name, "subject_key": obligation.subject_key},
            "submitted_by_name": submitter.name if submitter else None,
        })
    return queue


def compliance_matrix(actor) -> dict:
    """People by requirement with each obligation's status (admin: everyone; manager: reports and self).

    Admin-only items appear only for an admin.
    """
    now = now_utc()
    people = people_visible_to(actor)
    requirements = {r.id: r for r in PersonRequirement.query.filter_by(active=True).order_by(PersonRequirement.name)}
    cells = {}
    totals = {"satisfied": 0, "pending_review": 0, "overdue": 0, "open": 0, "total": 0}
    policies = {}
    for person in people:
        actor_scope = perms.scope(actor, person)
        for obligation in PersonObligation.query.filter_by(member_id=person.id).all():
            requirement = requirements.get(obligation.requirement_id)
            if requirement is None or obligation.status == "not_applicable" or person.has_left:
                continue
            if requirement.id not in policies:
                policies[requirement.id] = policy_state(requirement.rules)
            data = obligation_dict(actor_scope, obligation, requirement, person, now, with_submissions=False,
                                   policies=policies[requirement.id])
            if data is None:
                continue
            cells.setdefault(person.id, {}).setdefault(requirement.id, []).append(data)
            totals["total"] += 1
            if data["status"] == "satisfied":
                totals["satisfied"] += 1
            elif data["status"] == "pending_review":
                totals["pending_review"] += 1
            if data["overdue"]:
                totals["overdue"] += 1
            if data["status"] == "open":
                totals["open"] += 1
    shown = {rid: r for rid, r in requirements.items()
             if any(rid in row for row in cells.values())}
    return {"people": people, "requirements": shown, "cells": cells, "totals": totals}


def export_rows(actor) -> list:
    """Rows for the auditor export (one per obligation; no files, no free-text answers)."""
    if not perms.is_admin(actor):
        raise PeopleError("admin access required", 403)
    rows = []
    now = now_utc()
    for person in people_visible_to(actor):
        for item in obligations_for(actor, person, include_closed=True):
            latest = item["submissions"][0] if item["submissions"] else None
            rows.append({
                "person": person.name, "email": person.email, "job_role": person.job_role or "",
                "active": "no" if person.has_left else "yes",
                "requirement": item["name"], "subject": item["subject_key"], "phase": item["phase"],
                "status": item["status"], "overdue": "yes" if item["overdue"] else "no",
                "due_at": item["due_at"] or "", "satisfied_until": item["satisfied_until"] or "",
                "self_attested": "yes" if item["self_attested"] else "no",
                "last_submitted_at": latest["submitted_at"] if latest else "",
                "last_submitted_by": latest["submitted_by"] if latest else "",
                "last_reviewed_by": latest["reviewed_by"] if latest and latest["reviewed_by"] else "",
                "last_review_status": latest["review_status"] if latest else "",
                "exported_at": now.isoformat(),
            })
    return rows
