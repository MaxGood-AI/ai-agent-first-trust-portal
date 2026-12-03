"""Team member CRUD operations.

API keys are generated here and stored only as SHA-256 digests. The plaintext
key is returned once, on the ``issued_api_key`` attribute of the member
object that ``create_member`` / ``regenerate_key`` return.

A *usable admin* is an active, unexpired compliance admin holding an API key;
a *durable admin* is a usable admin whose access never ends or ends more
than ``DURABLE_ADMIN_MARGIN`` (30 days) away (``TeamMember.access_ends_at``: the earlier of the
Access Expires date and, for a person, the End date). The portal always keeps a
durable admin: ``deactivate_member`` refuses (``LastAdminError``) to
deactivate a usable admin unless another durable admin remains, so an admin
whose access ends soon never counts as the replacement of one whose access
does not. Setting or bringing forward the End date of an existing usable admin
(``people_service.apply_person_fields``: ``PUT /api/people/<id>`` and the Edit person form) is
refused the same way (``LastAdminError``, nothing changed) when it would leave the member a non-durable
admin and no other durable admin remains; extending an End date is never refused. Changes to admin membership (first-admin
bootstrap, deactivation) take the transaction-scoped PostgreSQL advisory lock
``ADMIN_LOCK_KEY`` before they read the admins, so concurrent requests cannot
together remove every usable admin or create two first admins.
"""

import logging
import uuid
from datetime import datetime, timedelta, timezone

from app.models import db, TeamMember
from app.models.team_member import PERSON_ROLES, ROLES, generate_api_key, hash_api_key
from app.services import people_permissions

logger = logging.getLogger(__name__)

# pg_advisory_xact_lock key serialising changes to admin membership.
ADMIN_LOCK_KEY = 815000100
# An admin whose access ends within this margin does not keep the portal administrable.
DURABLE_ADMIN_MARGIN = timedelta(days=30)


class LastAdminError(ValueError):
    """The change would leave the portal without a usable compliance admin."""


class AccountPermissionError(PermissionError):
    """The acting member may not make this change to a team account (HTTP 403)."""


class _Operator:
    """The caller is an operator path (the CLI, first-admin bootstrap): not a team member."""

    def __repr__(self):
        return "OPERATOR"


# Pass as ``actor`` for changes made by the operator paths that hold the database credentials
# (``python -m cli create-admin`` / ``regenerate-key`` and the one-time ``/setup`` bootstrap).
# Every route passes the authenticated member instead.
OPERATOR = _Operator()


def authorize_account_change(actor, *, role=None, target=None, grants_admin=False, rekey=False):
    """Refuse (``AccountPermissionError``) a change ``actor`` may not make to a team account.

    The rule for every route that creates, deactivates, re-keys or edits a ``human`` or
    ``member`` account (``role``, or ``target.role``): only a HUMAN compliance admin
    (``people_permissions.is_admin``). An agent admin manages only ``agent`` and ``client``
    accounts. Nobody sets the compliance-admin flag through a route (``grants_admin``): admins
    are made with ``python -m cli create-admin`` (the operator path). A key is never re-issued
    to another human compliance admin, nor to the actor's own manager, through a route
    (``rekey``): the holder of that key could review the actor's own items; the operator
    re-keys them with ``python -m cli regenerate-key``. ``actor`` is ``OPERATOR`` for the
    operator paths, which are not restricted.
    """
    if actor is OPERATOR:
        return
    if actor is None or not is_usable_admin(actor):
        raise AccountPermissionError("Compliance admin access required")
    role = role or (target.role if target is not None else None)
    if grants_admin:
        raise AccountPermissionError(
            "The compliance-admin flag is set only with `python -m cli create-admin`, never through a route")
    if role in PERSON_ROLES and not people_permissions.is_admin(actor):
        raise AccountPermissionError("Only a human compliance admin manages a human or member account")
    if rekey and target is not None and target.id != actor.id and (
            (target.is_compliance_admin and target.role in PERSON_ROLES) or target.id == actor.manager_id):
        raise AccountPermissionError(
            "A human compliance admin's key, or the key of your own manager, is re-issued only with "
            "`python -m cli regenerate-key`: its holder could approve your items")


def create_member(name, email, role, is_compliance_admin=False, company=None, expires_at=None,
                  person=None, *, actor, issue_key=True):
    """Create a new team member and issue its API key (returned once).

    ``person`` (a dict) sets the per-person fields (``job_role``, ``manager_id``, ``start_date``,
    ``end_date``, ``systems``); a ``member`` is never a compliance admin. Raises ValueError
    (``PeopleError`` for an invalid person field) and creates nothing on invalid input.
    ``actor`` is the member making the change (``AccountPermissionError`` when not permitted,
    see :func:`authorize_account_change`) and has no default: the CLI and the first-admin
    bootstrap pass ``OPERATOR`` explicitly, a missing or None actor is refused. A new person gets their items at once (``reconcile`` for that person).
    ``issue_key=False`` creates the account with no key (``key_rotation_required``): the Team Members page
    then sends the person a single-use key link (``people_keylinks``) and no key is ever shown.
    """
    if role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}")
    authorize_account_change(actor, role=role, grants_admin=bool(is_compliance_admin))
    if role == "member" and is_compliance_admin:
        raise ValueError("a member cannot be a compliance admin")
    api_key = generate_api_key() if issue_key else None
    member = TeamMember(
        id=str(uuid.uuid4()),
        name=name,
        email=email,
        role=role,
        is_compliance_admin=is_compliance_admin,
        company=company,
        expires_at=expires_at,
        key_rotation_required=not issue_key,
    )
    member.set_key_digest(hash_api_key(api_key) if issue_key else None)
    if person:
        from app.services import people_service

        people_service.apply_person_fields(member, person, partial=False)
    db.session.add(member)
    db.session.commit()
    member.issued_api_key = api_key
    _reconcile_person(member)
    return member


def _reconcile_person(member):
    """Create or close ``member``'s items now (a person changed). A failure is logged: the daily
    reconcile catches up, and the rollup counts a person without items as outstanding meanwhile."""
    if not member.is_person:
        return
    from app.models import PersonRequirement
    from app.services import people_service

    try:
        if PersonRequirement.query.filter_by(active=True).first() is None:
            return  # no requirement to create items from
        people_service.reconcile(person=member)
        db.session.commit()
    except Exception:  # noqa: BLE001 - the account change stands; reconcile is repeatable
        db.session.rollback()
        logger.exception("reconcile after a change to a person failed")


def find_by_api_key(api_key):
    """Return the active member holding ``api_key``, or None.

    A ``member`` is found only by ``member_key_hash`` and every other role only by ``api_key_hash``,
    so a digest in the wrong column authenticates nobody.
    """
    if not api_key:
        return None
    digest = hash_api_key(api_key)
    found = TeamMember.query.filter(TeamMember.api_key_hash == digest, TeamMember.role != "member",
                                    TeamMember.is_active.is_(True)).first()
    if found is not None:
        return found
    return TeamMember.query.filter(TeamMember.member_key_hash == digest, TeamMember.role == "member",
                                   TeamMember.is_active.is_(True)).first()


def list_members(include_inactive=False):
    """List all team members."""
    query = TeamMember.query
    if not include_inactive:
        query = query.filter_by(is_active=True)
    return query.order_by(TeamMember.name).all()


def lock_admin_membership():
    """Serialise admin-membership changes until the current transaction ends
    (PostgreSQL; a no-op on other databases)."""
    if db.engine.dialect.name == "postgresql":
        db.session.execute(db.text("SELECT pg_advisory_xact_lock(:k)"), {"k": ADMIN_LOCK_KEY})


def is_usable_admin(member):
    """True for an active, unexpired compliance admin holding an API key."""
    return bool(member.is_compliance_admin and member.is_active and member.has_usable_key
                and not member.is_expired)


def is_durable_admin(member, now=None):
    """True for a usable admin whose access never ends or ends beyond DURABLE_ADMIN_MARGIN.

    Access ends at ``access_ends_at``: the earlier of Access Expires and, for a person, the End date.
    """
    if not is_usable_admin(member):
        return False
    expires = member.access_ends_at
    if expires is None:
        return True
    return expires > (now or datetime.now(timezone.utc)) + DURABLE_ADMIN_MARGIN


def usable_admins():
    """Every usable admin, read fresh from the database."""
    candidates = TeamMember.query.filter(
        TeamMember.is_compliance_admin.is_(True),
        TeamMember.is_active.is_(True),
        TeamMember.api_key_hash.isnot(None),
    ).execution_options(populate_existing=True).all()
    return [member for member in candidates if not member.is_expired]


def admin_exists():
    """True while a usable admin exists (active, unexpired, holding an API key).

    ``/setup`` accepts the bootstrap token only while this is False: on a new
    portal, after every key was revoked (migration 017) until an admin holds
    a new one, and when every admin's access expired.
    """
    return bool(usable_admins())


def deactivate_member(member_id, *, actor):
    """Deactivate a team member; None when there is no such member.

    ``actor`` as in :func:`create_member` (a person account is deactivated by a human compliance
    admin only). A person with no ``end_date`` gets today's date, and their items (the
    offboarding items included) are created at once.

    Raises ``LastAdminError`` (nothing changed) when the member is a usable
    admin and no other durable admin (no expiry, or an expiry more than 30 days
    away) would remain.
    """
    authorize_account_change(actor)  # a missing or None actor is refused before anything is read
    lock_admin_membership()
    member = db.session.get(TeamMember, member_id, populate_existing=True)
    if not member:
        db.session.rollback()
        return None
    try:
        authorize_account_change(actor, target=member)
    except AccountPermissionError:
        db.session.rollback()
        raise
    if is_usable_admin(member) and not any(
            other.id != member.id and is_durable_admin(other) for other in usable_admins()):
        message = (f"{member.name} cannot be deactivated: the portal keeps its last active compliance "
                   "admin, and no other admin with a usable API key and no expiry (or an expiry more "
                   "than 30 days away) would remain. Add or re-key such an admin first.")
        db.session.rollback()
        raise LastAdminError(message)
    member.is_active = False
    _invalidate_claims(member.id)
    if member.is_person and member.end_date is None:
        member.end_date = datetime.now(timezone.utc).date()
    db.session.commit()
    _reconcile_person(member)
    return member


def regenerate_key(member_id, *, actor):
    """Issue a new API key for a team member (returned once); the old key stops working.

    ``actor`` as in :func:`create_member`; a route never re-keys another human compliance admin
    or the actor's own manager (``AccountPermissionError``).
    """
    authorize_account_change(actor)
    member = db.session.get(TeamMember, member_id)
    if not member:
        return None
    authorize_account_change(actor, target=member, rekey=True)
    api_key = generate_api_key()
    member.set_key_digest(hash_api_key(api_key))
    member.key_rotation_required = False
    _invalidate_claims(member.id)
    db.session.commit()
    member.issued_api_key = api_key
    return member


def _invalidate_claims(member_id):
    """A key issued another way ends every unclaimed key link of the member (the caller commits)."""
    from app.services import people_keylinks

    people_keylinks.revoke_claims(member_id)


def list_report_access_members():
    """Every ``client`` member (a compliance report reviewer), newest first."""
    return TeamMember.query.filter_by(role="client").order_by(TeamMember.created_at.desc()).all()


def report_access_status(member):
    """``revoked``, ``expired`` or ``active`` for a ``client`` member's compliance report access key.

    A key is revoked when the member holds no usable key or is deactivated; an expired key is
    one whose expiry date has passed.
    """
    if not member.is_active or not member.has_usable_key or member.key_rotation_required:
        return "revoked"
    return "expired" if member.is_expired else "active"


def revoke_report_access_key(member_id, *, actor):
    """Revoke a reviewer's compliance report access key; None when there is no such ``client`` member.

    The stored digest is cleared, so the key opens nothing and every browser session of the
    reviewer ends (the session fingerprint no longer matches). The reviewer row stays for the
    record and can be re-issued a key with :func:`reissue_report_access_key`.
    """
    authorize_account_change(actor, role="client")
    member = db.session.get(TeamMember, member_id)
    if member is None or member.role != "client":
        return None
    member.set_key_digest(None)
    member.key_rotation_required = True
    member.session_epoch = (member.session_epoch or 0) + 1
    db.session.commit()
    return member


def reissue_report_access_key(member_id, *, actor, expires_at=None):
    """Issue a reviewer a new compliance report access key (returned once); None when there is no such
    ``client`` member.

    The previous key stops working. A deactivated reviewer is reactivated. ``expires_at`` replaces the
    expiry when given; None keeps it.
    """
    authorize_account_change(actor, role="client")
    member = db.session.get(TeamMember, member_id)
    if member is None or member.role != "client":
        return None
    api_key = generate_api_key()
    member.set_key_digest(hash_api_key(api_key))
    member.key_rotation_required = False
    member.is_active = True
    if expires_at is not None:
        member.expires_at = expires_at
    db.session.commit()
    member.issued_api_key = api_key
    return member


def revoke_member_keys() -> int:
    """Revoke the API key of every ``member`` account and end their sessions; returns how many.

    Each is re-keyed by an admin afterwards. Member digests live in ``member_key_hash``, which no
    release before 023 reads, so a rolled-back image authenticates no member key even without
    this command; it remains the way to end every member's access at once
    (``python -m cli people-revoke-member-keys``).
    """
    everyone = TeamMember.query.filter_by(role="member").all()
    for member in everyone:  # a member with no key but an unclaimed link is revoked too
        _invalidate_claims(member.id)
    members = [m for m in everyone if m.api_key_hash is not None or m.member_key_hash is not None]
    for member in members:
        member.api_key_hash = member.member_key_hash = None
        member.key_rotation_required = True
        member.session_epoch = (member.session_epoch or 0) + 1
    db.session.commit()
    return len(members)


def find_member(identifier):
    """Look a member up by id or (case-insensitive) email; None when absent or ambiguous."""
    member = db.session.get(TeamMember, identifier)
    if member is not None:
        return member
    matches = TeamMember.query.filter(db.func.lower(TeamMember.email) == identifier.lower()).all()
    return matches[0] if len(matches) == 1 else None
