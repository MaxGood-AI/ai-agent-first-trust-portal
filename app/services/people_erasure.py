"""Erase a person who never started: their name and email are replaced for good, in place.

A person who was added to the roster, never claimed a key and never did anything in the portal leaves no live
record, so a human compliance admin may erase them (``POST /api/people/<id>/erase``, the Erase person button on
``/team/<id>``). Nothing is deleted: every evidence guard and every append-only rule stays as it is. The
``team_members`` row keeps its id and stays deactivated and keyless; its personal columns are replaced, and so is
any free text another admin wrote on the person's items. The audit log keeps its history, which holds the values
the person had before.

A person is *erased* when their email ends in ``@removed.invalid`` (``TeamMember.is_erased``): the reserved
``.invalid`` top-level domain never delivers mail and is no real person's address, so the marker needs no column.

:func:`refusal` states why a person may not be erased, or None. It is decided from the database's own foreign
keys: every foreign key to ``team_members.id`` in the models is counted, and the only rows allowed to refer to the
person are those in ``OWN_ROWS`` (the person's own items, key links issued for them, reminder episodes and access
notices), so a column added later refuses the erasure until it is listed here.
"""

from sqlalchemy import func, select

from app.models import PeopleKeyClaim, PersonObligation, PersonSubmission, TeamMember, db
from app.models.team_member import ERASED_EMAIL_DOMAIN, ERASED_NAME
from app.services import audit_chain, team_service

# (table, column) pairs through which a never-started person's own rows refer to them.
OWN_ROWS = frozenset({
    ("person_obligations", "member_id"),
    ("people_key_claims", "member_id"),
    ("people_reminder_episodes", "recipient_id"),
    ("people_access_notices", "person_id"),
    ("people_access_notices", "recipient_id"),
})
# The text that replaces a waiver reason written on the person's items.
ERASED_TEXT = "Removed"


class ErasureRefused(ValueError):
    """The person may not be erased (HTTP 409); nothing was changed."""


def erased_email(member_id) -> str:
    """The non-deliverable address of an erased person."""
    return f"removed-{member_id[:8]}@{ERASED_EMAIL_DOMAIN}"


def _referring_columns():
    """Every column of the models that refers to ``team_members.id``, as (table, column) pairs."""
    pairs = []
    for table in db.metadata.sorted_tables:
        for foreign_key in table.foreign_keys:
            target = foreign_key.column
            if target.table.name == "team_members" and target.name == "id":
                pairs.append((table, foreign_key.parent))
    return pairs


def refusal(actor, member):
    """The one-line reason ``member`` may not be erased by ``actor``, or None when they may."""
    if member is None or not member.is_person:
        return "only a person account is erased"
    if member.is_erased:
        return "this person is already erased"
    if member.id == actor.id or member.is_compliance_admin:
        return "an actor never erases themselves and a compliance admin is never erased"
    if member.is_active:
        return "deactivate the person first"
    if member.key_digest or member.api_key_hash or member.member_key_hash:
        return "the person holds a key, so they started"
    if db.session.query(PeopleKeyClaim.id).filter(
            PeopleKeyClaim.member_id == member.id, PeopleKeyClaim.claimed_at.isnot(None)).first():
        return "the person claimed a key link, so they started"
    on_items = select(PersonObligation.id).where(PersonObligation.member_id == member.id)
    if db.session.query(PersonSubmission.id).filter(
            (PersonSubmission.submitted_by == member.id) | PersonSubmission.obligation_id.in_(on_items)).first():
        return "something was submitted by the person or on their items, so they started"
    for table, column in _referring_columns():
        if (table.name, column.name) in OWN_ROWS:
            continue
        if db.session.execute(select(func.count()).select_from(table).where(column == member.id)).scalar():
            return f"{table.name}.{column.name} still refers to the person"
    return None


def erase(member_id, *, actor):
    """Erase a never-started person in one transaction; returns ``{table: rows changed}`` (counts only).

    ``actor`` must be a human compliance admin (``team_service.AccountPermissionError`` otherwise, HTTP 403).
    Returns None when there is no such person; raises :class:`ErasureRefused` (nothing changed) when
    :func:`refusal` gives a reason. The audit-chain lock is taken first, then the person's row, and the
    refusal is decided again under both locks. The person's items are reconciled afterwards.
    """
    team_service.authorize_account_change(actor, role="human")
    audit_chain.lock_audit_chain(db.session)
    member = db.session.get(TeamMember, member_id, populate_existing=True, with_for_update=True)
    if member is None or not member.is_person:
        db.session.rollback()
        return None
    reason = refusal(actor, member)
    if reason:
        db.session.rollback()
        raise ErasureRefused(reason)
    counts = {"team_members": 1, "person_obligations": 0}
    member.name = ERASED_NAME
    member.email = erased_email(member.id)
    member.company = None
    member.manager_id = None
    member.job_role = None
    member.start_date = None
    member.end_date = None
    member.systems = None
    for item in PersonObligation.query.filter(PersonObligation.member_id == member.id,
                                              PersonObligation.waiver_reason.isnot(None)).all():
        item.waiver_reason = ERASED_TEXT
        counts["person_obligations"] += 1
    db.session.commit()
    team_service.reconcile_person(member)
    return counts
