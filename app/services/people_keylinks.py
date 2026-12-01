"""Keys reach people by a single-use email link, and every year the portal re-keys a person to re-do the orientation.

The claim
---------
Issuing or re-issuing the key of a ``human`` or ``member`` account through the Team Members page or
``/team/<id>`` shows no key. :func:`issue_link` deactivates the person's current key at once, invalidates
every earlier unclaimed link and creates a ``people_key_claims`` row: a token of 32 random bytes stored only
as its SHA-256, valid for ``LINK_TTL`` (24 hours from the moment it is sent) and usable once.
:func:`deliver` emails ``<PORTAL_BASE_URL>/people/claim#<token>`` through the reminders' SES path
(``PEOPLE_REMINDER_EMAIL_FROM``); without a sender it leaves the link for the admin to pass on privately
(shown once, never the key). The token never appears in a request path, query string, log or audit row: the
page's script (``static/js/claim.js``) reads the URL fragment and POSTs it in the body, a GET never consumes
it (mail scanners open links), and :func:`claim` consumes it with one conditional UPDATE, generates the key
at that moment and returns it for the one-time display.

A human compliance admin's claim also needs the previous key (its digest is kept on the claim for that one
check), so a mailbox alone never yields an admin key. A first admin account is created only by
``python -m cli create-admin`` and a lost admin key is re-issued only by ``python -m cli regenerate-key``.

Yearly re-keying
----------------
:func:`yearly_rekey` (hourly on the scheduler leader) finds each person whose latest orientation completion
is older than the orientation requirement's renewal period, deactivates the key and emails a new link, once
per renewal (a claim row's ``basis_submission_id`` is unique per person). :func:`resend_link` answers the
sign-in page's "email me a new link" the same whatever the address and sends only to a person the yearly
re-keying deactivated who has not claimed a new key: at most one link an hour and five a day per person.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from flask import g
from sqlalchemy import update

from app.models import PeopleKeyClaim, TeamMember, db
from app.models.team_member import PERSON_ROLES, generate_api_key, hash_api_key
from app.services import people_orientation, people_permissions as perms, people_service, team_service

logger = logging.getLogger(__name__)

TOKEN_BYTES = 32
LINK_TTL = timedelta(hours=24)
CLAIM_PATH = "/people/claim"
MAX_FAILED_ATTEMPTS = 5  # wrong previous keys that lock a claim
LOCK_BASE = timedelta(minutes=15)  # the first lock; each further lock doubles it
LOCK_CAP = timedelta(hours=24)
MAX_REKEYS_PER_RUN = 20
RESEND_PER_HOUR = 1
RESEND_PER_DAY = 5
RESEND_QUIET = timedelta(hours=1)  # a link sent within this time is never replaced by a resend
RUN_INTERVAL_SECONDS = 60 * 60
NEUTRAL_REFUSAL = "This link has expired or was already used. Ask your Security Officer for a new link."
RESEND_ANSWER = ("If your key stopped working because it was renewed, a new link is on its way to the email "
                 "address on record. Contact your Security Officer if nothing arrives.")


class KeyLinkError(ValueError):
    """A key link the portal refuses to issue."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def hash_token(token) -> str:
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def _now():
    return datetime.now(timezone.utc)


def _aware(value):
    return people_service.as_utc(value)


def is_open(claim, now=None) -> bool:
    """True while a link can still be claimed."""
    now = now or _now()
    return (claim.claimed_at is None and claim.invalidated_at is None and claim.expired_at is None
            and _aware(claim.expires_at) > now)


def attribute_writes(member) -> None:
    """Attribute this transaction's writes (bulk statements included) to ``member`` in the audit log."""
    g.current_team_member = member
    if db.engine.dialect.name == "postgresql":
        db.session.execute(db.text("SET LOCAL app.current_team_member = :id"), {"id": member.id})


def revoke_claims(member_id, now=None) -> None:
    """Record a revocation of ``member_id``'s keys outside the yearly job (an operator or admin deactivating,
    re-issuing or clearing a key; the caller commits): every open claim ends and the person's latest claim,
    whatever its state, is marked ``revoked_at``, so the sign-in page serves no resend after it."""
    now = now or _now()
    invalidate_open_claims(member_id, now)
    latest = (PeopleKeyClaim.query.filter(PeopleKeyClaim.member_id == member_id)
              .order_by(PeopleKeyClaim.created_at.desc()).first())
    if latest is not None and latest.revoked_at is None:
        latest.revoked_at = now


def invalidate_open_claims(member_id, now=None) -> int:
    """Invalidate every unclaimed link of ``member_id`` (the caller commits); returns how many."""
    now = now or _now()
    rows = PeopleKeyClaim.query.filter(
        PeopleKeyClaim.member_id == member_id, PeopleKeyClaim.claimed_at.is_(None),
        PeopleKeyClaim.invalidated_at.is_(None), PeopleKeyClaim.expired_at.is_(None)).all()
    for row in rows:
        row.invalidated_at = now
    return len(rows)


# --------------------------------------------------------------------------
# Issuing
# --------------------------------------------------------------------------

def _previous_key_hash(member):
    """The digest an admin's claim must prove: the current key's, else the one the last link carried."""
    if member.key_digest:
        return member.key_digest
    last = (PeopleKeyClaim.query.filter(PeopleKeyClaim.member_id == member.id,
                                        PeopleKeyClaim.previous_key_hash.isnot(None))
            .order_by(PeopleKeyClaim.created_at.desc()).first())
    return last.previous_key_hash if last is not None else None


def issue_link(member, *, actor, kind="issue", basis_submission_id=None, now=None, retry=False):
    """Deactivate ``member``'s key and create a claim; returns ``(claim, token)`` (the caller commits).

    ``actor`` is checked like a re-key (``team_service.authorize_account_change``); the operator and the
    scheduler pass ``team_service.OPERATOR``. A human compliance admin's claim carries the previous key's
    digest, and no link is issued for an admin without one (``python -m cli regenerate-key`` does).
    The token is returned only here; the database holds its digest.
    """
    team_service.authorize_account_change(actor, target=member, rekey=True)
    if not member.is_person or not member.is_active or member.is_expired:
        raise KeyLinkError("a key link goes to an active human or member account only", 409)
    now = now or _now()
    previous = _previous_key_hash(member) if perms.is_admin(member) else None
    if perms.is_admin(member) and previous is None:
        raise KeyLinkError("a human compliance admin with no key is re-keyed with "
                           "`python -m cli regenerate-key`, never by a link", 409)
    invalidate_open_claims(member.id, now)
    member.set_key_digest(None)
    member.key_rotation_required = True
    member.session_epoch = (member.session_epoch or 0) + 1
    token = secrets.token_urlsafe(TOKEN_BYTES)
    claim = PeopleKeyClaim(
        id=str(uuid.uuid4()), member_id=member.id, token_hash=hash_token(token), kind=kind, is_retry=retry,
        delivery="email", previous_key_hash=previous, basis_submission_id=basis_submission_id,
        created_by=actor.id if isinstance(actor, TeamMember) else None, created_at=now,
        expires_at=now + LINK_TTL)
    db.session.add(claim)
    db.session.flush()
    return claim, token


def link_url(token, base=None) -> str:
    base = base or _base_url() or ""
    return f"{base}{CLAIM_PATH}#{token}"


def _reminders():
    from app.services import people_reminders

    return people_reminders


def _base_url():
    return _reminders().base_url()


def email_ready(member) -> bool:
    reminders = _reminders()
    return bool(reminders.email_sender() and reminders.base_url() and reminders.valid_address(member.email))


def delivery_problem(address) -> str | None:
    """Why a link for ``address`` can be neither emailed nor shown here (None when it can): checked before an
    account is created or a key is deactivated, so nothing changes when the answer is a problem."""
    reminders = _reminders()
    if reminders.email_sender() and reminders.base_url() and reminders.valid_address(address):
        return None
    try:
        _fallback_base()
    except KeyLinkError as exc:
        return str(exc)
    return None


def email_text(member, claim, token, sender_name) -> tuple:
    """``(subject, body)`` of the link email: who sent it, what the portal is, the expiry, who to tell."""
    from app.services.settings_service import get_portal_settings

    reminders = _reminders()
    settings = get_portal_settings()
    company = reminders._line(settings["company_legal_name"])
    portal = reminders._line(settings.get("company_brand_name") or company)
    contact = reminders._line(settings.get("contact_email") or "")
    expires = _aware(claim.expires_at).strftime("%Y-%m-%d %H:%M UTC")
    why = ("Your access key is renewed every year." if claim.kind in ("yearly", "resend")
           else "A new access key was set up for you.")
    lines = [
        f"Hello {reminders._line(member.name)},", "",
        f"{sender_name} at {company} sent you this link. {why}",
        f"The {portal} Trust Portal is where {company} keeps its security and compliance records and where "
        "you complete your own compliance items.", "",
        "Open this link to get your key (it works once):", "",
        link_url(token), "",
        f"The link expires on {expires}.",
        "Save the key in your password manager when it is shown: it appears only once.",
    ]
    if claim.previous_key_hash:
        lines += ["", "As an administrator you will also enter your previous key."]
    lines += ["", "If you did not expect this message, do not open the link and tell your Security Officer"
              + (f" ({contact})." if contact else "."), ""]
    return f"Your {company} Trust Portal key link", "\n".join(lines)


def deliver(member, claim, token, *, actor, send_email=None, now=None) -> dict:
    """Email the link, or report that it must be passed on by hand (the caller commits).

    Returns ``{"delivery": "email" | "link", "link": <url or None>, "error": <code or None>}``. ``link`` is
    set only without a usable email setup and is shown once to the admin. ``send_email`` replaces the SES
    transport (tests).
    """
    now = now or _now()
    if not email_ready(member):
        claim.delivery = "link"
        return {"delivery": "link", "link": link_url(token, _base_url() or _fallback_base()), "error": None}
    reminders = _reminders()
    sender_name = (reminders._line(actor.name) if isinstance(actor, TeamMember)
                   else "the portal's yearly renewal")
    subject, body = email_text(member, claim, token, sender_name)
    try:
        (send_email or reminders._send_email)(reminders.email_sender(), member.email, subject, body)
    except Exception as exc:  # noqa: BLE001 - recorded by error code; "Send a new link" tries again
        claim.send_error = reminders.error_code(exc)
        logger.warning("key_link_email_failed claim=%s error=%s", claim.id, claim.send_error)
        return {"delivery": "email", "link": None, "error": claim.send_error}
    claim.sent_at = now
    claim.expires_at = now + LINK_TTL
    claim.send_error = None
    return {"delivery": "email", "link": None, "error": None}


def _fallback_base() -> str:
    """The base of a link shown to the admin when ``PORTAL_BASE_URL`` is unset: the request's own origin,
    which must satisfy the same https rule (``people_reminders.valid_base``)."""
    from flask import request

    base = request.url_root.rstrip("/")
    if not _reminders().valid_base(base):
        raise KeyLinkError("links are built only on https (set PORTAL_BASE_URL to the portal's https address; "
                           "plain http is allowed for localhost only)", 409)
    return base


def issue_and_deliver(member, *, actor, kind="issue", basis_submission_id=None, send_email=None, now=None,
                      retry=False) -> dict:
    """:func:`issue_link` then :func:`deliver`, committed; the returned dict also names the claim's id."""
    now = now or _now()
    claim, token = issue_link(member, actor=actor, kind=kind, basis_submission_id=basis_submission_id, now=now,
                              retry=retry)
    result = deliver(member, claim, token, actor=actor, send_email=send_email, now=now)
    result["claim_id"] = claim.id
    db.session.commit()
    return result


def api_status(result) -> dict:
    """The claim status the people API answers with (never a key): delivery, state, sent and expiry times and,
    only when no email is set up, the single-use link once."""
    claim = db.session.get(PeopleKeyClaim, result["claim_id"])
    state = ("link not sent by email" if result["delivery"] == "link"
             else "email failed" if result["error"] else "sent")
    return {"delivery": result["delivery"], "state": state,
            "sent_at": claim.sent_at.isoformat() if claim.sent_at else None,
            "expires_at": _aware(claim.expires_at).isoformat(), "email_error": result["error"],
            "link": result["link"]}


def summaries(member_ids) -> dict:
    """``{member id: {sent_at, expires_at, claimed_at, state}}`` of each person's latest link (admin pages)."""
    now = _now()
    latest = {}
    for claim in PeopleKeyClaim.query.filter(PeopleKeyClaim.member_id.in_(list(member_ids) or [""])).order_by(
            PeopleKeyClaim.created_at).all():
        latest[claim.member_id] = claim
    out = {}
    for member_id, claim in latest.items():
        if claim.claimed_at is not None:
            state = "claimed"
        elif claim.invalidated_at is not None:
            state = "replaced"
        elif claim.expired_at is not None or _aware(claim.expires_at) <= now:
            state = "expired"
        elif claim.delivery == "link":
            state = "link not sent by email"
        elif claim.sent_at is None:
            state = "email failed"
        else:
            state = "sent"
        out[member_id] = {"sent_at": claim.sent_at, "expires_at": claim.expires_at,
                          "claimed_at": claim.claimed_at, "state": state}
    return out


# --------------------------------------------------------------------------
# Claiming
# --------------------------------------------------------------------------

class ClaimResult:
    """The outcome of :func:`claim`: ``member`` and ``key`` on success, else ``refusal``."""

    def __init__(self, member=None, key=None, refusal=None):
        self.member, self.key, self.refusal = member, key, refusal


def claim(token, previous_key=None, now=None) -> ClaimResult:
    """Consume ``token`` and generate the person's key (the caller commits on success).

    One conditional UPDATE marks the claim claimed, so a second request, or a parallel one, finds nothing to
    consume. An unknown, used, replaced or expired token is refused with ``refusal`` ``"neutral"`` and no
    detail; a missing or wrong previous key on an admin's claim is ``"previous_key"`` and leaves the token
    open: every ``MAX_FAILED_ATTEMPTS`` wrong tries lock that claim for ``LOCK_BASE``, doubling with each lock up
    to ``LOCK_CAP``; while it is locked a wrong key is refused (``"locked"``) and the correct previous key still
    succeeds (the lock only slows guessing and serves as an alert), so a mailbox holder can never burn it.
    The key is generated here and never stored.
    """
    now = now or _now()
    row = PeopleKeyClaim.query.filter_by(token_hash=hash_token(token or "")).first() if token else None
    if row is None or not is_open(row, now):
        return ClaimResult(refusal="neutral")
    member = db.session.get(TeamMember, row.member_id)
    if (member is None or not member.is_person or not member.is_active or member.is_expired
            or member.has_usable_key):
        return ClaimResult(refusal="neutral")
    if row.previous_key_hash is not None:
        ok = bool(previous_key) and hmac.compare_digest(hash_api_key(str(previous_key).strip()),
                                                         row.previous_key_hash)
        if not ok:
            if row.locked_until is not None and _aware(row.locked_until) > now:
                return ClaimResult(refusal="locked")
            attribute_writes(member)
            row.failed_attempts = (row.failed_attempts or 0) + 1
            if row.failed_attempts >= MAX_FAILED_ATTEMPTS:
                row.locked_until = now + min(LOCK_BASE * (2 ** (row.lock_count or 0)), LOCK_CAP)
                row.lock_count = (row.lock_count or 0) + 1
                row.failed_attempts = 0
            db.session.commit()
            return ClaimResult(refusal="previous_key")
    attribute_writes(member)
    consumed = db.session.execute(
        update(PeopleKeyClaim).where(
            PeopleKeyClaim.id == row.id, PeopleKeyClaim.claimed_at.is_(None),
            PeopleKeyClaim.invalidated_at.is_(None), PeopleKeyClaim.expired_at.is_(None),
            PeopleKeyClaim.expires_at > now).values(claimed_at=now)
        .execution_options(synchronize_session=False)).rowcount
    if consumed != 1:
        db.session.rollback()
        return ClaimResult(refusal="neutral")
    db.session.expire(row)
    key = generate_api_key()
    member.set_key_digest(hash_api_key(key))
    member.key_rotation_required = False
    db.session.commit()
    member.issued_api_key = key
    return ClaimResult(member=member, key=key)


# --------------------------------------------------------------------------
# Yearly re-keying and the sign-in page's resend
# --------------------------------------------------------------------------

def mark_expired(now=None) -> int:
    """Record the expiry of every unclaimed link past its time (an audited update); returns how many."""
    now = now or _now()
    rows = PeopleKeyClaim.query.filter(
        PeopleKeyClaim.claimed_at.is_(None), PeopleKeyClaim.invalidated_at.is_(None),
        PeopleKeyClaim.expired_at.is_(None), PeopleKeyClaim.expires_at <= now).all()
    for row in rows:
        row.expired_at = now
    return len(rows)


def renewal_days():
    requirement = people_orientation.requirement()
    days = ((requirement.rules.get("renew") or {}).get("every_days") if requirement is not None else None)
    return requirement, days


def due_for_rekey(now=None) -> list:
    """``[(member, latest completion)]`` of the people whose latest orientation completion is past renewal."""
    now = now or _now()
    requirement, days = renewal_days()
    if requirement is None or not days:
        return []
    due = []
    for member in TeamMember.query.filter(TeamMember.role.in_(PERSON_ROLES), TeamMember.is_active.is_(True)).all():
        if not perms.acts(member) or not member.has_usable_key or not people_service.applies(requirement, member):
            continue
        completion = people_orientation.latest_completion(member, requirement)
        if completion is None or _aware(completion.submitted_at) + timedelta(days=days) > now:
            continue
        if PeopleKeyClaim.query.filter_by(member_id=member.id, kind="yearly",
                                          basis_submission_id=completion.id).first() is not None:
            continue  # this renewal already re-keyed the person
        due.append((member, completion))
    return due


def _leaves_no_admin(member, also_down) -> bool:
    """True when re-keying the human compliance admin ``member`` would leave no active admin with a usable key
    (``also_down``: ids of admins this run re-keys already, which count as without a key)."""
    if not perms.is_admin(member):
        return False
    others = [a for a in team_service.usable_admins()
              if a.id != member.id and a.id not in also_down and perms.is_admin(a)]  # human admins only
    return not others


RETRY_ATTEMPTS = 5
RETRY_WINDOW = timedelta(hours=24)


def failed_deliveries(now=None) -> tuple:
    """``(retry, given_up)``: the people whose latest link (yearly or resend) is open and whose email was
    never sent, split into those still retried and those past ``RETRY_ATTEMPTS`` retries or ``RETRY_WINDOW``
    (24 hours) from their yearly re-key."""
    now = now or _now()
    found, given_up = [], 0
    rows = PeopleKeyClaim.query.filter(
        PeopleKeyClaim.kind.in_(("yearly", "resend")), PeopleKeyClaim.delivery == "email",
        PeopleKeyClaim.sent_at.is_(None), PeopleKeyClaim.send_error.isnot(None),
        PeopleKeyClaim.claimed_at.is_(None), PeopleKeyClaim.invalidated_at.is_(None)).all()
    for row in rows:
        latest = (PeopleKeyClaim.query.filter(PeopleKeyClaim.member_id == row.member_id)
                  .order_by(PeopleKeyClaim.created_at.desc()).first())
        member = db.session.get(TeamMember, row.member_id)
        if (latest is not None and latest.id == row.id and member is not None and perms.acts(member)
                and not member.has_usable_key and email_ready(member)):
            yearly = (PeopleKeyClaim.query.filter_by(member_id=member.id, kind="yearly")
                      .order_by(PeopleKeyClaim.created_at.desc()).first())
            started = _aware(yearly.created_at) if yearly is not None else _aware(row.created_at)
            attempts = PeopleKeyClaim.query.filter(PeopleKeyClaim.member_id == member.id,
                                                   PeopleKeyClaim.is_retry.is_(True),
                                                   PeopleKeyClaim.created_at >= started).count()
            if attempts >= RETRY_ATTEMPTS or now >= started + RETRY_WINDOW:
                given_up += 1
            else:
                found.append(member)
    return found, given_up


def yearly_rekey(now=None, send_email=None, dry_run=False) -> dict:
    """Re-key everyone whose orientation completion is past renewal (once per renewal) and email the links.

    Each person is committed on its own, so one failure never stops the rest. Returns counts only; a person without a deliverable email address or sender is skipped (``skipped_no_email``).
    ``dry_run`` writes and sends nothing and reports ``would_rekey`` with the people's ids (no emails, no tokens).
    """
    now = now or _now()
    if dry_run:
        due = due_for_rekey(now)
        ids, blocked, down = [], 0, set()
        for member, _ in due:
            if not email_ready(member):
                continue
            if len(ids) >= MAX_REKEYS_PER_RUN:
                continue
            if _leaves_no_admin(member, down):
                blocked += 1
                continue
            ids.append(member.id)
            down.add(member.id)
        ready = [m for m, _ in due if email_ready(m)]
        return {"dry_run": True, "would_rekey": len(ids), "person_ids": ids,
                "skipped_no_email": len(due) - len(ready), "skipped_last_admin": blocked,
                "deferred": max(0, len(ready) - blocked - len(ids)), "would_retry": len(failed_deliveries(now)[0]),
                "given_up": failed_deliveries(now)[1]}
    report = {"rekeyed": 0, "email_failures": 0, "skipped": 0, "errors": 0, "expired": 0, "skipped_no_email": 0,
              "skipped_last_admin": 0, "deferred": 0, "retried": 0, "retry_failures": 0, "given_up": 0}
    report["expired"] = mark_expired(now)
    db.session.commit()
    retry, report["given_up"] = failed_deliveries(now)
    for member in retry:  # a link whose email failed is sent again, with a fresh token
        try:
            result = issue_and_deliver(member, actor=team_service.OPERATOR, kind="resend", send_email=send_email,
                                       now=now, retry=True)
        except Exception:  # noqa: BLE001 - the next hourly run tries again
            db.session.rollback()
            logger.exception("retrying a key link failed for one person")
            report["errors"] += 1
            continue
        report["retried"] += 1
        report["retry_failures"] += 1 if result["error"] else 0
    for member, completion in due_for_rekey(now):
        if not email_ready(member):
            report["skipped_no_email"] += 1  # a link nobody can receive would only lock the person out
            continue
        if report["rekeyed"] >= MAX_REKEYS_PER_RUN:
            report["deferred"] += 1  # the rest follow on the next hourly run
            continue
        if _leaves_no_admin(member, set()):
            report["skipped_last_admin"] += 1  # re-keyed on a later run, once another admin holds a key
            continue
        try:
            result = issue_and_deliver(member, actor=team_service.OPERATOR, kind="yearly",
                                       basis_submission_id=completion.id, send_email=send_email, now=now)
        except KeyLinkError:
            db.session.rollback()
            report["skipped"] += 1
            continue
        except Exception:  # noqa: BLE001 - the next hourly run tries the rest again
            db.session.rollback()
            logger.exception("yearly re-keying failed for one person")
            report["errors"] += 1
            continue
        report["rekeyed"] += 1
        report["email_failures"] += 1 if result["error"] else 0
    return report


def _resend_allowed(member, now) -> bool:
    """At most ``RESEND_PER_HOUR`` per hour and ``RESEND_PER_DAY`` per day of the person's own resends (the
    hourly run's retries do not count)."""
    rows = PeopleKeyClaim.query.filter(PeopleKeyClaim.member_id == member.id, PeopleKeyClaim.kind == "resend",
                                       PeopleKeyClaim.is_retry.is_(False),
                                       PeopleKeyClaim.created_at > now - timedelta(days=1)).all()
    in_hour = [r for r in rows if _aware(r.created_at) > now - timedelta(hours=1)]
    return len(in_hour) < RESEND_PER_HOUR and len(rows) < RESEND_PER_DAY


def _was_rekeyed_yearly(member) -> bool:
    """True when the person's current renewal is a yearly re-key that nothing has used or revoked: the latest
    non-resend link is a yearly one, and no link since it (of any kind) was claimed or marked revoked. A person
    who claimed any link of the renewal, or whose keys an operator or admin cleared, is never served."""
    latest = (PeopleKeyClaim.query.filter(PeopleKeyClaim.member_id == member.id, PeopleKeyClaim.kind != "resend")
              .order_by(PeopleKeyClaim.created_at.desc()).first())
    if latest is None or latest.kind != "yearly":
        return False
    since = PeopleKeyClaim.query.filter(PeopleKeyClaim.member_id == member.id,
                                        PeopleKeyClaim.created_at >= latest.created_at).all()
    return not any(row.claimed_at is not None or row.revoked_at is not None for row in since)


def _recent_link_open(member, now) -> bool:
    """True while a link sent within ``RESEND_QUIET`` is still open: a resend never replaces it."""
    latest = (PeopleKeyClaim.query.filter(PeopleKeyClaim.member_id == member.id)
              .order_by(PeopleKeyClaim.created_at.desc()).first())
    return bool(latest is not None and is_open(latest, now) and latest.sent_at is not None
                and _aware(latest.sent_at) > now - RESEND_QUIET)


def _spawn(job) -> None:
    """Run ``job`` (a no-argument callable) on a background thread inside an app context."""
    import threading

    from flask import current_app

    app = current_app._get_current_object()

    def runner():
        with app.app_context():
            try:
                job()
            except Exception:  # noqa: BLE001 - the answer never depends on the outcome
                logger.exception("a background key link job failed")
            finally:
                db.session.remove()

    threading.Thread(target=runner, daemon=True).start()


def request_resend(address) -> str:
    """Answer the sign-in page's "email me a new link": the work (lookup, issue, email) runs on a background
    thread, so every address is answered with the same text in the same time. Returns ``RESEND_ANSWER``."""
    address = str(address or "")
    _spawn(lambda: resend_link(address))
    return RESEND_ANSWER


def resend_link(address, send_email=None, now=None) -> str:
    """Send a new link to the person at ``address`` when the yearly re-keying deactivated their key and they
    have not claimed another (the work of :func:`request_resend`); always returns the same text, whatever
    the address. It sends nothing while a link sent within the last hour is still open."""
    now = now or _now()
    address = (address or "").strip().lower()
    matches = TeamMember.query.filter(db.func.lower(TeamMember.email) == address).all() if address else []
    member = matches[0] if len(matches) == 1 else None
    try:
        if (member is not None and perms.acts(member) and not member.has_usable_key and email_ready(member)
                and _was_rekeyed_yearly(member) and not _recent_link_open(member, now)
                and _resend_allowed(member, now)):
            issue_and_deliver(member, actor=team_service.OPERATOR, kind="resend", send_email=send_email, now=now)
    except KeyLinkError:
        db.session.rollback()
    except Exception:  # noqa: BLE001 - the answer never depends on the outcome
        db.session.rollback()
        logger.exception("sending a resend link failed")
    return RESEND_ANSWER


def _periodic_run(app) -> None:  # noqa: ARG001 - periodic task signature
    try:
        report = yearly_rekey()
    except Exception:
        db.session.rollback()
        raise
    logger.info("people_key_links rekeyed=%s email_failures=%s skipped=%s errors=%s expired=%s retried=%s "
                "deferred=%s skipped_last_admin=%s", report["rekeyed"], report["email_failures"],
                report["skipped"], report["errors"], report["expired"], report["retried"], report["deferred"],
                report["skipped_last_admin"])


def register() -> None:
    """Register the hourly yearly re-keying with the scheduler leader."""
    from app.services.scheduler import register_periodic

    register_periodic("people_key_links", RUN_INTERVAL_SECONDS, _periodic_run)
