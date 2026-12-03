"""The notice before a person's portal access ends (run inside ``people_reminders.run``).

Who is told, about whom
-----------------------
The subject is every active person (``is_person``, ``is_active``) with an End date whose access has not
ended. The recipients are every active human compliance admin whose own access has not ended, the subject
included when the subject is an admin; AI agent admin accounts and managers are not emailed, and a person
who is not an admin is not emailed about their own End date. An address that is obviously invalid is a
failed send without calling SES.

When
----
Two notices per person per End date, each due from 12:00 UTC (``people_reminders.GRACE_CLOCK``) on its day:
notice 1 seven days before the End date, notice 2 the day before (``NOTICE_DAYS``). Only the latest notice
due is sent: once notice 2 is due, notice 1 is not sent any more. A late End date set 3 days ahead gets
notice 1 at the next run and notice 2 the day before; one set for tomorrow or today gets notice 2 at the
next run; an End date already past gets nothing, because the person's access has ended.

Sending at most once
--------------------
Each notice is sent once per person, End date, notice and recipient: a moved End date has its own notices.
The run claims each send as a committed ``people_access_notices`` row before sending it and marks it
``sent`` or ``failed`` (with the SES error code). A ``claimed`` or ``sent`` row is never sent again; a
``failed`` row is tried again at the next run while its notice is still the latest one due and the person's
access has not ended. A send over the run's time budget is recorded as a failed attempt
(``people_reminders.BudgetDeferred``). A dry run writes nothing and lists what would be sent. With email off
nothing is claimed or sent.

The report
----------
``people_reminders.run`` reports ``access_notices``: one entry per person and notice handled in the run,
``{"person_id", "name", "end_date", "notice", "recipients", "status"}``. ``recipients`` counts the
recipients handled in this run. ``status`` is ``sent`` (every send went out), ``failed`` (none went out),
``deferred`` (the budget left every send for the next run), ``partial`` (a mix) or ``would_send`` (a dry
run). Ids, names, dates and counts only; never an email address.
"""

from __future__ import annotations

import logging
import time
import uuid
from datetime import date, datetime, timedelta, timezone

from sqlalchemy.exc import IntegrityError

from app.models import PeopleAccessNotice, TeamMember, db
from app.services import people_reminders as reminders

logger = logging.getLogger(__name__)

NOTICE_DAYS = {1: 7, 2: 1}
PERSON_PATH = "/team"


def ended(member, now) -> bool:
    """True once ``now`` is after the moment ``member``'s access ends."""
    moment = member.access_ends_at
    return moment is not None and now > moment


def due_notice(end_date, now) -> int | None:
    """The latest notice due at ``now`` for ``end_date`` (2, else 1), or None before notice 1 is due."""
    for notice in (2, 1):
        start = datetime.combine(end_date - timedelta(days=NOTICE_DAYS[notice]), reminders.GRACE_CLOCK,
                                 tzinfo=timezone.utc)
        if now >= start:
            return notice
    return None


def recipients_at(now) -> list:
    """Every active human compliance admin whose own access has not ended."""
    admins = TeamMember.query.filter_by(role="human", is_compliance_admin=True, is_active=True).order_by(
        TeamMember.id).all()
    return [a for a in admins if not ended(a, now)]


def subjects_at(now) -> list:
    """Every active person with an End date and access that has not ended."""
    people = TeamMember.query.filter(TeamMember.role.in_(reminders.PERSON_ROLES), TeamMember.is_active.is_(True),
                                     TeamMember.end_date.isnot(None)).order_by(TeamMember.id).all()
    return [p for p in people if not ended(p, now)]


def when_phrase(end_date: date, now) -> str:
    days = (end_date - now.astimezone(timezone.utc).date()).days
    return "today" if days <= 0 else "tomorrow" if days == 1 else f"in {days} days"


def subject_line(person) -> str:
    return f"Portal access for {reminders._line(person.name)} ends {person.end_date.isoformat()}"


def body_text(person, recipient, notice, now, base, company) -> str:
    name = reminders._line(person.name)
    page = f"{base}{PERSON_PATH}/{person.id}" if base else f"the portal's {PERSON_PATH} page for {name}"
    return "\n".join([
        f"Hello {reminders._line(recipient.name)},",
        "",
        f"{name}'s access to the {company} trust portal ends at 23:59 UTC on {person.end_date.isoformat()}, "
        f"{when_phrase(person.end_date, now)}.",
        "",
        "After that their key stops working and their items leave the score.",
        "",
        f"To keep their access, edit their End date on their page: {page}",
        "",
        "If they are leaving, nothing needs doing.",
    ]) + "\n"


def _claim(person, recipient, notice, now):
    """Claim a send (a new row, or a ``failed`` one again); None when it is already done or claimed."""
    existing = PeopleAccessNotice.query.filter_by(person_id=person.id, end_date=person.end_date, notice=notice,
                                                  recipient_id=recipient.id).first()
    try:
        if existing is not None:
            if existing.status != "failed":
                return None
            existing.status, existing.error_class, existing.attempted_at, existing.sent_at = "claimed", None, now, None
            row = existing
        else:
            row = PeopleAccessNotice(id=str(uuid.uuid4()), person_id=person.id, end_date=person.end_date,
                                     notice=notice, recipient_id=recipient.id, status="claimed", claimed_at=now,
                                     attempted_at=now)
            db.session.add(row)
        db.session.commit()
        return row
    except IntegrityError:
        db.session.rollback()
        return None


def _finish(row, error, now) -> None:
    row.status = "failed" if error else "sent"
    row.error_class = reminders.error_code(error) if error else None
    row.sent_at = None if error else now
    db.session.commit()


def _open_recipients(person, notice, recipients) -> list:
    """The recipients without a ``claimed`` or ``sent`` row for this person, End date and notice."""
    done = {row.recipient_id for row in PeopleAccessNotice.query.filter_by(
        person_id=person.id, end_date=person.end_date, notice=notice).all() if row.status != "failed"}
    return [r for r in recipients if r.id not in done]


def _status(outcomes) -> str:
    kinds = set(outcomes)
    return kinds.pop() if len(kinds) == 1 else "partial"


def run_notices(now, dry_run, send_email, sender, base, company, deadline) -> list:
    """The notices due at ``now``; returns the report's ``access_notices`` entries.

    ``deadline`` is a ``time.monotonic()`` value; a send past it is recorded as a failed attempt
    (``BudgetDeferred``). With no ``sender`` (email off) nothing is claimed or sent.
    """
    if sender is None:
        return []
    recipients = recipients_at(now)
    report = []
    for person in subjects_at(now):
        notice = due_notice(person.end_date, now)
        if notice is None:
            continue
        todo = _open_recipients(person, notice, recipients)
        if not todo:
            continue
        entry = {"person_id": person.id, "name": reminders._line(person.name), "end_date": person.end_date.isoformat(),
                 "notice": notice, "recipients": len(todo)}
        report.append(entry)
        if dry_run:
            entry["status"] = "would_send"
            continue
        subject = subject_line(person)
        outcomes = [_send_one(person, recipient, notice, subject, sender, base, company, send_email, now, deadline)
                    for recipient in todo]
        outcomes = [o for o in outcomes if o is not None]
        if not outcomes:  # every claim was lost to another worker
            report.pop()
            continue
        entry["recipients"] = len(outcomes)
        entry["status"] = _status(outcomes)
    return report


def _send_one(person, recipient, notice, subject, sender, base, company, send_email, now, deadline):
    """``sent``, ``failed`` or ``deferred``; None when another worker holds or sent the notice."""
    row = _claim(person, recipient, notice, now)
    if row is None:
        return None
    if time.monotonic() > deadline:
        _finish(row, reminders.BudgetDeferred(), now)
        return "deferred"
    error = None
    try:
        if not reminders.valid_address(recipient.email):
            raise ValueError("InvalidAddress")
        send_email(sender, recipient.email, subject, body_text(person, recipient, notice, now, base, company))
    except Exception as exc:  # noqa: BLE001 - recorded by error code; the next run tries again
        error = exc
        logger.warning("people_access_notice_failed notice=%s error=%s", notice, reminders.error_code(exc))
    _finish(row, error, now)
    return "failed" if error else "sent"
