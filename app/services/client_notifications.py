"""Problem notifications for clients.

Whenever the portal records that a test, or a control, turned to failing, and again when it recovers, one
message goes to the team's Discord channel. It names the test or control, gives its new state and a link,
and lists every client whose "Notify about problems" box is ticked. With no client ticked, or no channel
configured, nothing is posted.

Where a transition is detected
------------------------------
Status lives in one column, ``test_records.status``; a control is *failing* while at least one of its
tests is. Every path that changes it (collector runs, ``record-execution``, the CRUD API, the evidence
import, the people rollup, the admin forms) writes it through the SQLAlchemy session, so one
``before_flush`` listener (:func:`record_transitions`) sees them all. It compares the status the database
holds with the status being written, which is why a re-check that finds the same state is not a
transition, and it adds one ``problem_notifications`` row per transition in the same transaction as the
status change. The listener sits below every route and service guard (a refused write never reaches the
session), and a rollback discards the rows with the change.

Posting
-------
After the transaction commits (:func:`after_commit`), :func:`deliver_pending` claims each pending row with
one atomic update (a second worker cannot claim it), lists the ticked clients, posts the message through
the reminders' Discord client and marks the row ``sent``. A failed post marks the row ``failed``; the
scheduler's periodic task retries failed rows for a day. A failure never reaches the code that recorded
the status.

Channel: ``CLIENT_PROBLEM_DISCORD_WEBHOOK_URL``, else ``PEOPLE_REMINDER_DISCORD_WEBHOOK_URL``.
"""

import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import event, inspect, select, update
from sqlalchemy.orm import Session

from app.models import Client, Control, ProblemNotification, TestRecord, db

logger = logging.getLogger(__name__)

FAILED = "failed"
CLAIM_STALE = timedelta(minutes=15)
RETRY_WINDOW = timedelta(days=1)
RUN_INTERVAL_SECONDS = 300.0
BATCH = 50
DISCORD_LIMIT = 2000
NO_MENTIONS = {"parse": []}
PENDING_FLAG = "problem_notifications_pending"


def webhook() -> str | None:
    """The channel's webhook: the setting of this feature, else the reminders' channel; None when off."""
    from app.runtime_config import env

    value = env("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL") or env("PEOPLE_REMINDER_DISCORD_WEBHOOK_URL")
    return value.strip() if value and value.strip().lower().startswith("https://") else None


def channel_status() -> str:
    """``on`` or the reason the notifications are off, for the admin page."""
    return "on" if webhook() else "off"


def ticked_clients(session=None) -> list[str]:
    """Names of the clients to notify, sorted."""
    session = session or db.session
    rows = session.execute(select(Client.name).where(
        Client.notify_about_problems.is_(True), Client.removed_at.is_(None))).scalars().all()
    return sorted(rows, key=str.lower)


# --------------------------------------------------------------------------
# Detecting transitions
# --------------------------------------------------------------------------

def _status_of(value) -> str:
    return value if value is not None else "pending"  # the column default


def _changed_tests(session):
    """``{test id: (control id, new status or None when deleted, name)}`` for the tests this flush writes."""
    changed = {}
    for obj in session.new:
        if isinstance(obj, TestRecord) and obj.id:
            changed[obj.id] = (obj.control_id, _status_of(obj.status), obj.name)
    for obj in session.dirty:
        if isinstance(obj, TestRecord) and obj.id:
            history = inspect(obj).attrs.status.history
            if history.has_changes() or inspect(obj).attrs.control_id.history.has_changes():
                changed[obj.id] = (obj.control_id, _status_of(obj.status), obj.name)
    for obj in session.deleted:
        if isinstance(obj, TestRecord) and obj.id:
            changed[obj.id] = (obj.control_id, None, obj.name)
    return changed


def _state_row(kind, subject_id, name, control_id, new_state):
    return ProblemNotification(id=str(uuid.uuid4()), subject_kind=kind, subject_id=subject_id,
                               subject_name=(name or "")[:255], control_id=control_id,
                               new_state=new_state, status="pending")


def record_transitions(session, flush_context, instances):  # noqa: ARG001 - SQLAlchemy listener signature
    """Add a notification row for every test or control this flush turns to failing or back."""
    if session.info.get("problem_notifications_off"):
        return
    changed = _changed_tests(session)
    if not changed:
        return
    try:
        with session.no_autoflush:
            _record(session, changed)
    except Exception:  # noqa: BLE001 - a notification problem never blocks recording the status
        logger.exception("could not record problem notifications")


def _record(session, changed) -> None:
    if webhook() is None or not ticked_clients(session):
        return
    stored = {row.id: row for row in session.execute(
        select(TestRecord.id, TestRecord.status, TestRecord.control_id).where(
            TestRecord.id.in_(list(changed)))).all()}
    rows = []
    for test_id, (control_id, new_status, name) in changed.items():
        old = stored.get(test_id)
        was_failing = old is not None and old.status == FAILED
        now_failing = new_status == FAILED
        if was_failing != now_failing:
            rows.append(_state_row("test", test_id, name, control_id, "failing" if now_failing else "recovered"))
    # A control is failing while one of its tests is.
    control_ids = {c for c, _, _ in changed.values() if c} | {r.control_id for r in stored.values() if r.control_id}
    for control_id in control_ids:
        before = set(session.execute(select(TestRecord.id).where(
            TestRecord.control_id == control_id, TestRecord.status == FAILED)).scalars())
        after = (before - set(changed)) | {
            t for t, (c, s, _) in changed.items() if c == control_id and s == FAILED}
        if bool(before) != bool(after):
            control = session.get(Control, control_id)
            rows.append(_state_row("control", control_id, control.name if control else control_id,
                                   control_id, "failing" if after else "recovered"))
    if rows:
        session.add_all(rows)
        session.info[PENDING_FLAG] = True


def after_commit(session) -> None:
    """Post what the committed transaction recorded; a failure is logged and retried by the next run."""
    if not session.info.pop(PENDING_FLAG, False):
        return
    try:
        deliver_pending()
    except Exception:  # noqa: BLE001
        logger.exception("could not post problem notifications")


def after_rollback(session) -> None:
    session.info.pop(PENDING_FLAG, None)


_registered = False


def register_listeners() -> None:
    """Attach the listeners to every session, once per process."""
    global _registered
    if _registered:
        return
    # Each listener looks its function up at call time, so the module's functions can be replaced.
    event.listen(Session, "before_flush", lambda session, ctx, instances: record_transitions(session, ctx, instances))
    event.listen(Session, "after_commit", lambda session: after_commit(session))
    event.listen(Session, "after_soft_rollback", lambda session, previous: after_rollback(session))
    _registered = True


# --------------------------------------------------------------------------
# Posting
# --------------------------------------------------------------------------

def _message(row, clients, base) -> str:
    from app.services.people_reminders import _safe_name

    if row.new_state == "failing":
        head = f"Problem: {row.subject_kind} \"{_safe_name(row.subject_name)}\" is now failing."
    else:
        head = f"Recovered: {row.subject_kind} \"{_safe_name(row.subject_name)}\" is passing again."
    path = f"/controls/{row.control_id}" if row.control_id else "/controls"
    lines = [head, f"Open it in the portal: {base}{path}" if base else f"Open it in the portal at {path}",
             "Clients to notify:"]
    names = [f"- {_safe_name(name)}" for name in clients]
    text = "\n".join(lines)
    used = 0
    for index, line in enumerate(names):
        if len(text) + len(line) + 40 > DISCORD_LIMIT:
            text += f"\n...and {len(names) - index} more"
            break
        text += "\n" + line
        used += 1
    return text[:DISCORD_LIMIT]


def _claim(session, row_id, now) -> bool:
    stale = now - CLAIM_STALE
    result = session.execute(update(ProblemNotification).where(
        ProblemNotification.id == row_id,
        (ProblemNotification.status.in_(("pending", "failed"))) |
        ((ProblemNotification.status == "claimed") & (ProblemNotification.claimed_at < stale))
    ).values(status="claimed", claimed_at=now).execution_options(synchronize_session=False))
    session.commit()
    return result.rowcount == 1


def deliver_pending(now=None, post=None) -> dict:
    """Post every notification that is waiting; returns counts by outcome."""
    from app.services import people_reminders

    post = post or people_reminders._post_discord
    now = now or datetime.now(timezone.utc)
    counts = {"sent": 0, "failed": 0, "skipped": 0, "expired": 0}
    url = webhook()
    with Session(db.engine, expire_on_commit=False) as session:
        session.info["problem_notifications_off"] = True
        open_rows = session.execute(select(ProblemNotification).where(
            ProblemNotification.status.in_(("pending", "failed", "claimed"))).order_by(
            ProblemNotification.created_at).limit(BATCH)).scalars().all()
        base = people_reminders.base_url()
        for row in open_rows:
            created = row.created_at if row.created_at.tzinfo else row.created_at.replace(tzinfo=timezone.utc)
            if now - created > RETRY_WINDOW:
                row.status = "expired"
                session.commit()
                counts["expired"] += 1
                continue
            if not _claim(session, row.id, now):
                continue
            session.refresh(row)
            clients = ticked_clients(session)
            if url is None or not clients:
                row.status, row.error_class = "skipped", ("channel_off" if url is None else "no_clients")
                session.commit()
                counts["skipped"] += 1
                continue
            try:
                post(url, _message(row, clients, base), NO_MENTIONS)
            except Exception as exc:  # noqa: BLE001
                logger.warning("problem notification %s not posted: %s", row.id, type(exc).__name__)
                row.status, row.error_class = "failed", type(exc).__name__[:100]
                counts["failed"] += 1
            else:
                row.status, row.error_class, row.sent_at = "sent", None, now
                counts["sent"] += 1
            session.commit()
    return counts


def _periodic_run(app) -> None:  # noqa: ARG001 - periodic task signature
    try:
        counts = deliver_pending()
    except Exception:
        db.session.rollback()
        raise
    if any(counts.values()):
        logger.info("client_problem_notifications %s", counts)


def register() -> None:
    """Register the retry run with the scheduler leader."""
    from app.services.scheduler import register_periodic

    register_periodic("client_problem_notifications", RUN_INTERVAL_SECONDS, _periodic_run)
