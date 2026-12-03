"""Escalating compliance reminders: email, a warning email, then an hourly Discord post.

Who is reminded
---------------
Every recipient (an active, unexpired ``human`` or ``member``) has a *standing*: what is outstanding
for them right now, computed from the live state of the obligations (``people_service.evaluate``).
An item due on day D becomes outstanding at 12:00 UTC on day D+1, the moment day D has ended everywhere on
Earth (UTC-12); the rollup and ``people_service.is_overdue`` keep the due date itself. A reviewer has 24
hours from the submission: a waiting review is outstanding from the later of that moment and the
submission plus ``REVIEW_WINDOW``.

- Their own overdue items: obligations that are ``open``, ``rejected`` or ``expired`` and past the grace
  moment, which the person may submit and that are not ``admin_record`` items.
- Items the person cannot do themselves are the work of every active human compliance admin who may record
  them, never the subject: an overdue ``admin_record`` item, an item only an admin may see, and an overdue
  offboarding item of a person who has left, that is deactivated or past their End date
  (``TeamMember.has_left``). (A sole admin's own ``admin_record`` item stays their own.)
- Submissions waiting for review (from the later of the grace moment and the submission plus 24 hours). The reviewer is the person's manager when the manager
  may review the submission, otherwise every active human compliance admin who may
  (``people_permissions.may_review``; nobody reviews their own submission or an item about themselves).
  When nobody may review it, every active human admin other than the subject is reminded that nobody can
  review the submission and that a reviewer must be assigned or the item waived.

The recipient's *episode* starts at the earliest moment anything of these kinds was outstanding and ends
when nothing is. It is stored (``people_reminder_episodes``), so completing the oldest item does not
restart the clock; a later overdue item after the end starts a new episode.

The three steps (times from the episode start)
-----------------------------------------------
1. at the start: an email listing what is outstanding, with the sign-in link;
2. at +24 hours: an email with the same list and the fixed warning sentence ``WARNING_SENTENCE``;
3. from +48 hours: the recipient is named in the hourly Discord post until the episode ends.

A step is sent at most once and at most one email goes to a recipient per run. Each step also waits for
the previous step to have been sent ``MIN_STEP_GAP`` earlier (23 hours: "one day later" with an hourly
job's jitter), so a recipient found long overdue still gets the steps a day apart. A step whose email has
not been sent ``STALL`` (24 hours) after its first attempt (failed, or a claim left by a crash) counts as
*failing*: the escalation advances on the clock anyway and the Discord line says "(email failing)". An
address that is obviously invalid is a failed send without calling SES. When email is not configured,
step 3 follows the clock alone. Email is on only when ``PEOPLE_REMINDER_EMAIL_FROM`` is set and Discord
only when ``PEOPLE_REMINDER_DISCORD_WEBHOOK_URL`` is set; an unset channel is reported as off.

The hourly Discord post
-----------------------
One post per hour (by the database clock) when anyone is at step 3: ``@everyone``, then each name with the
counts and since when, and the sign-in link. Names and counts only; split into several messages at
Discord's 2,000-character limit (only the first one carries ``@everyone``), each message tracked
(``parts_done``) so a retry within the hour never re-posts one, paced, and a 429 is retried once after
``Retry-After``. The payload sets ``allowed_mentions`` to ``{"parse": ["everyone"]}`` and ``flags`` 4.

Sending at most once
--------------------
A real run holds an advisory lock (one run per database, across workers), claims each send as a committed
``people_reminder_sends`` row before sending it and marks it ``sent`` or ``failed`` afterwards (with the
SES error code). A ``claimed`` row is never sent again; a ``failed`` row is tried again at the next run. A
dry run takes no lock and writes nothing: no episode, no claim, no send. The Discord post goes first and has its own
``RUN_BUDGET_SECONDS``, as do the emails; an email the budget defers is recorded as a failed attempt
(``BudgetDeferred``), so it ages into failing like any failure.

The notice before access ends
-----------------------------
Each run first sends the notices of ``people_access_notices``: to every active human compliance admin, an email
that an active person's access ends at 23:59 UTC on their End date, 7 days before and again the day before (each
from 12:00 UTC on its day). It uses the same sender, lock, claim-then-send rule and dry run as the reminders and
has its own ``RUN_BUDGET_SECONDS``; the report lists it as ``access_notices``. With email off nothing is claimed or
sent. Details: ``app.services.people_access_notices``.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, time as dtime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import defer

from app.models import (PeopleReminderEpisode, PeopleReminderSend, PersonObligation, PersonRequirement,
                        PersonSubmission, TeamMember, db)
from app.models.team_member import PERSON_ROLES
from app.services import people_permissions as perms
from app.services import people_service

logger = logging.getLogger(__name__)

RESUME_WINDOW = timedelta(days=14)
RUN_INTERVAL_SECONDS = 60 * 60
RUN_BUDGET_SECONDS = 240
LOCK_CLASS = 8153
LOCK_TARGET = "people-reminders"
STEP2_AFTER = timedelta(hours=24)
STEP3_AFTER = timedelta(hours=48)
MIN_STEP_GAP = timedelta(hours=23)
STALL = timedelta(hours=24)
GRACE_CLOCK = dtime(12, 0)
REVIEW_WINDOW = timedelta(hours=24)
DISCORD_LIMIT = 2000
DISCORD_TIMEOUT_SECONDS = 15
DISCORD_PACE_SECONDS = 1.0
DISCORD_MAX_RETRY_AFTER_SECONDS = 30.0
DISCORD_SUPPRESS_EMBEDS = 4
WARNING_SENTENCE = "Failure to complete these items may result in termination or contract cancellation for cause."
LOGIN_PATH = "/people/login"
TEAM_PATH = "/team"
EMAIL_PATTERN = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")
SES_TIMEOUTS = {"connect_timeout": 5, "read_timeout": 10, "retries": {"total_max_attempts": 2, "mode": "standard"}}
_sleep = time.sleep


# --------------------------------------------------------------------------
# Configuration and clocks
# --------------------------------------------------------------------------

def email_sender() -> str | None:
    from app.runtime_config import env

    value = env("PEOPLE_REMINDER_EMAIL_FROM")
    return value.strip() if value and EMAIL_PATTERN.match(value.strip()) else None


def discord_webhook() -> str | None:
    from app.runtime_config import env

    value = env("PEOPLE_REMINDER_DISCORD_WEBHOOK_URL")
    return value.strip() if value and value.strip().lower().startswith("https://") else None


def valid_base(url) -> bool:
    """True for an ``https://`` address, or ``http://`` for ``localhost`` and ``127.0.0.1`` only."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(str(url))
        return bool(parts.hostname) and (parts.scheme == "https" or (
            parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1")))
    except ValueError:
        return False


def base_url() -> str | None:
    """The portal's public address from ``PORTAL_BASE_URL`` when it is https (http only for localhost), else None:
    no link is built, or sent, on another address."""
    from app.runtime_config import env

    value = env("PORTAL_BASE_URL")
    value = value.strip().rstrip("/") if value else ""
    return value if valid_base(value) else None


def company_name() -> str:
    from app.services.settings_service import get_portal_settings

    return _line(get_portal_settings()["company_legal_name"])


def database_now() -> datetime:
    """The database's clock (UTC), the one clock every container shares; the process clock on SQLite."""
    if db.engine.dialect.name == "postgresql":
        return db.session.execute(text("SELECT now()")).scalar().astimezone(timezone.utc)
    return people_service.now_utc()


def grace_start(due) -> datetime:
    """12:00 UTC of the day after ``due``'s day: when something due then becomes a reminder (day D has
    ended everywhere on Earth)."""
    day = people_service.as_utc(due).date() + timedelta(days=1)
    return datetime.combine(day, GRACE_CLOCK, tzinfo=timezone.utc)


def _line(text_) -> str:
    """``text_`` on one line with no control characters."""
    return " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", str(text_ or "")).split())


def valid_address(address) -> bool:
    return isinstance(address, str) and bool(EMAIL_PATTERN.match(address))


def error_code(exc) -> str:
    """The AWS error code of ``exc`` when it has one, else its class name (never a message)."""
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = (response.get("Error") or {}).get("Code")
        if code:
            return str(code)[:100]
    return type(exc).__name__[:100]


# --------------------------------------------------------------------------
# What is outstanding
# --------------------------------------------------------------------------

@dataclass
class Entry:
    kind: str  # "item", "review", "record" or "stuck"
    name: str
    due_at: datetime
    since: datetime
    person_name: str | None = None
    submitted_at: datetime | None = None


@dataclass
class Standing:
    recipient: TeamMember
    entries: list = field(default_factory=list)

    @property
    def items(self):
        return [e for e in self.entries if e.kind == "item"]

    @property
    def reviews(self):
        return [e for e in self.entries if e.kind == "review"]

    @property
    def records(self):
        return [e for e in self.entries if e.kind == "record"]

    @property
    def stuck(self):
        return [e for e in self.entries if e.kind == "stuck"]

    @property
    def start(self) -> datetime:
        return min(e.since for e in self.entries)


def _active_admins() -> list:
    return TeamMember.query.filter_by(is_compliance_admin=True, is_active=True, role="human").all()


def reviewers_for(requirement, subject, submission) -> list:
    """Who owes ``submission`` a review: the manager when the manager may review it, else every active
    human compliance admin who may; empty when nobody may."""
    if subject.manager_id:
        manager = db.session.get(TeamMember, subject.manager_id)
        if manager is not None and perms.may_review(manager, perms.scope(manager, subject), requirement,
                                                    submission, subject):
            return [manager]
    admins = [a for a in _active_admins()
              if perms.may_review(a, perms.scope(a, subject), requirement, submission, subject)]
    return admins


def recorders_for(requirement, subject) -> list:
    """Active human compliance admins who may record ``requirement`` for ``subject`` (never the subject)."""
    return [a for a in _active_admins()
            if a.id != subject.id and perms.may_submit(perms.scope(a, subject), requirement)]


def _item_name(requirement, obligation) -> str:
    name = _line(requirement.name)
    if obligation.subject_key and obligation.subject_key != people_service.POLICIES_SUBJECT:
        name += f" ({_line(obligation.subject_key)})"
    return name


def _pending_submission(submission_id):
    """The submission without its file bytes."""
    return db.session.query(PersonSubmission).options(defer(PersonSubmission.file_data)).filter_by(
        id=submission_id).first()


def collect_standings(now) -> dict:
    """``{recipient id: Standing}`` of everyone with something outstanding at ``now``."""
    members = {m.id: m for m in TeamMember.query.filter(TeamMember.role.in_(PERSON_ROLES)).all()}
    requirements = {r.id: r for r in PersonRequirement.query.all()}
    policies: dict = {}
    standings: dict = {}

    def add(recipient, entry):
        standings.setdefault(recipient.id, Standing(recipient)).entries.append(entry)

    for obligation in PersonObligation.query.order_by(PersonObligation.id).all():
        if obligation.status in ("not_applicable", "waived"):
            continue
        subject = members.get(obligation.member_id)
        requirement = requirements.get(obligation.requirement_id)
        if subject is None or requirement is None or not requirement.active:
            continue
        current = None
        if (requirement.rules.get("subject") or "once") == "policy_set":
            current = policies.setdefault(requirement.id, people_service.policy_state(requirement.rules))
        state = people_service.evaluate(obligation, requirement, subject, now, current)
        if not people_service.is_overdue(state, now):
            continue
        due = state["due_at"]
        since = grace_start(due)
        if since > now:
            continue
        name = _item_name(requirement, obligation)
        if state["status"] in ("open", "rejected", "expired"):
            acting = perms.acts(subject)
            own = acting and perms.may_submit(perms.scope(subject, subject), requirement)
            if own and requirement.kind != "admin_record":
                add(subject, Entry("item", name, due, since))
                continue
            if not acting and not (subject.has_left and requirement.phase == "offboarding"):
                continue
            recorders = recorders_for(requirement, subject)
            if not recorders and own:
                add(subject, Entry("item", name, due, since))  # a sole admin records their own item
            for recorder in recorders:
                add(recorder, Entry("record", name, due, since, _line(subject.name)))
        elif state["status"] == "pending_review":
            submission = _pending_submission(state["pending_submission_id"])
            if submission is None:
                continue
            submitted = people_service.as_utc(submission.submitted_at)
            review_since = max(since, submitted + REVIEW_WINDOW)
            if review_since > now:
                continue
            reviewers = reviewers_for(requirement, subject, submission)
            for reviewer in reviewers:
                add(reviewer, Entry("review", name, due, review_since, _line(subject.name), submitted))
            if not reviewers:  # nobody may review it: the admins can assign a reviewer or waive the item
                for admin in _active_admins():
                    if admin.id != subject.id:
                        add(admin, Entry("stuck", name, due, review_since, _line(subject.name), submitted))
    return {rid: s for rid, s in standings.items() if perms.acts(s.recipient)}


# --------------------------------------------------------------------------
# The plan
# --------------------------------------------------------------------------

@dataclass
class Action:
    kind: str  # "email" or "named"
    standing: Standing
    start: datetime
    step: int
    episode: PeopleReminderEpisode | None = None
    email_failing: bool = False
    resume: int | None = None  # a resumed episode's one email: the step the escalation continues at


def _sent(row) -> bool:
    return row is not None and row.status == "sent"


def _first_try(row) -> datetime:
    return people_service.as_utc(row.claimed_at)


def _failing(row, now) -> bool:
    """A step whose email is not sent ``STALL`` after its first attempt (failed, or a stranded claim)."""
    return row is not None and row.status != "sent" and now >= _first_try(row) + STALL


def _sent_at(row) -> datetime:
    return people_service.as_utc(row.sent_at or row.claimed_at)


def plan_for(standing, start, sends, now, email_on, resume=None) -> list:
    """The actions due for one recipient: at most one email step and, from +48 hours, the naming.

    ``resume`` (2 or 3) is the step a resumed episode continues from (``resume_step_for``): no email repeats
    a step already sent, step 3 follows 24 hours after a resume at step 2 and starts at once after a resume at 3.
    """
    actions = []
    if resume:
        first = sends.get(1)  # the resumed episode's one email (no step 1 or 2 is repeated)
        if email_on and now >= start and (first is None or first.status == "failed"):
            actions.append(Action("email", standing, start, 1, resume=resume))
        if resume >= 3 or now >= start + (STEP3_AFTER - STEP2_AFTER):
            actions.append(Action("named", standing, start, 3))
        return actions
    first, second = sends.get(1), sends.get(2)
    first_settled = _sent(first) or _failing(first, now)
    if email_on:
        if not first_settled:
            if now >= start and (first is None or first.status == "failed"):
                actions.append(Action("email", standing, start, 1))
        elif now >= start + STEP2_AFTER and (not _sent(first) or now >= _sent_at(first) + MIN_STEP_GAP):
            if second is None or second.status == "failed":
                actions.append(Action("email", standing, start, 2))
    if now >= start + STEP3_AFTER:
        second_settled = _sent(second) and now >= _sent_at(second) + MIN_STEP_GAP or _failing(second, now)
        if not email_on or second_settled:
            failing = email_on and not _sent(second) and (_failing(first, now) or _failing(second, now))
            actions.append(Action("named", standing, start, 3, email_failing=failing))
    return actions


# --------------------------------------------------------------------------
# Messages
# --------------------------------------------------------------------------

def _day(moment) -> str:
    return people_service.as_utc(moment).date().isoformat()


def email_subject(step, company, resume=None) -> str:
    warning = step == 2 or (resume is not None and resume >= 2)
    return (f"Warning: overdue compliance items at {company}" if warning
            else f"Overdue compliance items at {company}")


def email_body(step, standing, base, resume=None) -> str:
    login = f"{base}{LOGIN_PATH}" if base else f"the portal's {LOGIN_PATH} page"
    team = f"{base}{TEAM_PATH}" if base else f"the portal's {TEAM_PATH} page"
    lines = [f"Hello {_line(standing.recipient.name)},", ""]
    if standing.items:
        lines += ["These compliance items are overdue:", ""]
        lines += [f"- {e.name} (due {_day(e.due_at)})" for e in standing.items]
        lines.append("")
    if standing.records:
        lines += ["These overdue items for other people are waiting for you to record:", ""]
        lines += [f"- {e.name} for {e.person_name} (due {_day(e.due_at)})" for e in standing.records]
        lines.append("")
    if standing.stuck:
        lines += ["Nobody can review these submissions: assign a reviewer or waive the item.", ""]
        lines += [f"- {e.name} for {e.person_name} (due {_day(e.due_at)}, submitted {_day(e.submitted_at)})"
                  for e in standing.stuck]
        lines.append("")
    if standing.reviews:
        lines += ["These submissions are waiting for your review:", ""]
        lines += [f"- {e.name} for {e.person_name} (due {_day(e.due_at)}, submitted {_day(e.submitted_at)})"
                  for e in standing.reviews]
        lines.append("")
    if resume:
        lines += [f"This is the same escalation as before, not a new one: it continues at step {resume}"
                  + (" (the recipient is named in the hourly team post)." if resume >= 3 else
                     " (the next step is being named in the hourly team post)."), ""]
        if resume >= 2:
            lines += [WARNING_SENTENCE, ""]
    elif step == 2:
        lines += [WARNING_SENTENCE, ""]
    lines.append(f"Sign in to complete them: {login}")
    if standing.reviews or standing.records or standing.stuck:
        lines.append(f"Reviews, records and submissions to resolve are in the team area: {team}")
    return "\n".join(lines) + "\n"


def _safe_name(name) -> str:
    """A name that cannot mention anyone, format the message, or carry a link."""
    cleaned = re.sub(r"[*_~`|>\\]", "", _line(name))
    cleaned = re.sub(r"(?i)\b(https?)://", lambda m: f"{m.group(1)}:​//", cleaned)
    cleaned = re.sub(r"(?i)\bwww\.", lambda m: f"{m.group(0)[:3]}​.", cleaned)
    cleaned = re.sub(r"([\[\]()])", r"\\\1", cleaned)
    return cleaned.replace("@", "@​")[:100]


def discord_chunks(named, base, company, first=True) -> list:
    """The hourly post as ``[(message, [recipient ids])]`` of at most ``DISCORD_LIMIT`` characters. The first
    message of the hour starts with ``@everyone`` (``first``); a later one starts "(continued)". Each line is a
    name, counts and the date the episode began. ``named`` holds ``(standing, start)`` or
    ``(standing, start, email_failing)``."""
    link = f" Sign in at {base}{LOGIN_PATH}" if base else ""
    header = f"@everyone Overdue compliance work at {_safe_name(company)}.{link}" if first else "(continued)"
    lines = []
    for standing, start, *rest in sorted(named, key=lambda t: (t[1], _line(t[0].recipient.name))):
        parts = []
        if standing.items:
            parts.append(f"{len(standing.items)} overdue item(s)")
        if standing.records:
            parts.append(f"{len(standing.records)} item(s) to record")
        if standing.reviews:
            parts.append(f"{len(standing.reviews)} review(s) waiting")
        if standing.stuck:
            parts.append(f"{len(standing.stuck)} submission(s) nobody can review")
        flag = " (email failing)" if rest and rest[0] else ""
        lines.append((standing.recipient.id,
                      f"- {_safe_name(standing.recipient.name)}: {', '.join(parts)}, since {_day(start)}{flag}"))
    chunks, current, ids = [], header, []
    for recipient_id, line in lines:
        if ids and len(current) + 1 + len(line) > DISCORD_LIMIT:
            chunks.append((current[:DISCORD_LIMIT], ids))
            current, ids = "(continued)", []
        current += "\n" + line
        ids.append(recipient_id)
    chunks.append((current[:DISCORD_LIMIT], ids))
    return chunks


def discord_messages(named, base, company) -> list:
    """The texts of ``discord_chunks`` for a whole hour."""
    return [text_ for text_, _ in discord_chunks(named, base, company)]


# --------------------------------------------------------------------------
# Sending
# --------------------------------------------------------------------------

def _send_email(sender, to_address, subject, body) -> None:
    from botocore.config import Config

    from app.services import aws_session

    client = aws_session.get_session().client("sesv2", config=Config(**SES_TIMEOUTS))
    client.send_email(
        FromEmailAddress=sender,
        Destination={"ToAddresses": [to_address]},
        Content={"Simple": {"Subject": {"Data": subject, "Charset": "UTF-8"},
                            "Body": {"Text": {"Data": body, "Charset": "UTF-8"}}}})


def _retry_after(response) -> float:
    try:
        return min(max(float(response.headers.get("Retry-After", 1)), 0.0), DISCORD_MAX_RETRY_AFTER_SECONDS)
    except (TypeError, ValueError):
        return 1.0


def _post_discord(url, content, allowed_mentions=None) -> None:
    """Post one message; a 429 is retried once after its ``Retry-After``.

    ``allowed_mentions`` defaults to ``{"parse": ["everyone"]}`` (the hourly post); a caller whose text
    must never ping anyone passes ``{"parse": []}``.
    """
    from app.services import safe_http

    if allowed_mentions is None:
        allowed_mentions = {"parse": ["everyone"]}
    payload = {"content": content, "flags": DISCORD_SUPPRESS_EMBEDS, "allowed_mentions": allowed_mentions}
    for attempt in (1, 2):
        response = safe_http.safe_post(url, json=payload, timeout=DISCORD_TIMEOUT_SECONDS)
        try:
            status = response.status_code
            wait = _retry_after(response) if status == 429 else 0.0
        finally:
            safe_http.release(response)
        if status == 429 and attempt == 1:
            _sleep(wait)
            continue
        if status >= 300:
            raise RuntimeError(f"discord answered {status}")
        return


def _claim(*, episode_id, channel, step, slot, now):
    """Claim a send (a new row, or a ``failed`` one again); None when it is already done or claimed."""
    existing = PeopleReminderSend.query.filter_by(channel=channel, step=step, episode_id=episode_id,
                                                  slot=slot).first()
    try:
        if existing is not None:
            if existing.status != "failed":
                return None
            existing.status, existing.error_class, existing.attempted_at, existing.sent_at = "claimed", None, now, None
            row = existing
        else:
            row = PeopleReminderSend(id=str(uuid.uuid4()), episode_id=episode_id, channel=channel, step=step,
                                     slot=slot, status="claimed", claimed_at=now, attempted_at=now)
            db.session.add(row)
        db.session.commit()
        return row
    except IntegrityError:
        db.session.rollback()
        return None


def _finish(row, error, now):
    row.status = "failed" if error else "sent"
    row.error_class = error_code(error) if error else None
    row.sent_at = None if error else now
    db.session.commit()


# --------------------------------------------------------------------------
# A run
# --------------------------------------------------------------------------

def _reached_step(episode, sends, now) -> int:
    """The highest escalation step ``episode`` reached: 1, 2 or 3 (a resumed episode starts at its resume step)."""
    reached = episode.resume_step or 1
    start = people_service.as_utc(episode.started_at)
    end = people_service.as_utc(episode.ended_at) or now
    no_email = email_sender() is None
    if _sent(sends.get(2)) or (no_email and end >= start + STEP2_AFTER):
        reached = max(reached, 2)
    posts = PeopleReminderSend.query.filter(
        PeopleReminderSend.channel == "discord", PeopleReminderSend.slot >= start - timedelta(hours=1),
        PeopleReminderSend.slot <= end).all()  # only the posts of this episode's time, never every send
    named = any(episode.recipient_id in (row.posted_ids or []) and start <= people_service.as_utc(row.slot) <= end
                for row in posts)
    if named or (end >= start + STEP3_AFTER and (_sent(sends.get(2)) or no_email)):
        reached = 3
    return reached


def resume_step_for(recipient_id, now):
    """2 or 3 when a new episode for ``recipient_id`` resumes the previous one's escalation, else None.

    An episode that opens within ``RESUME_WINDOW`` (14 days) of the end of the recipient's previous episode
    resumes at the step that episode reached when it reached step 2 or 3; after 14 days with nothing
    outstanding, or when the previous episode never got past step 1, a new episode starts at step 1.
    """
    previous = (PeopleReminderEpisode.query.filter(PeopleReminderEpisode.recipient_id == recipient_id,
                                                   PeopleReminderEpisode.ended_at.isnot(None))
                .order_by(PeopleReminderEpisode.ended_at.desc()).first())
    if previous is None or now - people_service.as_utc(previous.ended_at) > RESUME_WINDOW:
        return None
    sends = {row.step: row for row in PeopleReminderSend.query.filter_by(
        episode_id=previous.id, channel="email").all()}
    reached = _reached_step(previous, sends, now)
    return reached if reached in (2, 3) else None


def _sync_episodes(standings, now, write):
    """Open an episode for each recipient with something outstanding and close the rest.

    Returns ``({recipient id: episode or None}, counts)``; None is a dry run's not-yet-opened episode.
    """
    open_rows = {e.recipient_id: e for e in PeopleReminderEpisode.query.filter(
        PeopleReminderEpisode.ended_at.is_(None)).all()}
    started = ended = 0
    for recipient_id, episode in open_rows.items():
        if recipient_id not in standings:
            ended += 1
            if write:
                episode.ended_at = now
    episodes = {rid: open_rows.get(rid) for rid in standings}
    for recipient_id, standing in standings.items():
        if episodes[recipient_id] is None:
            started += 1
            if write:
                episodes[recipient_id] = PeopleReminderEpisode(
                    id=str(uuid.uuid4()), recipient_id=recipient_id, started_at=standing.start, created_at=now,
                    resume_step=resume_step_for(recipient_id, now))
                db.session.add(episodes[recipient_id])
    if write:
        db.session.commit()
    return episodes, {"started": started, "ended": ended}


class BudgetDeferred(Exception):
    """A send the run's time budget left for the next run (recorded as a failed attempt, so it ages)."""


def run(now=None, dry_run=False, send_email=None, post_discord=None, budget_seconds=RUN_BUDGET_SECONDS) -> dict:
    """One reminder run; returns a report of channels, episodes, emails and the Discord post.

    ``dry_run`` reports what would be sent, takes no lock and writes nothing. The report names recipients
    and counts only. ``send_email`` and ``post_discord`` replace the transports (tests). ``now`` defaults
    to the database clock. The Discord post and the emails each have their own ``budget_seconds``.
    """
    from app.services.scheduler import TargetLock

    now = now or database_now()
    send_email, post_discord = send_email or _send_email, post_discord or _post_discord
    if dry_run:
        return _run_locked(now, True, send_email, post_discord, budget_seconds)
    lock = TargetLock(db.engine, LOCK_CLASS, LOCK_TARGET)
    if not lock.acquire():
        return {"status": "skipped", "reason": "another reminder run is in progress", "dry_run": False}
    try:
        return _run_locked(now, False, send_email, post_discord, budget_seconds)
    finally:
        lock.release()


def _run_locked(now, dry_run, send_email, post_discord, budget_seconds) -> dict:
    sender, webhook, base = email_sender(), discord_webhook(), base_url()
    email_on, discord_on = sender is not None, webhook is not None
    report = {
        "status": "ok", "dry_run": dry_run, "budget_exhausted": False, "channels": {
            "email": "on" if email_on else "off: PEOPLE_REMINDER_EMAIL_FROM is not set",
            "discord": "on" if discord_on else "off: PEOPLE_REMINDER_DISCORD_WEBHOOK_URL is not set"},
        "warnings": [] if base else ["PORTAL_BASE_URL is not set: messages name the sign-in pages without a link"],
        "access_notices": [], "emails": [], "email_failures": {"this_run": [], "failing_over_24h": []},
        "discord": {"named": [], "messages": 0, "status": "none"},
    }
    from app.services import people_access_notices

    notice_deadline = time.monotonic() + budget_seconds
    report["access_notices"] = people_access_notices.run_notices(
        now, dry_run, send_email, sender, base, company_name(), notice_deadline)
    if time.monotonic() > notice_deadline and any(
            e["status"] in ("deferred", "partial") for e in report["access_notices"]):
        report["budget_exhausted"] = True
    standings = collect_standings(now)
    episodes, counts = _sync_episodes(standings, now, write=not dry_run)
    report["recipients"] = len(standings)
    report["episodes"] = counts
    sends_by_episode: dict = {}
    for row in PeopleReminderSend.query.filter(PeopleReminderSend.channel == "email").all():
        sends_by_episode.setdefault(row.episode_id, {})[row.step] = row
    company = company_name()
    named, due_emails = [], []
    for recipient_id, standing in sorted(standings.items(), key=lambda kv: (kv[1].start, kv[0])):
        episode = episodes.get(recipient_id)
        start = people_service.as_utc(episode.started_at) if episode is not None else standing.start
        sends = sends_by_episode.get(episode.id, {}) if episode is not None else {}
        who = {"recipient_id": recipient_id, "name": _line(standing.recipient.name)}
        if email_on and not _sent(sends.get(2)) and (_failing(sends.get(1), now) or _failing(sends.get(2), now)):
            report["email_failures"]["failing_over_24h"].append(who)
        resume = episode.resume_step if episode is not None else resume_step_for(recipient_id, now)
        for action in plan_for(standing, start, sends, now, email_on, resume):
            if action.kind == "named":
                named.append((standing, start, action.email_failing))
                continue
            entry = {**who, "step": action.step, "items": len(standing.items), "reviews": len(standing.reviews),
                     "records": len(standing.records), "stuck": len(standing.stuck)}
            report["emails"].append(entry)
            due_emails.append((entry, episode, standing, action))
    report["discord"]["named"] = [{"recipient_id": s.recipient.id, "name": _line(s.recipient.name),
                                   "items": len(s.items), "reviews": len(s.reviews), "records": len(s.records),
                                   "stuck": len(s.stuck), "since": _day(start), "email_failing": failing}
                                  for s, start, failing in named]
    # The public post goes first and has its own budget: slow email never starves it.
    if named and discord_on:
        _post_hour(report, named, now, dry_run, webhook, base, company, post_discord,
                   time.monotonic() + budget_seconds)
    elif named:
        report["discord"]["status"] = "off"
    deadline = time.monotonic() + budget_seconds
    for entry, episode, standing, action in due_emails:
        if dry_run:
            entry["status"] = "would_send"
            continue
        if time.monotonic() > deadline:
            report["budget_exhausted"] = True
            _defer(entry, episode, action, now)
            continue
        _send_one(entry, episode, standing, action, sender, base, company, send_email, now, report)
    return report


def _defer(entry, episode, action, now) -> None:
    """Leave a send to the next run, recorded as a failed attempt so a deferral ages like a failure."""
    row = _claim(episode_id=episode.id, channel="email", step=action.step, slot=None, now=now)
    if row is not None:
        _finish(row, BudgetDeferred(), now)
    entry["status"] = "deferred"


def _send_one(entry, episode, standing, action, sender, base, company, send_email, now, report) -> None:
    row = _claim(episode_id=episode.id, channel="email", step=action.step, slot=None, now=now)
    if row is None:
        entry["status"] = "already_sent"
        return
    error = None
    try:
        if not valid_address(standing.recipient.email):
            raise ValueError("InvalidAddress")
        send_email(sender, standing.recipient.email, email_subject(action.step, company, action.resume),
                   email_body(action.step, standing, base, action.resume))
    except Exception as exc:  # noqa: BLE001 - recorded by error code; the next run tries again
        error = exc
        logger.warning("people_reminder_email_failed step=%s error=%s", action.step, error_code(exc))
    _finish(row, error, now)
    entry["status"] = "failed" if error else "sent"
    if error:
        report["email_failures"]["this_run"].append(
            {"recipient_id": entry["recipient_id"], "name": entry["name"], "step": action.step,
             "error": row.error_class})


def _post_hour(report, named, now, dry_run, webhook, base, company, post_discord, deadline) -> None:
    slot = now.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)
    if dry_run:
        report["discord"]["messages"] = len(discord_chunks(named, base, company))
        report["discord"]["status"] = "would_send"
        return
    row = _claim(episode_id=None, channel="discord", step=3, slot=slot, now=now)
    if row is None:
        report["discord"]["status"] = "already_posted_this_hour"
        return
    posted_ids = set(row.posted_ids or [])
    remaining = [n for n in named if n[0].recipient.id not in posted_ids]
    chunks = discord_chunks(remaining, base, company, first=not posted_ids and not row.parts_done) if remaining else []
    report["discord"]["messages"] = len(chunks)
    error, posted = None, False
    for text_, ids in chunks:
        if posted:
            _sleep(DISCORD_PACE_SECONDS)
        if time.monotonic() > deadline:
            error, report["budget_exhausted"] = RuntimeError("BudgetExhausted"), True
            break
        try:
            post_discord(webhook, text_)
        except Exception as exc:  # noqa: BLE001 - recorded by error code; the next run continues from here
            error = exc
            logger.warning("people_reminder_discord_failed error=%s", error_code(exc))
            break
        posted_ids.update(ids)
        row.posted_ids = sorted(posted_ids)  # a new list: the column is a JSON value
        row.parts_done = (row.parts_done or 0) + 1
        posted = True
        db.session.commit()
    _finish(row, error, now)
    report["discord"]["status"] = "failed" if error else "sent"


# --------------------------------------------------------------------------
# Scheduler
# --------------------------------------------------------------------------

def _periodic_run(app) -> None:  # noqa: ARG001 - periodic task signature
    try:
        report = run()
    except Exception:
        db.session.rollback()
        raise
    logger.info("people_reminders status=%s recipients=%s emails=%s email_failures=%s discord=%s",
                report["status"], report.get("recipients"), len(report.get("emails", [])),
                len(report.get("email_failures", {}).get("this_run", [])), report.get("discord", {}).get("status"))


def register() -> None:
    """Register the hourly run with the scheduler leader (it also runs when a process gains leadership)."""
    from app.services.scheduler import register_periodic

    register_periodic("people_reminders", RUN_INTERVAL_SECONDS, _periodic_run)
