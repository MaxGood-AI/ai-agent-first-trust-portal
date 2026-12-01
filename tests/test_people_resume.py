"""Escalation resumes instead of restarting: a new episode within 14 days of the previous one's end."""

import uuid
from datetime import datetime, timedelta, timezone

from app.models import PeopleReminderEpisode, PeopleReminderSend, PersonSubmission, db
from app.services import people_reminders as reminders
from app.services import people_service as service
from tests.people_support import obligation
from tests.test_people_reminders import HOUR, go, only, world  # noqa: F401 - the shared fixture

DAY = timedelta(days=1)


def previous_episode(recipient_id, ended_ago, *, step2=False, named=False, resume=None, hours=60, now=None):
    """A finished episode that ended ``ended_ago`` before ``now``, lasting ``hours``."""
    now = now or datetime.now(timezone.utc)
    ended = now - ended_ago
    episode = PeopleReminderEpisode(id=str(uuid.uuid4()), recipient_id=recipient_id, started_at=ended - timedelta(hours=hours),
                                    ended_at=ended, created_at=ended - timedelta(hours=hours), resume_step=resume)
    db.session.add(episode)
    db.session.flush()
    if step2:
        db.session.add(PeopleReminderSend(id=str(uuid.uuid4()), episode_id=episode.id, channel="email", step=2,
                                          status="sent", sent_at=ended - timedelta(hours=30)))
    if named:
        slot = (ended - timedelta(hours=3)).replace(minute=0, second=0, microsecond=0)
        db.session.add(PeopleReminderSend(id=str(uuid.uuid4()), channel="discord", step=3, slot=slot, status="sent",
                                          posted_ids=[recipient_id]))
    db.session.commit()
    return episode


def test_a_new_episode_resumes_at_the_step_the_previous_one_reached(world):
    sales = world.people["sales"].id
    now = datetime.now(timezone.utc)
    assert reminders.resume_step_for(sales, now) is None  # no previous episode
    previous_episode(sales, 2 * DAY, step2=True, hours=30, now=now)
    assert reminders.resume_step_for(sales, now) == 2


def test_a_previous_episode_that_reached_step_three_resumes_at_three(world):
    sales = world.people["sales"].id
    now = datetime.now(timezone.utc)
    previous_episode(sales, 2 * DAY, step2=True, named=True, now=now)
    assert reminders.resume_step_for(sales, now) == 3


def test_a_previous_episode_that_never_passed_step_one_starts_again_at_one(world):
    sales = world.people["sales"].id
    now = datetime.now(timezone.utc)
    previous_episode(sales, 2 * DAY, hours=10, now=now)
    assert reminders.resume_step_for(sales, now) is None


def test_the_resume_lasts_fourteen_days_after_the_end(world):
    sales = world.people["sales"].id
    now = datetime.now(timezone.utc)
    episode = previous_episode(sales, timedelta(0), step2=True, hours=30, now=now)
    ended = service.as_utc(episode.ended_at)
    assert reminders.resume_step_for(sales, ended + timedelta(days=13, hours=23)) == 2
    assert reminders.resume_step_for(sales, ended + timedelta(days=14)) == 2
    assert reminders.resume_step_for(sales, ended + timedelta(days=14, minutes=1)) is None  # nothing for 14 days


def test_a_resumed_episode_keeps_its_step_through_the_next_resume(world):
    sales = world.people["sales"].id
    now = datetime.now(timezone.utc)
    previous_episode(sales, 2 * DAY, resume=3, hours=1, now=now)
    assert reminders.resume_step_for(sales, now) == 3


def test_without_email_the_clock_decides_the_step_reached(world, monkeypatch):
    monkeypatch.delenv("PEOPLE_REMINDER_EMAIL_FROM")
    sales = world.people["sales"].id
    now = datetime.now(timezone.utc)
    previous_episode(sales, 2 * DAY, hours=30, now=now)
    assert reminders.resume_step_for(sales, now) == 2
    previous_episode(sales, 1 * DAY, hours=60, now=now)
    assert reminders.resume_step_for(sales, now) == 3


def test_the_plan_never_repeats_a_sent_step(world):
    standing = type("S", (), {"recipient": world.people["sales"]})()
    start = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
    sent = {1: type("Row", (), {"status": "sent"})()}  # the resumed episode's one email went out
    at_two = reminders.plan_for(standing, start, sent, start + timedelta(hours=23), True, resume=2)
    assert at_two == []
    after = reminders.plan_for(standing, start, sent, start + timedelta(hours=24), True, resume=2)
    assert [(a.kind, a.step) for a in after] == [("named", 3)]
    first = reminders.plan_for(standing, start, {}, start + timedelta(minutes=1), True, resume=2)
    assert [(a.kind, a.step, a.resume) for a in first] == [("email", 1, 2)]  # one email, never step 2 again
    at_three = reminders.plan_for(standing, start, sent, start + timedelta(minutes=1), True, resume=3)
    assert [(a.kind, a.step) for a in at_three] == [("named", 3)]
    fresh = reminders.plan_for(standing, start, {}, start + timedelta(minutes=1), True)
    assert [(a.kind, a.step) for a in fresh] == [("email", 1)]


def approve_all_but_late(world, key="sales"):
    """Approve the items that fall due early; the policy acknowledgement and MFA stay for later."""
    member = world.people[key]
    for requirement, subject in (("nda", ""), ("device", "primary-device")):
        ob = obligation(member, requirement, subject)
        db.session.add(PersonSubmission(id=f"r-{requirement}", obligation_id=ob.id, submitted_by=member.id,
                                        submitted_at=datetime.now(timezone.utc), kind="attestation",
                                        review_status="approved", reviewed_by=member.id))
    db.session.commit()
    service.reconcile()
    db.session.commit()


def test_an_episode_after_a_warning_resumes_with_one_email_and_no_repeated_step(world):
    only(world, "sales")
    go(world, HOUR)
    go(world, 25 * HOUR)
    assert [m["to"] for m in world.transport.emails] == ["sam@example.com"] * 2  # steps 1 and 2 went out
    approve_all_but_late(world)
    assert go(world, 26 * HOUR)["episodes"]["ended"] == 1
    report = go(world, 8 * DAY)
    assert report["episodes"]["started"] == 1 and [e["step"] for e in report["emails"]] == [1]
    episode = PeopleReminderEpisode.query.filter_by(recipient_id=world.people["sales"].id, ended_at=None).one()
    assert episode.resume_step == 2
    notice = world.transport.emails[-1]
    assert notice["subject"].startswith("Warning: ") and "continues at step 2" in notice["body"]
    assert reminders.WARNING_SENTENCE in notice["body"] and "Policy acknowledgement" in notice["body"]
    start = service.as_utc(episode.started_at) - world.t0
    assert go(world, start + 23 * HOUR)["discord"]["named"] == []
    named = go(world, start + 24 * HOUR + timedelta(minutes=5))
    assert [n["name"] for n in named["discord"]["named"]] == ["Sam Sales"] and named["emails"] == []
    assert len(world.transport.emails) == 3  # steps 1 and 2 before, one resume notice after: nothing repeated


def test_an_episode_after_the_naming_resumes_naming_at_once(world):
    only(world, "sales")
    go(world, HOUR)
    go(world, 25 * HOUR)
    slot = (world.t0 + 49 * HOUR).replace(minute=0, second=0, microsecond=0) - world.t0
    assert go(world, slot + timedelta(minutes=5))["discord"]["status"] == "sent"
    approve_all_but_late(world)
    assert go(world, 60 * HOUR)["episodes"]["ended"] == 1
    report = go(world, 8 * DAY)
    episode = PeopleReminderEpisode.query.filter_by(recipient_id=world.people["sales"].id, ended_at=None).one()
    assert episode.resume_step == 3 and [e["step"] for e in report["emails"]] == [1]
    assert [n["name"] for n in report["discord"]["named"]] == ["Sam Sales"]  # named from the first run
    assert len(world.transport.emails) == 3 and "continues at step 3" in world.transport.emails[-1]["body"]
    assert go(world, 8 * DAY + HOUR)["emails"] == []  # the notice goes once


def test_an_episode_that_stopped_at_step_one_starts_again_at_step_one(world):
    only(world, "sales")
    go(world, HOUR)
    approve_all_but_late(world)
    go(world, 25 * HOUR)
    report = go(world, 8 * DAY)
    assert [e["step"] for e in report["emails"]] == [1]
    episode = PeopleReminderEpisode.query.filter_by(recipient_id=world.people["sales"].id, ended_at=None).one()
    assert episode.resume_step is None


def test_a_dry_run_plans_the_resume_and_writes_nothing(world):
    only(world, "sales")
    go(world, HOUR)
    go(world, 25 * HOUR)
    approve_all_but_late(world)
    go(world, 26 * HOUR)
    before = PeopleReminderEpisode.query.count()
    report = go(world, 8 * DAY, dry_run=True)
    assert [e["status"] for e in report["emails"]] == ["would_send"] and PeopleReminderEpisode.query.count() == before
    assert len(world.transport.emails) == 2
