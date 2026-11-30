"""Escalating compliance reminders: episodes, the three steps, reviewers, idempotency and the payloads."""

import json
import uuid
from datetime import datetime, time as dtime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from app import create_app
from app.config import TestConfig
from app.models import (PeopleReminderEpisode, PeopleReminderSend, PersonObligation, PersonRequirement,
                        PersonSubmission, TeamMember, db)
from app.services import people_reminders as reminders
from app.services import people_service as service
from app.services import scheduler, team_service
from tests.people_support import add_policy, add_tests, load_requirements, make_world, obligation

HOUR = timedelta(hours=1)
SENDER = "compliance@example.com"
WEBHOOK = "https://discord.example.com/api/webhooks/1/token"
BASE = "https://portal.example.com"


class Transport:
    """Records what would have gone out."""

    def __init__(self):
        self.emails, self.posts, self.fail_email, self.fail_post = [], [], False, False
        self.email_error = RuntimeError("ses down")
        self.fail_post_at = None  # index of the post that fails

    def email(self, sender, to, subject, body):
        if self.fail_email:
            raise self.email_error
        self.emails.append({"sender": sender, "to": to, "subject": subject, "body": body})

    def post(self, url, content):
        if self.fail_post or self.fail_post_at == len(self.posts):
            self.fail_post_at = None
            raise RuntimeError("discord down")
        self.posts.append({"url": url, "content": content})


@pytest.fixture
def world(monkeypatch):
    monkeypatch.setenv("PEOPLE_REMINDER_EMAIL_FROM", SENDER)
    monkeypatch.setenv("PEOPLE_REMINDER_DISCORD_WEBHOOK_URL", WEBHOOK)
    monkeypatch.setenv("PORTAL_BASE_URL", BASE + "/")
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        load_requirements()
        add_tests()
        add_policy()
        people = make_world()
        service.reconcile()
        db.session.commit()
        app.people = people
        # Items fall due today; the escalation clock starts at 12:00 UTC tomorrow (the due day has ended
        # everywhere on Earth).
        app.t0 = datetime.combine(datetime.now(timezone.utc).date() + timedelta(days=1), dtime(12, 0),
                                  tzinfo=timezone.utc)
        app.transport = Transport()
        yield app
        db.session.remove()
        db.drop_all()


def go(world, offset=timedelta(0), dry_run=False):
    return reminders.run(now=world.t0 + offset, dry_run=dry_run, send_email=world.transport.email,
                         post_discord=world.transport.post)


def satisfy(*members):
    """Approve every open item of ``members`` for good."""
    for member in members:
        for ob in PersonObligation.query.filter_by(member_id=member.id).all():
            if ob.status in ("waived", "not_applicable"):
                continue
            db.session.add(PersonSubmission(
                id=str(uuid.uuid4()), obligation_id=ob.id, submitted_by=member.id, submitted_at=datetime.now(timezone.utc),
                kind="attestation", review_status="approved", reviewed_by=member.id, valid_until=None))
    db.session.flush()
    service.reconcile()
    db.session.commit()


def only(world, *names, admin_items=False):
    """Satisfy everyone except the people named (keys of ``world.people``); the named people's items an
    admin records (the identity check) are approved too unless ``admin_items`` keeps them overdue."""
    satisfy(*[m for key, m in world.people.items() if key not in names])
    if admin_items:
        return
    for key in names:
        for ob in PersonObligation.query.filter_by(member_id=world.people[key].id,
                                                   requirement_id="check-identity").all():
            db.session.add(PersonSubmission(id=str(uuid.uuid4()), obligation_id=ob.id, submitted_by=world.people["admin"].id,
                                            submitted_at=datetime.now(timezone.utc), kind="admin_record",
                                            review_status="approved", reviewed_by=world.people["admin"].id))
    db.session.commit()
    service.reconcile()
    db.session.commit()


def to(world, key):
    return [e for e in world.transport.emails if e["to"] == world.people[key].email]


def step_of(email):
    return 2 if email["subject"].startswith("Warning") else 1


# --- the three steps ---

def test_a_person_gets_step_one_at_the_start_and_never_twice(world):
    only(world, "sales")
    report = go(world, HOUR)
    assert [(e["name"], e["step"], e["status"]) for e in report["emails"]] == [("Sam Sales", 1, "sent")]
    mail = to(world, "sales")[0]
    assert mail["sender"] == SENDER and mail["subject"] == "Overdue compliance items at Your Company"
    assert "- Confidentiality agreement (due " in mail["body"] and "Compliant device (primary-device)" in mail["body"]
    assert f"{BASE}/people/login" in mail["body"] and "/team" not in mail["body"]
    assert reminders.WARNING_SENTENCE not in mail["body"]
    assert go(world, 2 * HOUR)["emails"] == []
    assert len(world.transport.emails) == 1


def test_step_two_comes_a_day_later_with_the_fixed_warning(world):
    only(world, "sales")
    go(world, HOUR)
    assert go(world, 23 * HOUR)["emails"] == []  # the first email went at +1h; 23 hours must pass
    report = go(world, 24 * HOUR + timedelta(minutes=5))
    assert [(e["step"], e["status"]) for e in report["emails"]] == [(2, "sent")]
    warning = to(world, "sales")[1]
    assert warning["subject"].startswith("Warning: ")
    assert "Failure to complete these items may result in termination or contract cancellation for cause." \
        in warning["body"]
    assert "Your Company" not in warning["body"]
    assert go(world, 30 * HOUR)["emails"] == []


def test_step_three_names_the_person_hourly_from_48_hours(world):
    only(world, "sales")
    go(world, HOUR)
    go(world, 25 * HOUR)
    assert go(world, 47 * HOUR)["discord"]["status"] == "none"
    assert world.transport.posts == []
    slot = (world.t0 + 49 * HOUR).replace(minute=0, second=0, microsecond=0) - world.t0  # an exact hour slot
    report = go(world, slot + timedelta(minutes=5))
    assert report["discord"]["status"] == "sent" and report["discord"]["named"][0]["name"] == "Sam Sales"
    post = world.transport.posts[0]
    assert post["url"] == WEBHOOK
    assert post["content"].startswith("@everyone ") and "Sam Sales" in post["content"]
    assert "overdue item(s)" in post["content"] and f"{BASE}/people/login" in post["content"]
    # the same hour posts once; the next hour posts again
    assert go(world, slot + timedelta(minutes=30))["discord"]["status"] == "already_posted_this_hour"
    assert go(world, slot + HOUR + timedelta(minutes=5))["discord"]["status"] == "sent"
    assert len(world.transport.posts) == 2


def test_a_recipient_found_long_overdue_still_gets_the_steps_a_day_apart(world):
    only(world, "sales")
    first = go(world, 10 * 24 * HOUR)
    assert [e["step"] for e in first["emails"]] == [1] and first["discord"]["status"] == "none"
    assert go(world, 10 * 24 * HOUR + HOUR)["emails"] == []
    second = go(world, 11 * 24 * HOUR)
    assert [e["step"] for e in second["emails"]] == [2] and second["discord"]["status"] == "none"
    third = go(world, 12 * 24 * HOUR)
    assert third["emails"] == [] and third["discord"]["status"] == "sent"


def test_nothing_is_sent_before_anything_is_overdue(world):
    report = go(world, -HOUR)
    assert report["recipients"] == 0 and world.transport.emails == [] and world.transport.posts == []


# --- episodes ---

def test_completing_the_oldest_item_does_not_restart_the_clock(world):
    only(world, "sales")
    go(world, HOUR)
    episode = PeopleReminderEpisode.query.filter_by(recipient_id=world.people["sales"].id).one()
    started = service.as_utc(episode.started_at)
    # approve everything but the monthly-late items: the NDA and the device go, policies stay open
    for key in ("nda", "device"):
        ob = obligation(world.people["sales"], key, "primary-device" if key == "device" else "")
        db.session.add(PersonSubmission(id=f"s-{key}", obligation_id=ob.id, submitted_by=ob.member_id,
                                        submitted_at=datetime.now(timezone.utc), kind="attestation",
                                        review_status="approved", reviewed_by=ob.member_id))
    db.session.commit()
    service.reconcile()
    db.session.commit()
    report = go(world, 25 * HOUR)  # policies are due after 7 days; the MFA item after 14: nothing overdue now
    assert report["episodes"]["ended"] == 1
    again = go(world, 8 * 24 * HOUR)  # the policy acknowledgement is overdue: a new episode starts
    assert again["episodes"]["started"] == 1
    episodes = PeopleReminderEpisode.query.filter_by(recipient_id=world.people["sales"].id) \
        .order_by(PeopleReminderEpisode.created_at).all()
    assert len(episodes) == 2 and service.as_utc(episodes[0].started_at) == started
    assert service.as_utc(episodes[1].started_at) > started
    assert [step_of(e) for e in to(world, "sales")] == [1, 1]  # a new episode starts again at step one


def test_one_item_completed_keeps_the_episode_start(world):
    only(world, "sales")
    go(world, HOUR)
    started = service.as_utc(PeopleReminderEpisode.query.one().started_at)
    ob = obligation(world.people["sales"], "nda")
    db.session.add(PersonSubmission(id="s1", obligation_id=ob.id, submitted_by=ob.member_id,
                                    submitted_at=datetime.now(timezone.utc), kind="attestation",
                                    review_status="approved", reviewed_by=ob.member_id))
    db.session.commit()
    service.reconcile()
    db.session.commit()
    go(world, 2 * HOUR)
    assert PeopleReminderEpisode.query.count() == 1
    assert service.as_utc(PeopleReminderEpisode.query.one().started_at) == started


def test_waived_deactivated_and_expired_people_are_not_reminded(world):
    only(world, "sales", "engineer", "manager")
    admin = world.people["admin"]
    for ob in PersonObligation.query.filter_by(member_id=world.people["sales"].id).all():
        if ob.status != "waived":
            service.waive_obligation(admin, world.people["sales"], ob, "not needed")
    db.session.commit()
    world.people["engineer"].expires_at = datetime.now(timezone.utc) - HOUR
    db.session.commit()
    team_service.deactivate_member(world.people["manager"].id, actor=admin)
    db.session.commit()
    report = go(world, HOUR)
    assert [e["name"] for e in report["emails"]] == []
    assert report["recipients"] == 0


# --- reviewers ---

def submit_pending(world, key, requirement_id="nda", subject_key="", when=None):
    ob = obligation(world.people[key], requirement_id, subject_key)
    db.session.add(PersonSubmission(id=f"p-{ob.id}", obligation_id=ob.id, submitted_by=ob.member_id,
                                    submitted_at=when or world.t0, kind="file", review_status="pending",
                                    file_name="a.pdf", file_mime_type="application/pdf", file_data=b"%PDF"))
    db.session.commit()
    service.reconcile()
    db.session.commit()


def test_the_manager_alone_reviews_a_waiting_submission(world):
    only(world, "manager", "sales")
    for ob in PersonObligation.query.filter_by(member_id=world.people["sales"].id).all():
        if ob.requirement_id != "nda":
            db.session.add(PersonSubmission(id=str(uuid.uuid4()), obligation_id=ob.id, submitted_by=ob.member_id,
                                            submitted_at=world.t0, kind="attestation", review_status="approved",
                                            reviewed_by=ob.member_id))
    db.session.commit()
    submit_pending(world, "sales")
    only_review = {k: v for k, v in reminders.collect_standings(world.t0 + 25 * HOUR).items()}
    assert set(only_review) == {world.people["manager"].id}
    review = only_review[world.people["manager"].id].reviews[0]
    assert review.person_name == "Sam Sales" and review.name == "Confidentiality agreement"
    report = go(world, 25 * HOUR)
    body = to(world, "manager")[0]["body"]
    assert "waiting for your review" in body and "Confidentiality agreement for Sam Sales" in body
    assert f"{BASE}/team" in body
    assert to(world, "admin") == []  # the manager covers it, so no admin is asked
    assert report["emails"][0]["reviews"] == 1


def test_every_admin_reviews_when_the_person_has_no_manager_and_the_ceo_is_covered(world):
    second = team_service.create_member("Bo Boss", "bo@example.com", "human", is_compliance_admin=True,
                                        person={"job_role": "owner"}, actor=team_service.OPERATOR)
    service.reconcile()
    db.session.commit()
    satisfy(*world.people.values(), second)
    engineer = world.people["engineer"]
    nda = obligation(engineer, "nda")
    PersonSubmission.query.filter_by(obligation_id=nda.id).delete()
    db.session.commit()
    service.reconcile()
    submit_pending(world, "engineer")
    # Eve reports to Ada, who may review: Ada alone is asked
    assert set(reminders.collect_standings(world.t0 + 25 * HOUR)) == {world.people["admin"].id}
    # without a manager both human admins are asked, the CEO among them
    engineer.manager_id = None
    db.session.commit()
    assert set(reminders.collect_standings(world.t0 + 25 * HOUR)) == {world.people["admin"].id, second.id}


def test_a_submission_is_overdue_from_the_later_of_its_due_date_and_its_submission(world):
    only(world, "manager", "sales")
    submit_pending(world, "sales", when=world.t0 + 5 * HOUR)
    standing = reminders.collect_standings(world.t0 + 30 * HOUR)[world.people["manager"].id]
    review = standing.reviews[0]
    assert review.since == world.t0 + 29 * HOUR and review.due_at < review.since


def test_a_submitter_never_reviews_their_own_item(world):
    only(world, "admin")
    submit_pending(world, "admin")
    standings = reminders.collect_standings(world.t0 + 25 * HOUR)
    assert not any(e.kind == "review" for s in standings.values() for e in s.entries
                   if s.recipient.id == world.people["admin"].id)


# --- idempotency, failures, dry run, disabled channels ---

def test_two_runs_at_once_send_once(world):
    only(world, "sales")
    first = go(world, HOUR)
    second = go(world, HOUR)
    assert first["emails"][0]["status"] == "sent" and second["emails"] == []
    assert PeopleReminderSend.query.filter_by(channel="email").count() == 1


def test_a_claimed_send_is_never_repeated_and_a_failed_one_is_retried(world):
    only(world, "sales")
    world.transport.fail_email = True
    assert go(world, HOUR)["emails"][0]["status"] == "failed"
    row = PeopleReminderSend.query.one()
    assert row.status == "failed" and row.error_class == "RuntimeError" and row.sent_at is None
    world.transport.fail_email = False
    assert go(world, 2 * HOUR)["emails"][0]["status"] == "sent"
    assert PeopleReminderSend.query.one().status == "sent"
    # a crash between claim and send leaves a claimed row: it is not sent again
    episode = PeopleReminderEpisode.query.one()
    db.session.add(PeopleReminderSend(id="x", episode_id=episode.id, channel="email", step=2, status="claimed",
                                      claimed_at=world.t0))
    db.session.commit()
    assert go(world, 30 * HOUR)["emails"] == []
    assert len(world.transport.emails) == 1


def test_a_failed_discord_post_is_retried_in_the_same_hour(world):
    only(world, "sales")
    go(world, HOUR)
    go(world, 25 * HOUR)
    slot = (world.t0 + 49 * HOUR).replace(minute=0, second=0, microsecond=0) - world.t0
    world.transport.fail_post = True
    assert go(world, slot)["discord"]["status"] == "failed"
    world.transport.fail_post = False
    assert go(world, slot + timedelta(minutes=10))["discord"]["status"] == "sent"
    assert len(world.transport.posts) == 1


def test_a_dry_run_reports_and_records_nothing(world):
    only(world, "sales")
    report = go(world, 60 * HOUR, dry_run=True)
    assert report["dry_run"] is True and report["emails"][0]["status"] == "would_send"
    assert report["discord"]["status"] == "none"  # email step one was not sent yet, so nobody is named
    assert PeopleReminderEpisode.query.count() == 0 and PeopleReminderSend.query.count() == 0
    assert world.transport.emails == [] and world.transport.posts == []
    assert "@" not in json.dumps(report).replace("@example", "")  # no addresses


def test_a_dry_run_shows_the_discord_post_without_posting(world, monkeypatch):
    monkeypatch.delenv("PEOPLE_REMINDER_EMAIL_FROM")
    only(world, "sales")
    report = go(world, 60 * HOUR, dry_run=True)
    assert report["discord"]["status"] == "would_send" and report["discord"]["named"][0]["name"] == "Sam Sales"
    assert world.transport.posts == [] and PeopleReminderSend.query.count() == 0


def test_with_email_off_naming_follows_the_clock_alone(world, monkeypatch):
    monkeypatch.delenv("PEOPLE_REMINDER_EMAIL_FROM")
    only(world, "sales")
    report = go(world, 47 * HOUR)
    assert report["channels"]["email"].startswith("off: PEOPLE_REMINDER_EMAIL_FROM") and report["emails"] == []
    assert report["discord"]["status"] == "none"
    assert go(world, 49 * HOUR)["discord"]["status"] == "sent"


def test_with_discord_off_emails_still_go_and_the_run_says_so(world, monkeypatch):
    monkeypatch.delenv("PEOPLE_REMINDER_DISCORD_WEBHOOK_URL")
    only(world, "sales")
    go(world, HOUR)
    go(world, 25 * HOUR)
    report = go(world, 49 * HOUR)
    assert report["channels"]["discord"].startswith("off: PEOPLE_REMINDER_DISCORD_WEBHOOK_URL")
    assert report["discord"]["status"] == "off" and world.transport.posts == []


def test_a_missing_base_url_is_reported_and_the_pages_are_named(world, monkeypatch):
    monkeypatch.delenv("PORTAL_BASE_URL")
    only(world, "sales")
    report = go(world, HOUR)
    assert report["warnings"] and "/people/login" in to(world, "sales")[0]["body"]
    assert "http" not in to(world, "sales")[0]["body"]


# --- the messages ---

def make_standing(name, items=1, reviews=0):
    member = TeamMember(id=name, name=name, email="x@example.com", role="human")
    entries = [reminders.Entry("item", f"secret item {n}", world_time(), world_time()) for n in range(items)]
    entries += [reminders.Entry("review", "secret review", world_time(), world_time(), "Someone", world_time())
                for _ in range(reviews)]
    return reminders.Standing(member, entries)


def world_time():
    return datetime(2026, 5, 1, tzinfo=timezone.utc)


def test_the_discord_post_names_people_and_counts_only():
    standing = make_standing("Pat @everyone *Smith*", items=2, reviews=1)
    messages = reminders.discord_messages([(standing, world_time())], BASE, "Acme")
    text = "\n".join(messages)
    assert messages[0].startswith("@everyone ") and text.count("@everyone") == 1 + 0 or "@​everyone" in text
    assert "2 overdue item(s), 1 review(s) waiting, since 2026-05-01" in text
    assert "secret" not in text and "Someone" not in text and "x@example.com" not in text
    assert "*" not in text.split("\n", 1)[1]


def test_a_long_list_is_split_under_the_discord_limit():
    named = [(make_standing(f"Person Number {n:03d} " + "x" * 80), world_time() + timedelta(minutes=n))
             for n in range(60)]
    messages = reminders.discord_messages(named, BASE, "Acme")
    assert len(messages) > 1 and all(len(m) <= 2000 for m in messages)
    assert messages[0].startswith("@everyone") and all("@everyone" not in m for m in messages[1:])
    assert sum(m.count("Person Number") for m in messages) == 60


def test_the_discord_payload_allows_everyone_mentions(world):
    response = MagicMock(status_code=204)
    with patch("app.services.safe_http.safe_post", return_value=response) as post:
        reminders._post_discord(WEBHOOK, "@everyone hello")
    assert post.call_args.args == (WEBHOOK,)
    assert post.call_args.kwargs["json"] == {"content": "@everyone hello", "flags": 4,
                                             "allowed_mentions": {"parse": ["everyone"]}}
    with patch("app.services.safe_http.safe_post", return_value=MagicMock(status_code=429)):
        with pytest.raises(RuntimeError):
            reminders._post_discord(WEBHOOK, "x")


def test_the_ses_call_carries_the_sender_recipient_and_text(world):
    client = MagicMock()
    session = MagicMock()
    session.client.return_value = client
    with patch("app.services.aws_session.get_session", return_value=session):
        reminders._send_email(SENDER, "pat@example.com", "Subject", "Body\n")
    assert session.client.call_args.args == ("sesv2",)
    client.send_email.assert_called_once_with(
        FromEmailAddress=SENDER, Destination={"ToAddresses": ["pat@example.com"]},
        Content={"Simple": {"Subject": {"Data": "Subject", "Charset": "UTF-8"},
                            "Body": {"Text": {"Data": "Body\n", "Charset": "UTF-8"}}}})


def test_the_ses_call_works_against_moto(world):
    from moto import mock_aws

    import boto3

    with mock_aws():
        boto3.client("ses", region_name="ca-central-1").verify_email_identity(EmailAddress=SENDER)
        with patch("app.services.aws_session.get_session", return_value=boto3.Session(region_name="ca-central-1")):
            reminders._send_email(SENDER, "pat@example.com", "Subject", "Body\n")


def test_the_unsent_post_is_not_a_failure_when_nobody_is_named(world):
    assert go(world, -HOUR)["discord"] == {"named": [], "messages": 0, "status": "none"}


# --- scheduler and entry points ---

def test_the_scheduler_registers_an_hourly_run(world):
    try:
        reminders.register()
        task = next(t for t in scheduler.periodic_tasks() if t.name == "people_reminders")
        assert task.interval == 3600
    finally:
        scheduler.unregister_periodic("people_reminders")


def test_start_background_registers_the_reminders(world, monkeypatch):
    class Fake:
        def __init__(self, app):
            pass

        def start(self):
            pass

    monkeypatch.setattr(scheduler, "SchedulerService", Fake)
    monkeypatch.setattr(scheduler, "_service", None)
    try:
        scheduler.start_background(world)
        assert "people_reminders" in {t.name for t in scheduler.periodic_tasks()}
    finally:
        for name in ("people_reminders", "people_reconcile"):
            scheduler.unregister_periodic(name)
        scheduler._service = None


def test_the_periodic_task_runs_one_pass(world, monkeypatch):
    seen = []
    monkeypatch.setattr(reminders, "run", lambda **kw: seen.append(kw) or {"status": "ok", "recipients": 0,
                                                                           "emails": [], "discord": {"status": "none"}})
    reminders._periodic_run(world)
    assert seen == [{}]


def headers(member):
    return {"X-API-Key": member.issued_api_key}


def test_the_api_route_is_admin_only_and_dry_run_sends_nothing(world):
    client = world.test_client()
    only(world, "sales")
    assert client.post("/api/people/remind", headers=headers(world.people["sales"])).status_code == 403
    assert client.post("/api/people/remind", headers=headers(world.people["manager"]), json={}).status_code == 403
    assert client.post("/api/people/remind", headers=headers(world.people["admin"]),
                       json={"dry_run": "yes"}).status_code == 400
    response = client.post("/api/people/remind", headers=headers(world.people["admin"]), json={"dry_run": True})
    assert response.status_code == 200 and response.get_json()["dry_run"] is True
    assert PeopleReminderSend.query.count() == 0 and PeopleReminderEpisode.query.count() == 0


def test_safe_post_checks_the_address_and_never_follows_redirects(monkeypatch):
    import socket

    import requests

    from app.services import safe_http

    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: [(
        socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5" if host == "internal.example" else "93.184.216.34", 443))])
    seen = []

    def fake_send(self, request, **kwargs):
        seen.append((request.method, request.body, kwargs.get("proxies") or {}))
        response = requests.Response()
        response.status_code = 307
        response.headers["Location"] = "https://elsewhere.example/"
        response.url = request.url
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", fake_send)
    response = safe_http.safe_post("https://hooks.example/x", json={"a": 1}, timeout=1)
    assert response.status_code == 307 and len(seen) == 1 and seen[0][0] == "POST"
    assert not any(seen[0][2].get(key) for key in ("http", "https", "all"))
    with pytest.raises(safe_http.UnsafeURLError):
        safe_http.safe_post("https://internal.example/hook", json={}, timeout=1)


def test_the_new_variables_are_secret_capable_and_documented():
    from pathlib import Path

    from app import runtime_config

    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text()
    for name in ("PEOPLE_REMINDER_EMAIL_FROM", "PEOPLE_REMINDER_DISCORD_WEBHOOK_URL", "PORTAL_BASE_URL"):
        assert name in runtime_config.SECRET_CAPABLE_KEYS and f"`{name}`" in readme


def test_the_channel_settings_reject_unusable_values(monkeypatch):
    monkeypatch.setenv("PEOPLE_REMINDER_EMAIL_FROM", "not an address")
    monkeypatch.setenv("PEOPLE_REMINDER_DISCORD_WEBHOOK_URL", "http://insecure.example/hook")
    monkeypatch.setenv("PORTAL_BASE_URL", "ftp://portal.example")
    assert reminders.email_sender() is None and reminders.discord_webhook() is None and reminders.base_url() is None
    monkeypatch.setenv("PEOPLE_REMINDER_EMAIL_FROM", " compliance@example.com ")
    assert reminders.email_sender() == "compliance@example.com"


# --- H1, L1: a failing email never stalls the escalation ---

def client_error(code):
    from botocore.exceptions import ClientError

    return ClientError({"Error": {"Code": code, "Message": "refused for pat@example.com"}}, "SendEmail")


def test_a_permanent_email_failure_still_names_the_person_on_the_clock(world):
    only(world, "sales")
    world.transport.fail_email = True
    world.transport.email_error = client_error("MessageRejected")
    first = go(world, HOUR)
    assert first["emails"][0]["status"] == "failed"
    assert first["email_failures"]["this_run"] == [
        {"recipient_id": world.people["sales"].id, "name": "Sam Sales", "step": 1, "error": "MessageRejected"}]
    assert "sam@example.com" not in json.dumps(first)
    assert go(world, 20 * HOUR)["emails"][0]["step"] == 1  # still retried, nothing skipped early
    second = go(world, 25 * HOUR)
    assert [e["step"] for e in second["emails"]] == [2]  # step one failed for 24 hours: the clock moves on
    assert second["email_failures"]["failing_over_24h"] == [
        {"recipient_id": world.people["sales"].id, "name": "Sam Sales"}]
    assert go(world, 40 * HOUR)["discord"]["status"] == "none"
    third = go(world, 49 * HOUR)
    assert third["discord"]["status"] == "sent" and third["discord"]["named"][0]["email_failing"] is True
    assert "Sam Sales: " in world.transport.posts[0]["content"]
    assert "(email failing)" in world.transport.posts[0]["content"]
    rows = {r.step: r for r in PeopleReminderSend.query.filter_by(channel="email").all()}
    assert rows[1].error_class == "MessageRejected" and rows[2].error_class == "MessageRejected"
    assert "@" not in (rows[1].error_class or "")


def test_a_person_whose_email_works_is_named_without_the_flag(world):
    only(world, "sales")
    go(world, HOUR)
    go(world, 25 * HOUR)
    go(world, 49 * HOUR)
    assert "(email failing)" not in world.transport.posts[0]["content"]


def test_an_invalid_address_is_a_failed_send_without_calling_ses(world):
    only(world, "sales")
    world.people["sales"].email = "not an address"
    db.session.commit()
    report = go(world, HOUR)
    assert report["emails"][0]["status"] == "failed" and world.transport.emails == []
    assert PeopleReminderSend.query.one().error_class == "ValueError"
    assert reminders.valid_address("a@b.example") and not reminders.valid_address("a b@c.example")
    assert not reminders.valid_address("no-at-sign") and not reminders.valid_address(None)


def test_a_stranded_claim_is_not_sent_and_after_a_day_counts_as_failing(world):
    only(world, "sales")
    go(world, HOUR)
    go(world, 25 * HOUR)
    # the step two email was claimed and the process died before the send
    row = PeopleReminderSend.query.filter_by(step=2).one()
    row.status, row.sent_at = "claimed", None
    db.session.commit()
    before = go(world, 40 * HOUR)
    assert before["emails"] == [] and before["discord"]["status"] == "none"  # a claim is not "sent" for advancing
    after = go(world, 49 * HOUR)
    assert after["discord"]["status"] == "sent" and "(email failing)" in world.transport.posts[-1]["content"]


# --- L2: Discord progress per message, 429, pacing ---

def many_named(world, monkeypatch):
    monkeypatch.setattr(reminders, "DISCORD_LIMIT", 170)
    monkeypatch.setattr(reminders, "_sleep", lambda seconds: world.sleeps.append(seconds))
    world.sleeps = []
    monkeypatch.delenv("PEOPLE_REMINDER_EMAIL_FROM")


def test_a_partly_posted_hour_resumes_without_reposting_everyone(world, monkeypatch):
    many_named(world, monkeypatch)
    world.transport.fail_post_at = 1  # the second message fails
    first = go(world, 49 * HOUR)
    assert first["discord"]["status"] == "failed" and len(world.transport.posts) == 1
    assert PeopleReminderSend.query.one().parts_done == 1
    second = go(world, 49 * HOUR + timedelta(minutes=10))
    assert second["discord"]["status"] == "sent" and len(world.transport.posts) == first["discord"]["messages"]
    contents = [p["content"] for p in world.transport.posts]
    assert sum("@everyone" in c for c in contents) == 1 and len(set(contents)) == len(contents)
    assert go(world, 49 * HOUR + timedelta(minutes=20))["discord"]["status"] == "already_posted_this_hour"
    assert world.sleeps and all(s == reminders.DISCORD_PACE_SECONDS for s in world.sleeps)


def test_a_429_is_retried_once_after_retry_after(world, monkeypatch):
    sleeps = []
    monkeypatch.setattr(reminders, "_sleep", sleeps.append)
    limited = MagicMock(status_code=429, headers={"Retry-After": "3"})
    fine = MagicMock(status_code=204, headers={})
    with patch("app.services.safe_http.safe_post", side_effect=[limited, fine]) as post:
        reminders._post_discord(WEBHOOK, "x")
    assert sleeps == [3.0] and post.call_count == 2
    sleeps.clear()
    with patch("app.services.safe_http.safe_post", side_effect=[limited, limited]) as post:
        with pytest.raises(RuntimeError):
            reminders._post_discord(WEBHOOK, "x")
    assert post.call_count == 2 and sleeps == [3.0]
    huge = MagicMock(status_code=429, headers={"Retry-After": "9999"})
    assert reminders._retry_after(huge) == reminders.DISCORD_MAX_RETRY_AFTER_SECONDS


# --- L3: names and the company name carry no links ---

def test_names_and_the_company_carry_no_links_or_masked_links():
    name = reminders._safe_name("[click](https://evil.example/x) http://a.example www.evil.example")
    assert "](" not in name and "https://" not in name and "http://" not in name and "www." not in name
    assert "\\[" in name and "\\(" in name
    standing = make_standing("Pat")
    text = reminders.discord_messages([(standing, world_time())], BASE, "Acme [x](https://evil.example)")[0]
    assert "](" not in text and "https://evil" not in text


# --- L5, L7, L8, L9 ---

def test_the_api_refuses_a_body_that_is_not_a_json_object(world):
    client = world.test_client()
    admin = world.people["admin"]
    for body in ([1, 2], "text", 5):
        assert client.post("/api/people/remind", headers=headers(admin), json=body).status_code == 400
    assert client.post("/api/people/remind", headers=headers(admin), json={"dry_run": True}).status_code == 200
    assert client.post("/api/people/remind", headers=headers(admin)).status_code == 200


def test_ses_has_short_timeouts_and_the_run_has_a_time_budget(world):
    session = MagicMock()
    with patch("app.services.aws_session.get_session", return_value=session):
        reminders._send_email(SENDER, "pat@example.com", "S", "B")
    config = session.client.call_args.kwargs["config"]
    assert config.connect_timeout == 5 and config.read_timeout == 10
    assert config.retries["total_max_attempts"] == 2
    only(world, "sales")
    report = go_budget(world, -1)
    assert report["budget_exhausted"] is True and report["emails"][0]["status"] == "deferred"
    assert world.transport.emails == []
    deferred = PeopleReminderSend.query.one()  # recorded as a failed attempt so a deferral ages into failing
    assert deferred.status == "failed" and deferred.error_class == "BudgetDeferred"


def go_budget(world, seconds):
    return reminders.run(now=world.t0 + HOUR, send_email=world.transport.email, post_discord=world.transport.post,
                         budget_seconds=seconds)


def test_the_reads_never_load_submission_files(world):
    from sqlalchemy import event

    only(world, "sales")
    submit_pending(world, "sales", when=world.t0 + HOUR)
    statements = []

    def record(conn, cursor, statement, *args):
        statements.append(statement)

    event.listen(db.engine, "before_cursor_execute", record)
    try:
        reminders.collect_standings(world.t0 + 3 * HOUR)
    finally:
        event.remove(db.engine, "before_cursor_execute", record)
    assert any("FROM person_submissions" in s for s in statements)
    assert not any("person_submissions.file_data" in s for s in statements)


def test_the_stored_rows_cannot_be_deleted_by_the_app_role_and_slots_use_the_database_clock(world):
    from cli.db_cmd import NO_DELETE_TABLES

    assert {"people_reminder_episodes", "people_reminder_sends"} <= set(NO_DELETE_TABLES)
    assert abs((reminders.database_now() - datetime.now(timezone.utc)).total_seconds()) < 5


def test_the_audit_rows_of_the_tables_are_for_human_compliance_admins_only():
    from app.services import people_permissions

    assert {"people_reminder_episodes", "people_reminder_sends"} <= set(people_permissions.RESTRICTED_AUDIT_TABLES)


# --- L6: the models declare what migration 027 creates ---

def test_the_models_declare_the_at_most_once_guards(world):
    sends = {i.name: i for i in PeopleReminderSend.__table__.indexes}
    assert sends["uq_people_reminder_sends_email_step"].unique and sends["uq_people_reminder_sends_discord_slot"].unique
    assert {i.name for i in PeopleReminderEpisode.__table__.indexes} == {
        "ix_people_reminder_episodes_recipient", "uq_people_reminder_episodes_one_open"}
    # SQLite enforces them too: a second open episode and a second email step are refused
    from sqlalchemy.exc import IntegrityError

    person = world.people["sales"]
    db.session.add(PeopleReminderEpisode(id="e1", recipient_id=person.id, started_at=world.t0))
    db.session.commit()
    db.session.add(PeopleReminderEpisode(id="e2", recipient_id=person.id, started_at=world.t0))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()
    db.session.add(PeopleReminderSend(id="x1", episode_id="e1", channel="email", step=1))
    db.session.commit()
    db.session.add(PeopleReminderSend(id="x2", episode_id="e1", channel="email", step=1))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


# --- M3: work only an admin can do reminds the admins ---

def test_an_overdue_admin_record_item_reminds_the_admins_never_the_subject(world):
    only(world, "sales", "admin", admin_items=True)
    standings = reminders.collect_standings(world.t0 + HOUR)
    ada = standings[world.people["admin"].id]
    records = [e for e in ada.records if e.name == "Identity check"]
    assert [e.person_name for e in records] == ["Sam Sales"]
    sam = standings[world.people["sales"].id]
    assert not any(e.name == "Identity check" for e in sam.entries)
    go(world, HOUR)
    body = to(world, "admin")[0]["body"]
    assert "waiting for you to record" in body and "- Identity check for Sam Sales (due " in body
    assert f"{BASE}/team" in body


def test_a_sole_admin_records_their_own_item(world):
    only(world, "admin", admin_items=True)
    standing = reminders.collect_standings(world.t0 + HOUR)[world.people["admin"].id]
    assert any(e.kind == "item" and e.name == "Identity check" for e in standing.entries)


def test_an_overdue_offboarding_item_of_a_deactivated_person_reminds_the_admins(world):
    only(world, "admin", admin_items=True)
    team_service.deactivate_member(world.people["sales"].id, actor=world.people["admin"])
    db.session.commit()
    standings = reminders.collect_standings(world.t0 + 5 * 24 * HOUR)
    assert world.people["sales"].id not in standings
    records = [e for e in standings[world.people["admin"].id].records if e.name == "Access removed"]
    assert [e.person_name for e in records] == ["Sam Sales"]


def test_a_submission_nobody_can_review_tells_every_admin_but_the_subject_to_assign_or_waive(world):
    bo = team_service.create_member("Bo Boss", "bo@example.com", "human", is_compliance_admin=True,
                                    actor=team_service.OPERATOR)
    satisfy(*[m for m in world.people.values()], bo)
    nda = obligation(world.people["sales"], "nda")
    PersonSubmission.query.filter_by(obligation_id=nda.id).delete()
    db.session.add(PersonSubmission(id="by-bo", obligation_id=nda.id, submitted_by=bo.id, submitted_at=world.t0,
                                    kind="file", review_status="pending"))
    world.people["admin"].is_active = False
    world.people["manager"].is_active = False
    db.session.commit()
    standing = reminders.collect_standings(world.t0 + 25 * HOUR)
    assert set(standing) == {bo.id}
    assert standing[bo.id].reviews == [] and standing[bo.id].stuck[0].person_name == "Sam Sales"
    go(world, 25 * HOUR)
    body = to(world, "admin")  # Ada is deactivated; Bo has the only mailbox
    sent = [e for e in world.transport.emails if e["to"] == bo.email][0]["body"]
    assert "Nobody can review these submissions: assign a reviewer or waive the item." in sent
    assert "waiting for your review" not in sent and "Confidentiality agreement for Sam Sales" in sent


# --- M5: the due day ends everywhere on Earth first (12:00 UTC the next day) ---

def test_nothing_is_reminded_until_the_due_day_has_ended_everywhere(world):
    before = world.t0 - timedelta(minutes=1)  # 11:59 UTC on the day after the items fall due
    assert reminders.collect_standings(before) == {}
    assert reminders.collect_standings(world.t0 - HOUR * 20) == {}  # the evening of the due day
    assert go(world, -timedelta(minutes=1))["emails"] == []
    just_after = go(world, timedelta(minutes=1))
    assert {e["name"] for e in just_after["emails"]} >= {"Sam Sales", "Max Manager"}
    assert all(e["step"] == 1 for e in just_after["emails"])


def test_an_item_due_yesterday_gets_step_one_today(world):
    only(world, "sales")
    for ob in PersonObligation.query.filter_by(member_id=world.people["sales"].id).all():
        ob.created_at = datetime.now(timezone.utc) - timedelta(days=1)
    db.session.commit()
    today_noon = datetime.combine(datetime.now(timezone.utc).date(), dtime(12, 0), tzinfo=timezone.utc)
    assert world.people["sales"].id not in reminders.collect_standings(today_noon - timedelta(minutes=1))
    standing = reminders.collect_standings(today_noon + HOUR)[world.people["sales"].id]
    assert standing.start == today_noon


def test_a_review_starts_at_the_later_of_the_grace_moment_and_a_day_after_the_submission(world):
    only(world, "manager", "sales")
    submit_pending(world, "sales", when=world.t0 + 5 * HOUR)
    review = reminders.collect_standings(world.t0 + 30 * HOUR)[world.people["manager"].id].reviews[0]
    assert review.since == world.t0 + 29 * HOUR and reminders.grace_start(review.due_at) == world.t0
    ob = obligation(world.people["sales"], "mfa", "crm")
    moment = service.as_utc(ob.due_at) + timedelta(seconds=1)  # the due day itself, an instant after the due time
    state = service.evaluate(ob, db.session.get(PersonRequirement, "mfa"), world.people["sales"], moment)
    assert service.is_overdue(state, moment)  # the rollup still counts it overdue
    names = [e.name for s in reminders.collect_standings(moment).values() for e in s.entries]
    assert "Multi-factor authentication (crm)" not in names  # the reminders wait for 12:00 UTC the next day
    later = reminders.collect_standings(reminders.grace_start(ob.due_at))
    assert "Multi-factor authentication (crm)" in [e.name for s in later.values() for e in s.entries]


# --- N1: slow email never starves the hourly post ---

class FakeClock:
    def __init__(self):
        self.t = 0.0

    def monotonic(self):
        return self.t


def test_slow_ses_never_starves_the_discord_post_and_a_deferral_ages_into_failing(world, monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(reminders, "time", clock)
    order = []

    def slow_email(sender, to_address, subject, body):
        order.append("email")
        clock.t += 31  # a hung SES call (timeouts) costs half the 60 second budget
        raise RuntimeError("timeout")

    def post(url, content):
        order.append("post")
        world.transport.posts.append({"url": url, "content": content})

    def at(offset):
        return reminders.run(now=world.t0 + offset, send_email=slow_email, post_discord=post, budget_seconds=60)

    first = at(HOUR)
    statuses = [e["status"] for e in first["emails"]]
    assert statuses.count("failed") == 2 and statuses.count("deferred") == 2 and first["budget_exhausted"] is True
    rows = PeopleReminderSend.query.filter_by(step=1).all()
    assert len(rows) == 4 and {r.error_class for r in rows} == {"RuntimeError", "BudgetDeferred"}  # all recorded
    at(25 * HOUR)  # step one failed or deferred for a day: step two is attempted
    aaron = team_service.create_member("Aaron Arrival", "aaron@example.com", "member",
                                       person={"job_role": "sales", "manager_id": world.people["manager"].id,
                                               "start_date": "2026-01-01"}, actor=team_service.OPERATOR)
    service.reconcile()
    db.session.commit()
    order.clear()
    third = at(49 * HOUR)
    assert third["discord"]["status"] == "sent" and order[0] == "post"  # the post goes before any email
    text = world.transport.posts[-1]["content"]
    for name in ("Ada Admin", "Max Manager", "Sam Sales", "Eve Engineer"):
        assert f"- {name}: " in text
    assert text.count("(email failing)") == 4 and "Aaron Arrival" not in text
    assert aaron.id not in {n["recipient_id"] for n in third["discord"]["named"]}


# --- N3: a name is posted once in an hour, whatever changes between retries ---

def test_a_retry_in_the_hour_posts_only_the_names_not_yet_posted(world, monkeypatch):
    many_named(world, monkeypatch)
    world.transport.fail_post_at = 1
    first = go(world, 49 * HOUR)
    assert first["discord"]["status"] == "failed"
    posted_first = set(PeopleReminderSend.query.one().posted_ids)
    assert posted_first
    team_service.create_member("Aaron Arrival", "aaron@example.com", "member",
                               person={"job_role": "sales", "manager_id": world.people["manager"].id,
                                       "start_date": "2026-01-01"}, actor=team_service.OPERATOR)
    service.reconcile()
    db.session.commit()
    second = go(world, 49 * HOUR + timedelta(minutes=10))
    assert second["discord"]["status"] == "sent"
    text = "\n".join(p["content"] for p in world.transport.posts)
    for name in ("Ada Admin", "Max Manager", "Sam Sales", "Eve Engineer", "Aaron Arrival"):
        assert text.count(f"- {name}: ") == 1, name
    assert text.count("@everyone") == 1


# --- item 7: a reviewer has a day ---

def test_a_waiting_review_starts_the_reviewers_escalation_a_day_after_the_submission(world):
    only(world, "manager", "sales")
    submit_pending(world, "sales", when=world.t0)
    reviewer = world.people["manager"].id
    early = reminders.collect_standings(world.t0 + 24 * HOUR - timedelta(minutes=1)).get(reviewer)
    assert early is None or early.reviews == []
    due = reminders.collect_standings(world.t0 + 24 * HOUR)[reviewer]
    assert due.reviews[0].since == world.t0 + 24 * HOUR


def test_the_clock_waits_for_the_end_of_the_due_day_everywhere_on_earth():
    assert reminders.grace_start(datetime(2026, 5, 1, 0, 0, tzinfo=timezone.utc)) == datetime(2026, 5, 2, 12, 0, tzinfo=timezone.utc)
    assert reminders.grace_start(datetime(2026, 5, 1, 23, 59, tzinfo=timezone.utc)) == datetime(2026, 5, 2, 12, 0, tzinfo=timezone.utc)
