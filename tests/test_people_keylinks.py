"""Single-use key links: issuing, the email, claiming, the admin rule, yearly re-keying and the resend."""

import logging
import re
from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from app.config import TestConfig
from app.models import PeopleKeyClaim, TeamMember, db
from app.services import people_keylinks as keylinks
from app.services import people_reminders as reminders
from app.services import people_service as service
from app.services import scheduler, team_service
from tests.conftest import login, raw_client
from tests.people_support import add_policy, add_tests, load_requirements, make_world

SENDER = "compliance@example.com"
BASE = "https://portal.example.com"
TOKEN = re.compile(r"/people/claim#(\S+)")


class Mailbox:
    """Replaces the SES transport: records each message."""

    def __init__(self):
        self.sent, self.error = [], None

    def __call__(self, sender, to, subject, body):
        if self.error:
            raise self.error
        self.sent.append({"sender": sender, "to": to, "subject": subject, "body": body})

    def last_token(self):
        return TOKEN.search(self.sent[-1]["body"]).group(1)


@pytest.fixture
def world(monkeypatch):
    monkeypatch.setenv("PEOPLE_REMINDER_EMAIL_FROM", SENDER)
    monkeypatch.setenv("PORTAL_BASE_URL", BASE + "/")
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        load_requirements(None)
        add_tests()
        add_policy()
        app.people = make_world()
        service.reconcile()
        db.session.commit()
        app.mail = Mailbox()
        monkeypatch.setattr(reminders, "_send_email", app.mail)
        monkeypatch.setattr(keylinks, "_spawn", lambda job: job())  # the resend's background work runs inline
        yield app
        db.session.remove()
        db.drop_all()


def admin_headers(member):
    return {"X-API-Key": member.issued_api_key, "Accept": "text/html"}


def issue(world, member_key="sales", actor="admin"):
    """The admin issues ``member_key`` a link through the Team Members page; returns the response."""
    client = world.test_client()
    return client.post(f"/admin/team/{world.people[member_key].id}/regenerate-key",
                       headers=admin_headers(world.people[actor]))


def claim(client, token, **extra):
    return client.post("/people/claim", json={"token": token, **extra})


# --- A1, A2: issuing shows no key and emails a link ---

def test_the_admin_page_shows_no_key_and_emails_a_link(world):
    sales = world.people["sales"]
    old_key = sales.issued_api_key
    response = issue(world)
    assert response.status_code == 200
    page = response.get_data(as_text=True)
    assert "issued-key-value" not in page and old_key not in page
    assert "single-use key link was emailed" in page
    member = db.session.get(TeamMember, sales.id)
    assert not member.has_usable_key and member.key_rotation_required
    assert team_service.find_by_api_key(old_key) is None  # the current key stopped at once
    mail = world.mail.sent[-1]
    assert mail["sender"] == SENDER and mail["to"] == sales.email
    token = world.mail.last_token()
    assert f"{BASE}/people/claim#{token}" in mail["body"] and len(token) >= 43  # 32 bytes, URL-safe
    assert "expires on" in mail["body"] and "Security Officer" in mail["body"] and "Ada Admin" in mail["body"]
    assert "Trust Portal" in mail["body"]
    claim_row = PeopleKeyClaim.query.one()
    assert claim_row.token_hash == keylinks.hash_token(token) and token not in repr(claim_row.__dict__)
    assert claim_row.sent_at is not None and claim_row.claimed_at is None
    assert keylinks._aware(claim_row.expires_at) - keylinks._aware(claim_row.sent_at) == timedelta(hours=24)


def test_a_new_person_has_no_key_until_the_link_is_claimed(world):
    client = world.test_client()
    response = client.post("/admin/team", headers=admin_headers(world.people["admin"]), data={
        "name": "Una New", "email": "una@example.com", "role": "member", "job_role": "sales"})
    assert response.status_code == 200 and b"issued-key-value" not in response.data
    una = TeamMember.query.filter_by(email="una@example.com").one()
    assert not una.has_usable_key
    token = world.mail.last_token()
    assert world.mail.sent[-1]["to"] == "una@example.com"
    result = claim(raw_client(world), token)
    assert result.status_code == 200 and team_service.find_by_api_key(result.get_json()["api_key"]).id == una.id


def test_the_team_page_for_a_person_issues_a_link_not_a_key(world):
    sales = world.people["sales"]
    client = world.test_client()
    response = client.post(f"/admin/people/{sales.id}/api-key", headers=admin_headers(world.people["admin"]))
    assert response.status_code == 200
    page = response.get_data(as_text=True)
    assert "issued-key-value" not in page and "single-use key link was emailed" in page
    assert "Key link: sent" in page and "not claimed" in page
    assert len(world.mail.sent) == 1


def test_a_reissue_replaces_the_earlier_unclaimed_link(world):
    issue(world)
    first = world.mail.last_token()
    issue(world)
    second = world.mail.last_token()
    assert first != second
    client = raw_client(world)
    assert claim(client, first).status_code == 410
    assert claim(client, second).status_code == 200
    rows = PeopleKeyClaim.query.order_by(PeopleKeyClaim.created_at).all()
    assert rows[0].invalidated_at is not None and rows[1].claimed_at is not None


def test_agents_and_report_keys_still_get_a_key_on_the_page(world):
    bot = team_service.create_member("Bot", "bot@example.com", "agent", actor=team_service.OPERATOR)
    client = world.test_client()
    page = client.post(f"/admin/team/{bot.id}/regenerate-key", headers=admin_headers(world.people["admin"]))
    assert b"issued-key-value" in page.data
    reviewer = team_service.create_member("Rev", "rev@example.com", "client", actor=team_service.OPERATOR)
    assert team_service.reissue_report_access_key(reviewer.id, actor=team_service.OPERATOR).issued_api_key


def test_only_a_human_admin_issues_a_link_and_not_to_another_admin(world):
    sales = world.people["sales"]
    bot = team_service.create_member("Bot", "bot@example.com", "agent", is_compliance_admin=True,
                                     actor=team_service.OPERATOR)
    client = world.test_client()
    denied = client.post(f"/admin/team/{sales.id}/regenerate-key", headers=admin_headers(bot))
    assert denied.status_code == 403 and not world.mail.sent
    assert team_service.find_by_api_key(sales.issued_api_key) is not None  # nothing changed
    other = team_service.create_member("Bea Admin", "bea@example.com", "human", is_compliance_admin=True,
                                       actor=team_service.OPERATOR)
    refused = client.post(f"/admin/team/{other.id}/regenerate-key", headers=admin_headers(world.people["admin"]))
    assert refused.status_code == 403 and team_service.find_by_api_key(other.issued_api_key) is not None


# --- A3: claiming ---

def test_a_get_never_consumes_the_link_and_a_post_does_once(world):
    issue(world)
    token = world.mail.last_token()
    client = raw_client(world)
    for url in ("/people/claim", f"/people/claim?token={token}", f"/people/claim/{token}"):
        client.get(url)
    row = PeopleKeyClaim.query.one()
    assert row.claimed_at is None
    page = client.get("/people/claim")
    assert page.status_code == 200 and b"Show my key" in page.data and b"claim.js" in page.data
    assert "Set-Cookie" not in page.headers  # a public page sets no cookie
    first = claim(client, token)
    body = first.get_json()
    assert first.status_code == 200 and first.headers["Cache-Control"] == "no-store"
    assert team_service.find_by_api_key(body["api_key"]).id == world.people["sales"].id
    assert body["orientation_url"].endswith("/people/orientation")
    assert claim(client, token).status_code == 410  # single use
    assert client.get("/me", headers={"Accept": "text/html"}).status_code == 200  # the claim signed them in
    member = db.session.get(TeamMember, world.people["sales"].id)
    assert member.has_usable_key and not member.key_rotation_required


def test_unknown_used_and_expired_links_get_one_neutral_message(world):
    issue(world)
    token = world.mail.last_token()
    client = raw_client(world)
    messages = {claim(client, "x" * 43).get_json()["error"], claim(client, "").get_json()["error"],
                client.post("/people/claim", data="not json", content_type="text/plain").get_json()["error"]}
    row = PeopleKeyClaim.query.one()
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.session.commit()
    messages.add(claim(client, token).get_json()["error"])
    assert messages == {keylinks.NEUTRAL_REFUSAL} and "Security Officer" in keylinks.NEUTRAL_REFUSAL
    assert db.session.get(TeamMember, world.people["sales"].id).has_usable_key is False


def test_a_claim_is_refused_when_a_key_was_issued_another_way(world):
    issue(world)
    token = world.mail.last_token()
    team_service.regenerate_key(world.people["sales"].id, actor=team_service.OPERATOR)  # the operator path
    assert claim(raw_client(world), token).status_code == 410  # the earlier link ended with it
    assert PeopleKeyClaim.query.one().invalidated_at is not None


def test_a_lost_race_consumes_nothing(world, monkeypatch):
    issue(world)
    token = world.mail.last_token()
    row = PeopleKeyClaim.query.one()
    monkeypatch.setattr(keylinks, "is_open", lambda *a, **k: True)  # both requests passed the read ...
    row.claimed_at = datetime.now(timezone.utc)  # ... but the other one already consumed the link
    db.session.commit()
    assert keylinks.claim(token).refusal == "neutral"
    assert not db.session.get(TeamMember, world.people["sales"].id).has_usable_key


def test_claims_are_rate_limited_per_address(world):
    client = raw_client(world)
    codes = [claim(client, "x" * 43).status_code for _ in range(12)]
    assert codes[:10] == [410] * 10 and codes[-1] == 429


def test_the_token_reaches_no_log_and_no_stored_text(world, caplog):
    caplog.set_level(logging.DEBUG)
    issue(world)
    token = world.mail.last_token()
    client = raw_client(world)
    body = claim(client, token).get_json()
    for record in caplog.records:
        assert token not in record.getMessage() and body["api_key"] not in record.getMessage()
    row = PeopleKeyClaim.query.one()
    assert token not in " ".join(str(v) for v in vars(row).values())


# --- A4: an admin's claim needs the previous key ---

def test_an_admins_claim_needs_the_previous_key(world):
    admin = world.people["admin"]
    previous = admin.issued_api_key
    result = keylinks.issue_and_deliver(admin, actor=team_service.OPERATOR, send_email=world.mail)
    token = world.mail.last_token()
    assert result["delivery"] == "email" and "previous key" in world.mail.sent[-1]["body"]
    client = raw_client(world)
    missing = claim(client, token)
    assert missing.status_code == 403 and missing.get_json()["previous_key_required"] is True
    assert claim(client, token, previous_key="wrong").status_code == 403
    assert PeopleKeyClaim.query.one().claimed_at is None  # the token is still open
    ok = claim(client, token, previous_key=previous)
    assert ok.status_code == 200 and team_service.find_by_api_key(ok.get_json()["api_key"]).id == admin.id


def test_five_wrong_previous_keys_lock_an_admins_link_for_a_while(world):
    admin = world.people["admin"]
    previous = admin.issued_api_key
    keylinks.issue_and_deliver(admin, actor=team_service.OPERATOR, send_email=world.mail)
    token = world.mail.last_token()
    client = raw_client(world)
    for _ in range(5):
        assert claim(client, token, previous_key="wrong").status_code == 403
    assert claim(client, token, previous_key="wrong").status_code == 429  # locked, not burned
    assert PeopleKeyClaim.query.one().invalidated_at is None
    assert claim(client, token, previous_key=previous).status_code == 200  # the correct key still succeeds


def test_an_admin_without_a_key_is_never_re_keyed_by_a_link(world):
    admin = world.people["admin"]
    admin.set_key_digest(None)
    db.session.commit()
    with pytest.raises(keylinks.KeyLinkError):
        keylinks.issue_link(admin, actor=team_service.OPERATOR)


def test_a_second_link_for_an_admin_keeps_the_previous_key_check(world):
    admin = world.people["admin"]
    previous = admin.issued_api_key
    keylinks.issue_and_deliver(admin, actor=team_service.OPERATOR, send_email=world.mail)
    keylinks.issue_and_deliver(admin, actor=team_service.OPERATOR, send_email=world.mail)  # the key is already gone
    token = world.mail.last_token()
    assert claim(raw_client(world), token, previous_key=previous).status_code == 200


# --- A5, A6: the admin pages, email off, email failing ---

def test_the_admin_pages_show_sent_expires_and_claimed(world):
    issue(world)
    token = world.mail.last_token()
    client = world.test_client()
    page = client.get("/admin/team", headers=admin_headers(world.people["admin"])).get_data(as_text=True)
    assert "sent" in page and "not claimed" in page and "Send a new link" in page
    claim(raw_client(world), token)
    page = client.get("/admin/team", headers=admin_headers(world.people["admin"])).get_data(as_text=True)
    assert "claimed" in page and "claimed 20" in page


def test_without_a_sender_the_admin_gets_the_link_once_and_never_the_key(world, monkeypatch):
    monkeypatch.delenv("PEOPLE_REMINDER_EMAIL_FROM")
    response = issue(world)
    page = response.get_data(as_text=True)
    link = re.search(r'id="key-link">([^<]+)<', page).group(1)
    assert link.startswith(BASE + "/people/claim#") and not world.mail.sent
    assert "issued-key-value" in page and "shown only once" in page
    assert PeopleKeyClaim.query.one().delivery == "link"
    token = link.split("#", 1)[1]
    assert claim(raw_client(world), token).status_code == 200
    assert link not in world.test_client().get(
        "/admin/team", headers=admin_headers(world.people["admin"])).get_data(as_text=True)


def test_a_failed_email_is_recorded_and_shows_no_key(world):
    world.mail.error = RuntimeError("ses down")
    page = issue(world).get_data(as_text=True)
    assert "could not be sent" in page and "issued-key-value" not in page
    row = PeopleKeyClaim.query.one()
    assert row.sent_at is None and row.send_error == "RuntimeError"
    world.mail.error = None
    issue(world)
    assert PeopleKeyClaim.query.filter(PeopleKeyClaim.sent_at.isnot(None)).count() == 1


# --- C: yearly re-keying and the resend ---

@pytest.fixture
def yearly(world):
    items = [{"id": "orientation", "name": "Security awareness orientation", "phase": "onboarding",
              "kind": "orientation", "subject": "once", "renew": {"every_days": 365}, "due": {"days_after_start": 0}}]
    load_requirements(items)
    service.reconcile()
    db.session.commit()
    return world


def complete_orientation(member, at=None):
    from app.services import people_orientation

    people_orientation.ensure_obligation(member)
    rendered = people_orientation.render()
    submission = people_orientation.complete(member, rendered.sha256, set(range(len(rendered.sections))), True)
    if at is not None:
        submission.submitted_at = at
        submission.valid_until = at + timedelta(days=365)
    db.session.commit()
    return submission


def test_the_yearly_rekey_deactivates_the_key_and_emails_a_link_once_per_renewal(yearly):
    sales = yearly.people["sales"]
    now = datetime.now(timezone.utc)
    complete_orientation(sales, at=now - timedelta(days=366))  # the renewal period (365 days) ended yesterday
    assert keylinks.yearly_rekey(now - timedelta(days=3), send_email=yearly.mail)["rekeyed"] == 0
    report = keylinks.yearly_rekey(now, send_email=yearly.mail)
    assert report["rekeyed"] == 1 and yearly.mail.sent[-1]["to"] == sales.email
    assert "renewed every year" in yearly.mail.sent[-1]["body"]
    member = db.session.get(TeamMember, sales.id)
    assert not member.has_usable_key and team_service.find_by_api_key(sales.issued_api_key) is None
    assert PeopleKeyClaim.query.filter_by(kind="yearly").count() == 1
    assert keylinks.yearly_rekey(now + timedelta(hours=2), send_email=yearly.mail)["rekeyed"] == 0
    assert len(yearly.mail.sent) == 1
    # after the claim the gate sends the person through the orientation first
    result = claim(raw_client(yearly), yearly.mail.last_token())
    assert result.status_code == 200
    client = yearly.test_client()
    new_key = result.get_json()["api_key"]
    gated = client.get("/api/me/obligations", headers={"X-API-Key": new_key})
    assert gated.status_code == 403 and gated.get_json()["error"] == "complete the security awareness orientation first"
    # the claim does not repeat the yearly link for the same completion
    assert keylinks.yearly_rekey(now + timedelta(days=2), send_email=yearly.mail)["rekeyed"] == 0
    assert PeopleKeyClaim.query.filter_by(kind="yearly").count() == 1


def test_a_renewal_after_the_new_completion_rekeys_again_a_year_later(yearly):
    sales = yearly.people["sales"]
    complete_orientation(sales, at=datetime.now(timezone.utc) - timedelta(days=400))
    assert keylinks.yearly_rekey(send_email=yearly.mail)["rekeyed"] == 1
    claim(raw_client(yearly), yearly.mail.last_token())
    complete_orientation(db.session.get(TeamMember, sales.id))
    later = datetime.now(timezone.utc) + timedelta(days=366)
    assert keylinks.yearly_rekey(later, send_email=yearly.mail)["rekeyed"] == 1


def test_people_without_a_completion_or_a_key_are_not_rekeyed(yearly):
    assert keylinks.yearly_rekey(datetime.now(timezone.utc) + timedelta(days=900), send_email=yearly.mail) \
        ["rekeyed"] == 0


def test_the_resend_answers_the_same_for_every_address_and_sends_only_when_due(yearly):
    sales, engineer = yearly.people["sales"], yearly.people["engineer"]
    complete_orientation(sales, at=datetime.now(timezone.utc) - timedelta(days=400))
    keylinks.yearly_rekey(send_email=yearly.mail)
    before = len(yearly.mail.sent)
    client = yearly.test_client()
    answers = set()
    for address in (sales.email, engineer.email, "nobody@example.com", "", "SALES@example.com"):
        page = client.post("/people/claim/resend", data={"email": address}).get_data(as_text=True)
        answers.add(re.search(r'id="claim-resend-notice"[^>]*>\s*(.*?)\s*</div>', page, re.S).group(1))
    assert len(answers) == 1
    assert len(yearly.mail.sent) == before  # the link sent a moment ago is still open: nothing is replaced
    PeopleKeyClaim.query.update({"sent_at": datetime.now(timezone.utc) - timedelta(hours=2)})
    db.session.commit()
    for address in (engineer.email, "nobody@example.com", sales.email, "SALES@example.com"):
        client.post("/people/claim/resend", data={"email": address})
    assert len(yearly.mail.sent) == before + 1  # only the re-keyed person got one (the hour limit stopped the repeat)
    assert yearly.mail.sent[-1]["to"] == sales.email


def test_the_resend_is_limited_to_one_an_hour_and_five_a_day(yearly):
    sales = yearly.people["sales"]
    complete_orientation(sales, at=datetime.now(timezone.utc) - timedelta(days=400))
    keylinks.yearly_rekey(send_email=yearly.mail)
    start = datetime.now(timezone.utc)
    sent = len(yearly.mail.sent)
    for hours in range(2, 12, 2):
        keylinks.resend_link(sales.email, send_email=yearly.mail, now=start + timedelta(hours=hours))
    assert len(yearly.mail.sent) - sent == 5
    keylinks.resend_link(sales.email, send_email=yearly.mail, now=start + timedelta(hours=13))
    assert len(yearly.mail.sent) - sent == 5  # five a day
    keylinks.resend_link(sales.email, send_email=yearly.mail, now=start + timedelta(hours=26))
    assert len(yearly.mail.sent) - sent == 6


def test_the_resend_never_serves_a_person_an_admin_rekeyed_or_one_with_a_key(world):
    sales = world.people["sales"]
    keylinks.resend_link(sales.email, send_email=world.mail)  # has a key
    issue(world)  # deactivated by an admin, not by the yearly re-keying
    count = len(world.mail.sent)
    keylinks.resend_link(sales.email, send_email=world.mail)
    assert len(world.mail.sent) == count
    page = raw_client(world).get("/people/login").get_data(as_text=True)
    assert "My key stopped working: email me a new link" in page


def test_the_yearly_job_is_registered_with_the_scheduler(world):
    keylinks.register()
    assert "people_key_links" in {task.name for task in scheduler.periodic_tasks()}
    keylinks._periodic_run(world)
    scheduler.unregister_periodic("people_key_links")


def test_expired_links_are_marked_by_the_hourly_job(world):
    issue(world)
    now = datetime.now(timezone.utc)
    assert keylinks.yearly_rekey(now + timedelta(hours=25), send_email=world.mail)["expired"] == 1
    assert PeopleKeyClaim.query.one().expired_at is not None
    assert keylinks.summaries([world.people["sales"].id])[world.people["sales"].id]["state"] == "expired"


# --- the people API issues links, never keys ---

def api(world, member_key="admin"):
    return {"X-API-Key": world.people[member_key].issued_api_key}


def test_the_api_creates_a_person_with_an_emailed_link_and_no_key(world):
    response = world.test_client().post("/api/people", headers=api(world), json={
        "name": "Nia New", "email": "nia@example.com", "job_role": "sales"})
    body = response.get_json()
    assert response.status_code == 201 and "api_key" not in body
    status = body["key_link"]
    assert status["delivery"] == "email" and status["state"] == "sent" and status["link"] is None
    assert status["sent_at"] and status["expires_at"] and status["email_error"] is None
    nia = TeamMember.query.filter_by(email="nia@example.com").one()
    assert not nia.has_usable_key and world.mail.sent[-1]["to"] == "nia@example.com"
    assert claim(raw_client(world), world.mail.last_token()).status_code == 200


def test_the_api_reissue_deactivates_the_key_and_returns_status_only(world):
    sales = world.people["sales"]
    response = world.test_client().post(f"/api/people/{sales.id}/api-key", headers=api(world))
    body = response.get_json()
    assert response.status_code == 200 and "api_key" not in body and body["key_link"]["state"] == "sent"
    assert team_service.find_by_api_key(sales.issued_api_key) is None
    assert len(world.mail.sent) == 1 and world.mail.last_token() not in response.get_data(as_text=True)


def test_the_api_without_email_returns_the_link_once_and_never_a_key(world, monkeypatch):
    monkeypatch.delenv("PEOPLE_REMINDER_EMAIL_FROM")
    sales = world.people["sales"]
    body = world.test_client().post(f"/api/people/{sales.id}/api-key", headers=api(world)).get_json()
    link = body["key_link"]
    assert link["delivery"] == "link" and link["link"].startswith(BASE + "/people/claim#") and "api_key" not in body
    assert claim(raw_client(world), link["link"].split("#", 1)[1]).status_code == 200


def test_the_api_reissue_for_an_admin_needs_the_previous_key_and_a_failed_email_is_reported(world):
    admin = world.people["admin"]
    previous = admin.issued_api_key
    world.mail.error = RuntimeError("ses down")
    body = world.test_client().post(f"/api/people/{admin.id}/api-key", headers={"X-API-Key": previous}).get_json()
    assert body["key_link"]["state"] == "email failed" and body["key_link"]["email_error"] == "RuntimeError"
    world.mail.error = None
    keylinks.issue_and_deliver(db.session.get(TeamMember, admin.id), actor=team_service.OPERATOR, send_email=world.mail)
    assert claim(raw_client(world), world.mail.last_token()).status_code == 403  # the previous key is required
    gone = TeamMember.query.get(admin.id)
    gone.set_key_digest(None)
    PeopleKeyClaim.query.update({"previous_key_hash": None})
    db.session.commit()
    refused = world.test_client().post(f"/api/people/{world.people['sales'].id}/api-key", headers={"X-API-Key": previous})
    assert refused.status_code == 401


def test_the_api_refuses_a_link_for_a_deactivated_person(world):
    sales = world.people["sales"]
    team_service.deactivate_member(sales.id, actor=world.people["admin"])
    response = world.test_client().post(f"/api/people/{sales.id}/api-key", headers=api(world))
    assert response.status_code == 409 and "active" in response.get_json()["error"]


# --- the yearly re-keying on demand ---

def test_rekey_api_dry_run_reports_ids_and_writes_nothing(yearly):
    sales = yearly.people["sales"]
    complete_orientation(sales, at=datetime.now(timezone.utc) - timedelta(days=366))
    complete_orientation(yearly.people["admin"], at=datetime.now(timezone.utc) - timedelta(days=1))
    admin_headers_ = {"X-API-Key": yearly.people["admin"].issued_api_key}
    client = yearly.test_client()
    dry = client.post("/api/people/rekey", headers=admin_headers_, json={"dry_run": True}).get_json()
    assert dry == {"dry_run": True, "would_rekey": 1, "person_ids": [sales.id], "skipped_no_email": 0,
                   "skipped_last_admin": 0, "deferred": 0, "would_retry": 0, "given_up": 0}
    assert PeopleKeyClaim.query.count() == 0 and not yearly.mail.sent
    assert db.session.get(TeamMember, sales.id).has_usable_key
    real = client.post("/api/people/rekey", headers=admin_headers_, json={}).get_json()
    assert real["rekeyed"] == 1 and PeopleKeyClaim.query.filter_by(kind="yearly").count() == 1
    assert len(yearly.mail.sent) == 1
    assert client.post("/api/people/rekey", headers=admin_headers_).get_json()["rekeyed"] == 0


def test_rekey_api_is_for_human_admins_and_validates_the_body(yearly):
    admin_headers_ = {"X-API-Key": yearly.people["admin"].issued_api_key}
    client = yearly.test_client()
    complete_orientation(yearly.people["admin"])
    assert client.post("/api/people/rekey", headers={"X-API-Key": yearly.people["sales"].issued_api_key}).status_code in (401, 403)
    bot = team_service.create_member("Bot", "bot@example.com", "agent", is_compliance_admin=True,
                                     actor=team_service.OPERATOR)
    assert client.post("/api/people/rekey", headers={"X-API-Key": bot.issued_api_key}).status_code == 403
    assert client.post("/api/people/rekey", headers=admin_headers_, json=[1]).status_code == 400
    assert client.post("/api/people/rekey", headers=admin_headers_, json={"dry_run": "yes"}).status_code == 400


def test_without_a_sender_the_yearly_job_re_keys_nobody(yearly, monkeypatch):
    sales = yearly.people["sales"]
    complete_orientation(sales, at=datetime.now(timezone.utc) - timedelta(days=366))
    monkeypatch.delenv("PEOPLE_REMINDER_EMAIL_FROM")
    assert keylinks.yearly_rekey(dry_run=True)["skipped_no_email"] == 1
    report = keylinks.yearly_rekey()
    assert report["rekeyed"] == 0 and report["skipped_no_email"] == 1
    assert db.session.get(TeamMember, sales.id).has_usable_key and PeopleKeyClaim.query.count() == 0
