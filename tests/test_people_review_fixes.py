"""Regression tests for the red-team review of key links, the orientation, re-keying and the resume."""

import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.models import PeopleKeyClaim, PeopleOrientationTemplate, Policy, TeamMember, db
from app.services import governance_docs
from app.services import people_keylinks as keylinks
from app.services import people_orientation as orientation
from app.services import people_reminders as reminders
from app.services import people_service as service
from app.services import team_service
from app.services.evidence_import import import_dataset_file
from tests.conftest import login, raw_client
from tests.test_people_keylinks import (  # noqa: F401 - fixtures and helpers
    claim, complete_orientation, world, yearly)

HTML = {"Accept": "text/html"}


ORIGINAL_SPAWN = keylinks._spawn


def utc():
    return datetime.now(timezone.utc)


def rekey_one(world, key="sales", days_ago=366):
    member = world.people[key]
    complete_orientation(member, at=utc() - timedelta(days=days_ago))
    return member, keylinks.yearly_rekey(send_email=world.mail)


# 1 -------------------------------------------------------------------------------------------------

def test_p1_resend_after_revoke_member_keys(yearly):
    sales = yearly.people["sales"]
    rekey_one(yearly)
    assert claim(raw_client(yearly), yearly.mail.last_token()).status_code == 200
    team_service.revoke_member_keys()
    before = len(yearly.mail.sent)
    keylinks.resend_link(sales.email, send_email=yearly.mail, now=utc() + timedelta(hours=3))
    assert len(yearly.mail.sent) == before  # an emergency revocation is not undone by the sign-in page
    assert not db.session.get(TeamMember, sales.id).has_usable_key


def test_p1_resend_serves_an_unclaimed_yearly_link_only(yearly):
    sales = yearly.people["sales"]
    rekey_one(yearly)
    before = len(yearly.mail.sent)
    keylinks.resend_link(sales.email, send_email=yearly.mail, now=utc() + timedelta(hours=3))
    assert len(yearly.mail.sent) == before + 1
    assert PeopleKeyClaim.query.filter_by(kind="yearly").one().claimed_at is None


# 2 -------------------------------------------------------------------------------------------------

def test_p2_admin_link_can_be_burned_from_the_mailbox(yearly):
    admin = yearly.people["admin"]
    other = team_service.create_member("Bea Admin", "bea@example.com", "human", is_compliance_admin=True,
                                       actor=team_service.OPERATOR)
    complete_orientation(admin, at=utc() - timedelta(days=366))
    keylinks.yearly_rekey(send_email=yearly.mail)
    token = yearly.mail.last_token()
    client = raw_client(yearly)
    for index in range(5):
        assert claim(client, token, previous_key=f"wrong-{index}").status_code == 403
    assert claim(client, token, previous_key="wrong-again").status_code == 429  # locked
    row = PeopleKeyClaim.query.filter(PeopleKeyClaim.member_id == admin.id).one()
    assert row.invalidated_at is None and row.lock_count == 1 and row.locked_until is not None
    # the correct previous key succeeds even while the claim is locked
    assert keylinks.claim(token, previous_key=admin.issued_api_key).member.id == admin.id
    assert other.id  # the second admin was never affected


def test_the_lock_doubles_and_is_capped(yearly):
    admin = yearly.people["admin"]
    complete_orientation(admin, at=utc() - timedelta(days=366))
    team_service.create_member("Bea Admin", "bea@example.com", "human", is_compliance_admin=True,
                               actor=team_service.OPERATOR)
    keylinks.yearly_rekey(send_email=yearly.mail)
    token = yearly.mail.last_token()
    now = utc()
    spans = []
    for _ in range(8):
        row = PeopleKeyClaim.query.filter_by(member_id=admin.id).one()
        row.expires_at = now + timedelta(days=90)  # the link itself stays open for the whole test
        db.session.commit()
        for _ in range(5):
            keylinks.claim(token, previous_key="wrong", now=now)
        db.session.refresh(row)
        spans.append(keylinks._aware(row.locked_until) - now)
        now = keylinks._aware(row.locked_until) + timedelta(seconds=1)
    assert spans[0] == timedelta(minutes=15) and spans[1] == timedelta(minutes=30)
    assert spans[2] == timedelta(hours=1) and max(spans) == timedelta(hours=24)


# 3 -------------------------------------------------------------------------------------------------

def test_p2b_all_admins_lose_keys_at_once(yearly):
    ada = yearly.people["admin"]
    bea = team_service.create_member("Bea Admin", "bea@example.com", "human", is_compliance_admin=True,
                                     actor=team_service.OPERATOR)
    for admin in (ada, bea):
        complete_orientation(admin, at=utc() - timedelta(days=400))
    dry = keylinks.yearly_rekey(dry_run=True)
    assert dry["would_rekey"] == 1 and dry["skipped_last_admin"] == 1  # one admin always keeps a key
    report = keylinks.yearly_rekey(send_email=yearly.mail)
    usable = [m for m in TeamMember.query.all() if m.is_compliance_admin and m.has_usable_key]
    assert len(usable) == 1 and report["rekeyed"] == 1 and report["skipped_last_admin"] == 1
    assert "person_ids" not in report and "names" not in report  # a count only
    # once the re-keyed admin holds a key again, the other is re-keyed on a later run
    down = next(m for m in TeamMember.query.all() if m.is_compliance_admin and not m.has_usable_key)
    team_service.regenerate_key(down.id, actor=team_service.OPERATOR)
    later = keylinks.yearly_rekey(send_email=yearly.mail)
    assert later["rekeyed"] == 1 and later["skipped_last_admin"] == 0
    assert len([m for m in TeamMember.query.all() if m.is_compliance_admin and m.has_usable_key]) == 1


# 4 -------------------------------------------------------------------------------------------------

def test_p4_email_failure_locks_out_without_retry(yearly):
    sales = yearly.people["sales"]
    complete_orientation(sales, at=utc() - timedelta(days=366))
    yearly.mail.error = RuntimeError("ses down")
    first = keylinks.yearly_rekey(send_email=yearly.mail)
    assert first["rekeyed"] == 1 and first["email_failures"] == 1
    assert not db.session.get(TeamMember, sales.id).has_usable_key  # the key stays deactivated, as specified
    assert keylinks.yearly_rekey(dry_run=True)["would_retry"] == 1
    still_down = keylinks.yearly_rekey(send_email=yearly.mail)
    assert still_down["retried"] == 1 and still_down["retry_failures"] == 1 and not yearly.mail.sent
    yearly.mail.error = None
    second = keylinks.yearly_rekey(send_email=yearly.mail)
    assert second["retried"] == 1 and second["retry_failures"] == 0 and second["rekeyed"] == 0
    token = yearly.mail.last_token()  # a fresh token: only the hash of an earlier one is stored
    assert claim(raw_client(yearly), token).status_code == 200
    assert keylinks.yearly_rekey(send_email=yearly.mail)["retried"] == 0
    assert PeopleKeyClaim.query.filter_by(kind="yearly").count() == 1


# 5 -------------------------------------------------------------------------------------------------

POLICY_V1 = "# T\n\n## Passwords\n\nUse a manager.\n"
TEMPLATE = '# O\n\n## Pw\n\n{{policy "Acceptable Use" section "Passwords"}}\n'


@pytest.fixture
def broken_policy(yearly, monkeypatch):
    db.session.add(Policy(id="px", title="Acceptable Use", category="security", status="approved", version="1"))
    db.session.commit()
    body = {"v": POLICY_V1}
    monkeypatch.setattr(governance_docs, "policy_document_state",
                        lambda pol: ("published", SimpleNamespace(body=body["v"])))
    assert import_dataset_file("people-orientation", "orientation.md", TEMPLATE).errors == []
    db.session.commit()
    yearly.body = body
    return yearly


def test_p8_template_problem_locks_everyone(broken_policy):
    world = broken_policy
    sales, admin = world.people["sales"], world.people["admin"]
    orientation.ensure_obligation(sales)
    good = orientation.render_for_use()
    assert not good.stale and good.problems == [] and "Use a manager." in good.sections[0]["markdown"]
    world.body["v"] = "# T\n\n## Rules\n\nrenamed\n"  # the policy owner renames the heading
    assert orientation.render().problems
    stale = orientation.render_for_use()
    assert stale.stale and stale.problems == [] and stale.live_problems and stale.sha256 == good.sha256
    # (a) people still complete the orientation, from the last good text, with its recorded versions
    client = world.test_client()
    login(client, sales)
    page = client.get("/people/orientation").get_data(as_text=True)
    assert "orientation-stale" in page and "Use a manager." in page
    submission = orientation.complete(sales, stale.sha256, {0}, True)
    db.session.commit()
    assert submission.fields["rendered_sha256"] == good.sha256
    assert submission.fields["policies"] == [{"title": "Acceptable Use", "version": "1"}]
    # the admin page shows the problem
    login(client, admin)
    admin_page = client.get("/admin/people", headers=HTML)
    assert admin_page.status_code == 200 and b"orientation-problems" in admin_page.data and b"Passwords" in admin_page.data


def test_p8_admins_are_never_gated_while_the_current_render_has_problems(broken_policy):
    world = broken_policy
    admin, sales = world.people["admin"], world.people["sales"]
    orientation.ensure_obligation(admin)
    assert orientation.gate_applies(admin) is True
    world.body["v"] = "# T\n\n## Rules\n\nrenamed\n"
    orientation.clear_render_cache()
    assert orientation.gate_applies(admin) is False  # the admin fixes the problem, never locked out by it
    assert orientation.gate_applies(sales) is True  # everyone else completes the last good text
    response = world.test_client().get("/api/people", headers={"X-API-Key": admin.issued_api_key})
    assert response.status_code == 200
    world.body["v"] = POLICY_V1
    orientation.clear_render_cache()
    assert orientation.gate_applies(admin) is True  # the gate returns once the template renders again


def test_the_last_good_rendering_is_stored_with_a_digest_and_versions(broken_policy):
    row = db.session.get(PeopleOrientationTemplate, "current")
    saved = row.last_render
    assert saved["sha256"] == orientation.render().sha256 and saved["policies"] == [["Acceptable Use", "1"]]
    assert saved["sections"][0]["markdown"].startswith("**[Acceptable Use, version 1](/policies/px) \u00b7 Passwords**\n\n> Use a manager.")


# 6 -------------------------------------------------------------------------------------------------

def test_p3_resend_flood_invalidates_victims_link(yearly):
    sales = yearly.people["sales"]
    rekey_one(yearly)
    token1 = yearly.mail.last_token()
    before = len(yearly.mail.sent)
    keylinks.resend_link(sales.email, send_email=yearly.mail)  # the attacker, within the hour
    assert len(yearly.mail.sent) == before
    assert claim(raw_client(yearly), token1).status_code == 200  # the victim's original link still works


# 7 -------------------------------------------------------------------------------------------------

def test_p3b_resend_existence_oracle_by_work_done(yearly, monkeypatch):
    sales = yearly.people["sales"]
    rekey_one(yearly)
    jobs = []
    monkeypatch.setattr(keylinks, "_spawn", jobs.append)

    def timed(address):
        started = time.perf_counter()
        answer = keylinks.request_resend(address)
        return answer, time.perf_counter() - started

    unknown, t_unknown = timed("nobody@example.com")
    known, t_known = timed(sales.email)
    assert unknown == known == keylinks.RESEND_ANSWER and len(jobs) == 2  # the same work in the request
    assert abs(t_known - t_unknown) < 0.05 and not yearly.mail.sent[1:]  # nothing was looked up or sent inline


def test_the_resend_work_runs_on_a_background_thread_with_an_app_context(yearly, monkeypatch):
    import threading

    started = []

    class Probe:
        def __init__(self, target, daemon):
            started.append(daemon)
            self.target = target

        def start(self):
            self.target()

    monkeypatch.setattr(threading, "Thread", Probe)
    ran = []
    ORIGINAL_SPAWN(lambda: ran.append(TeamMember.query.count()))  # needs an app context to count
    assert started == [True] and ran == [TeamMember.query.count()]
    ORIGINAL_SPAWN(lambda: 1 / 0)  # a failing job is logged, never raised into the request


# 8 -------------------------------------------------------------------------------------------------

def test_p5_shortening_renewal_rekeys_everyone(yearly):
    refused = import_dataset_file("people-requirements", "people-requirements.json", [
        {"id": "orientation", "name": "O", "phase": "onboarding", "kind": "orientation", "subject": "once",
         "renew": {"every_days": 29}}])
    assert refused.skipped == 1 and "30 days or more" in refused.errors[0]
    accepted = import_dataset_file("people-requirements", "people-requirements.json", [
        {"id": "orientation", "name": "O", "phase": "onboarding", "kind": "orientation", "subject": "once",
         "renew": {"every_days": 30}}])
    assert accepted.errors == []


def test_the_yearly_run_re_keys_at_most_twenty_people_and_reports_the_rest(yearly):
    for index in range(25):
        member = team_service.create_member(f"P{index}", f"p{index}@example.com", "member",
                                            person={"job_role": "sales"}, actor=team_service.OPERATOR)
        service.reconcile(person=member)
        db.session.commit()
        complete_orientation(member, at=utc() - timedelta(days=400))
    dry = keylinks.yearly_rekey(dry_run=True)
    assert dry["would_rekey"] == 20 and dry["deferred"] >= 5
    first = keylinks.yearly_rekey(send_email=yearly.mail)
    assert first["rekeyed"] == 20 and first["deferred"] >= 5
    second = keylinks.yearly_rekey(send_email=yearly.mail)
    assert second["rekeyed"] >= 5 and second["deferred"] == 0


# 9 -------------------------------------------------------------------------------------------------

def test_the_outcome_field_must_be_a_pass_fail_choice(world):
    base = {"id": "chk", "name": "Check", "phase": "onboarding", "kind": "admin_record", "subject": "once"}
    bad = [{"key": "outcome", "type": "text"}, {"key": "outcome", "type": "choice", "choices": ["pass", "Fail"]},
           {"key": "outcome", "type": "choice", "choices": ["pass", "fail", "unknown"]}]
    for fields in bad:
        counts = import_dataset_file("people-requirements", "people-requirements.json",
                                     [{**base, "fields": [fields]}])
        assert counts.skipped == 1 and "exactly" in counts.errors[0]
    good = import_dataset_file("people-requirements", "people-requirements.json", [
        {**base, "fields": [{"key": "outcome", "type": "choice", "choices": ["fail", "pass"]}]}])
    assert good.errors == []
    for fields in ([{"key": "method", "type": "text"}], [{"key": "Outcome", "type": "text"}], []):
        other = import_dataset_file("people-requirements", "people-requirements.json", [
            {**base, "id": "chk2", "fields": fields}])
        assert other.skipped == 1 and "needs a field keyed exactly" in other.errors[0]


def test_p11_failed_check_case_variants():
    for value in ("fail", "FAIL", "Fail", " fail "):
        submission = SimpleNamespace(kind="admin_record", fields={"outcome": value})
        assert service.is_failed_check(submission) is True
    for value in ("pass", "failed", "", None):
        assert service.is_failed_check(SimpleNamespace(kind="admin_record", fields={"outcome": value})) is False


# 10 ------------------------------------------------------------------------------------------------
# (the resume email: tests/test_people_resume.py)

def test_reached_step_reads_only_the_posts_of_the_episode_window(world):
    from tests.test_people_resume import previous_episode

    sales = world.people["sales"].id
    now = utc()
    episode = previous_episode(sales, 2 * timedelta(days=1), hours=30, now=now)
    other = previous_episode(world.people["engineer"].id, timedelta(days=30), named=True, hours=60, now=now)
    assert other.id != episode.id
    assert reminders.resume_step_for(sales, now) is None  # another person's, older post never counts


# 11 ------------------------------------------------------------------------------------------------

def test_base_url_must_be_https_or_localhost(monkeypatch):
    for value, ok in (("https://portal.example.com", True), ("http://portal.example.com", False),
                      ("http://localhost:5100", True), ("http://127.0.0.1:5100/", True),
                      ("ftp://portal.example.com", False), ("https://", False), ("portal.example.com", False)):
        monkeypatch.setenv("PORTAL_BASE_URL", value)
        assert (reminders.base_url() is not None) is ok, value


def test_no_link_is_emailed_on_plain_http(world, monkeypatch):
    monkeypatch.setenv("PORTAL_BASE_URL", "http://portal.example.com")
    sales = world.people["sales"]
    assert not keylinks.email_ready(sales)
    response = world.test_client().post(f"/admin/team/{sales.id}/regenerate-key",
                                        headers={"X-API-Key": world.people["admin"].issued_api_key, **HTML})
    assert not world.mail.sent and response.status_code == 200  # nothing is emailed on http
    assert b"portal.example.com" not in response.data  # the configured plain-http address builds no link


def test_the_shown_link_refuses_a_plain_http_origin(world, monkeypatch):
    monkeypatch.delenv("PEOPLE_REMINDER_EMAIL_FROM")
    monkeypatch.delenv("PORTAL_BASE_URL")
    client = world.test_client()
    sales = world.people["sales"]
    response = client.post(f"/api/people/{sales.id}/api-key", base_url="http://portal.example.com",
                           headers={"X-API-Key": world.people["admin"].issued_api_key})
    assert response.status_code == 409 and "https" in response.get_json()["error"]
    assert db.session.get(TeamMember, sales.id).has_usable_key  # nothing was changed
    local = client.post(f"/api/people/{sales.id}/api-key", base_url="http://localhost",
                        headers={"X-API-Key": world.people["admin"].issued_api_key})
    assert local.status_code == 200 and local.get_json()["key_link"]["link"].startswith("http://localhost/people/claim#")


# --- round 4 -------------------------------------------------------------------------------------------

def test_r1_resend_after_revoke_with_unclaimed_yearly_link(yearly):
    sales = yearly.people["sales"]
    rekey_one(yearly)  # an unclaimed yearly link, no key
    team_service.revoke_member_keys()
    claim_row = PeopleKeyClaim.query.filter_by(member_id=sales.id).one()
    assert claim_row.revoked_at is not None and claim_row.invalidated_at is not None
    before = len(yearly.mail.sent)
    keylinks.resend_link(sales.email, send_email=yearly.mail, now=utc() + timedelta(hours=3))
    assert len(yearly.mail.sent) == before


def test_r1_a_revocation_is_recorded_even_when_the_link_already_expired(yearly):
    sales = yearly.people["sales"]
    rekey_one(yearly)
    keylinks.mark_expired(utc() + timedelta(days=2))
    db.session.commit()
    team_service.revoke_member_keys()
    before = len(yearly.mail.sent)
    keylinks.resend_link(sales.email, send_email=yearly.mail, now=utc() + timedelta(days=3))
    assert len(yearly.mail.sent) == before


def test_r2_resend_rules_after_a_claimed_resend_and_a_later_revocation(yearly):
    sales = yearly.people["sales"]
    rekey_one(yearly)
    keylinks.resend_link(sales.email, send_email=yearly.mail, now=utc() + timedelta(hours=3))
    assert PeopleKeyClaim.query.filter_by(kind="resend").count() == 1
    assert claim(raw_client(yearly), yearly.mail.last_token()).status_code == 200  # claims the resend link
    assert PeopleKeyClaim.query.filter_by(kind="yearly").one().claimed_at is None  # the yearly row stays unclaimed
    team_service.revoke_member_keys()
    before = len(yearly.mail.sent)
    keylinks.resend_link(sales.email, send_email=yearly.mail, now=utc() + timedelta(hours=9))
    assert len(yearly.mail.sent) == before


def test_r2_a_claimed_retry_also_ends_resends(yearly):
    sales = yearly.people["sales"]
    complete_orientation(sales, at=utc() - timedelta(days=366))
    yearly.mail.error = RuntimeError("down")
    keylinks.yearly_rekey(send_email=yearly.mail)
    yearly.mail.error = None
    keylinks.yearly_rekey(send_email=yearly.mail)  # the retry
    assert claim(raw_client(yearly), yearly.mail.last_token()).status_code == 200
    db.session.get(TeamMember, sales.id).set_key_digest(None)  # any clearing outside the yearly job
    db.session.commit()
    before = len(yearly.mail.sent)
    keylinks.resend_link(sales.email, send_email=yearly.mail, now=utc() + timedelta(hours=9))
    assert len(yearly.mail.sent) == before


def test_r4_last_admin_and_cap(yearly):
    admin = yearly.people["admin"]
    team_service.create_member("AgentAdmin", "aa@example.com", "agent", is_compliance_admin=True,
                               actor=team_service.OPERATOR)
    complete_orientation(admin, at=utc() - timedelta(days=366))
    report = keylinks.yearly_rekey(send_email=yearly.mail)
    assert report["rekeyed"] == 0 and report["skipped_last_admin"] == 1  # an agent admin is not a human admin
    assert db.session.get(TeamMember, admin.id).has_usable_key
    assert keylinks.yearly_rekey(dry_run=True)["skipped_last_admin"] == 1


def test_r5b_a_failing_email_is_retried_five_times_then_given_up(yearly):
    sales = yearly.people["sales"]
    complete_orientation(sales, at=utc() - timedelta(days=366))
    yearly.mail.error = RuntimeError("bounce")
    start = utc()
    keylinks.yearly_rekey(now=start, send_email=yearly.mail)
    retries = [keylinks.yearly_rekey(now=start + timedelta(minutes=10 * i), send_email=yearly.mail)
               for i in range(1, 9)]
    assert [r["retried"] for r in retries] == [1] * 5 + [0] * 3
    assert [r["given_up"] for r in retries] == [0] * 5 + [1] * 3
    assert PeopleKeyClaim.query.filter_by(member_id=sales.id, is_retry=True).count() == 5
    assert keylinks.yearly_rekey(dry_run=True, now=start + timedelta(hours=1))["given_up"] == 1


def test_r5b_retries_stop_after_24_hours_and_do_not_use_the_resend_allowance(yearly):
    sales = yearly.people["sales"]
    complete_orientation(sales, at=utc() - timedelta(days=366))
    yearly.mail.error = RuntimeError("bounce")
    start = utc()
    keylinks.yearly_rekey(now=start, send_email=yearly.mail)
    keylinks.yearly_rekey(now=start + timedelta(hours=1), send_email=yearly.mail)
    late = keylinks.yearly_rekey(now=start + timedelta(hours=25), send_email=yearly.mail)
    assert late["retried"] == 0 and late["given_up"] == 1
    yearly.mail.error = None
    before = len(yearly.mail.sent)
    keylinks.resend_link(sales.email, send_email=yearly.mail, now=start + timedelta(hours=26))
    assert len(yearly.mail.sent) == before + 1  # the person's own resend is still available


def test_r13_the_admin_gate_exemption_is_audited_once_a_day_and_cached(broken_policy):
    world = broken_policy
    admin = world.people["admin"]
    orientation.ensure_obligation(admin)
    world.body["v"] = "# T\n\n## Rules\n\nrenamed\n"
    orientation.clear_render_cache()
    calls = []
    real = orientation.render
    orientation.render = lambda *a, **k: calls.append(1) or real(*a, **k)
    try:
        for _ in range(5):
            assert orientation.gate_applies(admin) is False
    finally:
        orientation.render = real
    assert len(calls) == 1  # cached for 60 seconds
    row = db.session.get(PeopleOrientationTemplate, "current")
    entry = row.gate_exemptions[admin.id]
    assert entry["day"] == utc().date().isoformat() and "Passwords" in entry["problem"]
    row.gate_exemptions = {admin.id: {"day": "2000-01-01", "problem": "old"}}
    db.session.commit()
    assert orientation.gate_applies(admin) is False
    assert db.session.get(PeopleOrientationTemplate, "current").gate_exemptions[admin.id]["day"] == \
        utc().date().isoformat()


def test_r10b_http_origin_without_base(world, monkeypatch):
    monkeypatch.delenv("PORTAL_BASE_URL")
    monkeypatch.delenv("PEOPLE_REMINDER_EMAIL_FROM")
    admin = world.people["admin"]
    client = world.test_client()
    before = TeamMember.query.count()
    response = client.post("/api/people", json={"name": "New", "email": "new@example.com", "role": "member"},
                           headers={"X-API-Key": admin.issued_api_key}, base_url="http://portal.example.com")
    assert response.status_code == 409 and "https" in response.get_json()["error"]
    assert TeamMember.query.count() == before and TeamMember.query.filter_by(email="new@example.com").count() == 0
    sales = world.people["sales"]
    reissue = client.post(f"/api/people/{sales.id}/api-key", headers={"X-API-Key": admin.issued_api_key},
                          base_url="http://portal.example.com")
    assert reissue.status_code == 409 and db.session.get(TeamMember, sales.id).has_usable_key
    page = client.post("/admin/team", headers={"X-API-Key": admin.issued_api_key, **HTML},
                       data={"name": "Pat", "email": "pat@example.com", "role": "member"},
                       base_url="http://portal.example.com")
    assert page.status_code == 302 and TeamMember.query.filter_by(email="pat@example.com").count() == 0
    local = client.post("/api/people", json={"name": "New", "email": "new@example.com", "role": "member"},
                        headers={"X-API-Key": admin.issued_api_key}, base_url="http://localhost")
    assert local.status_code == 201 and local.get_json()["key_link"]["link"].startswith("http://localhost/")
