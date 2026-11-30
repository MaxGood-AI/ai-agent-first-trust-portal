"""Clients, signed client agreements and problem notifications (SQLite)."""

import io
from types import SimpleNamespace

import pytest

from app import create_app
from app.config import TestConfig
from app.models import (Client, ClientAgreement, ClientAgreementDownload, Control, ProblemNotification,
                        TestRecord, db)
from app.services import client_notifications, people_reminders, team_service
from tests.conftest import login

HOOK = "https://discord.example/api/webhooks/1/secret-token"
FALLBACK = "https://discord.example/api/webhooks/2/fallback-token"
PDF = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"


@pytest.fixture(autouse=True)
def _no_webhook(monkeypatch):
    monkeypatch.delenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("PEOPLE_REMINDER_DISCORD_WEBHOOK_URL", raising=False)
    monkeypatch.setenv("PORTAL_BASE_URL", "https://portal.example")


@pytest.fixture
def app():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def admin(app):
    return team_service.create_member("Admin", "admin@example.com", "human", is_compliance_admin=True,
                                      actor=team_service.OPERATOR)


@pytest.fixture
def human(app):
    return team_service.create_member("Human", "human@example.com", "human", actor=team_service.OPERATOR)


@pytest.fixture
def browser(app, admin):
    client = app.test_client()
    login(client, admin)
    return client


@pytest.fixture
def posts(monkeypatch):
    sent = []
    monkeypatch.setattr(people_reminders, "_post_discord",
                        lambda url, content, allowed_mentions=None: sent.append((url, content, allowed_mentions)))
    return sent


def _make_client(name="Acme", notify=True):
    row = Client(id=f"c-{name}", name=name, notify_about_problems=notify)
    db.session.add(row)
    db.session.commit()
    return row


def _make_test(status="passed"):
    if db.session.get(Control, "ctl") is None:
        db.session.add(Control(id="ctl", name="Encryption", category="security"))
    db.session.add(TestRecord(id="t1", control_id="ctl", name="Disk test", status=status))
    db.session.commit()


def _set(status, test_id="t1"):
    test = db.session.get(TestRecord, test_id)
    test.status = status
    db.session.commit()


def _upload(browser, client_id, data=PDF, name="dpa.pdf", **form):
    fields = {"title": "Data Processing Agreement", "signed_on": "2026-01-15",
              "file": (io.BytesIO(data), name), **form}
    return browser.post(f"/admin/clients/{client_id}/agreements", data=fields,
                        content_type="multipart/form-data", follow_redirects=True)


# --- admin only ---

ADMIN_ROUTES = [("GET", "/admin/clients"), ("POST", "/admin/clients"),
                ("POST", "/admin/clients/x/edit"), ("POST", "/admin/clients/x/remove"),
                ("POST", "/admin/clients/x/agreements"),
                ("GET", "/admin/clients/x/agreements/y/download"),
                ("POST", "/admin/clients/x/agreements/y/remove")]


@pytest.mark.parametrize("method,path", ADMIN_ROUTES)
def test_anonymous_requests_are_refused(app, method, path):
    _make_client("Secret Client")
    response = app.test_client().open(path, method=method, headers={"Accept": "application/json"})
    assert response.status_code in (401, 403)
    assert b"Secret Client" not in response.data


@pytest.mark.parametrize("method,path", ADMIN_ROUTES)
def test_non_admins_are_refused(app, human, method, path):
    _make_client("Secret Client")
    response = app.test_client().open(path, method=method, headers={
        "X-API-Key": human.issued_api_key, "Accept": "application/json"})
    assert response.status_code == 403
    assert b"Secret Client" not in response.data


def test_a_report_reviewer_is_refused(app):
    reviewer = team_service.create_member("Rev", "rev@example.com", "client", actor=team_service.OPERATOR)
    response = app.test_client().get("/admin/clients", headers={
        "X-API-Key": reviewer.issued_api_key, "Accept": "application/json"})
    assert response.status_code in (401, 403)


def test_no_public_page_or_api_names_a_client_or_agreement(app, admin, browser):
    _make_client("Very Private Client")
    _upload(browser, "c-Very Private Client")
    anonymous = app.test_client()
    paths = ["/", "/controls", "/status", "/policies", "/systems", "/vendors", "/subprocessors", "/legal",
             "/ai-transparency", "/api/health", "/api/openapi.json", "/sitemap.xml", "/robots.txt"]
    for path in paths:
        body = anonymous.get(path).data
        assert b"Very Private Client" not in body and b"Data Processing Agreement" not in body, path
    rules = [rule.rule for rule in app.url_map.iter_rules() if "client" in rule.rule.lower()]
    assert all(rule.startswith(("/admin/clients", "/admin/client-login", "/admin/report-access")) or
               rule.startswith("/api/") and "client" not in rule for rule in rules), rules


# --- clients ---

def test_add_edit_and_remove_a_client(browser):
    browser.post("/admin/clients", data={"name": "  Acme   Corp ", "notify_about_problems": "on"})
    row = Client.query.one()
    assert row.name == "Acme Corp" and row.notify_about_problems is True
    browser.post(f"/admin/clients/{row.id}/edit", data={"name": "Acme Inc"})
    db.session.refresh(row)
    assert row.name == "Acme Inc" and row.notify_about_problems is False
    page = browser.get("/admin/clients").data
    assert b"Acme Inc" in page
    browser.post(f"/admin/clients/{row.id}/remove")
    db.session.refresh(row)
    assert row.removed_at is not None and row.notify_about_problems is False
    assert b"Acme Inc" not in browser.get("/admin/clients").data
    assert browser.post(f"/admin/clients/{row.id}/edit", data={"name": "X"}).status_code == 404


def test_a_client_needs_a_name(browser):
    browser.post("/admin/clients", data={"name": "   "})
    browser.post("/admin/clients", data={"name": "x" * 256})
    assert Client.query.count() == 0


def test_the_page_says_when_notifications_are_off(browser, monkeypatch):
    assert b"are <strong>off</strong>" in browser.get("/admin/clients").data
    monkeypatch.setenv("PEOPLE_REMINDER_DISCORD_WEBHOOK_URL", FALLBACK)
    assert b"Problem notifications: <strong>on</strong>" in browser.get("/admin/clients").data


# --- agreements ---

def test_upload_download_and_remove_an_agreement(browser):
    _make_client()
    assert b"Agreement uploaded" in _upload(browser, "c-Acme").data
    agreement = ClientAgreement.query.one()
    assert agreement.file_data == PDF and agreement.title == "Data Processing Agreement"
    assert agreement.signed_on.isoformat() == "2026-01-15" and agreement.file_size == len(PDF)
    response = browser.get(f"/admin/clients/c-Acme/agreements/{agreement.id}/download")
    assert response.data == PDF and response.mimetype == "application/pdf"
    assert response.headers["Content-Disposition"].startswith("attachment;")
    assert response.headers["Cache-Control"] == "no-store"
    assert ClientAgreementDownload.query.count() == 1
    browser.post(f"/admin/clients/c-Acme/agreements/{agreement.id}/remove")
    assert browser.get(f"/admin/clients/c-Acme/agreements/{agreement.id}/download").status_code == 404
    assert db.session.get(ClientAgreement, agreement.id).removed_at is not None


@pytest.mark.parametrize("data,name,message", [
    (b"not a pdf at all", "dpa.pdf", b"not a PDF"),
    (PDF, "dpa.txt", b"must be a PDF"),
    (b"%PDF-1.4 truncated", "dpa.pdf", b"not a PDF"),
    (b"", "dpa.pdf", b"empty"),
    (PDF + b"0" * (10 * 1024 * 1024), "dpa.pdf", b"larger than"),
])
def test_uploads_that_are_not_pdfs_or_too_large_are_refused(browser, data, name, message):
    _make_client()
    assert message in _upload(browser, "c-Acme", data=data, name=name).data
    assert ClientAgreement.query.count() == 0


def test_an_upload_needs_a_title_and_a_date(browser):
    _make_client()
    assert b"required" in _upload(browser, "c-Acme", title=" ").data
    assert b"required" in _upload(browser, "c-Acme", signed_on="not a date").data
    assert ClientAgreement.query.count() == 0


def test_an_agreement_is_served_only_through_its_own_client(browser):
    _make_client()
    _make_client("Other")
    _upload(browser, "c-Acme")
    agreement = ClientAgreement.query.one()
    assert browser.get(f"/admin/clients/c-Other/agreements/{agreement.id}/download").status_code == 404


def test_the_file_name_is_made_safe(browser):
    _make_client()
    _upload(browser, "c-Acme", name='../../a b;c.pdf')
    assert ClientAgreement.query.one().file_name == "a_b_c.pdf"


def test_removing_a_client_removes_its_agreements_from_view(browser):
    _make_client()
    _upload(browser, "c-Acme")
    browser.post("/admin/clients/c-Acme/remove")
    assert ClientAgreement.query.one().removed_at is not None


# --- audit ---

def test_the_audit_tables_are_declared():
    from cli.db_cmd import NO_DELETE_TABLES
    from pathlib import Path

    tables = {"clients", "client_agreements", "client_agreement_downloads", "problem_notifications"}
    assert tables <= set(NO_DELETE_TABLES)
    env_source = (Path(__file__).resolve().parent.parent / "migrations" / "env.py").read_text()
    assert all(f'"{table}"' in env_source for table in tables)
    assert '"028": ((), False)' in env_source


# --- notifications ---

def test_a_test_turning_to_failing_posts_once_with_only_the_ticked_clients(app, posts, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client("Acme", True)
    _make_client("Quiet", False)
    _make_client("Gone", True)
    db.session.get(Client, "c-Gone").removed_at = client_notifications.datetime.now(
        client_notifications.timezone.utc)
    db.session.commit()
    _make_test("passed")
    _set("failed")
    kinds = {(n.subject_kind, n.new_state) for n in ProblemNotification.query}
    assert kinds == {("test", "failing"), ("control", "failing")}
    assert len(posts) == 2
    for url, text, mentions in posts:
        assert url == HOOK and mentions == {"parse": []}
        assert "Acme" in text and "Quiet" not in text and "Gone" not in text
        assert "https://portal.example/controls/ctl" in text
    texts = " ".join(t for _, t, _ in posts)
    assert 'test "Disk test" is now failing' in texts and 'control "Encryption" is now failing' in texts
    assert {n.status for n in ProblemNotification.query} == {"sent"}


def test_a_repeat_check_in_the_same_state_posts_nothing(app, posts, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client()
    _make_test("passed")
    _set("failed")
    posts.clear()
    _set("failed")
    _set("failed")
    test = db.session.get(TestRecord, "t1")
    test.finding = "again"
    db.session.commit()
    assert posts == []


def test_recovery_posts_once(app, posts, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client()
    _make_test("failed")
    posts.clear()
    _set("passed")
    assert len(posts) == 2
    assert all("passing again" in text and "Acme" in text for _, text, _ in posts)
    posts.clear()
    _set("passed")
    assert posts == []


def test_a_control_stays_failing_while_another_test_fails(app, posts, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client()
    _make_test("failed")
    db.session.add(TestRecord(id="t2", control_id="ctl", name="Second", status="failed"))
    db.session.commit()
    posts.clear()
    _set("passed", "t1")
    assert len(posts) == 1 and 'test "Disk test"' in posts[0][1]


def test_a_new_failing_test_posts(app, posts, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client()
    db.session.add(Control(id="ctl", name="Encryption", category="security"))
    db.session.commit()
    posts.clear()
    db.session.add(TestRecord(id="t9", control_id="ctl", name="New", status="failed"))
    db.session.commit()
    assert len(posts) == 2


def test_no_ticked_client_posts_nothing(app, posts, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client("Quiet", False)
    _make_test("passed")
    _set("failed")
    _set("passed")
    assert posts == [] and ProblemNotification.query.count() == 0


def test_a_client_unticked_before_posting_is_skipped(app, posts, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client()
    _make_test("passed")
    monkeypatch.setattr(client_notifications, "after_commit", lambda session: None)
    _set("failed")
    db.session.get(Client, "c-Acme").notify_about_problems = False
    db.session.commit()
    counts = client_notifications.deliver_pending()
    assert counts["skipped"] == 2 and posts == []


def test_the_fallback_webhook_is_used_when_the_setting_is_unset(app, posts, monkeypatch):
    monkeypatch.setenv("PEOPLE_REMINDER_DISCORD_WEBHOOK_URL", FALLBACK)
    _make_client()
    _make_test("passed")
    _set("failed")
    assert posts and {url for url, _, _ in posts} == {FALLBACK}


def test_the_own_setting_wins_over_the_fallback(app, monkeypatch):
    monkeypatch.setenv("PEOPLE_REMINDER_DISCORD_WEBHOOK_URL", FALLBACK)
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    assert client_notifications.webhook() == HOOK


def test_with_no_webhook_nothing_is_recorded_or_posted(app, posts):
    _make_client()
    _make_test("passed")
    _set("failed")
    assert posts == [] and ProblemNotification.query.count() == 0
    assert client_notifications.channel_status() == "off"


def test_a_non_https_webhook_is_off(app, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", "http://insecure.example/x")
    assert client_notifications.webhook() is None


def test_a_discord_failure_does_not_stop_the_status_change_and_is_retried(app, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client()
    _make_test("passed")

    def broken(url, content, allowed_mentions=None):
        raise RuntimeError("discord answered 500")

    monkeypatch.setattr(people_reminders, "_post_discord", broken)
    _set("failed")
    assert db.session.get(TestRecord, "t1").status == "failed"
    assert {n.status for n in ProblemNotification.query} == {"failed"}
    sent = []
    monkeypatch.setattr(people_reminders, "_post_discord",
                        lambda url, content, allowed_mentions=None: sent.append(content))
    assert client_notifications.deliver_pending()["sent"] == 2
    assert len(sent) == 2
    assert client_notifications.deliver_pending() == {"sent": 0, "failed": 0, "skipped": 0, "expired": 0}


def test_a_delivery_error_outside_the_post_does_not_reach_the_caller(app, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client()
    _make_test("passed")
    monkeypatch.setattr(client_notifications, "deliver_pending",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db down")))
    _set("failed")
    assert db.session.get(TestRecord, "t1").status == "failed"


def test_a_rolled_back_status_change_records_nothing(app, posts, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client()
    _make_test("passed")
    db.session.get(TestRecord, "t1").status = "failed"
    db.session.flush()
    db.session.rollback()
    assert posts == [] and ProblemNotification.query.count() == 0


def test_an_old_failed_notification_expires(app, posts, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client()
    _make_test("passed")
    monkeypatch.setattr(client_notifications, "after_commit", lambda session: None)
    _set("failed")
    later = client_notifications.datetime.now(client_notifications.timezone.utc) + \
        client_notifications.RETRY_WINDOW * 2
    assert client_notifications.deliver_pending(now=later)["expired"] == 2 and posts == []


def test_a_claimed_row_is_not_posted_twice(app, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client()
    _make_test("passed")
    monkeypatch.setattr(client_notifications, "after_commit", lambda session: None)
    _set("failed")
    now = client_notifications.datetime.now(client_notifications.timezone.utc)
    assert all(client_notifications._claim(db.session, n.id, now) for n in ProblemNotification.query.all())
    assert not any(client_notifications._claim(db.session, n.id, now) for n in ProblemNotification.query.all())


def test_names_cannot_mention_anyone_or_carry_links(app, posts, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client("@everyone [x](https://evil.example)")
    db.session.add(Control(id="ctl", name="@here Control", category="security"))
    db.session.add(TestRecord(id="t1", control_id="ctl", name="@everyone test", status="passed"))
    db.session.commit()
    _set("failed")
    for _, text, mentions in posts:
        assert mentions == {"parse": []}
        assert "@everyone" not in text and "@here" not in text and "https://evil.example" not in text


def test_a_long_client_list_fits_one_message(app, posts, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    for index in range(150):
        _make_client(f"Client number {index:03d} with a long name")
    _make_test("passed")
    _set("failed")
    assert all(len(text) <= 2000 for _, text, _ in posts)
    assert any("more" in text for _, text, _ in posts)


def test_the_post_goes_through_the_reminders_client_without_everyone(monkeypatch):
    payloads = []

    def fake_post(url, json, timeout):
        payloads.append(json)
        return SimpleNamespace(status_code=204, headers={}, close=lambda: None)

    from app.services import safe_http
    monkeypatch.setattr(safe_http, "safe_post", fake_post)
    monkeypatch.setattr(safe_http, "release", lambda response: None)
    people_reminders._post_discord(HOOK, "hello", {"parse": []})
    people_reminders._post_discord(HOOK, "hello")
    assert payloads[0]["allowed_mentions"] == {"parse": []} and payloads[0]["flags"] == 4
    assert payloads[1]["allowed_mentions"] == {"parse": ["everyone"]}


def test_the_record_execution_api_posts_on_a_failing_outcome(app, admin, posts, monkeypatch):
    monkeypatch.setenv("CLIENT_PROBLEM_DISCORD_WEBHOOK_URL", HOOK)
    _make_client()
    _make_test("passed")
    posts.clear()
    key = {"X-API-Key": admin.issued_api_key}
    assert app.test_client().post("/api/tests/t1/record-execution", headers=key,
                                  json={"outcome": "failure"}).status_code == 200
    assert len(posts) == 2
    posts.clear()
    app.test_client().post("/api/tests/t1/record-execution", headers=key, json={"outcome": "failure"})
    assert posts == []


def test_the_periodic_task_is_registered_and_runs(app, monkeypatch):
    from app.services import scheduler

    client_notifications.register()
    assert "client_problem_notifications" in [t.name for t in scheduler.periodic_tasks()]
    client_notifications._periodic_run(app)
