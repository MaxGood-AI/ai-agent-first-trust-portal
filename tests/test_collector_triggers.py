"""Event-triggered collector runs: the trigger credential, the trigger endpoint and the coalescing of triggers."""

from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import update

from app.models import CollectorConfig, CollectorRun, CollectorTriggerCredential, db
from app.services import collector_triggers, rate_limit, scheduler, team_service
from tests.conftest import reset_database


@pytest.fixture
def app_ctx(monkeypatch, shared_app):
    monkeypatch.setenv("COLLECTOR_ENCRYPTION_KEY", Fernet.generate_key().decode())
    with shared_app.app_context():
        reset_database()
        yield shared_app
        db.session.remove()


@pytest.fixture
def client(app_ctx):
    return app_ctx.test_client()


@pytest.fixture
def admin_headers(app_ctx):
    admin = team_service.create_member(
        "Admin", "admin@example.com", "human", is_compliance_admin=True, actor=team_service.OPERATOR)
    return {"X-API-Key": admin.issued_api_key}


@pytest.fixture
def user_headers(app_ctx):
    user = team_service.create_member("User", "user@example.com", "human", actor=team_service.OPERATOR)
    return {"X-API-Key": user.issued_api_key}


def _collector(name="git", enabled=True, cron=None):
    config = CollectorConfig(id=f"id-{name}", name=name, enabled=enabled, credential_mode="none", schedule_cron=cron)
    db.session.add(config)
    db.session.commit()
    return config


def _issue(client, admin_headers, name="git"):
    response = client.post(f"/api/collectors/{name}/trigger-credential", headers=admin_headers)
    assert response.status_code == 201, response.get_json()
    return response.get_json()["secret"]


def _trigger(client, secret, name="git", **kwargs):
    headers = {"X-Trigger-Key": secret} if secret is not None else {}
    return client.post(f"/api/collectors/{name}/trigger", headers=headers, **kwargs)


def _runs(config):
    return CollectorRun.query.filter_by(collector_config_id=config.id).order_by(CollectorRun.started_at).all()


def _set_status(run, status):
    db.session.execute(update(CollectorRun).where(CollectorRun.id == run.id).values(status=status))
    db.session.commit()
    db.session.expire_all()


# --- the credential ------------------------------------------------------------------------------------------

def test_an_admin_creates_the_credential_and_sees_the_secret_once(client, admin_headers):
    _collector()
    response = client.post("/api/collectors/git/trigger-credential", headers=admin_headers)
    assert response.status_code == 201
    body = response.get_json()
    assert body["secret"].startswith("tpt_") and len(body["secret"]) >= 40
    assert body["header"] == "X-Trigger-Key"
    assert response.headers["Cache-Control"] == "no-store"

    stored = CollectorTriggerCredential.query.one()
    assert stored.secret_hash == collector_triggers.digest(body["secret"])
    assert body["secret"] not in {stored.secret_hash, stored.id, stored.collector_config_id}

    status = client.get("/api/collectors/git/trigger-credential", headers=admin_headers).get_json()
    assert status["active"] is True
    assert "secret" not in status["credential"] and "secret_hash" not in status["credential"]
    assert body["secret"] not in str(status)


def test_a_second_create_is_refused_while_a_credential_is_active(client, admin_headers):
    _collector()
    _issue(client, admin_headers)
    assert client.post("/api/collectors/git/trigger-credential", headers=admin_headers).status_code == 409


def test_credential_endpoints_need_an_admin_and_a_configured_collector(client, admin_headers, user_headers):
    _collector()
    for method in ("get", "post", "delete"):
        call = getattr(client, method)
        assert call("/api/collectors/git/trigger-credential").status_code == 401
        assert call("/api/collectors/git/trigger-credential", headers=user_headers).status_code == 403
        assert call("/api/collectors/aws/trigger-credential", headers=admin_headers).status_code == 404
    assert client.post("/api/collectors/git/trigger-credential/rotate", headers=user_headers).status_code == 403
    assert client.post("/api/collectors/aws/trigger-credential/rotate", headers=admin_headers).status_code == 404


def test_rotating_replaces_the_secret_at_once(client, admin_headers):
    _collector()
    old = _issue(client, admin_headers)
    new = client.post("/api/collectors/git/trigger-credential/rotate", headers=admin_headers).get_json()["secret"]
    assert new != old
    assert _trigger(client, old).status_code == 401
    assert _trigger(client, new).status_code == 202
    assert CollectorTriggerCredential.query.filter(CollectorTriggerCredential.revoked_at.is_(None)).count() == 1


def test_rotating_without_a_credential_creates_one(client, admin_headers):
    _collector()
    response = client.post("/api/collectors/git/trigger-credential/rotate", headers=admin_headers)
    assert response.status_code == 201
    assert _trigger(client, response.get_json()["secret"]).status_code == 202


def test_a_revoked_credential_is_refused(client, admin_headers):
    _collector()
    secret = _issue(client, admin_headers)
    assert client.delete("/api/collectors/git/trigger-credential", headers=admin_headers).status_code == 200
    assert _trigger(client, secret).status_code == 401
    assert client.delete("/api/collectors/git/trigger-credential", headers=admin_headers).status_code == 404
    assert client.get("/api/collectors/git/trigger-credential", headers=admin_headers).get_json()["active"] is False
    assert client.post("/api/collectors/git/trigger-credential", headers=admin_headers).status_code == 201


# --- the trigger ---------------------------------------------------------------------------------------------

def test_a_trigger_queues_one_run_with_the_credential_alone(client, admin_headers):
    config = _collector()
    secret = _issue(client, admin_headers)
    response = _trigger(client, secret, json={"detail-type": "CodeCommit Repository State Change"})
    assert response.status_code == 202
    body = response.get_json()
    assert body["outcome"] == "queued"
    runs = _runs(config)
    assert [(r.id, r.status, r.trigger_type, r.triggered_by_team_member_id) for r in runs] == [
        (body["run_id"], "queued", "trigger", None)]
    assert CollectorTriggerCredential.query.one().last_used_at is not None


def test_a_collector_without_a_schedule_runs_on_a_trigger(client, admin_headers, app_ctx):
    config = _collector(cron=None)
    assert scheduler.desired_schedules() == {}
    secret = _issue(client, admin_headers)
    assert _trigger(client, secret).status_code == 202
    with patch("app.services.scheduler.execute_claimed", return_value="executed") as claimed:
        assert scheduler.dispatch_once() == 1
    assert claimed.call_args.args == ("collector", _runs(config)[0].id)


@pytest.mark.parametrize("headers", [
    {}, {"X-Trigger-Key": ""}, {"X-Trigger-Key": "tpt_nope"}, {"X-Trigger-Key": "x" * 500},
    {"Authorization": "Bearer tpt_nope"},
])
def test_a_missing_or_unknown_credential_is_refused(client, admin_headers, headers):
    _collector()
    _issue(client, admin_headers)
    response = client.post("/api/collectors/git/trigger", headers=headers)
    assert response.status_code == 401
    assert CollectorRun.query.count() == 0


def test_an_admin_key_does_not_authenticate_the_trigger(client, admin_headers):
    _collector()
    assert client.post("/api/collectors/git/trigger", headers=admin_headers).status_code == 401
    assert CollectorRun.query.count() == 0


def test_the_credential_of_another_collector_is_refused(client, admin_headers):
    _collector("git")
    aws = _collector("aws")
    secret = _issue(client, admin_headers, "git")
    assert _trigger(client, secret, name="aws").status_code == 401
    assert _trigger(client, secret, name="nope").status_code == 401
    assert _runs(aws) == []


def test_the_trigger_credential_opens_nothing_else(client, admin_headers):
    _collector()
    secret = _issue(client, admin_headers)
    headers = {"X-Trigger-Key": secret}
    assert client.get("/api/collectors", headers=headers).status_code == 401
    assert client.post("/api/collectors/git/run", headers=headers).status_code == 401
    assert client.get("/api/collectors/git/trigger-credential", headers=headers).status_code == 401


def test_a_disabled_collector_is_not_triggered(client, admin_headers):
    config = _collector(enabled=False)
    secret = _issue(client, admin_headers)
    assert _trigger(client, secret).status_code == 409
    assert _runs(config) == []


def test_a_large_body_is_refused(client, admin_headers):
    config = _collector()
    secret = _issue(client, admin_headers)
    response = _trigger(client, secret, data=b"x" * (collector_triggers.MAX_BODY_BYTES + 1),
                        content_type="application/json")
    assert response.status_code == 413
    assert _runs(config) == []
    assert _trigger(client, secret, data=b"{not json", content_type="application/json").status_code == 202


# --- coalescing ----------------------------------------------------------------------------------------------

def test_triggers_while_a_run_is_queued_share_that_run(client, admin_headers):
    config = _collector()
    secret = _issue(client, admin_headers)
    first = _trigger(client, secret).get_json()
    second = _trigger(client, secret)
    assert second.status_code == 202
    assert second.get_json()["outcome"] == "already_queued"
    assert second.get_json()["run_id"] == first["run_id"]
    assert len(_runs(config)) == 1
    assert db.session.get(CollectorConfig, config.id).follow_up_requested_at is None


def test_triggers_while_a_run_is_running_request_exactly_one_follow_up(client, admin_headers):
    config = _collector()
    secret = _issue(client, admin_headers)
    running = _runs(config) or [_trigger(client, secret)] and _runs(config)
    _set_status(running[0], "running")

    for _ in range(3):
        response = _trigger(client, secret)
        assert response.status_code == 202
        assert response.get_json()["outcome"] == "follow_up_requested"
        assert response.get_json()["run_id"] == running[0].id
    assert len(_runs(config)) == 1
    assert db.session.get(CollectorConfig, config.id).follow_up_requested_at is not None

    assert collector_triggers.queue_follow_up(config.id) is None  # the run is still running
    assert len(_runs(config)) == 1
    assert db.session.get(CollectorConfig, config.id).follow_up_requested_at is not None

    _set_status(running[0], "success")
    follow_up = collector_triggers.queue_follow_up(config.id)
    assert follow_up is not None and follow_up.status == "queued" and follow_up.trigger_type == "trigger"
    assert db.session.get(CollectorConfig, config.id).follow_up_requested_at is None
    assert collector_triggers.queue_follow_up(config.id) is None
    assert len(_runs(config)) == 2


def test_a_trigger_after_the_run_ended_queues_a_run_directly(client, admin_headers):
    config = _collector()
    secret = _issue(client, admin_headers)
    _trigger(client, secret)
    _set_status(_runs(config)[0], "success")
    response = _trigger(client, secret)
    assert response.get_json()["outcome"] == "queued"
    assert len(_runs(config)) == 2


def test_a_run_that_ended_before_the_follow_up_was_requested_is_followed_up_at_once(app_ctx):
    config = _collector()
    run, _ = scheduler.enqueue_collector_run(config, "manual")
    _set_status(run, "running")

    real = collector_triggers._request_follow_up

    def ends_first(config_id):
        _set_status(run, "success")  # the run ends between the trigger's read and its request
        real(config_id)

    with patch.object(collector_triggers, "_request_follow_up", side_effect=ends_first):
        queued, outcome = collector_triggers.trigger(config)
    assert outcome == "follow_up_requested"
    assert [r.status for r in _runs(config)] == ["success", "queued"]
    assert db.session.get(CollectorConfig, config.id).follow_up_requested_at is None


def test_the_dispatch_pass_queues_a_follow_up_nobody_else_queued(app_ctx):
    config = _collector()
    db.session.execute(update(CollectorConfig).where(CollectorConfig.id == config.id)
                       .values(follow_up_requested_at=datetime.now(timezone.utc)))
    db.session.commit()
    with patch("app.services.scheduler.execute_claimed", return_value="gone"):
        scheduler.dispatch_once()
    assert [r.trigger_type for r in _runs(config)] == ["trigger"]
    assert db.session.get(CollectorConfig, config.id).follow_up_requested_at is None


def test_the_end_of_a_collector_run_queues_the_follow_up(app_ctx):
    config = _collector()
    run, _ = scheduler.enqueue_collector_run(config, "manual")
    db.session.execute(update(CollectorConfig).where(CollectorConfig.id == config.id)
                       .values(follow_up_requested_at=datetime.now(timezone.utc)))
    db.session.commit()

    def finish(claimed):
        db.session.execute(update(CollectorRun).where(CollectorRun.id == claimed.id)
                           .values(status="success", finished_at=datetime.now(timezone.utc)))
        db.session.commit()

    with patch("app.services.collector_executor.execute_run", side_effect=finish):
        assert scheduler.execute_claimed("collector", run.id) == "executed"
    assert [(r.status, r.trigger_type) for r in sorted(_runs(config), key=lambda r: r.trigger_type)] == [
        ("success", "manual"), ("queued", "trigger")]


# --- limits ---------------------------------------------------------------------------------------------------

def test_every_trigger_counts_against_the_volume_limit(client, admin_headers, monkeypatch):
    _collector()
    secret = _issue(client, admin_headers)
    monkeypatch.setattr(rate_limit, "TRIGGER_ATTEMPTS", 2)
    assert [_trigger(client, secret).status_code for _ in range(3)] == [202, 202, 429]


def test_refused_credentials_are_limited_per_client(client, admin_headers, app_ctx):
    _collector()
    secret = _issue(client, admin_headers)
    limit = app_ctx.config.get("AUTH_RATE_LIMIT_ATTEMPTS", 10)
    assert [_trigger(client, "tpt_bad").status_code for _ in range(limit)] == [401] * limit
    assert _trigger(client, "tpt_bad").status_code == 429
    assert _trigger(client, secret).status_code == 429


# --- the admin page ------------------------------------------------------------------------------------------

def test_the_admin_page_creates_rotates_and_revokes_the_credential(client, admin_headers):
    _collector()
    page = client.get("/admin/collectors/git", headers=admin_headers)
    assert page.status_code == 200
    assert b"No trigger credential" in page.data and b"Create Credential" in page.data

    created = client.post("/admin/collectors/git/trigger-credential", headers=admin_headers, data={"action": "create"})
    assert created.status_code == 200
    assert created.headers["Cache-Control"] == "no-store"
    secret = created.get_data(as_text=True).split("<code>tpt_")[1].split("</code>")[0]
    assert _trigger(client, "tpt_" + secret).status_code == 202
    assert b"tpt_" not in client.get("/admin/collectors/git", headers=admin_headers).data

    rotated = client.post("/admin/collectors/git/trigger-credential", headers=admin_headers, data={"action": "rotate"})
    assert rotated.status_code == 200
    assert _trigger(client, "tpt_" + secret).status_code == 401

    client.post("/admin/collectors/git/trigger-credential", headers=admin_headers, data={"action": "revoke"})
    assert client.get("/api/collectors/git/trigger-credential", headers=admin_headers).get_json()["active"] is False


def test_the_admin_credential_page_needs_an_admin_and_a_saved_collector(client, admin_headers, user_headers):
    _collector()
    assert client.post("/admin/collectors/git/trigger-credential", data={"action": "create"}).status_code in (302, 401)
    assert client.post("/admin/collectors/git/trigger-credential", headers=user_headers,
                       data={"action": "create"}).status_code in (302, 403)
    assert CollectorTriggerCredential.query.count() == 0
    unsaved = client.post("/admin/collectors/aws/trigger-credential", headers=admin_headers, data={"action": "create"})
    assert unsaved.status_code == 302
    assert CollectorTriggerCredential.query.count() == 0
