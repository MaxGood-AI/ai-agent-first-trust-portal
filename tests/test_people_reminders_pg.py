"""Reminders on PostgreSQL: migration 027, audit triggers, constraints and the single-writer guarantees."""

import ast
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from app.models import PeopleReminderEpisode, PeopleReminderSend, TeamMember, db
from app.services import people_reminders as reminders
from app.services import people_service as service
from app.services import team_service
from cli import db_cmd
from tests.people_support import add_policy, add_tests, load_requirements
from tests.test_migrations_pg import _alembic_config

TABLES = ("people_reminder_episodes", "people_reminder_sends")


def test_migration_027_creates_audited_tables_and_keeps_rows(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "026")
    engine = create_engine(pg_url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO team_members (id, name, email, role, is_active, is_compliance_admin, "
                          "session_epoch, key_rotation_required) VALUES ('m1', 'Kept', 'k@example.com', 'human', "
                          "true, false, 0, false)"))
    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        assert set(TABLES) <= set(inspect(conn).get_table_names())
        assert conn.execute(text("SELECT name FROM team_members")).scalar() == "Kept"
        for table in TABLES:
            triggers = {row[0] for row in conn.execute(text(
                "SELECT tgname FROM pg_trigger WHERE tgrelid = CAST(:t AS regclass) AND NOT tgisinternal"),
                {"t": f"public.{table}"})}
            assert {f"audit_{table}", f"audit_lock_{table}"} <= triggers
        columns = {c["name"] for t in TABLES for c in inspect(conn).get_columns(t)}
        assert not columns & {"email", "name", "recipient_email", "recipient_name", "body", "content"}
    engine.dispose()


def test_migration_027_downgrades_cleanly(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "027")
    command.downgrade(cfg, "026")
    engine = create_engine(pg_url)
    with engine.connect() as conn:
        assert not set(TABLES) & set(inspect(conn).get_table_names())
    engine.dispose()
    command.upgrade(cfg, "027")


def test_migration_027_names_its_locks():
    tree = ast.parse((Path(db_cmd.ROOT) / "migrations" / "env.py").read_text())
    assigned = {node.targets[0].id: node.value for node in tree.body
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    locks = assigned["REVISION_LOCKS"]
    by_revision = {ast.literal_eval(k): v for k, v in zip(locks.keys, locks.values)}
    assert ast.literal_eval(by_revision["027"]) == (("team_members",), False)
    assert {"people_reminder_episodes", "people_reminder_sends"} <= set(ast.literal_eval(assigned["WRITER_ORDER"]))


@pytest.fixture
def person(pg_app):
    member = team_service.create_member("Pat Person", "pat@example.com", "member", actor=team_service.OPERATOR)
    db.session.commit()
    return member


def now():
    return datetime.now(timezone.utc)


def test_the_tables_are_audited_without_personal_data(person):
    episode = PeopleReminderEpisode(id="e1", recipient_id=person.id, started_at=now())
    db.session.add(episode)
    db.session.add(PeopleReminderSend(id="s1", episode_id="e1", channel="email", step=1, status="claimed"))
    db.session.commit()
    rows = db.session.execute(text(
        "SELECT table_name, action, new_values FROM audit_log WHERE table_name LIKE 'people_reminder_%' "
        "ORDER BY id")).all()
    assert {r.table_name for r in rows} == set(TABLES) and {r.action for r in rows} == {"INSERT"}
    assert "pat@example.com" not in str(rows) and "Pat Person" not in str(rows)


def test_one_open_episode_per_person_and_one_email_per_step(person):
    db.session.add(PeopleReminderEpisode(id="e1", recipient_id=person.id, started_at=now()))
    db.session.commit()
    db.session.add(PeopleReminderEpisode(id="e2", recipient_id=person.id, started_at=now()))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()
    episode = db.session.get(PeopleReminderEpisode, "e1")
    episode.ended_at = now()
    db.session.add(PeopleReminderEpisode(id="e2", recipient_id=person.id, started_at=now()))
    db.session.add(PeopleReminderSend(id="s1", episode_id="e1", channel="email", step=1))
    db.session.commit()
    db.session.add(PeopleReminderSend(id="s2", episode_id="e1", channel="email", step=1))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_one_discord_post_per_hour_slot_and_the_rows_have_a_shape(person):
    slot = now().replace(minute=0, second=0, microsecond=0)
    db.session.add(PeopleReminderSend(id="d1", channel="discord", step=3, slot=slot))
    db.session.commit()
    for bad in (PeopleReminderSend(id="d2", channel="discord", step=3, slot=slot),
                PeopleReminderSend(id="d3", channel="discord", step=1, slot=slot + timedelta(hours=1)),
                PeopleReminderSend(id="d4", channel="email", step=3, episode_id=None),
                PeopleReminderSend(id="d5", channel="sms", step=1, slot=slot + timedelta(hours=2))):
        db.session.add(bad)
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


def test_a_claim_loses_to_a_concurrent_claim(person, pg_app):
    db.session.add(PeopleReminderEpisode(id="e1", recipient_id=person.id, started_at=now()))
    db.session.commit()
    first = reminders._claim(episode_id="e1", channel="email", step=1, slot=None, now=now())
    assert first is not None
    assert reminders._claim(episode_id="e1", channel="email", step=1, slot=None, now=now()) is None


def test_a_second_run_is_refused_while_one_holds_the_lock(pg_app):
    from app.services.scheduler import TargetLock

    held = TargetLock(db.engine, reminders.LOCK_CLASS, reminders.LOCK_TARGET)
    assert held.acquire()
    try:
        report = reminders.run()
        assert report["status"] == "skipped" and "in progress" in report["reason"]
        assert reminders.run(dry_run=True)["status"] == "ok"  # a dry run takes no lock and writes nothing
    finally:
        held.release()
    assert reminders.run()["status"] == "ok"


def test_two_workers_running_together_send_once(pg_app, monkeypatch):
    monkeypatch.setenv("PEOPLE_REMINDER_EMAIL_FROM", "compliance@example.com")
    load_requirements()
    add_tests()
    add_policy()
    team_service.create_member("Pat Person", "pat@example.com", "member", person={"job_role": "sales"},
                               actor=team_service.OPERATOR)
    service.reconcile()
    db.session.commit()
    sent, errors = [], []
    start_after = datetime.combine(now().date() + timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc) + timedelta(hours=13)
    app = pg_app

    def worker():
        try:
            with app.app_context():
                reminders.run(now=start_after, send_email=lambda *a: sent.append(a), post_discord=lambda *a: None)
                db.session.remove()
        except Exception as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors and len(sent) == 1
    assert db.session.execute(text("SELECT count(*) FROM people_reminder_sends")).scalar() == 1


def test_the_audit_rows_are_hidden_from_agents_and_non_admin_humans(pg_app):
    op = team_service.OPERATOR
    admin = team_service.create_member("Ada Admin", "ada@example.com", "human", is_compliance_admin=True, actor=op)
    agent = team_service.create_member("Bot Agent", "bot@example.com", "agent", actor=op)
    human = team_service.create_member("Hal Human", "hal@example.com", "human", actor=op)
    person = team_service.create_member("Pat Person", "pat@example.com", "member", actor=op)
    db.session.commit()
    db.session.add(PeopleReminderEpisode(id="e1", recipient_id=person.id, started_at=now()))
    db.session.add(PeopleReminderSend(id="s1", episode_id="e1", channel="email", step=2, status="sent", sent_at=now()))
    db.session.commit()
    client = pg_app.test_client()
    for table in ("people_reminder_episodes", "people_reminder_sends"):
        for member in (agent, human):
            for path in (f"/api/audit-log?table={table}", f"/admin/audit-log?table={table}"):
                response = client.get(path, headers={"X-API-Key": member.issued_api_key})
                assert person.id not in response.get_data(as_text=True), (table, path)
        seen = client.get(f"/api/audit-log?table={table}", headers={"X-API-Key": admin.issued_api_key})
        assert seen.status_code == 200 and "e1" in seen.get_data(as_text=True)


def test_the_models_and_migration_027_agree(pg_url):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    command.upgrade(_alembic_config(pg_url), "head")
    engine = create_engine(pg_url)
    with engine.connect() as conn:
        diffs = compare_metadata(MigrationContext.configure(conn), db.metadata)
    engine.dispose()
    flat = []
    for diff in diffs:
        flat.extend(diff if isinstance(diff, list) else [diff])
    assert [str(d)[:200] for d in flat if "people_reminder" in str(d)] == []


def test_the_slot_uses_the_database_clock(pg_app):
    assert abs((reminders.database_now() - now()).total_seconds()) < 5
    assert reminders.database_now().utcoffset() == timedelta(0)
