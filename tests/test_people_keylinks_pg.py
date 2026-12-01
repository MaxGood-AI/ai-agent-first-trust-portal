"""Key links, the orientation template and the resume step on PostgreSQL: migration 030, audit rows, the atomic claim."""

import ast
import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from app.models import PeopleKeyClaim, PeopleOrientationTemplate, db
from app.services import people_keylinks as keylinks
from app.services import people_reminders as reminders
from app.services import team_service
from cli import db_cmd
from tests.test_migrations_pg import _alembic_config

TABLES = ("people_key_claims", "people_orientation_templates")


def now():
    return datetime.now(timezone.utc)


def test_migration_030_creates_the_audited_tables_and_the_resume_column_and_keeps_rows(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "029")
    engine = create_engine(pg_url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO team_members (id, name, email, role, is_active, is_compliance_admin, "
                          "session_epoch, key_rotation_required) VALUES ('m1', 'Kept', 'k@example.com', 'human', "
                          "true, false, 0, false)"))
        conn.execute(text("INSERT INTO people_reminder_episodes (id, recipient_id, started_at) "
                          "VALUES ('e1', 'm1', now())"))
    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        assert set(TABLES) <= set(inspect(conn).get_table_names())
        assert conn.execute(text("SELECT name FROM team_members")).scalar() == "Kept"
        assert conn.execute(text("SELECT resume_step FROM people_reminder_episodes")).scalar() is None
        for table in TABLES:
            triggers = {row[0] for row in conn.execute(text(
                "SELECT tgname FROM pg_trigger WHERE tgrelid = CAST(:t AS regclass) AND NOT tgisinternal"),
                {"t": f"public.{table}"})}
            assert {f"audit_{table}", f"audit_lock_{table}"} <= triggers
        columns = {c["name"] for c in inspect(conn).get_columns("people_key_claims")}
        assert not columns & {"token", "email", "name", "api_key", "key"}
    engine.dispose()


def test_migration_030_downgrades_cleanly_and_upgrades_again(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "030")
    command.downgrade(cfg, "029")
    engine = create_engine(pg_url)
    with engine.connect() as conn:
        assert not set(TABLES) & set(inspect(conn).get_table_names())
        assert "resume_step" not in {c["name"] for c in inspect(conn).get_columns("people_reminder_episodes")}
    engine.dispose()
    command.upgrade(cfg, "030")


def test_migration_030_names_its_locks():
    tree = ast.parse((Path(db_cmd.ROOT) / "migrations" / "env.py").read_text())
    assigned = {node.targets[0].id: node.value for node in tree.body
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    locks = assigned["REVISION_LOCKS"]
    by_revision = {ast.literal_eval(k): v for k, v in zip(locks.keys, locks.values)}
    assert ast.literal_eval(by_revision["030"]) == (("team_members", "people_reminder_episodes"), False)
    assert set(TABLES) <= set(ast.literal_eval(assigned["WRITER_ORDER"]))


def test_the_models_and_migration_030_agree(pg_url):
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
    assert [str(d)[:200] for d in flat if any(n in str(d) for n in (*TABLES, "resume_step"))] == []


def test_the_claim_tables_follow_the_database_rules():
    assert "people_key_claims" in db_cmd.NO_DELETE_TABLES
    from app.services import people_permissions

    assert "people_key_claims" in people_permissions.RESTRICTED_AUDIT_TABLES


@pytest.fixture
def person(pg_app, monkeypatch):
    monkeypatch.setenv("PEOPLE_REMINDER_EMAIL_FROM", "compliance@example.com")
    monkeypatch.setenv("PORTAL_BASE_URL", "https://portal.example.com")
    sent = []
    monkeypatch.setattr(reminders, "_send_email", lambda *a: sent.append(a))
    team_service.create_member("Ada Admin", "ada@example.com", "human", is_compliance_admin=True,
                               actor=team_service.OPERATOR)
    member = team_service.create_member("Pat Person", "pat@example.com", "member", actor=team_service.OPERATOR)
    db.session.commit()
    member.sent = sent
    return member


def token_of(sent):
    return sent[-1][3].split("/people/claim#", 1)[1].split()[0]


def test_issuing_and_claiming_write_audit_rows_without_a_token_or_a_key(person):
    from flask import g

    admin = team_service.find_member("ada@example.com")
    old_key = person.issued_api_key
    g.current_team_member = admin
    keylinks.issue_and_deliver(person, actor=admin)
    token = token_of(person.sent)
    result = keylinks.claim(token)
    assert result.member.id == person.id
    rows = db.session.execute(text(
        "SELECT table_name, action, changed_by, old_values, new_values FROM audit_log "
        "WHERE table_name = 'people_key_claims' ORDER BY id")).all()
    assert [r.action for r in rows] == ["INSERT", "UPDATE", "UPDATE"]  # issued, emailed, claimed
    dump = json.dumps([[r.old_values, r.new_values] for r in rows], default=str)
    for secret in (token, result.key, old_key, keylinks.hash_token(token)):
        assert secret not in dump
    assert "sha256:" in dump
    assert rows[0].changed_by == admin.id and rows[2].changed_by == person.id  # the claim is the person's own
    key_rows = db.session.execute(text(
        "SELECT new_values FROM audit_log WHERE table_name = 'team_members' AND record_id = :id"),
        {"id": person.id}).all()
    assert result.key not in json.dumps([r.new_values for r in key_rows], default=str)


def test_an_expiry_is_an_audited_update(person):
    keylinks.issue_and_deliver(person, actor=team_service.OPERATOR, now=now() - timedelta(days=2))
    assert keylinks.mark_expired(now()) == 1
    db.session.commit()
    actions = [r.action for r in db.session.execute(text(
        "SELECT action FROM audit_log WHERE table_name = 'people_key_claims' ORDER BY id"))]
    assert actions == ["INSERT", "UPDATE", "UPDATE"]  # issued, emailed, expired


def test_a_link_is_claimed_by_exactly_one_of_two_parallel_requests(person, pg_app):
    keylinks.issue_and_deliver(person, actor=team_service.OPERATOR)
    token = token_of(person.sent)
    outcomes, barrier = [], threading.Barrier(2)

    def attempt():
        with pg_app.app_context():
            barrier.wait()
            outcomes.append(keylinks.claim(token).refusal)
            db.session.remove()

    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(o or "ok" for o in outcomes) == ["neutral", "ok"]
    assert PeopleKeyClaim.query.filter(PeopleKeyClaim.claimed_at.isnot(None)).count() == 1


def test_the_database_keeps_one_yearly_link_per_renewal_and_valid_kinds(person):
    base = dict(member_id=person.id, token_hash="a" * 64, delivery="email", expires_at=now())
    db.session.add(PeopleKeyClaim(id="c1", kind="yearly", basis_submission_id="s1", **{**base, "token_hash": "1" * 64}))
    db.session.commit()
    db.session.add(PeopleKeyClaim(id="c2", kind="yearly", basis_submission_id="s1", **{**base, "token_hash": "2" * 64}))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()
    db.session.add(PeopleKeyClaim(id="c3", kind="issue", **{**base, "token_hash": "1" * 64}))  # token digest unique
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()
    db.session.add(PeopleKeyClaim(id="c4", kind="other", **{**base, "token_hash": "3" * 64}))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_the_orientation_template_is_audited_and_the_resume_step_is_checked(person):
    db.session.add(PeopleOrientationTemplate(id="current", content="## A\n\nSECRET-TEMPLATE-WORDS", content_sha256="0" * 64))
    db.session.commit()
    row = db.session.execute(text(
        "SELECT new_values FROM audit_log WHERE table_name = 'people_orientation_templates'")).scalar()
    assert "SECRET-TEMPLATE-WORDS" not in json.dumps(row) and "sha256:" in json.dumps(row)
    db.session.add(reminders.PeopleReminderEpisode(id="e1", recipient_id=person.id, started_at=now(), resume_step=1))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()
