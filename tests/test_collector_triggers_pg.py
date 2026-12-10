"""Trigger credentials on PostgreSQL: migration 034, the digested secret in the audit log and the privileges."""

import ast
import json
import uuid
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError

from app.models import CollectorConfig, CollectorTriggerCredential, db
from app.services import collector_triggers
from cli import db_cmd
from tests.test_migrations_pg import _alembic_config

TABLE = "collector_trigger_credentials"


@pytest.fixture
def config(pg_app):
    config = CollectorConfig(id="c1", name="git", enabled=True, credential_mode="none")
    db.session.add(config)
    db.session.commit()
    return config


def test_migration_034_creates_the_table_the_column_and_both_audit_triggers(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "033")
    engine = create_engine(pg_url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO collector_config (id, name, enabled, credential_mode, created_at, updated_at) "
                          "VALUES ('c1', 'git', true, 'none', now(), now())"))
    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        assert TABLE in inspect(conn).get_table_names()
        assert conn.execute(text("SELECT name FROM collector_config")).scalar() == "git"
        assert conn.execute(text("SELECT follow_up_requested_at FROM collector_config")).scalar() is None
        columns = {c["name"]: c for c in inspect(conn).get_columns(TABLE)}
        assert set(columns) == {"id", "collector_config_id", "secret_hash", "created_by_id", "created_at",
                                "last_used_at", "revoked_at", "revoked_by_id"}
        assert not columns["secret_hash"]["nullable"] and not columns["collector_config_id"]["nullable"]
        indexes = {i["name"]: i for i in inspect(conn).get_indexes(TABLE)}
        assert indexes["uq_collector_trigger_credentials_secret"]["unique"]
        assert indexes["uq_collector_trigger_credentials_active"]["unique"]
        triggers = {row[0] for row in conn.execute(text(
            "SELECT tgname FROM pg_trigger WHERE tgrelid = CAST(:t AS regclass) AND NOT tgisinternal"),
            {"t": f"public.{TABLE}"})}
        assert {f"audit_{TABLE}", f"audit_lock_{TABLE}"} <= triggers
    engine.dispose()


def test_migration_034_downgrades_cleanly(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "034")
    command.downgrade(cfg, "033")
    engine = create_engine(pg_url)
    with engine.connect() as conn:
        assert TABLE not in inspect(conn).get_table_names()
        assert "follow_up_requested_at" not in {c["name"] for c in inspect(conn).get_columns("collector_config")}
    engine.dispose()
    command.upgrade(cfg, "034")


def test_migration_034_names_its_locks_and_the_table_is_in_the_registries():
    tree = ast.parse((Path(db_cmd.ROOT) / "migrations" / "env.py").read_text())
    assigned = {node.targets[0].id: node.value for node in tree.body
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    locks = assigned["REVISION_LOCKS"]
    by_revision = {ast.literal_eval(k): v for k, v in zip(locks.keys, locks.values)}
    assert ast.literal_eval(by_revision["034"]) == (("collector_config", "team_members"), False)
    assert TABLE in ast.literal_eval(assigned["WRITER_ORDER"])
    assert TABLE in db_cmd.NO_DELETE_TABLES


def test_the_audit_log_records_the_secret_as_a_digest_only(config):
    credential, secret = collector_triggers.create(config, None)
    rows = db.session.execute(text(
        f"SELECT new_values FROM audit_log WHERE table_name = '{TABLE}' ORDER BY id")).all()
    assert rows
    for row in rows:
        values = row.new_values if isinstance(row.new_values, dict) else json.loads(row.new_values)
        assert values["secret_hash"].startswith("sha256:")
        assert secret not in json.dumps(values)
        assert collector_triggers.digest(secret) not in json.dumps(values)


def test_one_active_credential_per_collector_and_a_secret_is_unique(config):
    db.session.add(CollectorTriggerCredential(id="t1", collector_config_id=config.id, secret_hash="1" * 64))
    db.session.commit()
    db.session.add(CollectorTriggerCredential(id="t2", collector_config_id=config.id, secret_hash="2" * 64))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()
    db.session.add(CollectorTriggerCredential(id="t3", collector_config_id=config.id, secret_hash="1" * 64))
    with pytest.raises(IntegrityError):
        db.session.commit()


@pytest.fixture
def app_url(migrated_pg_url):
    from cli.db_cmd import provision_app_role

    role = f"tpa_{uuid.uuid4().hex[:8]}"
    url = make_url(migrated_pg_url).set(username=role, password="app-" + uuid.uuid4().hex)
    rendered = url.render_as_string(hide_password=False)
    assert provision_app_role(migrated_pg_url, rendered) is True
    return rendered


def test_the_application_role_may_write_the_table_but_never_delete_from_it(migrated_pg_url, app_url):
    role = make_url(app_url).username
    engine = create_engine(app_url)
    try:
        with engine.connect() as conn:
            def has(privilege):
                return conn.execute(text("SELECT has_table_privilege(:r, :t, :p)"),
                                    {"r": role, "t": f"public.{TABLE}", "p": privilege}).scalar()
            assert has("SELECT") and has("INSERT") and has("UPDATE")
            assert not has("DELETE") and not has("TRUNCATE")
    finally:
        engine.dispose()
