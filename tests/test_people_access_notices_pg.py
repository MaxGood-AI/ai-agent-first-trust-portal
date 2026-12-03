"""Access notices on PostgreSQL: migration 033, its constraints, the keyed audit digest and the privileges."""

import ast
import json
import uuid
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError

from app.models import PeopleAccessNotice, db
from app.services import people_permissions, team_service
from cli import db_cmd
from tests.test_migrations_pg import _alembic_config

TABLE = "people_access_notices"
END = date(2040, 1, 15)


def now():
    return datetime(2040, 1, 10, 12, 0, tzinfo=timezone.utc)


def test_migration_033_creates_the_table_its_constraints_and_both_audit_triggers(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "032")
    engine = create_engine(pg_url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO team_members (id, name, email, role, is_active, is_compliance_admin, "
                          "session_epoch, key_rotation_required) VALUES ('m1', 'Kept', 'k@example.com', 'human', "
                          "true, false, 0, false)"))
    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        assert TABLE in inspect(conn).get_table_names()
        assert conn.execute(text("SELECT name FROM team_members")).scalar() == "Kept"
        columns = {c["name"]: c for c in inspect(conn).get_columns(TABLE)}
        assert set(columns) == {"id", "person_id", "end_date", "notice", "recipient_id", "status", "error_class",
                                "claimed_at", "attempted_at", "sent_at"}
        assert all(not columns[name]["nullable"] for name in ("person_id", "end_date", "notice", "recipient_id",
                                                               "status", "claimed_at"))
        checks = {c["name"] for c in inspect(conn).get_check_constraints(TABLE)}
        assert checks == {"ck_people_access_notices_notice", "ck_people_access_notices_status"}
        indexes = {i["name"]: i for i in inspect(conn).get_indexes(TABLE)}
        assert indexes["uq_people_access_notices_key"]["unique"]
        assert indexes["uq_people_access_notices_key"]["column_names"] == [
            "person_id", "end_date", "notice", "recipient_id"]
        assert indexes["ix_people_access_notices_person"]["column_names"] == ["person_id"]
        triggers = {row[0] for row in conn.execute(text(
            "SELECT tgname FROM pg_trigger WHERE tgrelid = CAST(:t AS regclass) AND NOT tgisinternal"),
            {"t": f"public.{TABLE}"})}
        assert {f"audit_{TABLE}", f"audit_lock_{TABLE}"} <= triggers
    engine.dispose()


def test_migration_033_downgrades_cleanly(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "033")
    command.downgrade(cfg, "032")
    engine = create_engine(pg_url)
    with engine.connect() as conn:
        assert TABLE not in inspect(conn).get_table_names()
    engine.dispose()
    command.upgrade(cfg, "033")


def test_migration_033_names_its_locks_and_the_table_is_in_the_registries():
    tree = ast.parse((Path(db_cmd.ROOT) / "migrations" / "env.py").read_text())
    assigned = {node.targets[0].id: node.value for node in tree.body
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    locks = assigned["REVISION_LOCKS"]
    by_revision = {ast.literal_eval(k): v for k, v in zip(locks.keys, locks.values)}
    assert ast.literal_eval(by_revision["033"]) == (("team_members",), False)
    assert TABLE in ast.literal_eval(assigned["WRITER_ORDER"])
    assert TABLE in db_cmd.NO_DELETE_TABLES
    assert TABLE in people_permissions.RESTRICTED_AUDIT_TABLES


@pytest.fixture
def pair(pg_app):
    op = team_service.OPERATOR
    admin = team_service.create_member("Ada Admin", "ada@example.com", "human", is_compliance_admin=True, actor=op)
    person = team_service.create_member("Pat Person", "pat@example.com", "member", actor=op)
    db.session.commit()
    return person, admin


def claim(person, admin, id_="n1", notice=1, end=END):
    return PeopleAccessNotice(id=id_, person_id=person.id, end_date=end, notice=notice, recipient_id=admin.id,
                              status="claimed", claimed_at=now())


def test_the_audit_trigger_records_the_end_date_as_a_keyed_digest(pair):
    person, admin = pair
    db.session.add(claim(person, admin))
    db.session.commit()
    row = db.session.execute(text(
        f"SELECT action, new_values FROM audit_log WHERE table_name = '{TABLE}' ORDER BY id")).one()
    values = row.new_values if isinstance(row.new_values, dict) else json.loads(row.new_values)
    assert row.action == "INSERT"
    assert values["end_date"].startswith("hmac-sha256:") and "2040" not in values["end_date"]
    assert values["notice"] == 1 and values["status"] == "claimed"
    assert "pat@example.com" not in str(values) and "Pat Person" not in str(values)


def test_the_unique_index_stops_a_duplicate_claim_and_a_moved_end_date_is_its_own_key(pair):
    person, admin = pair
    db.session.add(claim(person, admin))
    db.session.commit()
    db.session.add(claim(person, admin, id_="n2"))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()
    db.session.add(claim(person, admin, id_="n3", notice=2))
    db.session.add(claim(person, admin, id_="n4", end=date(2040, 1, 20)))
    db.session.commit()


def test_the_checks_refuse_a_bad_notice_and_a_bad_status(pair):
    person, admin = pair
    for bad in (claim(person, admin, id_="b1", notice=3), claim(person, admin, id_="b2")):
        if bad.id == "b2":
            bad.status = "done"
        db.session.add(bad)
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


def test_a_second_claim_through_the_service_loses(pair):
    from app.services import people_access_notices as notices

    person, admin = pair
    person.end_date = END
    db.session.commit()
    assert notices._claim(person, admin, 1, now()) is not None
    assert notices._claim(person, admin, 1, now()) is None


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
