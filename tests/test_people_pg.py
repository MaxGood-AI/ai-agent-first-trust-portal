"""Per-person compliance on PostgreSQL: migration 023, audit triggers, digested files, grants."""

import ast
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import create_engine, inspect, text

from app.models import PersonSubmission, TestRecord, db
from app.services import people_service as service
from app.services import team_service
from cli import db_cmd
from tests.people_support import add_policy, add_tests, load_requirements, obligation
from tests.test_migrations_pg import _alembic_config

PERSON_TABLES = ("person_requirements", "person_obligations", "person_submissions")


def test_migration_023_adds_columns_and_tables_and_keeps_rows(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "022")
    engine = create_engine(pg_url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO team_members (id, name, email, role, is_active, is_compliance_admin, "
                          "session_epoch, key_rotation_required) VALUES ('m1', 'Kept', 'k@example.com', 'human', "
                          "true, false, 0, false)"))
    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        columns = {c["name"]: c for c in inspect(conn).get_columns("team_members")}
        for name in ("manager_id", "job_role", "start_date", "end_date", "systems"):
            assert columns[name]["nullable"] is True
        assert set(PERSON_TABLES) <= set(inspect(conn).get_table_names())
        assert tuple(conn.execute(text("SELECT name, manager_id, job_role FROM team_members")).one()) == (
            "Kept", None, None)
        assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() >= "023"
        assert {fk["name"] for fk in inspect(conn).get_foreign_keys("team_members")} >= {"fk_team_members_manager"}
        for table in PERSON_TABLES:
            triggers = {row[0] for row in conn.execute(text(
                "SELECT tgname FROM pg_trigger WHERE tgrelid = CAST(:t AS regclass) AND NOT tgisinternal"),
                {"t": f"public.{table}"})}
            assert {f"audit_{table}", f"audit_lock_{table}"} <= triggers
    engine.dispose()


def test_migration_023_downgrades_cleanly(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "023")
    command.downgrade(cfg, "022")
    engine = create_engine(pg_url)
    with engine.connect() as conn:
        assert not set(PERSON_TABLES) & set(inspect(conn).get_table_names())
        assert "manager_id" not in {c["name"] for c in inspect(conn).get_columns("team_members")}
    engine.dispose()
    command.upgrade(cfg, "023")


def test_migration_023_names_its_locks():
    tree = ast.parse((Path(db_cmd.ROOT) / "migrations" / "env.py").read_text())
    assigned = {node.targets[0].id: node.value for node in tree.body
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    locks = assigned["REVISION_LOCKS"]
    by_revision = {ast.literal_eval(k): v for k, v in zip(locks.keys, locks.values)}
    assert ast.literal_eval(by_revision["023"]) == (("team_members",), False)


@pytest.fixture
def people(pg_app):
    load_requirements()
    add_tests()
    add_policy()
    admin = team_service.create_member("Ada Admin", "ada@example.com", "human", is_compliance_admin=True)
    sales = team_service.create_member("Sam Sales", "sam@example.com", "member",
                                       person={"job_role": "sales", "manager_id": admin.id})
    service.reconcile()
    db.session.commit()
    return {"admin": admin, "sales": sales}


def test_submissions_are_audited_with_the_file_as_a_digest(people):
    sales, admin = people["sales"], people["admin"]
    item = obligation(sales, "nda")
    submission = service.submit(sales, sales, item, {"accepted": True, "file_base64": "SGVsbG8=",
                                                     "file_name": "n.txt", "file_mime_type": "text/plain"})
    submission_id = submission.id
    db.session.commit()
    rows = db.session.execute(text(
        "SELECT action, new_values FROM audit_log WHERE table_name = 'person_submissions' "
        "AND record_id = :id ORDER BY id"), {"id": submission_id}).all()
    assert rows and rows[0].new_values["file_data"].startswith("sha256:")
    assert b"Hello" not in str(rows).encode()
    service.review(admin, db.session.get(PersonSubmission, submission_id), "approve")
    db.session.commit()
    review = db.session.execute(text(
        "SELECT action, new_values FROM audit_log WHERE table_name = 'person_submissions' "
        "AND action = 'UPDATE' ORDER BY id DESC LIMIT 1")).one()
    assert review.new_values["review_status"] == "approved"
    assert review.new_values["reviewed_by"] == admin.id
    for table in ("person_obligations", "person_requirements"):
        assert db.session.execute(text("SELECT count(*) FROM audit_log WHERE table_name = :t"),
                                  {"t": table}).scalar() > 0


def test_the_rollup_writes_nothing_twice(people):
    before = db.session.execute(text("SELECT count(*) FROM audit_log")).scalar()
    result = service.reconcile()
    db.session.commit()
    assert result["created"] == result["closed"] == result["updated"] == 0 and result["rollup"]["written"] == 0
    assert db.session.execute(text("SELECT count(*) FROM audit_log")).scalar() == before
    assert db.session.get(TestRecord, "t-HR-A").execution_outcome == "failure"


def test_the_application_role_cannot_delete_submissions(pg_url):
    from cli.db_cmd import app_role_grants, run_migrations

    run_migrations(pg_url)
    engine = create_engine(pg_url)
    with engine.connect() as conn:
        grants = app_role_grants(conn, "app_role", "db")
    engine.dispose()
    delete_revoked = [g for g in grants if "person_submissions" in g and "REVOKE DELETE" in g]
    assert delete_revoked, grants
    assert any("GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.person_obligations" in g for g in grants)
