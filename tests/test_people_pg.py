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
    admin = team_service.create_member("Ada Admin", "ada@example.com", "human", is_compliance_admin=True, actor=team_service.OPERATOR)
    sales = team_service.create_member("Sam Sales", "sam@example.com", "member",
                                       person={"job_role": "sales", "manager_id": admin.id}, actor=team_service.OPERATOR)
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


def test_migration_024_names_its_locks():
    tree = ast.parse((Path(db_cmd.ROOT) / "migrations" / "env.py").read_text())
    assigned = {node.targets[0].id: node.value for node in tree.body
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    locks = assigned["REVISION_LOCKS"]
    by_revision = {ast.literal_eval(k): v for k, v in zip(locks.keys, locks.values)}
    assert ast.literal_eval(by_revision["024"]) == (("team_members", "person_obligations", "person_submissions"),
                                                    False)


def test_the_audit_log_holds_digests_of_a_submissions_personal_columns(people):
    sales, admin = people["sales"], people["admin"]
    item = obligation(sales, "mfa", "crm")
    submission = service.submit(sales, sales, item, {"accepted": True,
                                                     "fields": {"account_email": "secret-acct@example.com"}})
    submission_id = submission.id
    db.session.commit()
    service.review(admin, db.session.get(PersonSubmission, submission_id), "reject", "private reason text")
    db.session.commit()
    rows = db.session.execute(text(
        "SELECT new_values FROM audit_log WHERE table_name = 'person_submissions' AND record_id = :id"),
        {"id": submission_id}).all()
    blob = str(rows)
    assert "secret-acct" not in blob and "private reason text" not in blob
    assert rows[0].new_values["fields"].startswith("sha256:")
    assert rows[-1].new_values["review_note"].startswith("sha256:")
    assert rows[-1].new_values["review_status"] == "rejected"


def _submission_id(people):
    sales = people["sales"]
    submission = service.submit(sales, sales, obligation(sales, "mfa", "crm"),
                                {"accepted": True, "fields": {"account_email": "a@example.com"}})
    submission_id = submission.id
    db.session.commit()
    return submission_id


def _refused(statement, **params):
    from sqlalchemy.exc import DBAPIError

    with pytest.raises(DBAPIError) as caught:
        db.session.execute(text(statement), params)
    db.session.rollback()
    assert "submissions are evidence" in str(caught.value)


def test_the_database_refuses_to_change_or_delete_a_submission(people):
    submission_id = _submission_id(people)
    for column, value in (("statement", "'x'"), ("url", "'http://x.example'"), ("file_name", "'x'"),
                          ("submitted_by", f"'{people['admin'].id}'"), ("kind", "'file'"),
                          ("valid_until", "now()"), ("fields", "'{}'::json"), ("file_data", "'\\x00'::bytea")):
        _refused(f"UPDATE person_submissions SET {column} = {value} WHERE id = :id", id=submission_id)
    _refused("DELETE FROM person_submissions WHERE id = :id", id=submission_id)
    _refused("TRUNCATE person_submissions")
    # a review is the one allowed change, once
    db.session.execute(text("UPDATE person_submissions SET review_status = 'approved', reviewed_by = :by, "
                            "reviewed_at = now() WHERE id = :id"), {"by": people["admin"].id, "id": submission_id})
    db.session.commit()
    _refused("UPDATE person_submissions SET review_status = 'rejected' WHERE id = :id", id=submission_id)
    _refused("UPDATE person_submissions SET review_note = 'late' WHERE id = :id", id=submission_id)


def test_migration_024_downgrades_cleanly_and_023_downgrade_revokes_member_keys(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "023")
    engine = create_engine(pg_url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO team_members (id, name, email, role, is_active, is_compliance_admin, "
                          "session_epoch, key_rotation_required, api_key_hash) VALUES "
                          "('m1', 'Mem', 'm@example.com', 'member', true, false, 0, false, 'abc'), "
                          "('h1', 'Hum', 'h@example.com', 'human', true, false, 0, false, 'def')"))
    command.upgrade(cfg, "024")
    command.downgrade(cfg, "023")
    with engine.connect() as conn:
        assert "waiver_reason" not in {c["name"] for c in inspect(conn).get_columns("person_obligations")}
        guards = conn.execute(text("SELECT count(*) FROM pg_proc WHERE proname = 'person_submissions_guard'"))
        assert guards.scalar() == 0
    command.downgrade(cfg, "022")
    with engine.connect() as conn:
        rows = {r[0]: r[1] for r in conn.execute(text("SELECT id, api_key_hash FROM team_members"))}
    assert rows["m1"] is None and rows["h1"] == "def"
    engine.dispose()
    command.upgrade(cfg, "head")


def test_migration_025_names_its_locks():
    tree = ast.parse((Path(db_cmd.ROOT) / "migrations" / "env.py").read_text())
    assigned = {node.targets[0].id: node.value for node in tree.body
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    locks = assigned["REVISION_LOCKS"]
    by_revision = {ast.literal_eval(k): v for k, v in zip(locks.keys, locks.values)}
    assert ast.literal_eval(by_revision["025"]) == (("team_members", "person_obligations", "person_submissions"),
                                                    True)


def test_migration_025_moves_member_keys_and_constrains_the_columns(pg_url):
    from sqlalchemy.exc import DBAPIError

    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "024")
    engine = create_engine(pg_url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO team_members (id, name, email, role, is_active, is_compliance_admin, "
                          "session_epoch, key_rotation_required, api_key_hash) VALUES "
                          "('m1', 'Mem', 'm@example.com', 'member', true, false, 0, false, 'abc'), "
                          "('m2', 'NoKey', 'n@example.com', 'member', true, false, 0, false, NULL), "
                          "('h1', 'Hum', 'h@example.com', 'human', true, false, 0, false, 'def')"))
    command.upgrade(cfg, "025")
    with engine.connect() as conn:
        rows = {r[0]: (r[1], r[2]) for r in conn.execute(text(
            "SELECT id, api_key_hash, member_key_hash FROM team_members"))}
    assert rows == {"m1": (None, "abc"), "m2": (None, None), "h1": ("def", None)}
    # a release that knows only api_key_hash can neither find a member key nor plant one
    for statement in ("UPDATE team_members SET api_key_hash = 'planted' WHERE id = 'm1'",
                      "UPDATE team_members SET member_key_hash = 'planted' WHERE id = 'h1'"):
        with pytest.raises(DBAPIError) as caught, engine.begin() as conn:
            conn.execute(text(statement))
        assert "ck_team_members_key_column" in str(caught.value)
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM team_members WHERE api_key_hash = 'abc'")).scalar() == 0
        triggers = conn.execute(text("SELECT pg_get_triggerdef(oid) FROM pg_trigger "
                                     "WHERE tgname = 'audit_team_members'")).scalar()
        assert "member_key_hash" in triggers
    command.downgrade(cfg, "024")
    with engine.connect() as conn:
        assert "member_key_hash" not in {c["name"] for c in inspect(conn).get_columns("team_members")}
        row = conn.execute(text("SELECT api_key_hash, key_rotation_required FROM team_members "
                                "WHERE id = 'm1'")).one()
        assert tuple(row) == (None, True)  # revoked, not moved back to the column an older release reads
        assert conn.execute(text("SELECT api_key_hash FROM team_members WHERE id = 'h1'")).scalar() == "def"
    engine.dispose()
    command.upgrade(cfg, "head")


def _guard_refused(statement, message, **params):
    from sqlalchemy.exc import DBAPIError

    with pytest.raises(DBAPIError) as caught:
        db.session.execute(text(statement), params)
    db.session.rollback()
    assert message in str(caught.value)


def test_a_submission_enters_pending_and_is_approved_by_a_separate_update(people):
    sales, admin = people["sales"], people["admin"]
    item = obligation(sales, "mfa", "crm")
    insert = ("INSERT INTO person_submissions (id, obligation_id, submitted_by, submitted_at, kind, "
              "review_status, reviewed_by, reviewed_at) VALUES (:id, :ob, :by, now(), 'attestation', "
              ":status, :reviewer, now())")
    for status in ("approved", "self_attested", "rejected"):
        _guard_refused(insert, "enters pending", id=f"x-{status}", ob=item.id, by=sales.id, status=status,
                       reviewer=admin.id)
    _guard_refused("INSERT INTO person_submissions (id, obligation_id, submitted_by, submitted_at, kind, "
                   "review_status, reviewed_by) VALUES ('x-pending', :ob, :by, now(), 'attestation', "
                   "'pending', :by)", "enters pending", ob=item.id, by=sales.id)
    db.session.execute(text(
        "INSERT INTO person_submissions (id, obligation_id, submitted_by, submitted_at, kind) "
        "VALUES ('ok-1', :ob, :by, now(), 'attestation')"), {"ob": item.id, "by": sales.id})
    # self_attested is the submitter's own review only
    _guard_refused("UPDATE person_submissions SET review_status = 'self_attested', reviewed_by = :admin "
                   "WHERE id = 'ok-1'", "submissions are evidence", admin=admin.id)
    db.session.execute(text("INSERT INTO person_submissions (id, obligation_id, submitted_by, submitted_at, kind) "
                            "VALUES ('ok-2', :ob, :by, now(), 'attestation')"), {"ob": item.id, "by": sales.id})
    db.session.execute(text("UPDATE person_submissions SET review_status = 'self_attested', reviewed_by = :by, "
                            "reviewed_at = now() WHERE id = 'ok-2'"), {"by": sales.id})
    db.session.rollback()


def test_the_database_refuses_to_delete_an_obligation(people):
    sales = people["sales"]
    item = obligation(sales, "nda")
    _guard_refused("DELETE FROM person_obligations WHERE id = :id", "obligations are evidence", id=item.id)
    _guard_refused("TRUNCATE person_obligations, person_submissions", "are evidence")
    db.session.execute(text("UPDATE person_obligations SET status = 'waived' WHERE id = :id"), {"id": item.id})
    db.session.rollback()


def test_a_device_is_added_under_a_row_lock_on_the_person(people):
    """The device count and the insert are one step: a second transaction cannot lock the person meanwhile."""
    from sqlalchemy.exc import OperationalError

    sales = people["sales"]
    service.add_device(sales, sales, "laptop-2")  # not committed: this transaction holds the lock
    other = db.engine.connect()
    try:
        with pytest.raises(OperationalError):
            other.execute(text("SELECT id FROM team_members WHERE id = :id FOR UPDATE NOWAIT"), {"id": sales.id})
    finally:
        other.close()
        db.session.rollback()
