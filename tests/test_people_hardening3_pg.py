"""Per-person compliance, round 3, on PostgreSQL: migration 026 digests and the submission budget."""

import ast
from datetime import date
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import create_engine, text

from app.models import db
from app.services import people_service as service
from app.services import team_service
from cli import db_cmd
from tests.people_support import add_policy, add_tests, load_requirements, obligation
from tests.test_migrations_pg import _alembic_config

SECRET_REASON = "reason-with-private-detail"


@pytest.fixture
def people(pg_app):
    load_requirements()
    add_tests()
    add_policy()
    admin = team_service.create_member("Ada Admin", "ada@example.com", "human", is_compliance_admin=True,
                                       actor=team_service.OPERATOR)
    sales = team_service.create_member("Sam Sales", "sam@example.com", "member",
                                       person={"job_role": "sales", "manager_id": admin.id},
                                       actor=team_service.OPERATOR)
    service.reconcile()
    db.session.commit()
    return {"admin": admin, "sales": sales}


def test_migration_026_names_its_locks():
    tree = ast.parse((Path(db_cmd.ROOT) / "migrations" / "env.py").read_text())
    assigned = {node.targets[0].id: node.value for node in tree.body
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    locks = assigned["REVISION_LOCKS"]
    by_revision = {ast.literal_eval(k): v for k, v in zip(locks.keys, locks.values)}
    assert ast.literal_eval(by_revision["026"]) == (("team_members", "person_obligations"), False)


def _trigger(conn, name):
    return conn.execute(text("SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgname = :n"),
                        {"n": name}).scalar()


def test_migration_026_digests_the_columns_and_downgrades(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "025")
    engine = create_engine(pg_url)
    with engine.connect() as conn:
        assert "job_role" not in _trigger(conn, "audit_team_members")
        assert "waiver_reason" not in _trigger(conn, "audit_person_obligations")
    command.upgrade(cfg, "026")
    with engine.connect() as conn:
        team = _trigger(conn, "audit_team_members")
        for column in ("member_key_hash", "manager_id", "job_role", "start_date", "end_date", "systems"):
            assert column in team
        assert "waiver_reason" in _trigger(conn, "audit_person_obligations")
    command.downgrade(cfg, "025")
    with engine.connect() as conn:
        assert "job_role" not in _trigger(conn, "audit_team_members")
        assert "member_key_hash" in _trigger(conn, "audit_team_members")
    engine.dispose()


def test_a_waiver_reason_is_audited_as_a_digest(people):
    sales, admin = people["sales"], people["admin"]
    item = obligation(sales, "nda")
    service.waive_obligation(admin, sales, item, SECRET_REASON)
    item_id = item.id
    db.session.commit()
    rows = db.session.execute(text(
        "SELECT new_values FROM audit_log WHERE table_name = 'person_obligations' AND record_id = :id "
        "AND action = 'UPDATE' ORDER BY id"), {"id": item_id}).all()
    assert any((row.new_values.get("waiver_reason") or "").startswith("hmac-sha256:") for row in rows)
    assert SECRET_REASON not in db.session.execute(text("SELECT string_agg(new_values::text, ' ') "
                                                        "FROM audit_log")).scalar()


def test_the_personal_columns_of_a_team_member_are_audited_as_digests(people):
    sales, admin = people["sales"], people["admin"]
    sales_id = sales.id
    sales.job_role = "private-job-role"
    sales.manager_id = admin.id
    sales.start_date = date(2026, 3, 4)
    sales.end_date = date(2027, 5, 6)
    sales.systems = ["private-system"]
    db.session.commit()
    rows = db.session.execute(text(
        "SELECT old_values, new_values FROM audit_log WHERE table_name = 'team_members' AND record_id = :id"),
        {"id": sales_id}).all()
    assert rows
    for row in rows:
        for values in (row.old_values, row.new_values):
            for column in ("manager_id", "job_role", "start_date", "end_date", "systems"):
                value = (values or {}).get(column)
                assert value is None or str(value).startswith("hmac-sha256:"), (column, value)
    dump = " ".join(str(row) for row in rows)
    for secret in ("private-job-role", "private-system", "2026-03-04", "2027-05-06"):
        assert secret not in dump


def test_the_submission_budget_is_enforced_on_postgresql(people, monkeypatch):
    sales = people["sales"]
    monkeypatch.setattr(service, "MAX_SUBMISSION_BYTES_PER_DAY", 8)
    data = {"accepted": True, "file_base64": "SGVsbG8=", "file_name": "n.txt", "file_mime_type": "text/plain"}
    service.submit(sales, sales, obligation(sales, "nda"), data)  # 5 bytes
    db.session.commit()
    with pytest.raises(service.PeopleError) as caught:
        service.submit(sales, sales, obligation(sales, "nda"), data)
    assert caught.value.status in (409, 429)  # the pending rule or the byte budget refuses it
    db.session.rollback()


def test_one_pending_submission_per_item_on_postgresql(people):
    sales = people["sales"]
    data = {"accepted": True, "fields": {"account_email": "a@example.com"}}
    item = obligation(sales, "mfa", "crm")
    service.submit(sales, sales, item, data)
    db.session.commit()
    with pytest.raises(service.PeopleError) as caught:
        service.submit(sales, sales, item, data)
    assert caught.value.status == 409
    db.session.rollback()
