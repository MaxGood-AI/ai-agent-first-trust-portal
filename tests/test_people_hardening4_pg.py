"""Per-person compliance, round 4, on PostgreSQL: savepoint isolation (F2/F3) and keyed audit digests (F5)."""

import hashlib
import uuid
from datetime import date, timedelta

import pytest
from alembic import command
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from app.models import PersonRequirement, TestRecord, db
from app.services import people_rollup
from app.services import people_service as service
from app.services import team_service
from tests.people_support import add_policy, add_tests, load_requirements, obligation
from tests.test_migrations_pg import _alembic_config

FILE = {"accepted": True, "file_base64": "SGVsbG8=", "file_name": "n.txt", "file_mime_type": "text/plain"}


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
    engineer = team_service.create_member("Eve Engineer", "eve@example.com", "member",
                                          person={"job_role": "engineer", "manager_id": admin.id},
                                          actor=team_service.OPERATOR)
    service.reconcile()
    db.session.commit()
    return {"admin": admin, "sales": sales, "engineer": engineer}


def _stored(item_id):
    engine = create_engine(db.engine.url.render_as_string(hide_password=False))
    with engine.connect() as conn:
        count = conn.execute(text("SELECT count(*) FROM person_submissions WHERE obligation_id = :o"),
                             {"o": item_id}).scalar()
    engine.dispose()
    return count


def _timeout():
    """A genuinely transient database error: a statement timeout (OperationalError)."""
    db.session.execute(text("SET LOCAL statement_timeout = '50ms'"))
    db.session.execute(text("SELECT pg_sleep(2)"))


def _division_by_zero():
    """A deterministic database error (DataError)."""
    db.session.execute(text("SELECT 1/0"))


def _fail_on(monkeypatch, requirement_id, error=_timeout):
    original = people_rollup._requirement_entries

    def entries(service_module, requirement, *args, **kwargs):
        if requirement.id == requirement_id:
            error()
        return original(service_module, requirement, *args, **kwargs)

    monkeypatch.setattr(people_rollup, "_requirement_entries", entries)


# --------------------------------------------------------------------------
# F2 and F3
# --------------------------------------------------------------------------

def test_a_transient_database_error_in_one_requirement_keeps_its_tests_and_stops_nothing_else(people, monkeypatch):
    _fail_on(monkeypatch, "device")
    counts = service.reconcile()  # the daily task's body: must not raise
    db.session.commit()
    assert counts["rollup"]["held"] == 1 and counts["rollup"]["failed"] == 0
    kept = db.session.get(TestRecord, "t-IT-A")
    assert "could not be evaluated" not in (kept.finding or "")
    assert db.session.get(TestRecord, "t-HR-A").finding  # the other requirements were computed


def test_a_database_error_in_the_scoped_rollup_still_stores_the_submission_on_the_page(
        people, monkeypatch, pg_app):
    from tests.conftest import login

    sales = people["sales"]
    item_id = obligation(sales, "mfa", "crm").id
    _fail_on(monkeypatch, "mfa")
    browser = pg_app.test_client()
    login(browser, sales)
    response = browser.post(f"/me/items/{item_id}/submit",
                            data={"accepted": "true", "field_account_email": "a@example.com"})
    with browser.session_transaction() as sess:
        flashes = [tuple(flash) for flash in sess.get("_flashes", [])]
    assert response.status_code == 302
    assert ("success", "Submitted. Thank you.") in flashes
    assert _stored(item_id) == 1  # the page reports success only for a stored submission
    db.session.rollback()
    assert "could not be evaluated" not in (db.session.get(TestRecord, "t-AUTH-A-crm").finding or "")


def test_a_database_error_in_the_scoped_rollup_still_stores_the_submission_through_the_api(
        people, monkeypatch, pg_app):
    sales = people["sales"]
    item_id = obligation(sales, "nda").id
    _fail_on(monkeypatch, "nda")
    response = pg_app.test_client().post(f"/api/me/obligations/{item_id}/submissions",
                                         headers={"X-API-Key": sales.issued_api_key}, json=FILE)
    assert response.status_code == 201
    assert _stored(item_id) == 1


def test_a_stored_integer_system_name_cannot_make_another_persons_submission_vanish(people, pg_app):
    requirement = db.session.get(PersonRequirement, "mfa")
    requirement.config = dict(requirement.config, systems_by_role={"engineer": ["git"], "sales": [1]})
    db.session.commit()
    engineer = people["engineer"]
    item_id = obligation(engineer, "mfa", "git").id
    response = pg_app.test_client().post(
        f"/api/me/obligations/{item_id}/submissions", headers={"X-API-Key": engineer.issued_api_key},
        json={"accepted": True, "fields": {"account_email": "e@example.com"}})
    assert response.status_code == 201
    assert _stored(item_id) == 1
    db.session.rollback()
    assert db.session.get(TestRecord, "t-AUTH-A-git").execution_outcome == "failure"


# --------------------------------------------------------------------------
# F5: migration 029
# --------------------------------------------------------------------------

def _trigger(conn, name):
    return conn.execute(text("SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgname = :n"),
                        {"n": name}).scalar()


def test_migration_029_names_its_locks():
    from cli import db_cmd
    import ast
    from pathlib import Path

    tree = ast.parse((Path(db_cmd.ROOT) / "migrations" / "env.py").read_text())
    assigned = {node.targets[0].id: node.value for node in tree.body
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    locks = assigned["REVISION_LOCKS"]
    by_revision = {ast.literal_eval(k): v for k, v in zip(locks.keys, locks.values)}
    assert ast.literal_eval(by_revision["029"]) == (("team_members", "person_obligations"), False)


def test_migration_029_keys_the_digests_and_downgrades_keeping_the_key(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "028")
    engine = create_engine(pg_url)
    with engine.connect() as conn:
        assert conn.execute(text("SELECT to_regclass('public.audit_digest_keys')")).scalar() is None
    command.upgrade(cfg, "029")
    with engine.connect() as conn:
        assert "hmac:job_role" in _trigger(conn, "audit_team_members")
        assert "hmac:waiver_reason" in _trigger(conn, "audit_person_obligations")
        keys = conn.execute(text("SELECT id, length(key) FROM public.audit_digest_keys")).all()
        assert [tuple(row) for row in keys] == [(1, 32)]
        key = conn.execute(text("SELECT key FROM public.audit_digest_keys")).scalar()
    command.downgrade(cfg, "028")
    with engine.connect() as conn:
        assert "hmac:" not in _trigger(conn, "audit_team_members")
        assert "job_role" in _trigger(conn, "audit_team_members")
        assert conn.execute(text("SELECT key FROM public.audit_digest_keys")).scalar() == key
    command.upgrade(cfg, "029")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT key FROM public.audit_digest_keys")).scalar() == key
    engine.dispose()


def _team_audit(member_id):
    return db.session.execute(text(
        "SELECT new_values FROM audit_log WHERE table_name = 'team_members' AND record_id = :id "
        "AND action = 'UPDATE' ORDER BY id DESC LIMIT 1"), {"id": member_id}).one().new_values


def _sha(value):
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def test_the_team_member_digests_are_keyed_and_not_reversed_by_enumeration(people):
    sales, admin = people["sales"], people["admin"]
    sales_id, admin_id = sales.id, admin.id
    sales.job_role = "engineer"
    sales.start_date = date(2026, 3, 4)
    sales.end_date = date(2027, 5, 6)
    sales.systems = ["git", "cloud"]
    db.session.commit()
    values = _team_audit(sales_id)
    for column in ("manager_id", "job_role", "start_date", "end_date", "systems"):
        assert values[column].startswith("hmac-sha256:"), column
    days = {_sha((date(2000, 1, 1) + timedelta(days=n)).isoformat()) for n in range(365 * 30)}
    assert values["start_date"] not in days and values["end_date"] not in days
    assert values["manager_id"] != _sha(admin_id)
    assert values["job_role"] != _sha("engineer")
    # the digest is the HMAC of the stored text under the deployment's key, so the key holder verifies it
    expected = db.session.execute(text(
        "SELECT 'hmac-sha256:' || encode(hmac(convert_to('2026-03-04', 'UTF8'), "
        "(SELECT key FROM public.audit_digest_keys), 'sha256'), 'hex')")).scalar()
    assert values["start_date"] == expected
    # the other digested columns keep the unkeyed digest
    assert values["member_key_hash"] is None or values["member_key_hash"].startswith("sha256:")


def test_a_waiver_reason_is_audited_as_a_keyed_digest(people):
    sales, admin = people["sales"], people["admin"]
    item = obligation(sales, "nda")
    service.waive_obligation(admin, sales, item, "medical leave")
    item_id = item.id
    db.session.commit()
    rows = db.session.execute(text(
        "SELECT new_values FROM audit_log WHERE table_name = 'person_obligations' AND record_id = :id "
        "AND action = 'UPDATE'"), {"id": item_id}).all()
    reasons = [row.new_values.get("waiver_reason") for row in rows if row.new_values.get("waiver_reason")]
    assert reasons and all(r.startswith("hmac-sha256:") for r in reasons)
    assert _sha("medical leave") not in reasons


def test_the_application_role_cannot_read_the_digest_key(migrated_pg_url):
    from cli.db_cmd import provision_app_role, serving_role_problems

    role = f"tpa_{uuid.uuid4().hex[:8]}"
    url = make_url(migrated_pg_url).set(username=role, password="app-" + uuid.uuid4().hex)
    app_url = url.render_as_string(hide_password=False)
    assert provision_app_role(migrated_pg_url, app_url) is True
    assert serving_role_problems(app_url) == []
    engine = create_engine(app_url)
    with engine.connect() as conn:
        with pytest.raises(Exception, match="permission denied"):
            conn.execute(text("SELECT key FROM public.audit_digest_keys"))
    engine.dispose()
    owner = create_engine(migrated_pg_url, isolation_level="AUTOCOMMIT")
    with owner.connect() as conn:
        conn.execute(text(f'GRANT SELECT ON public.audit_digest_keys TO "{role}"'))
    owner.dispose()
    assert any("SELECT on audit_digest_keys" in problem for problem in serving_role_problems(app_url))


def test_the_key_table_is_not_audited(migrated_pg_url):
    engine = create_engine(migrated_pg_url)
    with engine.connect() as conn:
        assert conn.execute(text(
            "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'public.audit_digest_keys'::regclass "
            "AND NOT tgisinternal")).scalar() == 0
        assert conn.execute(text(
            "SELECT count(*) FROM audit_log WHERE table_name = 'audit_digest_keys'")).scalar() == 0
    engine.dispose()


# --------------------------------------------------------------------------
# Round 2 (N3): a transient database error keeps the stored result
# --------------------------------------------------------------------------

def test_a_transient_database_error_writes_nothing_for_the_tests_of_the_requirement(people, monkeypatch):
    people_rollup.rollup(requirement_ids={"nda"})
    db.session.commit()
    before = db.session.get(TestRecord, "t-HR-A")
    stored = (before.status, before.finding, before.execution_outcome)
    evidence = db.session.execute(text("SELECT count(*) FROM evidence")).scalar()
    calls = {"n": 0}
    original = people_rollup._requirement_entries

    def entries(service_module, requirement, *args, **kwargs):
        if requirement.id == "nda" and calls["n"] == 0:
            calls["n"] += 1
            _timeout()
        return original(service_module, requirement, *args, **kwargs)

    monkeypatch.setattr(people_rollup, "_requirement_entries", entries)
    result = people_rollup.rollup(requirement_ids={"nda"})
    db.session.commit()
    after = db.session.get(TestRecord, "t-HR-A")
    assert (after.status, after.finding, after.execution_outcome) == stored
    assert db.session.execute(text("SELECT count(*) FROM evidence")).scalar() == evidence
    assert result["held"] == 1 and result["failed"] == 0


def test_a_deterministic_integrity_error_fails_the_tests_of_the_requirement_closed(people, monkeypatch):
    people_rollup.rollup(requirement_ids={"device"})
    db.session.commit()
    original = people_rollup._requirement_entries

    def entries(service_module, requirement, *args, **kwargs):
        if requirement.id == "device":
            db.session.add(TestRecord(id="t-HR-A", control_id="c-HR-A", name="dup"))
            db.session.flush()  # IntegrityError: the same on every run
        return original(service_module, requirement, *args, **kwargs)

    monkeypatch.setattr(people_rollup, "_requirement_entries", entries)
    counts = service.reconcile()
    db.session.commit()
    assert counts["rollup"]["failed"] == 1 and counts["rollup"]["held"] == 0
    test = db.session.get(TestRecord, "t-IT-A")
    assert test.execution_outcome == "failure"
    assert "requirement device could not be evaluated" in test.finding


def test_a_deterministic_data_error_fails_the_tests_of_the_requirement_closed(people, monkeypatch):
    _fail_on(monkeypatch, "device", _division_by_zero)
    counts = service.reconcile()
    db.session.commit()
    assert counts["rollup"]["failed"] == 1 and counts["rollup"]["held"] == 0
    assert db.session.get(TestRecord, "t-IT-A").execution_outcome == "failure"


def test_only_a_timeout_or_a_lost_connection_is_transient(people):
    from sqlalchemy.exc import DataError, IntegrityError, OperationalError

    assert people_rollup.is_transient(OperationalError("s", {}, Exception("x")))
    lost = OperationalError("s", {}, Exception("x"), connection_invalidated=True)
    assert people_rollup.is_transient(lost)
    assert not people_rollup.is_transient(IntegrityError("s", {}, Exception("x")))
    assert not people_rollup.is_transient(DataError("s", {}, Exception("x")))
    assert not people_rollup.is_transient(RuntimeError("x"))
