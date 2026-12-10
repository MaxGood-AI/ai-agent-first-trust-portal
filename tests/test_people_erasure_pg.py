"""Erasing a person who never started, on PostgreSQL: as the application role, audited, chain intact."""

import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from app import create_app
from app.config import TestConfig
from app.models import PersonObligation, TeamMember, db
from app.services import people_erasure, team_service
from app.services import people_service as service
from app.services.audit_chain import verify_chain
from tests.people_support import add_policy, add_tests, load_requirements, make_world


@pytest.fixture
def app_url(migrated_pg_url):
    """The provisioned application role's URL (the owner stays migrated_pg_url)."""
    from cli.db_cmd import provision_app_role

    role = f"tpa_{uuid.uuid4().hex[:8]}"
    url = make_url(migrated_pg_url).set(username=role, password="app-" + uuid.uuid4().hex)
    rendered = url.render_as_string(hide_password=False)
    assert provision_app_role(migrated_pg_url, rendered) is True
    return rendered


def _app(url):
    class Config(TestConfig):
        SQLALCHEMY_DATABASE_URI = url
        SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}

    return create_app(Config)


@pytest.fixture
def world(pg_app):
    """Seeds the people as the owner; returns the admin's id and a deactivated never-started person's id."""
    load_requirements()
    add_tests()
    add_policy()
    people = make_world()
    person = team_service.create_member("Nora Newcomer", "nora@example.com", "member", company="Acme",
                                        actor=team_service.OPERATOR, issue_key=False,
                                        person={"job_role": "sales", "start_date": "2026-01-01",
                                                "manager_id": people["manager"].id, "systems": ["crm"]})
    team_service.deactivate_member(person.id, actor=people["admin"])
    admin_id, person_id = people["admin"].id, person.id
    item = PersonObligation.query.filter_by(member_id=person_id).first()
    item.waiver_reason = "Nora asked"
    item.status = "waived"
    service.reconcile()
    db.session.commit()
    db.session.remove()
    return admin_id, person_id


def test_erasure_works_as_the_application_role_is_audited_and_keeps_the_chain_intact(world, migrated_pg_url,
                                                                                  app_url):
    admin_id, person_id = world
    owner = create_engine(migrated_pg_url)
    with owner.connect() as conn:
        last_id = conn.execute(text("SELECT coalesce(max(id), 0) FROM audit_log")).scalar()
    app = _app(app_url)
    with app.app_context():
        admin = db.session.get(TeamMember, admin_id)
        changed = people_erasure.erase(person_id, actor=admin)
        assert changed["team_members"] == 1 and changed["person_obligations"] >= 1
        db.session.remove()
        db.engine.dispose()
    with owner.connect() as conn:
        row = conn.execute(text("SELECT name, email, company, job_role, manager_id, start_date, end_date, "
                                "systems, is_active, api_key_hash, member_key_hash FROM team_members "
                                "WHERE id = :i"), {"i": person_id}).one()
        assert row[0] == "Removed person" and row[1] == f"removed-{person_id[:8]}@removed.invalid"
        assert tuple(row[2:8]) == (None,) * 6 and row[8] is False and row[9] is None and row[10] is None
        assert conn.execute(text("SELECT count(*) FROM person_obligations WHERE member_id = :i "
                                 "AND waiver_reason = 'Removed'"), {"i": person_id}).scalar() >= 1
        assert conn.execute(text("SELECT count(*) FROM person_obligations WHERE member_id = :i"),
                            {"i": person_id}).scalar() > 0
        rows = conn.execute(text("SELECT table_name, action FROM audit_log WHERE id > :last"),
                            {"last": last_id}).all()
        assert {tuple(r) for r in rows} == {("team_members", "UPDATE"), ("person_obligations", "UPDATE")}
        assert conn.execute(text(
            "SELECT count(*) FROM audit_log WHERE table_name = 'team_members' AND record_id = :i "
            "AND action = 'UPDATE' AND id > :last"), {"i": person_id, "last": last_id}).scalar() == 1
    owner.dispose()
    verify_app = _app(migrated_pg_url)
    with verify_app.app_context():
        result = verify_chain(db.session)
        assert result["status"] in ("valid", "unverified"), result
        assert not result["true_breaks"] and not result["content_mismatches"], result
        db.session.remove()
        db.engine.dispose()


def test_every_foreign_key_to_team_members_in_the_database_is_known_to_the_erasure(migrated_pg_url):
    engine = create_engine(migrated_pg_url)
    with engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT tc.table_name, kcu.column_name FROM information_schema.table_constraints tc "
            "JOIN information_schema.key_column_usage kcu ON kcu.constraint_name = tc.constraint_name "
            " AND kcu.table_schema = tc.table_schema "
            "JOIN information_schema.constraint_column_usage ccu ON ccu.constraint_name = tc.constraint_name "
            " AND ccu.table_schema = tc.table_schema "
            "WHERE tc.constraint_type = 'FOREIGN KEY' AND ccu.table_name = 'team_members' "
            "AND ccu.column_name = 'id'")).all()
    engine.dispose()
    in_database = {(table, column) for table, column in rows}
    in_models = {(table.name, column.name) for table, column in people_erasure._referring_columns()}
    assert in_database == in_models, in_database ^ in_models
    assert people_erasure.OWN_ROWS <= in_database
    assert len(in_database) >= 20
