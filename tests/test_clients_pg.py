"""Clients on PostgreSQL: migration 028, audit triggers (file contents digested) and the models agreeing with it."""

from alembic import command
from sqlalchemy import create_engine, inspect, text

from app.models import Client, ClientAgreement, ClientAgreementDownload, ProblemNotification
from tests.test_migrations_pg import _alembic_config

TABLES = ("clients", "client_agreements", "client_agreement_downloads", "problem_notifications")


def test_migration_028_creates_audited_tables_and_downgrades(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "head")
    engine = create_engine(pg_url)
    with engine.begin() as conn:
        assert set(TABLES) <= set(inspect(conn).get_table_names())
        for table in TABLES:
            triggers = {row[0] for row in conn.execute(text(
                "SELECT tgname FROM pg_trigger WHERE tgrelid = CAST(:t AS regclass) AND NOT tgisinternal"),
                {"t": f"public.{table}"})}
            assert {f"audit_{table}", f"audit_lock_{table}"} <= triggers
        conn.execute(text("INSERT INTO clients (id, name) VALUES ('c1', 'Acme')"))
        conn.execute(text("INSERT INTO client_agreements (id, client_id, title, signed_on, file_name, file_size, "
                          "file_sha256, file_data) VALUES ('a1', 'c1', 'DPA', '2026-01-01', 'a.pdf', 5, 'x', "
                          "decode('5041532d41', 'hex'))"))
        rows = conn.execute(text("SELECT table_name, new_values::text FROM audit_log "
                                 "WHERE table_name IN ('clients', 'client_agreements')")).all()
        assert {r[0] for r in rows} == {"clients", "client_agreements"}
        agreement = [r[1] for r in rows if r[0] == "client_agreements"][0]
        assert "5041532d41" not in agreement and "PAS-A" not in agreement
        columns = {c["name"] for c in inspect(conn).get_columns("clients")}
        assert columns == {c.name for c in Client.__table__.columns}
        for model in (ClientAgreement, ClientAgreementDownload, ProblemNotification):
            assert {c["name"] for c in inspect(conn).get_columns(model.__tablename__)} == \
                {c.name for c in model.__table__.columns}
    command.downgrade(cfg, "027")
    with engine.connect() as conn:
        assert not set(TABLES) & set(inspect(conn).get_table_names())
    engine.dispose()
    command.upgrade(cfg, "head")
