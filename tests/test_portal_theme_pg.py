"""Portal theme on PostgreSQL: migration 032 and the audit of theme, stylesheet and logo changes."""

import ast
import base64
import hashlib
from pathlib import Path

from alembic import command
from sqlalchemy import create_engine, inspect, text

from app.models import db
from app.services import team_service
from cli import db_cmd
from tests.test_migrations_pg import _alembic_config

PNG = b"\x89PNG\r\n\x1a\n" + b"\x01" * 64
COLUMNS = ("theme_tokens", "theme_css", "theme_css_sha256", "theme_css_length",
           "logo_data", "logo_media_type", "logo_sha256", "logo_length")


def test_migration_032_adds_nullable_columns_and_keeps_the_row(pg_url):
    cfg = _alembic_config(pg_url)
    command.upgrade(cfg, "031")
    engine = create_engine(pg_url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO portal_settings (id, company_brand_name) VALUES (1, 'Kept')"))
    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        columns = {c["name"]: c for c in inspect(conn).get_columns("portal_settings")}
        for name in COLUMNS:
            assert columns[name]["nullable"] is True, name
        row = conn.execute(text(f"SELECT company_brand_name, {', '.join(COLUMNS)} FROM portal_settings")).one()
        assert tuple(row) == ("Kept",) + (None,) * len(COLUMNS)
        assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == "034"
    engine.dispose()


def test_migration_032_names_its_locks():
    tree = ast.parse((Path(db_cmd.ROOT) / "migrations" / "env.py").read_text())
    assigned = {node.targets[0].id: node.value for node in tree.body
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    locks = assigned["REVISION_LOCKS"]
    by_revision = {ast.literal_eval(k): v for k, v in zip(locks.keys, locks.values)}
    assert ast.literal_eval(by_revision["032"]) == (("portal_settings",), False)


def _admin(pg_app):
    admin = team_service.create_member("Admin", "admin@example.com", "human", is_compliance_admin=True, actor=team_service.OPERATOR)
    return admin.id, {"X-API-Key": admin.issued_api_key}


def _last_audit(table="portal_settings"):
    db.session.remove()
    return db.session.execute(text(
        "SELECT new_values, old_values, changed_by FROM audit_log WHERE table_name = :t ORDER BY id DESC LIMIT 1"),
        {"t": table}).one()


def test_theme_change_is_audited(pg_app):
    admin_id, headers = _admin(pg_app)
    resp = pg_app.test_client().put("/api/settings", headers=headers, json={"theme": {"color_brand": "#123456"}})
    assert resp.status_code == 200
    row = _last_audit()
    assert row.new_values["theme_tokens"] == {"color_brand": "#123456"}
    assert row.changed_by == admin_id


def test_stylesheet_is_audited_by_digest_and_length_not_text(pg_app):
    _, headers = _admin(pg_app)
    css = ".secret-looking-rule{margin:0}"
    pg_app.test_client().put("/api/settings", headers=headers, json={"theme_css": css})
    row = _last_audit()
    digest = hashlib.sha256(css.encode()).hexdigest()
    assert row.new_values["theme_css"] == f"sha256:{digest}"
    assert row.new_values["theme_css_sha256"] == digest
    assert row.new_values["theme_css_length"] == len(css)
    assert css not in str(row.new_values)


def test_logo_is_audited_by_digest_and_length_not_bytes(pg_app):
    _, headers = _admin(pg_app)
    pg_app.test_client().put("/api/settings", headers=headers,
                             json={"logo": {"content_base64": base64.b64encode(PNG).decode()}})
    row = _last_audit()
    digest = hashlib.sha256(PNG).hexdigest()
    assert row.new_values["logo_data"] == f"sha256:{digest}"
    assert row.new_values["logo_sha256"] == digest
    assert row.new_values["logo_length"] == len(PNG)
    assert row.new_values["logo_media_type"] == "image/png"
    assert PNG.hex() not in str(row.new_values) and base64.b64encode(PNG).decode() not in str(row.new_values)


def test_removing_the_logo_is_audited(pg_app):
    _, headers = _admin(pg_app)
    client = pg_app.test_client()
    client.put("/api/settings", headers=headers, json={"logo": {"content_base64": base64.b64encode(PNG).decode()}})
    client.put("/api/settings", headers=headers, json={"logo": None})
    row = _last_audit()
    assert row.new_values["logo_data"] is None and row.new_values["logo_sha256"] is None
    assert row.old_values["logo_sha256"] == hashlib.sha256(PNG).hexdigest()


def test_logo_and_theme_css_routes_on_postgres(pg_app):
    _, headers = _admin(pg_app)
    client = pg_app.test_client()
    client.put("/api/settings", headers=headers, json={"theme": {"color_brand": "#123456"},
                                                      "logo": {"content_base64": base64.b64encode(PNG).decode()}})
    assert client.get("/logo").data == PNG
    assert "--color-brand:#123456" in client.get("/theme.css").get_data(as_text=True)
