"""Public collector tables on the AI transparency page."""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from app.config import TestConfig
from app.models import CollectorCheckResult, CollectorConfig, CollectorRun, db
from app.services.public_tables import latest_public_tables
from app.services.settings_service import update_portal_settings

PAGE = "ai_transparency"
TITLE = "Services in production"
CHECK = "Provider is approved"
BASE = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def app_ctx():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app_ctx):
    return app_ctx.test_client()


def make_config(enabled=True, page=PAGE, title=TITLE, name="http_json"):
    config = CollectorConfig(
        id=str(uuid.uuid4()), name=name, enabled=enabled, credential_mode="none",
        config={"targets": [{"name": "t", "checks": [{"check_name": CHECK}],
                             "public_table": {"page": page, "title": title}}]})
    db.session.add(config)
    db.session.commit()
    return config


def add_run(config, minutes, table="default", status="pass"):
    """One run at BASE+minutes with one result; ``table`` is the stored public_table."""
    if table == "default":
        table = {"page": PAGE, "title": TITLE, "columns": ["Feature", "Provider"],
                 "rows": [["Chat", "Acme"]], "generated_at": "2026-12-01T11:00:00Z"}
    run = CollectorRun(id=str(uuid.uuid4()), collector_config_id=config.id, trigger_type="manual",
                       started_at=BASE + timedelta(minutes=minutes),
                       finished_at=BASE + timedelta(minutes=minutes, seconds=5), status="success")
    detail = {"public_table": table} if table is not None else {"error": "fetch failed"}
    db.session.add(run)
    db.session.flush()
    db.session.add(CollectorCheckResult(id=str(uuid.uuid4()), collector_run_id=run.id, check_name=CHECK,
                                        status=status, detail=detail))
    db.session.commit()
    return run


def table_of(rows, title=TITLE):
    return {"page": PAGE, "title": title, "columns": ["Feature", "Provider"], "rows": rows,
            "generated_at": None}


def test_latest_table_is_selected(app_ctx):
    config = make_config()
    add_run(config, 0, table_of([["Old", "Acme"]]))
    add_run(config, 10, table_of([["New", "Acme"]]))
    tables = latest_public_tables(PAGE)
    assert len(tables) == 1
    assert tables[0]["rows"] == [["New", "Acme"]]
    assert tables[0]["title"] == TITLE
    assert tables[0]["checked_at"] == BASE + timedelta(minutes=10, seconds=5)
    assert tables[0]["latest_check_failed"] is False


def test_disabled_collector_is_hidden(app_ctx):
    add_run(make_config(enabled=False), 0)
    assert latest_public_tables(PAGE) == []


def test_unpublished_target_is_hidden(app_ctx):
    config = make_config(title="Another title")
    add_run(config, 0)  # stored table carries the old title
    assert latest_public_tables(PAGE) == []
    other = make_config(page="other_page", name="http_json_2")
    add_run(other, 0)
    assert latest_public_tables(PAGE) == []


def test_malformed_detail_is_skipped(app_ctx):
    config = make_config()
    add_run(config, 0, table_of([["Good", "Acme"]]))
    add_run(config, 5, {"page": PAGE, "title": TITLE, "columns": "nope", "rows": 3})
    add_run(config, 6, "not a dict")
    add_run(config, 7, {"page": PAGE, "title": TITLE, "columns": ["A"], "rows": [[{"x": 1}]]})
    tables = latest_public_tables(PAGE)
    assert [t["rows"] for t in tables] == [[["Good", "Acme"]]]
    assert tables[0]["latest_check_failed"] is True


def test_short_rows_are_padded(app_ctx):
    add_run(make_config(), 0, table_of([["Only"]]))
    assert latest_public_tables(PAGE)[0]["rows"] == [["Only", ""]]


def test_failed_latest_flag(app_ctx):
    config = make_config()
    add_run(config, 0)
    assert latest_public_tables(PAGE)[0]["latest_check_failed"] is False
    add_run(config, 10, table=None, status="error")
    tables = latest_public_tables(PAGE)
    assert len(tables) == 1
    assert tables[0]["latest_check_failed"] is True
    add_run(config, 20)
    assert latest_public_tables(PAGE)[0]["latest_check_failed"] is False


def test_no_run_yields_no_table(app_ctx):
    make_config()
    assert latest_public_tables(PAGE) == []


def test_page_renders_without_tables(client):
    resp = client.get("/ai-transparency")
    assert resp.status_code == 200
    assert b"public-table" not in resp.data


def test_page_renders_table(app_ctx, client):
    add_run(make_config(), 0)
    html = client.get("/ai-transparency").get_data(as_text=True)
    assert TITLE in html
    assert '<th scope="col">Feature</th>' in html
    assert '<th scope="row">Chat</th>' in html
    assert "<td>Acme</td>" in html
    assert "Checked 2026-12-01 12:00 UTC" in html
    assert "did not complete" not in html


def test_page_shows_note_when_latest_check_failed(app_ctx, client):
    config = make_config()
    add_run(config, 0)
    add_run(config, 10, table=None, status="error")
    html = client.get("/ai-transparency").get_data(as_text=True)
    assert "The latest check did not complete" in html
    assert "Chat" in html


def test_cells_are_escaped(app_ctx, client):
    add_run(make_config(), 0, table_of([["<script>alert(1)</script>", "<b>x</b>"]]))
    html = client.get("/ai-transparency").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<b>x</b>" not in html


def test_unpublished_section_still_answers_404(app_ctx, client):
    add_run(make_config(), 0)
    update_portal_settings({"public_sections": ["overview"]})
    assert client.get("/ai-transparency").status_code == 404
