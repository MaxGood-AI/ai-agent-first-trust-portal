"""GDPR and ISO/IEC 27001:2022 reference columns on controls: model round-trip and the migration's backfill."""

import importlib.util
import json
from pathlib import Path

import pytest

from app import create_app
from app.config import TestConfig
from app.models import Control, db

MIGRATION = Path(__file__).resolve().parent.parent / "migrations" / "versions" / "031_control_framework_references.py"


@pytest.fixture
def app():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture(scope="module")
def migration():
    spec = importlib.util.spec_from_file_location("migration_031", MIGRATION)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_model_round_trips_both_reference_lists(app):
    gdpr = [{"referenceId": "Art. 28", "description": "Processor"}]
    iso = [{"referenceId": "A.5.19", "description": "Supplier relationships"}]
    db.session.add(Control(id="c-fw", name="C", category="security", gdpr_references=gdpr, iso27001_references=iso))
    db.session.commit()
    db.session.expire_all()
    stored = db.session.get(Control, "c-fw")
    assert stored.gdpr_references == gdpr
    assert stored.iso27001_references == iso


def test_model_leaves_the_lists_empty_by_default(app):
    db.session.add(Control(id="c-none", name="C", category="security"))
    db.session.commit()
    stored = db.session.get(Control, "c-none")
    assert stored.gdpr_references is None and stored.iso27001_references is None


def test_migration_metadata(migration):
    assert migration.revision == "031" and migration.down_revision == "030"
    assert migration.COLUMNS == ("gdpr_references", "iso27001_references")


def test_backfill_moves_lists_out_of_other_data(migration):
    gdpr = [{"referenceId": "Art. 28", "description": "Processor"}]
    remaining, moved = migration.moved_values({"gdpr_references": gdpr, "owner": {"name": "A"}})
    assert moved == {"gdpr_references": gdpr}
    assert remaining == {"owner": {"name": "A"}}


def test_backfill_moves_both_keys_and_reads_json_strings(migration):
    iso = [{"referenceId": "A.5.19", "description": "x"}]
    gdpr = [{"referenceId": "Art. 32", "description": "y"}]
    remaining, moved = migration.moved_values(json.dumps({"iso27001_references": iso, "gdpr_references": gdpr}))
    assert moved == {"iso27001_references": iso, "gdpr_references": gdpr}
    assert remaining == {}


@pytest.mark.parametrize("other_data", [None, {}, {"owner": {}}, "not json", [], {"gdpr_references": "Art. 28"}])
def test_backfill_leaves_rows_without_a_list_untouched(migration, other_data):
    assert migration.moved_values(other_data) == (None, {})
