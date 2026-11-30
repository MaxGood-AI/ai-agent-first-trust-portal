"""The people-requirements dataset: loading, validation and the import wiring."""

import pytest

from app import create_app
from app.config import TestConfig
from app.models import PersonRequirement, db
from app.services.evidence_import import (AUTHORED_EVIDENCE_MAPPINGS, DATASET_ORDER, DEFAULT_DATASETS,
                                          classify_path, import_dataset_file)
from tests.people_support import REQUIREMENTS, load_requirements


@pytest.fixture
def app_ctx():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


def test_requirements_import_with_rules_in_config(app_ctx):
    counts = load_requirements()
    assert counts.created == len(REQUIREMENTS)
    mfa = db.session.get(PersonRequirement, "mfa")
    assert (mfa.name, mfa.phase, mfa.kind, mfa.active) == ("Multi-factor authentication", "ongoing",
                                                           "attestation", True)
    assert mfa.rules["subject"] == "per_system"
    assert mfa.rules["systems_by_role"]["sales"] == ["crm"]
    assert "id" not in mfa.rules


def test_import_is_diff_only(app_ctx):
    load_requirements()
    again = import_dataset_file("people-requirements", "people-requirements.json", REQUIREMENTS)
    assert (again.created, again.updated, again.unchanged) == (0, 0, len(REQUIREMENTS))
    changed = [dict(item) for item in REQUIREMENTS]
    changed[0]["name"] = "Renamed"
    result = import_dataset_file("people-requirements", "people-requirements.json", changed)
    assert result.updated == 1
    db.session.commit()
    assert db.session.get(PersonRequirement, "nda").name == "Renamed"


@pytest.mark.parametrize("patch, message", [
    ({"phase": "sometime"}, "phase must be one of"),
    ({"kind": "essay"}, "kind must be one of"),
    ({"subject": "per_planet"}, "subject must be one of"),
    ({"approver": "nobody"}, "approver must be one of"),
    ({"visibility": "everyone"}, "visibility must be one of"),
    ({"renew": []}, "renew must be an object"),
    ({"renew": {"every_days": 0}}, "renew.every_days must be a whole number from 1 to 3660"),
    ({"renew": {"every_days": 100000}}, "renew.every_days must be a whole number from 1 to 3660"),
    ({"due": {"days_after_start": 5000}}, "due.days_after_start must be a whole number from 0 to 365"),
    ({"max_devices": 0}, "max_devices must be a whole number from 1 to 50"),
    ({"renew": {"on_policy_change_days": True}}, "renew.on_policy_change_days"),
    ({"due": {"days_after_start": -1}}, "due.days_after_start"),
    ({"due": {"hours_after_end": "x"}}, "due.hours_after_end"),
    ({"fields": [{"label": "no key"}]}, "fields must be a list of objects that each have a key"),
    ({"fields": "text"}, "fields must be a list"),
])
def test_invalid_items_are_skipped_with_a_reason(app_ctx, patch, message):
    item = {"id": "bad", "name": "Bad", **patch}
    result = import_dataset_file("people-requirements", "people-requirements.json", [item])
    assert result.skipped == 1 and result.created == 0
    assert message in result.errors[0]


def test_overlong_or_missing_ids_are_skipped(app_ctx):
    result = import_dataset_file("people-requirements", "people-requirements.json",
                                 [{"id": "x" * 65, "name": "Long"}, {"name": "No id"}])
    assert result.skipped == 2 and result.created == 0


def test_dataset_is_wired_into_the_engine(app_ctx):
    assert "people-requirements" in DATASET_ORDER and "people-requirements" in DEFAULT_DATASETS
    assert {"pattern": "people-requirements.json", "kind": "dataset:people-requirements"} in AUTHORED_EVIDENCE_MAPPINGS
    assert classify_path("people-requirements.json") == "dataset:people-requirements"
