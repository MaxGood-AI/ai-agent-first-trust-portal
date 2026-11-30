"""Loader for people-requirements.json → PersonRequirement model.

Each item is one requirement. ``id``, ``name``, ``phase``, ``kind`` and ``active`` are
columns; every other key (statement, fields, applies_to, subject, systems_by_role,
renew, due, approver, visibility, test, pass_rule) is the requirement's rule document,
stored in ``config``. The file holds rules only, never personal data.
"""

from app.models import PersonRequirement
from app.models.person_requirement import KINDS, PHASES
from cli.loaders.base import BaseLoader, SkipRecord

COLUMN_KEYS = ("id", "name", "phase", "kind", "active")
SUBJECTS = ("once", "per_system", "per_device", "policy_set")
APPROVERS = ("manager", "admin")
VISIBILITIES = ("person_and_manager", "admin_only")


class PeopleRequirementsLoader(BaseLoader):
    dataset = "people-requirements"
    model_class = PersonRequirement
    file_name = "people-requirements.json"

    def _build_record(self, item):
        record = {key: item[key] for key in COLUMN_KEYS if key in item}
        record["config"] = {key: value for key, value in item.items() if key not in COLUMN_KEYS}
        record["other_data"] = {}
        return record

    def resolve_references(self, item, record, ctx):
        """Refuse an item whose rule document the portal could not apply."""
        if not isinstance(record.get("id"), str) or not record["id"] or len(record["id"]) > 64:
            raise SkipRecord("id must be a string of 1 to 64 characters")
        if "phase" in record and record["phase"] not in PHASES:
            raise SkipRecord(f"phase must be one of {', '.join(PHASES)}")
        if "kind" in record and record["kind"] not in KINDS:
            raise SkipRecord(f"kind must be one of {', '.join(KINDS)}")
        rules = record["config"]
        problems = []
        if rules.get("subject", "once") not in SUBJECTS:
            problems.append(f"subject must be one of {', '.join(SUBJECTS)}")
        if rules.get("approver", "manager") not in APPROVERS:
            problems.append(f"approver must be one of {', '.join(APPROVERS)}")
        if rules.get("visibility", "person_and_manager") not in VISIBILITIES:
            problems.append(f"visibility must be one of {', '.join(VISIBILITIES)}")
        for key in ("applies_to", "renew", "due", "test", "systems_by_role"):
            if key in rules and not isinstance(rules[key], dict):
                problems.append(f"{key} must be an object")
        if "fields" in rules and not (isinstance(rules["fields"], list)
                                      and all(isinstance(f, dict) and f.get("key") for f in rules["fields"])):
            problems.append("fields must be a list of objects that each have a key")
        for key in ("every_days", "on_policy_change_days"):
            value = (rules.get("renew") or {}).get(key) if isinstance(rules.get("renew"), dict) else None
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 1):
                problems.append(f"renew.{key} must be a positive whole number")
        for key in ("days_after_start", "hours_after_end"):
            value = (rules.get("due") or {}).get(key) if isinstance(rules.get("due"), dict) else None
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0):
                problems.append(f"due.{key} must be a whole number of zero or more")
        if problems:
            raise SkipRecord("; ".join(problems))
        return None
