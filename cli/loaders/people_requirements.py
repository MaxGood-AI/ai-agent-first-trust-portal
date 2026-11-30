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
# Upper bounds of the day, hour and device counts a dataset may set: a far-future due date or an
# unbounded renewal would keep a test from ever failing.
BOUNDS = {"every_days": 3660, "on_policy_change_days": 365, "days_after_start": 365,
          "hours_after_end": 8760, "max_devices": 50}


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
        for section, key, low in (("renew", "every_days", 1), ("renew", "on_policy_change_days", 1),
                                  ("due", "days_after_start", 0), ("due", "hours_after_end", 0),
                                  (None, "max_devices", 1)):
            holder = rules if section is None else rules.get(section)
            value = holder.get(key) if isinstance(holder, dict) else None
            high = BOUNDS[key]
            if value is not None and (isinstance(value, bool) or not isinstance(value, int)
                                      or not low <= value <= high):
                label = key if section is None else f"{section}.{key}"
                problems.append(f"{label} must be a whole number from {low} to {high}")
        if problems:
            raise SkipRecord("; ".join(problems))
        return None
