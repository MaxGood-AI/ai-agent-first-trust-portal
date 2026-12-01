"""Loader for people-requirements.json → PersonRequirement model.

Each item is one requirement. ``id``, ``name``, ``phase``, ``kind`` and ``active`` are
columns; every other key (statement, fields, applies_to, subject, systems_by_role,
renew, due, approver, visibility, test, pass_rule) is the requirement's rule document,
stored in ``config``. The file holds rules only, never personal data.
"""

from app.models import PersonRequirement
from app.models.person_requirement import KINDS, PHASES
from app.models.team_member import PERSON_ROLES
from cli.loaders.base import BaseLoader, SkipRecord

COLUMN_KEYS = ("id", "name", "phase", "kind", "active")
SUBJECTS = ("once", "per_system", "per_device", "policy_set")
APPROVERS = ("manager", "admin")
VISIBILITIES = ("person_and_manager", "admin_only")
PASS_RULES = ("all_applicable_current",)
FIELD_TYPES = ("text", "date", "choice")
# Upper bounds of the day, hour and device counts a dataset may set: a far-future due date or an
# unbounded renewal would keep a test from ever failing.
MIN_ORIENTATION_DAYS = 30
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
        problems = rule_problems(record["config"])
        if problems:
            raise SkipRecord("; ".join(problems))
        if record.get("kind") == "orientation":
            self._check_orientation(record, ctx)
        if record.get("kind") == "admin_record":
            self._check_outcome_field(record)
        return None

    @staticmethod
    def _check_outcome_field(record):
        """An ``admin_record`` has a field keyed exactly ``outcome``, a choice of exactly ``pass`` and ``fail``:
        ``fail`` is what stores a failed check, so no other spelling or missing field may exist."""
        specs = [s for s in record["config"].get("fields") or [] if isinstance(s, dict) and s.get("key") == "outcome"]
        if not specs:
            raise SkipRecord("an admin_record needs a field keyed exactly \"outcome\" (a choice of \"pass\" "
                             "and \"fail\")")
        for spec in specs:
            if spec.get("type") != "choice" or sorted(spec.get("choices") or []) != ["fail", "pass"]:
                raise SkipRecord("the 'outcome' field must be a choice whose choices are exactly "
                                 "\"pass\" and \"fail\"")

    @staticmethod
    def _check_orientation(record, ctx):
        """An orientation has no form fields, applies once, and is the only active one."""
        rules = record["config"]
        if rules.get("fields"):
            raise SkipRecord("an orientation has no form fields")
        if rules.get("subject", "once") != "once":
            raise SkipRecord("an orientation applies once: subject must be 'once'")
        days = (rules.get("renew") or {}).get("every_days")
        if days is not None and days < MIN_ORIENTATION_DAYS:
            raise SkipRecord(f"an orientation renews every {MIN_ORIENTATION_DAYS} days or more: "
                             "a shorter period would re-key everyone at once")
        seen = ctx.cache.setdefault("orientation", {"active": None, "inactive": set()})
        if record.get("active", True) is False:
            seen["inactive"].add(record["id"])
            return
        if seen["active"] not in (None, record["id"]):
            raise SkipRecord(f"at most one active orientation: {seen['active']!r} is already active in this file")
        others = PersonRequirement.query.filter(
            PersonRequirement.kind == "orientation", PersonRequirement.active.is_(True),
            PersonRequirement.id != record["id"]).all()
        blocking = [row.id for row in others if row.id not in seen["inactive"]]
        if blocking:
            raise SkipRecord(f"at most one active orientation: deactivate {blocking[0]!r} first")
        seen["active"] = record["id"]


def rule_problems(rules) -> list:
    """Every problem that keeps a rule document from being applied (empty = valid).

    The loader refuses a document with a problem, and the reconcile and the rollup re-check the
    documents already stored, so a requirement stored by an earlier release fails closed.
    """
    if not isinstance(rules, dict):
        return ["the rule document must be an object"]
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
    problems.extend(_type_problems(rules))
    return problems


def _is_text_list(value) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) and item for item in value)


def _type_problems(rules) -> list:
    """The value-type problems of a rule document (every value the portal reads is checked)."""
    problems = []
    if rules.get("pass_rule", PASS_RULES[0]) not in PASS_RULES:
        problems.append(f"pass_rule must be one of {', '.join(PASS_RULES)}")
    if "statement" in rules and not isinstance(rules["statement"], str):
        problems.append("statement must be text")
    if "policy_slugs" in rules and not _is_text_list(rules["policy_slugs"]):
        problems.append("policy_slugs must be a list of text values")
    systems = rules.get("systems_by_role")
    if isinstance(systems, dict) and not all(isinstance(role, str) and _is_text_list(items)
                                             for role, items in systems.items()):
        problems.append("systems_by_role must map each job role to a list of system names")
    applies = rules.get("applies_to")
    if isinstance(applies, dict):
        if "job_roles" in applies and not _is_text_list(applies["job_roles"]):
            problems.append("applies_to.job_roles must be a list of text values")
        if "person_roles" in applies and not (_is_text_list(applies["person_roles"])
                                              and set(applies["person_roles"]) <= set(PERSON_ROLES)):
            problems.append(f"applies_to.person_roles must be a list of {', '.join(PERSON_ROLES)}")
    fields = rules.get("fields")
    if isinstance(fields, list):
        for spec in fields:
            if not isinstance(spec, dict):
                continue
            if not isinstance(spec.get("key"), str):
                problems.append("fields[].key must be text")
            if "label" in spec and not isinstance(spec["label"], str):
                problems.append("fields[].label must be text")
            if spec.get("type", "text") not in FIELD_TYPES:
                problems.append(f"fields[].type must be one of {', '.join(FIELD_TYPES)}")
            if "required" in spec and not isinstance(spec["required"], bool):
                problems.append("fields[].required must be true or false")
            if "choices" in spec and not _is_text_list(spec["choices"]):
                problems.append("fields[].choices must be a list of text values")
    selector = rules.get("test")
    if isinstance(selector, dict):
        if "control_id_short" in selector and not (isinstance(selector["control_id_short"], str)
                                                   and selector["control_id_short"]):
            problems.append("test.control_id_short must be text")
        if "name" in selector and not isinstance(selector["name"], str):
            problems.append("test.name must be text")
        if "per_system" in selector and not isinstance(selector["per_system"], bool):
            problems.append("test.per_system must be true or false")
    return problems
