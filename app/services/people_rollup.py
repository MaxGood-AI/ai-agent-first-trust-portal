"""Roll per-person obligations up into the portal's tests.

A requirement whose ``test`` selector names a control (``control_id_short``, optional
``name``, optional ``per_system``) feeds the ``self_assessment`` tests of that control
that are not ``not_applicable``. For every such test the rule ``all_applicable_current``
decides the result over the PEOPLE the requirement covers, not over the stored rows:

- applicable = every active person whose role and job role the (active) requirement covers,
  for each of their subjects (``people_service.subject_keys``), plus every deactivated person
  with an offboarding item still open; an item an admin waived or closed (a removed device)
  is left out. A person with no stored item yet counts as outstanding until a reconcile
  creates it, so adding a person, or deactivating one, can only lower a result;
- ``success`` only when every applicable item is satisfied (current); ``failure``
  as soon as one is not satisfied and past its due date; otherwise (items not yet due,
  or awaiting review) the test is ``pending`` with no outcome, so a test never passes
  without an approved item for every applicable person;
- with no applicable item (the requirement was deactivated, or every item is waived) a test
  this rollup wrote earlier returns to ``pending`` with the finding ``no applicable items as
  of <date>``; a test it never wrote is left alone.

The finding and the summary evidence row carry counts only, never names: the public
pages may render a test's finding. The finding ends with the date of the last run
(``last run YYYY-MM-DD``), so a rollup nobody schedules shows its age. The result is
written only when its outcome or finding differs from the stored one, so a rollup of
unchanged data on the same day produces no audit rows. Tests of type
``auto_assessment`` (fed by collectors) are never written.
"""

import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

from app.models import (db, Control, Evidence, PersonObligation, PersonRequirement, System, TeamMember,
                        TestRecord)
from app.models.team_member import PERSON_ROLES
from app.services.test_execution import apply_outcome

COLLECTOR_NAME = "people-compliance"
COMMENT = "Computed from the per-person compliance items; counts only."


def _counts(finding):
    """A finding without its trailing ``last run`` date."""
    return (finding or "").rsplit("; last run ", 1)[0].rsplit(" as of ", 1)[0]


def _tests_for(selector, system_key=None):
    """The ``self_assessment`` tests a selector names (for ``system_key`` when per system)."""
    query = (TestRecord.query.join(Control, TestRecord.control_id == Control.id)
             .filter(Control.control_id_short == selector.get("control_id_short"),
                     TestRecord.test_type == "self_assessment",
                     TestRecord.status != "not_applicable"))
    if selector.get("name"):
        query = query.filter(TestRecord.name == selector["name"])
    if selector.get("per_system"):
        query = query.join(System, TestRecord.system_id == System.id).filter(System.short_name == system_key)
    return query.order_by(TestRecord.id).all()


def _all_tests_for(selector):
    """Every test a selector can feed, whatever the system."""
    query = (TestRecord.query.join(Control, TestRecord.control_id == Control.id)
             .filter(Control.control_id_short == selector.get("control_id_short"),
                     TestRecord.test_type == "self_assessment",
                     TestRecord.status != "not_applicable"))
    if selector.get("name"):
        query = query.filter(TestRecord.name == selector["name"])
    if selector.get("per_system"):
        query = query.join(System, TestRecord.system_id == System.id)
    return query.order_by(TestRecord.id).all()


def _selector(requirement):
    """The test selector of ``requirement`` when it feeds tests under the default pass rule, else None."""
    selector = requirement.rules.get("test")
    if not isinstance(selector, dict) or not selector.get("control_id_short"):
        return None
    if (requirement.rules.get("pass_rule") or "all_applicable_current") != "all_applicable_current":
        return None
    return selector


def _virtual_state(service, requirement, member):
    """The state of an item the person owes but whose row a reconcile has not created yet."""
    return {"status": "open", "due_at": service.initial_due(requirement, member, SimpleNamespace(created_at=None)),
            "satisfied_until": None, "current_submission_id": None, "pending_submission_id": None,
            "self_attested": False}


def _buckets(now):
    """``({test id: [(obligation or None, state, test)]}, {test id: test})`` over the people every
    requirement that names a test covers (the second holds every test any requirement can feed)."""
    from app.services import people_service as service

    buckets, fed, tests = {}, {}, {}
    policies = {}
    requirements = PersonRequirement.query.order_by(PersonRequirement.id).all()
    people = TeamMember.query.filter(TeamMember.role.in_(PERSON_ROLES)).order_by(TeamMember.id).all()
    stored = {}
    for obligation in PersonObligation.query.all():
        stored.setdefault((obligation.member_id, obligation.requirement_id), []).append(obligation)
    for requirement in requirements:
        selector = _selector(requirement)
        if selector is None:
            continue
        for test in _all_tests_for(selector):
            fed[test.id] = test
        if not requirement.active:
            continue
        if requirement.id not in policies:
            policies[requirement.id] = service.policy_state(requirement.rules)
        for member in people:
            if not service.applies(requirement, member):
                continue
            existing = stored.get((member.id, requirement.id), [])
            by_key = {o.subject_key: o for o in existing}
            for key in service.subject_keys(requirement, member, existing):
                obligation = by_key.get(key)
                if obligation is not None and (obligation.status == "waived" or service.removed_by_admin(obligation)):
                    continue
                if obligation is None:
                    state = _virtual_state(service, requirement, member)
                else:
                    state = service.evaluate(obligation, requirement, member, now, policies[requirement.id])
                if not member.is_active and state["status"] == "satisfied":
                    continue  # a departed person's finished offboarding item
                system_key = key if selector.get("per_system") else None
                cache_key = (requirement.id, system_key)
                if cache_key not in tests:
                    tests[cache_key] = _tests_for(selector, system_key)
                for test in tests[cache_key]:
                    buckets.setdefault(test.id, []).append((obligation, state, test))
    return buckets, fed


def _summarise(entries, now):
    from app.services import people_service as service

    total = len(entries)
    late = [service.is_overdue(state, now) for _, state, _ in entries]
    current = sum(1 for _, state, _ in entries if state["status"] == "satisfied")
    overdue = sum(late)
    pending = sum(1 for (_, state, _), is_late in zip(entries, late)
                  if state["status"] == "pending_review" and not is_late)
    self_attested = sum(1 for _, state, _ in entries if state["status"] == "satisfied" and state["self_attested"])
    not_due = total - current - overdue - pending
    text = f"{current} of {total} applicable items current"
    if self_attested:
        text += f" ({self_attested} self-attested)"
    if overdue:
        text += f"; {overdue} overdue"
    if pending:
        text += f"; {pending} awaiting review"
    if not_due:
        text += f"; {not_due} not yet due"
    text += f"; last run {now.date().isoformat()}"
    outcome = "failure" if overdue else ("success" if current == total else "pending")
    return outcome, text, current, total


def _clear(test, now):
    """Return a test this rollup wrote earlier to pending: no applicable item remains."""
    finding = f"no applicable items as of {now.date().isoformat()}"
    if test.comment != COMMENT or test.finding == finding:
        return False
    result_changed = test.execution_outcome is not None or _counts(test.finding) != _counts(finding)
    test.status, test.execution_status, test.execution_outcome = "pending", None, None
    test.finding, test.comment, test.evidence_status = finding, COMMENT, "missing"
    if result_changed:
        db.session.add(Evidence(
            id=str(uuid.uuid4()), test_record_id=test.id, evidence_type="automated",
            description=f"Per-person compliance rollup: {finding}", collector_name=COLLECTOR_NAME,
            collected_at=now))
    return True


def rollup(now=None) -> dict:
    """Write the rolled-up result of every test fed by a requirement; returns counts.

    Returns ``{"tests": n, "written": n}``: tests fed, tests whose stored result changed.
    """
    now = now or datetime.now(timezone.utc)
    written = 0
    buckets, fed = _buckets(now)
    for test_id in sorted(set(fed) - set(buckets)):
        written += _clear(fed[test_id], now)
    for test_id, entries in sorted(buckets.items()):
        test = entries[0][2]
        outcome, finding, current, total = _summarise(entries, now)
        current_until = sorted({state["satisfied_until"] for _, state, _ in entries
                                if state["status"] == "satisfied" and state["satisfied_until"]})
        due = current_until[0] if current_until else None
        stored_due = test.due_at.replace(tzinfo=timezone.utc) if test.due_at and test.due_at.tzinfo is None \
            else test.due_at
        stored_outcome = test.execution_outcome
        new_outcome = None if outcome == "pending" else outcome
        changed = stored_outcome != new_outcome or test.finding != finding
        # Only a changed result adds an evidence row; a new run date alone does not.
        result_changed = stored_outcome != new_outcome or _counts(test.finding) != _counts(finding)
        if not changed and (due is None or stored_due == due):
            continue
        if changed and outcome == "pending":
            test.status, test.execution_status, test.execution_outcome = "pending", None, None
            test.finding, test.comment = finding, COMMENT
            test.evidence_status = "submitted" if current else "missing"
        elif changed:
            apply_outcome(test, outcome, finding=finding, comment=COMMENT, evidence_submitted=True)
        if result_changed:
            db.session.add(Evidence(
                id=str(uuid.uuid4()), test_record_id=test.id, evidence_type="automated",
                description=f"Per-person compliance rollup: {finding}", collector_name=COLLECTOR_NAME,
                collected_at=now))
        if due is not None:
            test.due_at = due
        written += 1
    return {"tests": len(set(fed) | set(buckets)), "written": written}
