"""Roll per-person obligations up into the portal's tests.

A requirement whose ``test`` selector names a control (``control_id_short``, optional
``name``, optional ``per_system``) feeds the ``self_assessment`` tests of that control
that are not ``not_applicable``. For every such test the rule ``all_applicable_current``
decides the result over the obligations that feed it:

- applicable = the obligation's person is active and the obligation is neither
  ``not_applicable`` nor ``waived``;
- ``success`` while no applicable obligation is overdue (an item that is not yet due may
  still be open), ``failure`` as soon as one is not satisfied and past its due date;
- with no applicable obligation the test is left as it is.

The finding and the summary evidence row carry counts only, never names: the public
pages may render a test's finding. The result is written only when its outcome or
finding differs from the stored one, so a rollup of unchanged data produces no audit
rows. Tests of type ``auto_assessment`` (fed by collectors) are never written.
"""

import uuid
from datetime import datetime, timezone

from app.models import (db, Control, Evidence, PersonObligation, PersonRequirement, System, TeamMember,
                        TestRecord)
from app.services.test_execution import apply_outcome

COLLECTOR_NAME = "people-compliance"
COMMENT = "Computed from the per-person compliance items; counts only."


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


def _buckets(now):
    """``{test id: [(obligation, state)]}`` over every requirement that names a test."""
    from app.services import people_service as service

    buckets = {}
    tests = {}
    policies = {}
    requirements = PersonRequirement.query.filter_by(active=True).all()
    active = {m.id: m for m in TeamMember.query.filter_by(is_active=True).all()}
    for requirement in requirements:
        selector = requirement.rules.get("test")
        if not isinstance(selector, dict) or not selector.get("control_id_short"):
            continue
        if (requirement.rules.get("pass_rule") or "all_applicable_current") != "all_applicable_current":
            continue
        if requirement.id not in policies:
            policies[requirement.id] = service.policy_state(requirement.rules)
        obligations = PersonObligation.query.filter_by(requirement_id=requirement.id).all()
        for obligation in obligations:
            member = active.get(obligation.member_id)
            if member is None or obligation.status in ("not_applicable", "waived"):
                continue
            state = service.evaluate(obligation, requirement, member, now, policies[requirement.id])
            key = obligation.subject_key if selector.get("per_system") else None
            cache_key = (requirement.id, key)
            if cache_key not in tests:
                tests[cache_key] = _tests_for(selector, key)
            for test in tests[cache_key]:
                buckets.setdefault(test.id, []).append((obligation, state, test))
    return buckets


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
    return ("failure" if overdue else "success"), text, current, total


def rollup(now=None) -> dict:
    """Write the rolled-up result of every test fed by a requirement; returns counts.

    Returns ``{"tests": n, "written": n}``: tests fed, tests whose stored result changed.
    """
    now = now or datetime.now(timezone.utc)
    written = 0
    buckets = _buckets(now)
    for test_id, entries in sorted(buckets.items()):
        test = entries[0][2]
        outcome, finding, current, total = _summarise(entries, now)
        current_until = sorted({state["satisfied_until"] for _, state, _ in entries
                                if state["status"] == "satisfied" and state["satisfied_until"]})
        due = current_until[0] if current_until else None
        stored_due = test.due_at.replace(tzinfo=timezone.utc) if test.due_at and test.due_at.tzinfo is None \
            else test.due_at
        changed = test.execution_outcome != outcome or test.finding != finding
        if not changed and (due is None or stored_due == due):
            continue
        if changed:
            apply_outcome(test, outcome, finding=finding, comment=COMMENT, evidence_submitted=True)
            db.session.add(Evidence(
                id=str(uuid.uuid4()), test_record_id=test.id, evidence_type="automated",
                description=f"Per-person compliance rollup: {finding}", collector_name=COLLECTOR_NAME,
                collected_at=now))
        if due is not None:
            test.due_at = due
        written += 1
    return {"tests": len(buckets), "written": written}
