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

A test the rollup owns is one a requirement feeds (:func:`owns`) or one whose ``comment`` is
the rollup's ``COMMENT``: only the rollup changes its result, type, control or existence, and
only a human compliance admin sets it ``not_applicable`` (the API routes refuse every other
writer). A test whose requirement no longer feeds it (the selector changed, the pass rule is
unknown, the requirement is gone) returns to ``pending`` at the next full rollup. A requirement
whose rule document raises is skipped and logged: the tests it feeds keep their stored result
and every other test is computed as usual. ``rollup(requirement_ids=...)`` computes only the
tests those requirements feed (after one person's submission or review).
"""

import logging
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

from app.models import (db, Control, Evidence, PersonObligation, PersonRequirement, System, TeamMember,
                        TestRecord)
from app.models.team_member import PERSON_ROLES
from app.services.test_execution import apply_outcome

logger = logging.getLogger(__name__)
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


def owns(test) -> bool:
    """True when the rollup owns ``test``: it wrote the test's result, or a requirement feeds it.

    The API refuses every change to such a test except by the rollup (or a human compliance
    admin setting it ``not_applicable``).
    """
    if test.comment == COMMENT:
        return True
    if test.test_type != "self_assessment" or test.control_id is None:
        return False
    control = db.session.get(Control, test.control_id)
    if control is None or not control.control_id_short:
        return False
    for requirement in PersonRequirement.query.all():
        selector = _selector(requirement)
        if selector is None or selector.get("control_id_short") != control.control_id_short:
            continue
        if selector.get("name") and selector["name"] != test.name:
            continue
        if selector.get("per_system") and test.system_id is None:
            continue
        return True
    return False


OWNED_MESSAGE = ("this test is computed from the per-person compliance items: only the rollup changes its "
                 "result, type, control or existence, and only a human compliance admin sets it not applicable")
# Columns of a test the rollup writes or that decide which requirement feeds it.
PROTECTED_TEST_COLUMNS = ("control_id", "name", "system_id", "test_type", "status", "evidence_status",
                          "last_executed_at", "due_at", "execution_status", "execution_outcome", "finding",
                          "comment")


def write_refusal(test, data, actor):
    """The message that refuses an API update of ``test`` with ``data``, or None when it is allowed.

    A test the rollup owns (:func:`owns`) keeps every protected column; a human compliance admin
    may set its status to ``not_applicable`` (or back to ``pending``).
    """
    from app.services import people_permissions as perms

    if not owns(test):
        return None
    for key, value in data.items():
        if key not in PROTECTED_TEST_COLUMNS:
            continue
        if key == "status" and value in ("not_applicable", "pending") and perms.is_admin(actor):
            continue
        if value != getattr(test, key, None):
            return OWNED_MESSAGE
    return None


def _selector(requirement):
    """The test selector of ``requirement`` when it feeds tests under the default pass rule, else None."""
    selector = requirement.rules.get("test")
    if not isinstance(selector, dict) or not isinstance(selector.get("control_id_short"), str) \
            or not selector["control_id_short"]:
        return None
    if requirement.rules.get("pass_rule", "all_applicable_current") != "all_applicable_current":
        return None
    return selector


def _virtual_state(service, requirement, member):
    """The state of an item the person owes but whose row a reconcile has not created yet."""
    return {"status": "open", "due_at": service.initial_due(requirement, member, SimpleNamespace(created_at=None)),
            "satisfied_until": None, "current_submission_id": None, "pending_submission_id": None,
            "self_attested": False}


def _requirement_entries(service, requirement, selector, people, stored, now, scope, tests):
    """``[(test id, (obligation or None, state, test))]`` of one active requirement over everyone it covers."""
    entries = []
    policies = service.policy_state(requirement.rules)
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
                state = service.evaluate(obligation, requirement, member, now, policies)
            if not member.is_active and state["status"] == "satisfied":
                continue  # a departed person's finished offboarding item
            system_key = key if selector.get("per_system") else None
            if system_key not in tests:
                tests[system_key] = [t for t in _tests_for(selector, system_key)
                                     if scope is None or t.id in scope]
            for test in tests[system_key]:
                entries.append((test.id, (obligation, state, test)))
    return entries


def _buckets(now, requirement_ids=None):
    """``(buckets, fed, failed)`` over the people every requirement that names a test covers.

    ``buckets`` maps a test id to ``[(obligation or None, state, test)]``; ``fed`` holds every test
    any requirement can feed; ``failed`` holds the ids of the tests fed by a requirement whose rule
    document raised (it is logged and left out, so one bad requirement stops nothing else).
    ``requirement_ids`` limits the work to the tests those requirements feed.
    """
    from app.services import people_service as service

    requirements = PersonRequirement.query.order_by(PersonRequirement.id).all()
    scope = None
    if requirement_ids is not None:
        scope = set()
        for requirement in requirements:
            selector = _selector(requirement) if requirement.id in requirement_ids else None
            if selector is not None:
                scope.update(test.id for test in _all_tests_for(selector))
    buckets, fed, failed, work = {}, {}, set(), []
    for requirement in requirements:
        selector = _selector(requirement)
        if selector is None:
            continue
        feeds = [test for test in _all_tests_for(selector) if scope is None or test.id in scope]
        if not feeds:
            continue
        for test in feeds:
            fed[test.id] = test
        if requirement.active:
            work.append((requirement, selector, feeds))
    if not work:
        return buckets, fed, failed
    people = TeamMember.query.filter(TeamMember.role.in_(PERSON_ROLES)).order_by(TeamMember.id).all()
    stored = {}
    for obligation in PersonObligation.query.filter(
            PersonObligation.requirement_id.in_([item[0].id for item in work])).all():
        stored.setdefault((obligation.member_id, obligation.requirement_id), []).append(obligation)
    for requirement, selector, feeds in work:
        try:
            entries = _requirement_entries(service, requirement, selector, people, stored, now, scope, {})
        except Exception:  # noqa: BLE001 - a bad rule document must not stop the other requirements
            logger.exception("people_rollup: requirement %s skipped; the tests it feeds keep their result",
                             requirement.id)
            failed.update(test.id for test in feeds)
            continue
        for test_id, entry in entries:
            buckets.setdefault(test_id, []).append(entry)
    return buckets, fed, failed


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


def rollup(now=None, requirement_ids=None) -> dict:
    """Write the rolled-up result of every test fed by a requirement; returns counts.

    Returns ``{"tests": n, "written": n, "failed": n}``: tests fed, tests whose stored result
    changed, tests left as they were because a requirement that feeds them raised. With
    ``requirement_ids`` only the tests those requirements feed are computed (the cost of one
    submission); the full rollup also returns a test the rollup wrote earlier that no requirement
    feeds any more to ``pending``.
    """
    now = now or datetime.now(timezone.utc)
    written = 0
    buckets, fed, failed = _buckets(now, requirement_ids)
    if requirement_ids is None:
        for test in TestRecord.query.filter(TestRecord.comment == COMMENT,
                                            TestRecord.test_type == "self_assessment",
                                            TestRecord.status != "not_applicable").all():
            fed.setdefault(test.id, test)
    for test_id in sorted(set(fed) - set(buckets) - failed):
        written += _clear(fed[test_id], now)
    for test_id, entries in sorted(buckets.items()):
        if test_id in failed:
            continue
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
    return {"tests": len(set(fed) | set(buckets)), "written": written, "failed": len(failed)}
