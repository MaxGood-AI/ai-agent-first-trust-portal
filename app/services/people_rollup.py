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
the rollup's ``COMMENT``, whatever its type: only the rollup changes its result, type, control
or existence, and only a human compliance admin sets it ``not_applicable`` (the API routes and
the tests-dataset sync refuse every other writer of :data:`ROLLUP_COLUMNS`). A test whose
requirement no longer feeds it (the selector changed, the pass rule is unknown, the requirement
is gone) returns to ``pending`` at the next full rollup, unless an active requirement matches no
test: then the orphaned test fails.

Every requirement runs in its own savepoint, so a database error in one rolls back only that
requirement's work. A requirement that cannot be evaluated (a rule document the loader would
refuse, or one that raises) fails closed: the tests it feeds are written as ``failure`` with the
finding ``requirement <id> could not be evaluated``, and every other test is computed as usual.
``rollup(requirement_ids=...)`` computes only the tests those requirements feed (after one
person's submission or review).
"""

import logging
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

from sqlalchemy.exc import DBAPIError, OperationalError

from app.models import (db, Control, Evidence, PersonObligation, PersonRequirement, System, TeamMember,
                        TestRecord)
from app.models.team_member import PERSON_ROLES
from app.services.test_execution import apply_outcome
from cli.loaders.people_requirements import rule_problems

logger = logging.getLogger(__name__)
COLLECTOR_NAME = "people-compliance"
COMMENT = "Computed from the per-person compliance items; counts only."
# The columns of a test the rollup writes: a sync from the evidence repository leaves them alone.
ROLLUP_COLUMNS = ("test_type", "status", "execution_status", "execution_outcome", "finding", "comment",
                  "evidence_status", "last_executed_at", "due_at")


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
        try:
            selector = _selector(requirement)
        except (AttributeError, TypeError):  # a faulty stored document names no test
            continue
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


IDENTITY_MESSAGE = ("the per-person compliance rollup finds its tests through this {what}: only a human "
                    "compliance admin changes it")


def _names_control(short_id) -> bool:
    for requirement in PersonRequirement.query.all():
        selector = requirement.rules.get("test")
        if isinstance(selector, dict) and selector.get("control_id_short") == short_id:
            return True
    return False


def _uses_system(system) -> bool:
    """True when a per-system test, a requirement or a person names ``system`` by its short name."""
    short_name = system.short_name
    if any(owns(test) for test in TestRecord.query.filter(TestRecord.system_id == system.id).all()):
        return True
    for requirement in PersonRequirement.query.all():
        by_role = requirement.rules.get("systems_by_role")
        if isinstance(by_role, dict) and any(isinstance(names, list) and short_name in names
                                             for names in by_role.values()):
            return True
    return any(isinstance(member.systems, list) and short_name in member.systems
               for member in TeamMember.query.filter(TeamMember.role.in_(PERSON_ROLES)).all())


def _in_use(item) -> bool:
    return _names_control(item.control_id_short) if isinstance(item, Control) else _uses_system(item)


def identity_refusal(item, data, actor):
    """The message that refuses an API update of a control or system that changes a name the rollup joins on.

    A selector finds its tests by the control's ``control_id_short`` and, per system, by the system's
    ``short_name`` (what a person's systems list): renaming either would orphan the tests and hide
    their result. Only a human compliance admin renames a control a requirement names, or a system
    a per-system test, a requirement or a person uses. None when the update is allowed.
    """
    from app.services import people_permissions as perms

    if perms.is_admin(actor) or not isinstance(item, (Control, System)):
        return None
    key = "control_id_short" if isinstance(item, Control) else "short_name"
    if key not in data or data[key] == getattr(item, key) or not _in_use(item):
        return None
    return IDENTITY_MESSAGE.format(what="control id" if isinstance(item, Control) else "system short name")


def deletion_refusal(item, actor):
    """The message that refuses an API delete of a control or system the rollup joins on, or None.

    A deleted system leaves its per-system tests with no system, a deleted control no tests to find:
    only a human compliance admin deletes one a requirement, a per-system test or a person uses.
    """
    from app.services import people_permissions as perms

    if perms.is_admin(actor) or not isinstance(item, (Control, System)) or not _in_use(item):
        return None
    return IDENTITY_MESSAGE.format(what="control" if isinstance(item, Control) else "system").replace(
        "changes it", "deletes it")


def keeps_join_names(record, stored) -> None:
    """Set a dataset record's join names to ``stored``'s when the rollup relies on them (the sync is no admin)."""
    if isinstance(stored, Control) and _in_use(stored):
        record["control_id_short"] = stored.control_id_short
    elif isinstance(stored, System) and _in_use(stored):
        record["short_name"] = stored.short_name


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


def is_transient(error) -> bool:
    """True for a database error that a later run may not repeat: a timeout, cancel, deadlock or
    serialization failure (``OperationalError``) or a lost connection. Every other error
    (an integrity, data or programming error, a faulty document) is deterministic."""
    return isinstance(error, OperationalError) or (isinstance(error, DBAPIError) and bool(error.connection_invalidated))


def guarded(action, level=logging.ERROR):
    """``(True, result)``, or ``(False, exception)`` when ``action`` raised.

    ``action`` runs in a savepoint: a failure (a database error included) rolls back only its own
    work and leaves the transaction usable. Pending changes are flushed first, outside the guard,
    so an earlier error is never taken for this one's. The failure is logged at ``level``.
    """
    db.session.flush()
    savepoint = db.session.begin_nested()
    try:
        result = action()
    except Exception as exc:  # noqa: BLE001 - one requirement must not stop the others; the caller decides
        savepoint.rollback()
        logger.log(level, "people_rollup: a requirement could not be evaluated", exc_info=True)
        return False, exc
    savepoint.commit()
    return True, result


def evaluation_problems(rules) -> list:
    """The problems that keep a rule document from being applied (the loader's checks).

    An unknown ``pass_rule`` is not one: such a requirement feeds no test (:func:`_selector`).
    """
    return [problem for problem in rule_problems(rules) if not problem.startswith("pass_rule ")]


def _feeds(requirement):
    """``(selector or None, tests)`` the active or stored ``requirement`` can feed; raises on a faulty document."""
    problems = evaluation_problems(requirement.rules) if "test" in requirement.rules else []
    if problems:
        raise ValueError("; ".join(problems))
    selector = _selector(requirement)
    if selector is None:
        return None, []
    return selector, _all_tests_for(selector)


def _fallback_feeds(requirement):
    """The tests a requirement whose document cannot be evaluated can still be taken to feed.

    Every ``self_assessment`` test of the control its selector names, whatever its ``name``; none
    when the selector names no control.
    """
    def lookup():
        selector = requirement.rules.get("test")
        short = selector.get("control_id_short") if isinstance(selector, dict) else None
        if not isinstance(short, str) or not short:
            return []
        query = (TestRecord.query.join(Control, TestRecord.control_id == Control.id)
                 .filter(Control.control_id_short == short, TestRecord.test_type == "self_assessment",
                         TestRecord.status != "not_applicable"))
        return query.order_by(TestRecord.id).all()

    ok, tests = guarded(lookup, logging.WARNING)
    return tests if ok else []


def _buckets(now, requirement_ids=None):
    """``(buckets, fed, failed, suspects, naming, held)`` over the people every requirement that names a test covers.

    ``buckets`` maps a test id to ``[(obligation or None, state, test)]``; ``fed`` holds every test
    any requirement can feed; ``failed`` maps the id of each test fed by an active requirement that
    could not be evaluated (a faulty document or selector) to the ids of those requirements;
    ``held`` holds the tests whose requirement hit a transient database error (a timeout, a deadlock, a lost connection): they
    keep their stored result and nothing is written for them. ``suspects`` holds the active
    requirements that feed no test (their selector matches none, or their document is faulty) and
    ``naming`` maps each control id an active, evaluable requirement's selector names to those
    requirements' ids. ``requirement_ids`` limits the work to the tests those requirements feed.
    """
    from app.services import people_service as service

    requirements = PersonRequirement.query.order_by(PersonRequirement.id).all()
    resolved = []  # (requirement, selector, feeds, evaluable, transient)
    for requirement in requirements:
        level = logging.ERROR if requirement.active else logging.WARNING
        ok, result = guarded(lambda: _feeds(requirement), level)
        if ok:
            selector, feeds = result
            resolved.append((requirement, selector, feeds, True, False))
        else:
            resolved.append((requirement, None, _fallback_feeds(requirement), False,
                             is_transient(result)))
    scope = None
    if requirement_ids is not None:
        scope = {test.id for requirement, _, feeds, _, _ in resolved if requirement.id in requirement_ids
                 for test in feeds}
    buckets, fed, failed, suspects, naming, held, work = {}, {}, {}, set(), {}, set(), []
    for requirement, selector, feeds, evaluable, transient in resolved:
        feeds = [test for test in feeds if scope is None or test.id in scope]
        if requirement.active and evaluable and selector is not None:
            naming.setdefault(selector["control_id_short"], []).append(requirement.id)
        if requirement.active and not transient and (not feeds or not evaluable) \
                and (selector is not None or not evaluable):
            suspects.add(requirement.id)
        if not feeds:
            continue
        for test in feeds:
            fed[test.id] = test
        if not requirement.active:
            continue
        if transient:
            held.update(test.id for test in feeds)
        elif not evaluable:
            for test in feeds:
                failed.setdefault(test.id, []).append(requirement.id)
        else:
            work.append((requirement, selector, feeds))
    if not work:
        return buckets, fed, failed, suspects, naming, held
    people = TeamMember.query.filter(TeamMember.role.in_(PERSON_ROLES)).order_by(TeamMember.id).all()
    stored = {}
    for obligation in PersonObligation.query.filter(
            PersonObligation.requirement_id.in_([item[0].id for item in work])).all():
        stored.setdefault((obligation.member_id, obligation.requirement_id), []).append(obligation)
    for requirement, selector, feeds in work:
        ok, entries = guarded(lambda: _requirement_entries(service, requirement, selector, people, stored,
                                                            now, scope, {}))
        if not ok:
            if is_transient(entries):  # a transient database error keeps the stored result
                held.update(test.id for test in feeds)
            else:
                for test in feeds:
                    failed.setdefault(test.id, []).append(requirement.id)
            continue
        for test_id, entry in entries:
            buckets.setdefault(test_id, []).append(entry)
    return buckets, fed, failed, suspects, naming, held


def _summarise(entries, now):
    from app.services import people_service as service

    total = len(entries)
    late = [service.is_overdue(state, now) or bool(state.get("check_failed")) for _, state, _ in entries]
    current = sum(1 for _, state, _ in entries if state["status"] == "satisfied")
    overdue = sum(late)
    failed = sum(1 for _, state, _ in entries if state.get("check_failed"))
    pending = sum(1 for (_, state, _), is_late in zip(entries, late)
                  if state["status"] == "pending_review" and not is_late)
    self_attested = sum(1 for _, state, _ in entries if state["status"] == "satisfied" and state["self_attested"])
    not_due = total - current - overdue - pending
    text = f"{current} of {total} applicable items current"
    if self_attested:
        text += f" ({self_attested} self-attested)"
    if overdue - failed:
        text += f"; {overdue - failed} overdue"
    if failed:
        text += f"; {failed} failed check" + ("s" if failed > 1 else "")
    if pending:
        text += f"; {pending} awaiting review"
    if not_due:
        text += f"; {not_due} not yet due"
    text += f"; last run {now.date().isoformat()}"
    outcome = "failure" if overdue else ("success" if current == total else "pending")
    return outcome, text, current, total


def _evidence(test, finding, now):
    db.session.add(Evidence(
        id=str(uuid.uuid4()), test_record_id=test.id, evidence_type="automated",
        description=f"Per-person compliance rollup: {finding}", collector_name=COLLECTOR_NAME,
        collected_at=now))


def _reset_type(test):
    """Return a test the rollup owns to its type; True when it changed."""
    if test.test_type == "self_assessment":
        return False
    test.test_type = "self_assessment"
    return True


def _clear(test, now):
    """Return a test this rollup wrote earlier to pending: no applicable item remains."""
    finding = f"no applicable items as of {now.date().isoformat()}"
    retyped = _reset_type(test) if test.comment == COMMENT else False
    if test.comment != COMMENT or (test.finding == finding and not retyped):
        return False
    result_changed = test.execution_outcome is not None or _counts(test.finding) != _counts(finding)
    test.status, test.execution_status, test.execution_outcome = "pending", None, None
    test.finding, test.comment, test.evidence_status = finding, COMMENT, "missing"
    if result_changed:
        _evidence(test, finding, now)
    return True


def _fail(test, finding, now):
    """Write ``finding`` as a failure of ``test``, when it differs from what is stored."""
    finding = f"{finding}; last run {now.date().isoformat()}"
    retyped = _reset_type(test)
    if test.execution_outcome == "failure" and test.finding == finding and not retyped:
        return False
    result_changed = test.execution_outcome != "failure" or _counts(test.finding) != _counts(finding)
    apply_outcome(test, "failure", finding=finding, comment=COMMENT, evidence_submitted=True)
    if result_changed:
        _evidence(test, finding, now)
    return True


def _unevaluable(ids) -> str:
    ids = sorted(set(ids))
    return f"requirement {', '.join(ids)} could not be evaluated"


def rollup(now=None, requirement_ids=None) -> dict:
    """Write the rolled-up result of every test fed by a requirement; returns counts.

    Returns ``{"tests": n, "written": n, "failed": n}``: tests fed, tests whose stored result
    changed, tests failed because a requirement that feeds them could not be evaluated. With
    ``requirement_ids`` only the tests those requirements feed are computed (the cost of one
    submission); the full rollup also returns a test the rollup wrote earlier that no requirement
    feeds any more to ``pending``, or fails it while an active requirement matches no test.
    """
    now = now or datetime.now(timezone.utc)
    written = 0
    buckets, fed, failed, suspects, naming, held = _buckets(now, requirement_ids)
    orphans = []
    if requirement_ids is None:
        orphans = [test for test in TestRecord.query.filter(TestRecord.comment == COMMENT,
                                                            TestRecord.status != "not_applicable").all()
                   if test.id not in fed]
    for test_id in sorted(set(failed) - held):
        written += _fail(fed[test_id], _unevaluable(failed[test_id]), now)
    for test_id in sorted(set(fed) - set(buckets) - set(failed) - held):
        written += _clear(fed[test_id], now)
    for test in orphans:
        control = db.session.get(Control, test.control_id) if test.control_id else None
        guilty = sorted(suspects | set(naming.get(control.control_id_short if control else None, [])))
        written += _fail(test, _unevaluable(guilty) + " (it matches no test)", now) if guilty \
            else _clear(test, now)
    for test_id, entries in sorted(buckets.items()):
        if test_id in failed or test_id in held:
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
            _evidence(test, finding, now)
        if due is not None:
            test.due_at = due
        written += 1
    return {"tests": len(set(fed) | set(buckets) | {test.id for test in orphans}), "written": written,
            "failed": len(set(failed) - held), "held": len(held)}
