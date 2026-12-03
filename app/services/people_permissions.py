"""Who may see and do what with a person's compliance items.

Every access rule for per-person data is decided here, by :func:`scope`, and never
inline in a route. The scope of an ``actor`` over a ``subject`` (both team members)::

                         person   manager of   other    compliance
                         (self)   the person   members  admin
    see items/status      yes      yes (direct) no       yes
    submit evidence       yes      yes          no       yes
    approve / reject      no       yes          no       yes
    admin-only items      no       no           no       yes
    download a file       yes      yes          no       yes
    manage (roster,
    matrix, config)       no       no           no       yes

Rules that hold for every cell:

- Only a ``human`` or ``member`` actor has any scope; ``agent`` and ``client`` members
  have none, and a subject that is not a ``human`` or ``member`` has no items.
- A manager is the person named in the subject's ``manager_id``; the scope covers direct
  reports only, and only a ``human`` can manage (a ``member`` key reaches only its own items).
- Only a ``human`` who is a compliance admin holds the admin scope.
- Nobody approves a submission they made, and nobody approves an item about themselves,
  whoever submitted it (:func:`may_review`); a requirement whose approver is ``admin`` is
  approved by an admin only.
- Nobody manages their own items: waiving, restoring or removing a device of one's own item,
  and changing one's own manager, job role, systems or dates, are refused (``people_service``);
  another human compliance admin does. Account changes (create, deactivate, re-key) follow
  ``team_service.authorize_account_change``.
- An item whose visibility is ``admin_only`` is invisible to the person and the manager
  (:func:`may_see_requirement`).
"""

from dataclasses import dataclass

# Audit-log rows of these tables hold personal data and reach a human compliance admin only.
RESTRICTED_AUDIT_TABLES = ("person_requirements", "person_obligations", "person_submissions",
                           "people_reminder_episodes", "people_reminder_sends", "people_access_notices",
                           "people_key_claims")
# The personal columns of team_members rows, left out of audit-log rows for everyone but those admins.
PERSON_AUDIT_COLUMNS = ("manager_id", "job_role", "start_date", "end_date", "systems")


def audit_values_for(actor, table_name, values):
    """``values`` (an audit row's old or new values) as ``actor`` may see them.

    A human compliance admin sees everything; everyone else loses the personal columns of
    ``team_members`` rows (the per-person tables are filtered out of their queries).
    """
    if values is None or table_name != "team_members" or is_admin(actor):
        return values
    return {key: value for key, value in values.items() if key not in PERSON_AUDIT_COLUMNS}


@dataclass(frozen=True)
class Scope:
    """What an actor may do with one subject's items."""

    relation: str = "none"  # self, manager, admin or none
    view: bool = False
    submit: bool = False
    review: bool = False
    download: bool = False
    admin_only: bool = False
    manage: bool = False

    @property
    def any(self) -> bool:
        return self.view


NO_SCOPE = Scope()
SELF_SCOPE = Scope("self", view=True, submit=True, download=True)
MANAGER_SCOPE = Scope("manager", view=True, submit=True, review=True, download=True)
ADMIN_SCOPE = Scope("admin", view=True, submit=True, review=True, download=True, admin_only=True, manage=True)


def acts(actor) -> bool:
    """True when ``actor`` is a person who may use the people features at all."""
    return bool(actor is not None and actor.is_person and actor.is_active and not actor.is_expired)


def is_admin(actor) -> bool:
    """True for an active human compliance admin."""
    return acts(actor) and actor.role == "human" and bool(actor.is_compliance_admin)


def scope(actor, subject) -> Scope:
    """The scope ``actor`` holds over ``subject``'s compliance items."""
    if not acts(actor) or subject is None or not subject.is_person:
        return NO_SCOPE
    if is_admin(actor):
        return ADMIN_SCOPE
    if actor.id == subject.id:
        return SELF_SCOPE
    if actor.role == "human" and subject.manager_id == actor.id:
        return MANAGER_SCOPE
    return NO_SCOPE


def may_see_requirement(actor_scope: Scope, requirement) -> bool:
    """True when the scope may see items of ``requirement`` (admin-only items need the admin scope)."""
    if (requirement.rules.get("visibility") or "person_and_manager") == "admin_only":
        return actor_scope.admin_only
    return True


def may_submit(actor_scope: Scope, requirement) -> bool:
    """True when the scope may submit evidence for ``requirement``.

    An ``admin_record`` item is recorded by an admin only; every other kind by anyone
    who holds the submit scope.
    """
    if not actor_scope.submit or not may_see_requirement(actor_scope, requirement):
        return False
    return requirement.kind != "admin_record" or actor_scope.manage


def may_review(actor, actor_scope: Scope, requirement, submission, subject) -> bool:
    """True when ``actor`` may approve or reject ``submission`` about ``subject``.

    Never one's own submission and never an item whose subject is the actor (whoever
    submitted it); a requirement approved by ``admin`` only by an admin; a manager
    reviews only the items the manager may see. ``subject`` is the person the item is
    about and is required: without one nothing is approved.
    """
    if subject is None or not actor_scope.review or not may_see_requirement(actor_scope, requirement):
        return False
    if submission.submitted_by == actor.id or subject.id == actor.id:
        return False
    if (requirement.rules.get("approver") or "manager") == "admin":
        return actor_scope.manage
    return True
