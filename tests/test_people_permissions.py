"""The scope matrix of per-person data: every cell of people_permissions."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app import create_app
from app.config import TestConfig
from app.models import db
from app.services import people_permissions as perms
from app.services import team_service
from tests.people_support import load_requirements, make_world


@pytest.fixture
def world():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        load_requirements()
        yield make_world()
        db.session.remove()
        db.drop_all()


def requirement(**rules):
    return SimpleNamespace(rules=rules, kind=rules.pop("kind", "attestation"))


def test_self_manager_admin_and_stranger_scopes(world):
    admin, manager, sales, engineer = (world[k] for k in ("admin", "manager", "sales", "engineer"))
    assert perms.scope(sales, sales) == perms.SELF_SCOPE
    assert perms.scope(manager, sales) == perms.MANAGER_SCOPE
    assert perms.scope(admin, sales) == perms.ADMIN_SCOPE
    assert perms.scope(admin, admin) == perms.ADMIN_SCOPE
    assert perms.scope(sales, engineer) == perms.NO_SCOPE
    assert perms.scope(manager, engineer) == perms.NO_SCOPE
    assert perms.scope(engineer, sales) == perms.NO_SCOPE


def test_matrix_cells(world):
    self_scope, manager_scope, admin_scope = perms.SELF_SCOPE, perms.MANAGER_SCOPE, perms.ADMIN_SCOPE
    assert (self_scope.view, self_scope.submit, self_scope.review, self_scope.admin_only, self_scope.download,
            self_scope.manage) == (True, True, False, False, True, False)
    assert (manager_scope.view, manager_scope.submit, manager_scope.review, manager_scope.admin_only,
            manager_scope.download, manager_scope.manage) == (True, True, True, False, True, False)
    assert all((admin_scope.view, admin_scope.submit, admin_scope.review, admin_scope.admin_only,
                admin_scope.download, admin_scope.manage))
    assert not perms.NO_SCOPE.any


def test_agents_clients_and_inactive_have_no_scope(world):
    agent = team_service.create_member("Bot", "bot@example.com", "agent", is_compliance_admin=True, actor=team_service.OPERATOR)
    client = team_service.create_member("Reviewer", "rev@example.com", "client", actor=team_service.OPERATOR)
    assert perms.scope(agent, world["sales"]) == perms.NO_SCOPE
    assert perms.scope(client, world["sales"]) == perms.NO_SCOPE
    assert perms.scope(world["admin"], agent) == perms.NO_SCOPE
    assert not perms.is_admin(agent)
    world["manager"].is_active = False
    assert perms.scope(world["manager"], world["sales"]) == perms.NO_SCOPE
    expired = team_service.create_member("Old", "old@example.com", "human",
                                         expires_at=datetime.now(timezone.utc) - timedelta(days=1), actor=team_service.OPERATOR)
    assert perms.scope(expired, expired) == perms.NO_SCOPE
    assert perms.scope(None, world["sales"]) == perms.NO_SCOPE
    assert perms.scope(world["admin"], None) == perms.NO_SCOPE


def test_a_member_never_manages_even_when_named_manager(world):
    world["engineer"].manager_id = world["sales"].id
    assert perms.scope(world["sales"], world["engineer"]) == perms.NO_SCOPE


def test_admin_only_items_are_invisible_below_admin():
    hidden = requirement(visibility="admin_only")
    visible = requirement()
    assert not perms.may_see_requirement(perms.SELF_SCOPE, hidden)
    assert not perms.may_see_requirement(perms.MANAGER_SCOPE, hidden)
    assert perms.may_see_requirement(perms.ADMIN_SCOPE, hidden)
    assert perms.may_see_requirement(perms.SELF_SCOPE, visible)


def test_submit_rules():
    record = requirement(kind="admin_record")
    plain = requirement()
    assert perms.may_submit(perms.ADMIN_SCOPE, record)
    assert not perms.may_submit(perms.MANAGER_SCOPE, record)
    assert not perms.may_submit(perms.SELF_SCOPE, record)
    assert perms.may_submit(perms.SELF_SCOPE, plain)
    assert perms.may_submit(perms.MANAGER_SCOPE, plain)
    assert not perms.may_submit(perms.NO_SCOPE, plain)


def test_nobody_reviews_their_own_submission_and_admin_items_need_an_admin():
    actor = SimpleNamespace(id="a")
    subject = SimpleNamespace(id="s")
    own = SimpleNamespace(submitted_by="a")
    other = SimpleNamespace(submitted_by="b")
    by_manager = requirement(approver="manager")
    by_admin = requirement(approver="admin")
    assert not perms.may_review(actor, perms.MANAGER_SCOPE, by_manager, own, subject)
    assert perms.may_review(actor, perms.MANAGER_SCOPE, by_manager, other, subject)
    assert not perms.may_review(actor, perms.MANAGER_SCOPE, by_admin, other, subject)
    assert perms.may_review(actor, perms.ADMIN_SCOPE, by_admin, other, subject)
    assert not perms.may_review(actor, perms.SELF_SCOPE, by_manager, other, subject)
    assert not perms.may_review(actor, perms.ADMIN_SCOPE, by_manager, own, subject)
    assert not perms.may_review(actor, perms.MANAGER_SCOPE, requirement(visibility="admin_only"), other, subject)

    assert not perms.may_review(actor, perms.ADMIN_SCOPE, by_manager, other, None)  # a missing subject refuses
    assert not perms.may_review(actor, perms.ADMIN_SCOPE, by_manager, other, actor)  # an item about the actor