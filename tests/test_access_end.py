"""A person's End date ends their access: ``access_ends_at``, sign-in, sessions, score, key links, renewal,
the durable-admin rule and the Add Team Member form."""

from datetime import date, datetime, time, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.models import PersonRequirement, TeamMember, TestRecord, db
from app.models import team_member as team_member_module
from app.services import people_keylinks as keylinks
from app.services import people_rollup
from app.services import people_service as service
from app.services import team_service
from tests.conftest import login
from tests.test_people_keylinks import complete_orientation, world, yearly  # noqa: F401 - fixtures

HTML = {"Accept": "text/html"}
UTC = timezone.utc


def today():
    return datetime.now(UTC).date()


def key_headers(member):
    return {"X-API-Key": member.issued_api_key}


def freeze(monkeypatch, moment):
    """Make the model read ``moment`` as the current time."""

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment if tz is None else moment.astimezone(tz)

    monkeypatch.setattr(team_member_module, "datetime", Frozen)


def bare(role="human", **fields):
    fields.setdefault("is_active", True)
    return TeamMember(id="x", name="X", email="x@example.com", role=role, **fields)


# --- access_ends_at -------------------------------------------------------------------------------

def test_access_ends_at_without_dates_is_none():
    assert bare().access_ends_at is None
    assert bare().is_expired is False


def test_access_ends_at_from_the_end_date_only():
    member = bare(end_date=date(2030, 5, 17))
    assert member.access_ends_at == datetime(2030, 5, 17, 23, 59, 59, tzinfo=UTC)


def test_access_ends_at_from_access_expires_only():
    member = bare(expires_at=datetime(2030, 5, 17, 12, 0, tzinfo=UTC))
    assert member.access_ends_at == datetime(2030, 5, 17, 12, 0, tzinfo=UTC)


def test_the_earlier_of_the_two_wins_either_way():
    end_first = bare(end_date=date(2030, 5, 17), expires_at=datetime(2030, 6, 1, 23, 59, 59, tzinfo=UTC))
    expires_first = bare(end_date=date(2030, 7, 17), expires_at=datetime(2030, 6, 1, 23, 59, 59, tzinfo=UTC))
    assert end_first.access_ends_at == datetime(2030, 5, 17, 23, 59, 59, tzinfo=UTC)
    assert expires_first.access_ends_at == datetime(2030, 6, 1, 23, 59, 59, tzinfo=UTC)


def test_an_agent_is_ended_by_access_expires_only():
    agent = bare(role="agent", end_date=date(2020, 1, 1))
    assert agent.access_ends_at is None and agent.is_expired is False
    agent.expires_at = datetime(2030, 1, 1, tzinfo=UTC)
    assert agent.access_ends_at == datetime(2030, 1, 1, tzinfo=UTC)
    client = bare(role="client", end_date=date(2020, 1, 1))
    assert client.access_ends_at is None


def test_a_naive_access_expires_is_utc():
    member = bare(expires_at=datetime(2030, 5, 17, 8, 30))
    assert member.access_ends_at == datetime(2030, 5, 17, 8, 30, tzinfo=UTC)


@pytest.mark.parametrize("moment, expired", [
    (datetime(2030, 5, 17, 23, 59, 58, tzinfo=UTC), False),
    (datetime(2030, 5, 17, 23, 59, 59, tzinfo=UTC), False),
    (datetime(2030, 5, 18, 0, 0, 0, tzinfo=UTC), True),
])
def test_is_expired_around_the_end_of_the_end_date(monkeypatch, moment, expired):
    freeze(monkeypatch, moment)
    assert bare(end_date=date(2030, 5, 17)).is_expired is expired


def test_has_left_is_deactivated_or_ended():
    assert bare(is_active=False).has_left is True
    assert bare(is_active=True).has_left is False
    assert bare(is_active=True, end_date=today() - timedelta(days=1)).has_left is True
    assert bare(is_active=True, end_date=today() + timedelta(days=1)).has_left is False


# --- the key, the sessions and the sign-in pages ----------------------------------------------------

def set_end(member, end):
    member.end_date = end
    db.session.commit()


def test_the_key_is_refused_after_the_end_date_and_works_again_after_a_renewal(world):
    sales = world.people["sales"]
    client = world.test_client()
    set_end(sales, today() + timedelta(days=1))
    assert client.get("/api/me/obligations", headers=key_headers(sales)).status_code == 200
    set_end(sales, today() - timedelta(days=1))
    assert client.get("/api/me/obligations", headers=key_headers(sales)).status_code == 401
    admin = world.people["admin"]
    renewed = client.put(f"/api/people/{sales.id}", headers=key_headers(admin),
                         json={"end_date": (today() + timedelta(days=60)).isoformat()})
    assert renewed.status_code == 200
    assert client.get("/api/me/obligations", headers=key_headers(sales)).status_code == 200  # the same key


def test_a_browser_session_of_an_ended_person_lands_on_the_people_sign_in(world):
    sales = world.people["sales"]
    client = world.test_client()
    login(client, sales)
    assert client.get("/me", headers=HTML).status_code == 200
    set_end(sales, today() - timedelta(days=1))
    response = client.get("/me", headers=HTML)
    assert response.status_code == 302
    assert "/people/login" in response.headers["Location"] and "error=ended" in response.headers["Location"]
    page = client.get(response.headers["Location"])
    assert b"Your access to this portal has ended." in page.data
    assert client.get("/me", headers=HTML).status_code == 302  # the session is gone


def test_an_expired_clients_session_still_goes_to_the_client_sign_in(world):
    client_member = team_service.create_member("Rae Reviewer", "rae@example.com", "client",
                                               actor=team_service.OPERATOR)
    browser = world.test_client()
    login(browser, client_member)
    client_member.expires_at = datetime.now(UTC) - timedelta(days=1)
    db.session.commit()
    response = browser.get("/admin/report", headers=HTML)
    assert response.status_code == 302 and "/admin/client-login" in response.headers["Location"]
    assert "error=expired" in response.headers["Location"]


def test_the_people_sign_in_gives_an_ended_person_the_neutral_error(world):
    sales = world.people["sales"]
    set_end(sales, today() - timedelta(days=1))
    response = world.test_client().post("/people/login", data={"api_key": sales.issued_api_key})
    assert response.status_code == 401
    assert b"Invalid or inactive API key." in response.data
    assert b"Your access to this portal has ended." not in response.data


def test_the_admin_sign_in_refuses_an_ended_admin(world):
    admin = world.people["admin"]
    other = team_service.create_member("Bea Backup", "bea@example.com", "human", is_compliance_admin=True,
                                       actor=team_service.OPERATOR)
    set_end(other, today() - timedelta(days=1))
    response = world.test_client().post("/admin/login", data={"api_key": other.issued_api_key})
    assert response.status_code == 401 and b"Invalid or inactive API key." in response.data
    assert admin.is_expired is False


def test_team_members_shows_an_ended_person_as_expired_with_the_end_date(world):
    sales = world.people["sales"]
    end = today() - timedelta(days=3)
    set_end(sales, end)
    browser = world.test_client()
    login(browser, world.people["admin"])
    page = browser.get("/admin/team").get_data(as_text=True)
    assert "Expired" in page and end.isoformat() in page


# --- the score ---------------------------------------------------------------------------------------

def test_a_person_past_the_end_date_is_covered_by_offboarding_only(world):
    sales = world.people["sales"]
    requirements = {r.id: r for r in PersonRequirement.query.all()}
    assert service.applies(requirements["nda"], sales)
    set_end(sales, today() - timedelta(days=1))
    assert sales.has_left
    for name, requirement in requirements.items():
        assert service.applies(requirement, sales) is (requirement.phase == "offboarding"), name
    sales.end_date = None  # no End date: not covered by the offboarding requirement either
    sales.expires_at = datetime.now(UTC) - timedelta(days=1)
    db.session.commit()
    assert not any(service.applies(r, sales) for r in requirements.values())


def test_the_rollup_leaves_a_departed_person_out_of_the_counts(world):
    set_end(world.people["sales"], today() - timedelta(days=1))
    service.reconcile()
    db.session.commit()
    finding = db.session.get(TestRecord, "t-HR-A").finding or ""
    assert "of 3 applicable" in finding, finding


def test_a_finished_offboarding_item_is_dropped_like_a_deactivated_persons(monkeypatch):
    monkeypatch.setattr(people_rollup, "_tests_for", lambda selector, system_key=None: [SimpleNamespace(id="t")])
    stub = SimpleNamespace(
        applies=lambda requirement, member: True, subject_keys=lambda requirement, member, existing: [""],
        policy_state=lambda rules: {}, removed_by_admin=lambda obligation: False,
        evaluate=lambda obligation, requirement, member, now, policies: {"status": "satisfied"})
    done = SimpleNamespace(status="satisfied", subject_key="")

    def entries(member):
        return people_rollup._requirement_entries(stub, SimpleNamespace(id="r", rules={}), {}, [member],
                                                  {(member.id, "r"): [done]}, None, None, {})

    ended = bare(end_date=today() - timedelta(days=1))
    deactivated = bare(is_active=False)
    current = bare(end_date=today() + timedelta(days=1))
    assert entries(ended) == [] and entries(deactivated) == []
    assert len(entries(current)) == 1


# --- key links ---------------------------------------------------------------------------------------

def test_no_key_link_is_issued_for_a_person_past_the_end_date(world):
    sales = world.people["sales"]
    set_end(sales, today() - timedelta(days=1))
    with pytest.raises(keylinks.KeyLinkError):
        keylinks.issue_link(sales, actor=world.people["admin"])


def test_a_link_issued_earlier_cannot_be_claimed_after_the_end_date(world):
    sales = world.people["sales"]
    _, token = keylinks.issue_link(sales, actor=world.people["admin"])
    db.session.commit()
    set_end(sales, today() - timedelta(days=1))
    assert keylinks.claim(token).refusal == "neutral"
    set_end(sales, today() + timedelta(days=30))
    assert keylinks.claim(token).key  # a renewal makes the open link claimable again


def test_the_yearly_rekey_skips_a_person_past_the_end_date(yearly):
    sales = yearly.people["sales"]
    complete_orientation(sales, at=datetime.now(UTC) - timedelta(days=400))
    set_end(sales, today() - timedelta(days=1))
    assert [m.id for m, _ in keylinks.due_for_rekey()] == []
    assert keylinks.yearly_rekey(send_email=yearly.mail)["rekeyed"] == 0
    assert yearly.mail.sent == []


# --- the durable-admin rule -------------------------------------------------------------------------

def soon(days):
    return (today() + timedelta(days=days)).isoformat()


@pytest.fixture
def admins(world):
    """``ada`` (no end), and ``bea``, an admin whose access ends in 10 days (not durable)."""
    bea = team_service.create_member("Bea Backup", "bea@example.com", "human", is_compliance_admin=True,
                                     person={"end_date": soon(10)}, actor=team_service.OPERATOR)
    world.bea = bea
    return world


def put_end(world, actor, target, value):
    return world.test_client().put(f"/api/people/{target.id}", headers=key_headers(actor), json={"end_date": value})


def form_end(world, actor, target, value):
    browser = world.test_client()
    login(browser, actor)
    return browser.post(f"/admin/people/{target.id}", data={"end_date": value}, follow_redirects=True)


def test_an_end_date_that_leaves_no_durable_admin_is_refused(admins):
    ada, bea = admins.people["admin"], admins.bea
    response = put_end(admins, bea, ada, soon(5))  # bea is not durable, so nobody would remain
    assert response.status_code == 409 and "last active compliance admin" in response.get_json()["error"]
    assert db.session.get(TeamMember, ada.id).end_date is None
    assert key_status(admins, ada) == 200


def key_status(world, member):
    return world.test_client().get("/api/me/obligations", headers=key_headers(member)).status_code


def test_the_admin_form_refuses_the_same_change_with_a_flash(admins):
    ada, bea = admins.people["admin"], admins.bea
    response = form_end(admins, bea, ada, soon(5))
    assert b"last active compliance admin" in response.data
    assert db.session.get(TeamMember, ada.id).end_date is None


def test_a_first_end_date_beyond_the_margin_keeps_the_admin_durable_and_is_allowed(admins):
    ada, bea = admins.people["admin"], admins.bea
    assert put_end(admins, bea, ada, soon(90)).status_code == 200  # still durable
    assert db.session.get(TeamMember, ada.id).end_date.isoformat() == soon(90)


def test_extending_an_end_date_is_never_refused(admins):
    ada, bea = admins.people["admin"], admins.bea
    ada.end_date = today() + timedelta(days=5)
    db.session.commit()
    assert put_end(admins, bea, ada, soon(20)).status_code == 200  # later, still not durable
    assert put_end(admins, bea, ada, None).status_code == 200  # removing it is an extension too


def test_another_durable_admin_allows_the_change(admins):
    cleo = team_service.create_member("Cleo Colleague", "cleo@example.com", "human", is_compliance_admin=True,
                                      actor=team_service.OPERATOR)
    ada, bea = admins.people["admin"], admins.bea
    assert put_end(admins, cleo, ada, soon(5)).status_code == 200
    assert put_end(admins, ada, bea, soon(3)).status_code == 200  # cleo remains durable


def test_a_person_who_is_not_an_admin_is_never_refused(admins):
    sales = admins.people["sales"]
    assert put_end(admins, admins.bea, sales, soon(2)).status_code == 200
    assert form_end(admins, admins.bea, admins.people["engineer"], soon(2)).status_code == 200


def test_the_service_refuses_and_leaves_the_member_as_it_was(admins):
    ada = admins.people["admin"]
    with pytest.raises(team_service.LastAdminError):
        service.apply_person_fields(ada, {"end_date": soon(5)})
    assert ada.end_date is None


def test_is_durable_admin_uses_the_end_date(admins):
    assert team_service.is_durable_admin(admins.people["admin"]) is True
    assert team_service.is_durable_admin(admins.bea) is False
    admins.bea.end_date = today() + timedelta(days=90)
    assert team_service.is_durable_admin(admins.bea) is True


# --- the Add Team Member form ------------------------------------------------------------------------

def post_member(world, **data):
    browser = world.test_client()
    login(browser, world.people["admin"])
    return browser.post("/admin/team", data={"email": "new@example.com", "name": "New One", **data})


def test_a_person_added_with_an_end_date_has_no_access_expires(world):
    end = soon(40)
    response = post_member(world, role="member", job_role="sales", end_date=end, expires_at=soon(5))
    assert response.status_code == 200
    created = TeamMember.query.filter_by(email="new@example.com").one()
    assert created.end_date.isoformat() == end and created.expires_at is None


def test_an_agent_keeps_access_expires(world):
    response = post_member(world, role="agent", expires_at=soon(30), end_date=soon(5))
    assert response.status_code == 200
    created = TeamMember.query.filter_by(email="new@example.com").one()
    assert created.end_date is None
    assert created.expires_at.replace(tzinfo=UTC) == datetime.combine(
        today() + timedelta(days=30), time(23, 59, 59), tzinfo=UTC)


def test_an_invalid_or_early_end_date_is_refused_with_a_flash(world):
    for data in ({"end_date": "not-a-date"}, {"start_date": soon(10), "end_date": soon(5)}):
        response = post_member(world, role="member", job_role="sales", **data)
        assert response.status_code == 302
    assert TeamMember.query.filter_by(email="new@example.com").count() == 0


def test_the_team_list_shows_a_persons_end_date(world):
    end = soon(40)
    post_member(world, role="member", job_role="sales", end_date=end)
    browser = world.test_client()
    login(browser, world.people["admin"])
    assert end in browser.get("/admin/team").get_data(as_text=True)
