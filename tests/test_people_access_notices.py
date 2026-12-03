"""The notice before a person's portal access ends (SQLite-backed). Every run passes ``now`` explicitly."""

import json
from datetime import date, datetime, timedelta, timezone

import pytest

from app import create_app
from app.config import TestConfig
from app.models import PeopleAccessNotice, db
from app.services import people_access_notices as notices
from app.services import people_reminders as reminders
from app.services import team_service
from tests.test_people_reminders import HOUR, only, world  # noqa: F401 - the shared fixture

SENDER = "compliance@example.com"
BASE = "https://portal.example.com"
END = date(2040, 1, 15)


def at(day, hour=12, minute=0, month=1):
    return datetime(2040, month, day, hour, minute, tzinfo=timezone.utc)


class Transport:
    def __init__(self):
        self.emails, self.fail = [], False

    def email(self, sender, to, subject, body):
        if self.fail:
            raise RuntimeError("ses down")
        self.emails.append({"sender": sender, "to": to, "subject": subject, "body": body})


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("PEOPLE_REMINDER_EMAIL_FROM", SENDER)
    monkeypatch.setenv("PORTAL_BASE_URL", BASE)
    monkeypatch.delenv("PEOPLE_REMINDER_DISCORD_WEBHOOK_URL", raising=False)
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        op = team_service.OPERATOR
        people = {
            "ada": team_service.create_member("Ada Admin", "ada@example.com", "human", is_compliance_admin=True,
                                              person={"job_role": "owner"}, actor=op),
            "bea": team_service.create_member("Bea Admin", "bea@example.com", "human", is_compliance_admin=True,
                                              person={"job_role": "owner"}, actor=op),
            "bot": team_service.create_member("Bot Admin", "bot@example.com", "agent", is_compliance_admin=True,
                                              actor=op),
            "cy": team_service.create_member("Cy Admin", "cy@example.com", "human", is_compliance_admin=True,
                                             person={"job_role": "owner"}, actor=op),
            "max": team_service.create_member("Max Manager", "max@example.com", "human",
                                              person={"job_role": "lead"}, actor=op),
        }
        people["sam"] = team_service.create_member("Sam Sales", "sam@example.com", "member",
                                                   person={"job_role": "sales", "manager_id": people["max"].id},
                                                   actor=op)
        people["cy"].end_date = date(2039, 12, 1)  # Cy's own access has ended
        people["sam"].end_date = END
        db.session.commit()
        app.people = people
        app.transport = Transport()
        yield app
        db.session.remove()
        db.drop_all()


def run(env, now, **kwargs):
    return reminders.run(now=now, send_email=env.transport.email, post_discord=lambda *a: None, **kwargs)


def sent_to(env):
    return sorted(e["to"] for e in env.transport.emails)


ADMINS = ["ada@example.com", "bea@example.com"]


def rows():
    return PeopleAccessNotice.query.all()


# --- the schedule ---

def test_notice_one_is_due_from_noon_seven_days_before(env):
    assert notices.due_notice(END, at(8, 11, 59)) is None
    assert run(env, at(8, 11, 59))["access_notices"] == []
    report = run(env, at(8, 12, 0))
    assert [(e["notice"], e["recipients"], e["status"]) for e in report["access_notices"]] == [(1, 2, "sent")]
    assert sent_to(env) == ADMINS


def test_notice_two_is_due_from_noon_the_day_before_and_replaces_notice_one(env):
    assert notices.due_notice(END, at(14, 11, 59)) == 1
    report = run(env, at(14, 12, 0))
    assert [e["notice"] for e in report["access_notices"]] == [2]
    assert {r.notice for r in rows()} == {2}


def test_both_notices_go_out_when_the_runs_come_in_time(env):
    run(env, at(9))
    run(env, at(14, 13))
    assert sorted((r.notice, r.status) for r in rows()) == [(1, "sent"), (1, "sent"), (2, "sent"), (2, "sent")]
    assert len(env.transport.emails) == 4


def test_a_late_end_date_gets_notice_one_at_once_and_notice_two_later(env):
    env.people["sam"].end_date = date(2040, 1, 11)
    db.session.commit()
    assert [e["notice"] for e in run(env, at(8))["access_notices"]] == [1]
    assert run(env, at(9))["access_notices"] == []
    assert [e["notice"] for e in run(env, at(10, 12))["access_notices"]] == [2]


@pytest.mark.parametrize("end,now", [(date(2040, 1, 15), at(14, 13)), (date(2040, 1, 15), at(15, 8))])
def test_an_end_date_tomorrow_or_today_gets_only_notice_two(env, end, now):
    env.people["sam"].end_date = end
    db.session.commit()
    assert [e["notice"] for e in run(env, now)["access_notices"]] == [2]
    assert {r.notice for r in rows()} == {2}


def test_an_end_date_already_past_gets_nothing(env):
    assert run(env, at(16, 0))["access_notices"] == []
    assert env.transport.emails == [] and rows() == []


def test_a_deactivated_person_gets_nothing(env):
    env.people["sam"].is_active = False
    db.session.commit()
    assert run(env, at(10))["access_notices"] == [] and env.transport.emails == []


# --- the recipients ---

def test_every_active_human_admin_is_told_and_nobody_else(env):
    run(env, at(10))
    # not the agent admin, not the admin whose access ended, not the manager, not the non-admin subject
    assert sent_to(env) == ADMINS


def test_an_admin_is_told_about_their_own_end_date(env):
    env.people["ada"].end_date = date(2040, 1, 20)
    db.session.commit()
    run(env, at(14))
    own = sorted(e["subject"] for e in env.transport.emails if e["to"] == "ada@example.com")
    # Ada is told about their own End date (notice 1) and, as every admin is, about Sam's (notice 2).
    assert own == ["Portal access for Ada Admin ends 2040-01-20", "Portal access for Sam Sales ends 2040-01-15"]


def test_an_admin_whose_access_ended_gets_no_notice(env):
    env.people["bea"].end_date = date(2040, 1, 5)
    db.session.commit()
    run(env, at(10))
    assert sent_to(env) == ["ada@example.com"]


# --- once only ---

def test_a_second_run_sends_nothing(env):
    run(env, at(10))
    second = run(env, at(10, 14))
    assert second["access_notices"] == [] and len(env.transport.emails) == 2


def test_a_moved_end_date_gets_its_own_notices(env):
    run(env, at(14, 13))
    env.people["sam"].end_date = date(2040, 1, 20)
    db.session.commit()
    report = run(env, at(14, 14))
    assert [(e["end_date"], e["notice"]) for e in report["access_notices"]] == [("2040-01-20", 1)]
    assert {(r.end_date, r.notice) for r in rows()} == {(END, 2), (date(2040, 1, 20), 1)}


def test_a_failed_send_is_tried_again_at_the_next_run(env):
    env.transport.fail = True
    report = run(env, at(10))
    assert report["access_notices"][0]["status"] == "failed"
    assert {(r.status, r.error_class) for r in rows()} == {("failed", "RuntimeError")}
    env.transport.fail = False
    assert run(env, at(10, 13))["access_notices"][0]["status"] == "sent"
    assert {r.status for r in rows()} == {"sent"} and len(rows()) == 2
    assert run(env, at(10, 14))["access_notices"] == []


def test_a_failed_notice_one_is_not_retried_once_notice_two_is_due(env):
    env.transport.fail = True
    run(env, at(10))
    env.transport.fail = False
    report = run(env, at(14, 13))
    assert [e["notice"] for e in report["access_notices"]] == [2]


def test_a_failed_notice_is_not_retried_after_access_ended(env):
    env.transport.fail = True
    run(env, at(14, 13))
    env.transport.fail = False
    assert run(env, at(16, 0))["access_notices"] == [] and env.transport.emails == []


def test_a_claimed_row_is_never_sent_again(env):
    db.session.add(PeopleAccessNotice(id="c1", person_id=env.people["sam"].id, end_date=END, notice=1,
                                      recipient_id=env.people["ada"].id, status="claimed", claimed_at=at(8)))
    db.session.commit()
    report = run(env, at(10))
    assert sent_to(env) == ["bea@example.com"] and report["access_notices"][0]["recipients"] == 1
    assert db.session.get(PeopleAccessNotice, "c1").status == "claimed"


def test_a_lost_claim_sends_nothing(env, monkeypatch):
    monkeypatch.setattr(notices, "_claim", lambda *a, **k: None)
    assert run(env, at(10))["access_notices"] == [] and env.transport.emails == []


def test_an_invalid_address_fails_without_calling_ses(env):
    env.people["ada"].email = "not-an-address"
    db.session.commit()
    report = run(env, at(10))
    assert sent_to(env) == ["bea@example.com"] and report["access_notices"][0]["status"] == "partial"
    failed = [r for r in rows() if r.status == "failed"]
    assert [(r.recipient_id, r.error_class) for r in failed] == [(env.people["ada"].id, "ValueError")]


def test_a_send_over_budget_is_recorded_as_a_failed_attempt(env):
    report = run(env, at(10), budget_seconds=-1)
    assert report["budget_exhausted"] is True and report["access_notices"][0]["status"] == "deferred"
    assert env.transport.emails == []
    assert {(r.status, r.error_class) for r in rows()} == {("failed", "BudgetDeferred")}
    assert run(env, at(10, 13))["access_notices"][0]["status"] == "sent"


# --- dry run and email off ---

def test_a_dry_run_writes_nothing_and_lists_what_would_be_sent(env):
    report = run(env, at(10), dry_run=True)
    assert [(e["notice"], e["recipients"], e["status"]) for e in report["access_notices"]] == [(1, 2, "would_send")]
    assert rows() == [] and env.transport.emails == []


def test_with_email_off_nothing_is_claimed_and_the_report_says_so(env, monkeypatch):
    monkeypatch.delenv("PEOPLE_REMINDER_EMAIL_FROM")
    report = run(env, at(10))
    assert report["access_notices"] == [] and report["channels"]["email"].startswith("off")
    assert rows() == [] and env.transport.emails == []


# --- the report and the message ---

def test_the_report_holds_ids_names_dates_and_counts_never_an_address(env):
    report = run(env, at(10))
    entry = report["access_notices"][0]
    assert entry == {"person_id": env.people["sam"].id, "name": "Sam Sales", "end_date": "2040-01-15",
                     "notice": 1, "recipients": 2, "status": "sent"}
    assert "@" not in json.dumps(report["access_notices"])


def test_the_email_names_the_end_date_and_links_to_the_persons_page(env, monkeypatch):
    monkeypatch.setattr(reminders, "company_name", lambda: "Example Co")
    run(env, at(8))
    first = next(e for e in env.transport.emails if e["to"] == "ada@example.com")  # recipients go in id order
    assert first["sender"] == SENDER and first["subject"] == "Portal access for Sam Sales ends 2040-01-15"
    body = first["body"]
    assert "Hello Ada Admin," in body
    assert "Sam Sales's access to the Example Co trust portal ends at 23:59 UTC on 2040-01-15, in 7 days." in body
    assert "their key stops working and their items leave the score" in body
    assert f"edit their End date on their page: {BASE}/team/{env.people['sam'].id}" in body
    assert "If they are leaving, nothing needs doing." in body


def test_the_email_says_tomorrow_and_today(env):
    sam, ada = env.people["sam"], env.people["ada"]
    assert "2040-01-15, tomorrow." in notices.body_text(sam, ada, 2, at(14, 13), BASE, "Co")
    assert "2040-01-15, today." in notices.body_text(sam, ada, 2, at(15, 8), BASE, "Co")


def test_without_a_base_url_the_page_is_named_without_a_link(env, monkeypatch):
    monkeypatch.delenv("PORTAL_BASE_URL")
    run(env, at(10))
    body = env.transport.emails[0]["body"]
    assert "http" not in body and "the portal's /team page for Sam Sales" in body


def test_names_are_cleaned_on_one_line(env):
    env.people["sam"].name = "Sam\nSales\x00"
    db.session.commit()
    run(env, at(10))
    assert env.transport.emails[0]["subject"] == "Portal access for Sam Sales ends 2040-01-15"


def test_the_company_name_comes_from_the_settings_not_the_code(env):
    from app.services.settings_service import get_portal_settings

    assert reminders.company_name() == reminders._line(get_portal_settings()["company_legal_name"])
    source = open(notices.__file__).read().lower()
    assert "maxgood" not in source and "berteig" not in source


# --- a person whose access ended is treated as a deactivated person ---

def test_an_offboarding_item_of_a_person_past_their_end_date_is_the_admins_work(world):  # noqa: F811
    from app.services import people_service

    only(world, "admin", admin_items=True)
    sales = world.people["sales"]
    sales.end_date = date(2026, 1, 2)  # long past: the access has ended while the account stays active
    db.session.commit()
    people_service.reconcile()
    db.session.commit()
    assert sales.is_active and sales.has_left
    standings = reminders.collect_standings(world.t0 + 5 * 24 * HOUR)
    assert sales.id not in standings
    records = [e for e in standings[world.people["admin"].id].records if e.name == "Access removed"]
    assert [e.person_name for e in records] == ["Sam Sales"]
