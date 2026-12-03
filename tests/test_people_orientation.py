"""The security awareness orientation: the template, its directives, the sync, the page, the gate and failed checks."""

import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app import create_app
from app.config import TestConfig
from app.models import (Control, PeopleOrientationTemplate, PersonObligation, PersonRequirement, PersonSubmission,
                        Policy, TeamMember, TestRecord, db)
from app.services import governance_docs
from app.services import people_orientation as orientation
from app.services import people_reminders as reminders
from app.services import people_service as service
from app.services import team_service
from app.services.evidence_import import classify_path, import_dataset_file
from tests.conftest import login
from tests.people_support import add_policy, add_tests, load_requirements, make_world, obligation

HTML = {"Accept": "text/html"}
POLICY_BODY = """# Acceptable Use

Introduction.

## Passwords

Use a password manager.

### Details

Pick long passphrases.

```
## not a heading
```

## Devices

Lock your screen.
"""
TEMPLATE = """# Orientation

Welcome to the orientation.

## Passwords

{{policy "Acceptable Use" section "Passwords"}}

## Devices and controls

{{policy "Acceptable Use"}}

{{controls "HR-A" "AUTH-A"}}
"""
ORIENTATION_ITEM = {"id": "orientation", "name": "Security awareness orientation", "phase": "onboarding",
                    "kind": "orientation", "subject": "once", "statement": "I finished the orientation.",
                    "renew": {"every_days": 365}, "due": {"days_after_start": 0},
                    "test": {"control_id_short": "HR-B"}}


@pytest.fixture
def world(monkeypatch):
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        load_requirements()
        add_tests()
        policy = add_policy("p1")
        policy.title = "Acceptable Use"
        policy.version = "2.1"
        db.session.commit()
        app.bodies = {"p1": POLICY_BODY}
        monkeypatch.setattr(
            governance_docs, "policy_document_state",
            lambda p: ("published", SimpleNamespace(body=app.bodies[p.id])) if p.id in app.bodies
            else ("missing", None))
        app.people = make_world()
        service.reconcile()
        db.session.commit()
        yield app
        db.session.remove()
        db.drop_all()


def with_orientation(world, template=TEMPLATE, item=None):
    """Load the orientation requirement and a valid template; returns the stored row."""
    load_requirements([item or ORIENTATION_ITEM])
    assert import_dataset_file("people-orientation", "orientation.md", template).errors == []
    service.reconcile()
    db.session.commit()


# --- B1: the requirement kind ---

def test_the_loader_accepts_one_active_orientation_without_fields(world):
    counts = load_requirements([ORIENTATION_ITEM])
    assert counts.created == 1 and counts.errors == []
    again = import_dataset_file("people-requirements", "people-requirements.json", [
        ORIENTATION_ITEM, {**ORIENTATION_ITEM, "id": "second"}])
    assert again.skipped == 1 and "at most one active orientation" in again.errors[0]
    stored = import_dataset_file("people-requirements", "people-requirements.json", [{**ORIENTATION_ITEM, "id": "third"}])
    assert stored.skipped == 1 and "deactivate 'orientation' first" in stored.errors[0]
    swapped = import_dataset_file("people-requirements", "people-requirements.json", [
        {**ORIENTATION_ITEM, "active": False}, {**ORIENTATION_ITEM, "id": "third"}])
    assert swapped.errors == [] and PersonRequirement.query.filter_by(kind="orientation", active=True).count() == 1
    fields = import_dataset_file("people-requirements", "people-requirements.json", [
        {**ORIENTATION_ITEM, "id": "f", "active": False, "fields": [{"key": "x"}]}])
    assert "no form fields" in fields.errors[0]
    subject = import_dataset_file("people-requirements", "people-requirements.json", [
        {**ORIENTATION_ITEM, "id": "s", "active": False, "subject": "per_device"}])
    assert "applies once" in subject.errors[0]


# --- B2, B3: the template and its directives ---

def test_the_default_template_is_used_until_one_is_loaded(world):
    rendered = orientation.render()
    assert rendered.problems == [] and len(rendered.sections) == 3
    assert "Protecting information" in [s["title"] for s in rendered.sections]
    assert "MaxGood" not in orientation.default_template()


def test_directives_insert_the_policy_section_a_link_and_the_controls(world):
    rendered = orientation.render(TEMPLATE)
    assert rendered.problems == []
    passwords, devices = rendered.sections
    assert "Use a password manager." in passwords["markdown"] and "Pick long passphrases." in passwords["markdown"]
    assert "Lock your screen." not in passwords["markdown"] and "## not a heading" in passwords["markdown"]
    assert passwords["markdown"].startswith(
        "**[Acceptable Use, version 2.1](/policies/p1) \u00b7 Passwords**\n\n> Use a password manager.")
    assert "From Acceptable Use" not in passwords["markdown"]
    assert "[Acceptable Use, version 2.1](/policies/p1)" in devices["markdown"]
    assert "**HR-A - Control HR-A**" in devices["markdown"] and "**AUTH-A - Control AUTH-A**" in devices["markdown"]
    assert rendered.policies == [("Acceptable Use", "2.1")] and rendered.controls == ["HR-A", "AUTH-A"]
    assert rendered.preamble.startswith("# Orientation")
    assert len(rendered.sha256) == 64


def test_a_policy_section_ends_at_the_next_heading_of_the_same_or_a_higher_level():
    body = "# T\n\n## A\n\nalpha\n\n### A1\n\nsub\n\n## B\n\nbeta\n"
    assert orientation.section_body(body, "A") == "alpha\n\n### A1\n\nsub"
    assert orientation.section_body(body, "A1") == "sub"
    assert orientation.section_body(body, "B") == "beta"
    assert orientation.section_body(body, "C") is None
    assert orientation.section_body("## A ##\n\nx\n", "A") == "x"


def test_nothing_but_the_three_directives_is_evaluated(world):
    hostile = ('## One\n\n{{ 7*7 }}\n\n'
               '## Two\n\ntext {{policy "Acceptable Use"}} stays text {{ 7*7 }}\n\n'
               '<script>alert(1)</script> <b onclick="x()">bold</b>\n\n'
               '```\n{{policy "Nope"}}\n```\n')
    problems = orientation.validate(hostile)
    assert problems == ["line 3: unknown directive"]
    safe = '## Two\n\ntext {{policy "Acceptable Use"}} stays text {{ 7*7 }} <script>alert(1)</script>\n'
    rendered = orientation.render(safe)
    assert rendered.problems == [] and rendered.policies == []
    from app.security import render_markdown

    html = str(render_markdown(rendered.sections[0]["markdown"]))
    assert "49" not in html and "<script" not in html and "{{ 7*7 }}" in html


def test_a_template_with_a_bad_reference_is_a_problem(world):
    bad = ('## One\n\n{{policy "Missing"}}\n\n{{policy "Acceptable Use" section "Nope"}}\n\n'
           '{{controls "HR-A" "NOPE"}}\n\n{{broken\n')
    problems = orientation.validate(bad)
    assert 'policy "Missing" is not an approved policy' in problems
    assert 'policy "Acceptable Use" has no section "Nope"' in problems
    assert 'control "NOPE" does not exist' in problems and "line 9: unknown directive" in problems
    assert orientation.validate("") == ["the template is empty"]
    assert orientation.validate("no sections here") == ["the template has no section: each '## ' heading starts one"]
    assert orientation.validate("## A\n\n" + "x" * (orientation.MAX_TEMPLATE_BYTES + 1))[0].startswith("the template is larger")
    assert orientation.validate("## A\x00\n") == ["the template contains a NUL character"]


def test_ambiguous_titles_and_short_ids_and_unpublished_documents_are_problems(world):
    db.session.add(Policy(id="p2", title="Acceptable Use", category="security", status="approved", version="1"))
    db.session.add(Control(id="c-dup", name="Dup", category="security", control_id_short="HR-A"))
    db.session.commit()
    problems = orientation.validate('## A\n\n{{policy "Acceptable Use"}}\n\n{{controls "HR-A"}}\n')
    assert 'policy "Acceptable Use" names more than one approved policy' in problems
    assert 'control "HR-A" names more than one control' in problems
    db.session.delete(db.session.get(Policy, "p2"))
    db.session.commit()
    world.bodies.clear()
    assert 'policy "Acceptable Use" has no published document' in orientation.validate(
        '## A\n\n{{policy "Acceptable Use" section "Passwords"}}\n')
    world.bodies["p1"] = "## Passwords\n\n## Other\n\nx\n"
    assert 'section "Passwords" of policy "Acceptable Use" is empty' in orientation.validate(
        '## A\n\n{{policy "Acceptable Use" section "Passwords"}}\n')
    policy = db.session.get(Policy, "p1")
    policy.status = "draft"
    db.session.commit()
    assert 'policy "Acceptable Use" is not an approved policy' in orientation.validate(
        '## A\n\n{{policy "Acceptable Use"}}\n')


# --- B2, B5: the dataset sync ---

def test_the_sync_stores_a_valid_template_and_keeps_it_when_a_later_one_has_a_problem(world):
    assert classify_path("orientation.md") == "dataset:people-orientation"
    created = import_dataset_file("people-orientation", "orientation.md", TEMPLATE.encode())
    assert (created.created, created.errors) == (1, [])
    row = db.session.get(PeopleOrientationTemplate, "current")
    assert row.content == TEMPLATE and row.problem is None and row.source_path == "orientation.md"
    assert import_dataset_file("people-orientation", "orientation.md", TEMPLATE).unchanged == 1
    refused = import_dataset_file("people-orientation", "orientation.md", '## A\n\n{{policy "Missing"}}\n')
    assert refused.skipped == 1 and "template refused" in refused.errors[0]
    row = db.session.get(PeopleOrientationTemplate, "current")
    assert row.content == TEMPLATE and 'policy "Missing" is not an approved policy' in row.problem
    assert orientation.current_template() == TEMPLATE and orientation.template_problem()
    assert import_dataset_file("people-orientation", "orientation.md", '## A\n\n{{policy "Missing"}}\n').skipped == 1
    changed = import_dataset_file("people-orientation", "orientation.md", TEMPLATE + "\nMore.\n")
    assert changed.updated == 1 and db.session.get(PeopleOrientationTemplate, "current").problem is None
    # a valid file after a refusal that stored a problem clears it even when the text is the stored text
    import_dataset_file("people-orientation", "orientation.md", '## A\n\n{{policy "Missing"}}\n')
    assert import_dataset_file("people-orientation", "orientation.md", TEMPLATE + "\nMore.\n").updated == 1
    assert orientation.template_problem() is None


def test_the_first_template_may_be_refused_and_the_default_stays(world):
    refused = import_dataset_file("people-orientation", "orientation.md", '## A\n\n{{controls "NOPE"}}\n')
    assert refused.skipped == 1
    row = db.session.get(PeopleOrientationTemplate, "current")
    assert row.content is None and orientation.current_template() == orientation.default_template()


def test_a_dry_run_and_bad_encodings_write_nothing(world):
    assert import_dataset_file("people-orientation", "orientation.md", TEMPLATE, dry_run=True).created == 1
    assert db.session.get(PeopleOrientationTemplate, "current") is None
    bad = import_dataset_file("people-orientation", "orientation.md", b"\xff\xfe## A\n")
    assert bad.skipped == 1 and "not UTF-8" in bad.errors[0]
    import_dataset_file("people-orientation", "orientation.md", '## A\n\n{{controls "NOPE"}}\n', dry_run=True)
    assert "not UTF-8" in db.session.get(PeopleOrientationTemplate, "current").problem  # unchanged by the dry run
    with pytest.raises(ValueError):
        import_dataset_file("people-orientation", "orientation.md", [1, 2])
    removed = __import__("app.services.evidence_import", fromlist=["x"]).remove_dataset_file(
        "people-orientation", "orientation.md")
    assert removed.skipped == 1


def test_the_directory_import_reads_orientation_md(world, tmp_path):
    from app.services.evidence_import import import_directory

    (tmp_path / "orientation.md").write_text(TEMPLATE, encoding="utf-8")
    result = import_directory(str(tmp_path), datasets=["people-orientation"])
    assert result["datasets"]["people-orientation"]["created"] == 1
    (tmp_path / "orientation.md").write_text('## A\n\n{{controls "NOPE"}}\n', encoding="utf-8")
    refused = import_directory(str(tmp_path), datasets=["people-orientation"])
    assert refused["totals"]["skipped"] == 1 and orientation.current_template() == TEMPLATE


def test_a_sync_of_the_template_reconciles_the_people(world):
    from app.services.git_sources import sync

    assert "dataset:people-orientation" in sync.PEOPLE_DATASET_KINDS


def test_the_admin_page_shows_the_template_problem(world):
    with_orientation(world)
    import_dataset_file("people-orientation", "orientation.md", '## A\n\n{{controls "NOPE"}}\n')
    db.session.commit()
    client = world.test_client()
    login(client, world.people["admin"])
    assert client.get("/admin/people", headers=HTML).status_code == 302  # gated until the orientation is complete
    complete(world.people["admin"])
    page = client.get("/admin/people", headers=HTML)
    assert b"orientation-problems" in page.data and b"NOPE" in page.data
    assert orientation.admin_problems()[0].startswith("the latest orientation.md was refused")


# --- B4, B6: the page and the completion ---

def complete(member, sections=None, accepted=True, sha=None):
    rendered = orientation.render()
    submission = orientation.complete(member, sha or rendered.sha256,
                                      set(range(len(rendered.sections))) if sections is None else sections, accepted)
    db.session.commit()
    return submission


def test_the_page_shows_sections_and_completing_it_records_an_approved_submission(world):
    with_orientation(world)
    sales = world.people["sales"]
    client = world.test_client()
    login(client, sales)
    page = client.get("/people/orientation")
    text = page.get_data(as_text=True)
    assert page.status_code == 200 and "Use a password manager." in text and text.count("I have read and understood this section") == 2
    assert "I finished the orientation." in text and 'name="rendered_sha256"' in text
    sha = orientation.render().sha256
    ok = client.post("/people/orientation", data={"rendered_sha256": sha, "section": ["0", "1"], "accepted": "true"})
    assert ok.status_code == 302 and ok.headers["Location"].endswith("/me")
    submission = PersonSubmission.query.filter_by(kind="orientation").one()
    assert submission.review_status == "approved" and submission.review_note == "completed in the portal"
    assert submission.reviewed_by == sales.id and submission.statement == "I finished the orientation."
    assert submission.fields["rendered_sha256"] == sha and submission.fields["controls"] == ["HR-A", "AUTH-A"]
    assert submission.fields["policies"] == [{"title": "Acceptable Use", "version": "2.1"}]
    assert submission.fields["completed_at"]
    state = service.evaluate(obligation(sales, "orientation"), db.session.get(PersonRequirement, "orientation"), sales)
    assert state["status"] == "satisfied" and not state["self_attested"]
    again = client.get("/people/orientation").get_data(as_text=True)
    assert "orientation-complete" in again and "Complete the orientation" not in again


def test_completion_needs_every_section_the_statement_and_the_text_unchanged(world):
    with_orientation(world)
    client = world.test_client()
    login(client, world.people["sales"])
    sha = orientation.render().sha256
    for data in ({"rendered_sha256": sha, "section": ["0"], "accepted": "true"},
                 {"rendered_sha256": sha, "section": ["0", "1"]},
                 {"rendered_sha256": "0" * 64, "section": ["0", "1"], "accepted": "true"},
                 {"rendered_sha256": sha, "section": ["0", "1", "7"], "accepted": "true"}):
        assert client.post("/people/orientation", data=data).status_code == 302
    assert PersonSubmission.query.filter_by(kind="orientation").count() == 0
    flashed = client.get("/people/orientation").get_data(as_text=True)
    assert "tick" in flashed or "changed" in flashed or "accept" in flashed


def test_a_policy_update_shows_at_once_and_changes_the_recorded_hash(world):
    with_orientation(world)
    before = orientation.render().sha256
    world.bodies["p1"] = POLICY_BODY.replace("Use a password manager.", "Use a hardware key.")
    sales = world.people["sales"]
    client = world.test_client()
    login(client, sales)
    assert b"Use a hardware key." in client.get("/people/orientation").data
    assert orientation.render().sha256 != before
    with pytest.raises(orientation.OrientationError):
        orientation.complete(sales, before, {0, 1}, True)  # the person read the earlier text
    policy = db.session.get(Policy, "p1")
    policy.version = "3.0"
    db.session.commit()
    assert complete(sales).fields["policies"] == [{"title": "Acceptable Use", "version": "3.0"}]


def test_a_template_that_cannot_render_blocks_completion_only_without_a_good_rendering(world):
    with_orientation(world)
    row = db.session.get(PeopleOrientationTemplate, "current")
    row.last_render = None  # no rendering was ever stored
    db.session.commit()
    world.bodies.clear()  # the policy's document is no longer published
    client = world.test_client()
    login(client, world.people["sales"])
    page = client.get("/people/orientation").get_data(as_text=True)
    assert "orientation-render-problems" in page and "disabled" in page
    with pytest.raises(orientation.OrientationError) as caught:
        orientation.complete(world.people["sales"], "x", {0, 1}, True)
    assert caught.value.status == 503


def test_the_manual_submit_is_replaced_by_a_link(world):
    with_orientation(world)
    sales = world.people["sales"]
    client = world.test_client()
    item = obligation(sales, "orientation")
    login(client, sales)
    assert client.get("/me", headers=HTML).status_code == 302  # gated: the page goes to the orientation
    complete(sales)
    me = client.get("/me").get_data(as_text=True)
    assert "Read the orientation again" in me and f'action="/me/items/{item.id}/submit"' not in me
    forbidden = client.post(f"/api/me/obligations/{item.id}/submissions", headers={"X-API-Key": sales.issued_api_key},
                            json={"accepted": True})
    assert forbidden.status_code == 409 and "orientation" in forbidden.get_json()["error"]
    admin = world.people["admin"]
    complete(admin)
    refused = client.post(f"/api/people/{sales.id}/obligations/{item.id}/submissions",
                          headers={"X-API-Key": admin.issued_api_key}, json={"accepted": True})
    assert refused.status_code in (404, 409)


def test_no_orientation_applies_when_none_is_loaded_or_it_does_not_cover_the_person(world):
    client = world.test_client()
    login(client, world.people["sales"])
    page = client.get("/people/orientation")
    assert page.status_code == 200 and b"No security awareness orientation applies" in page.data
    load_requirements([{**ORIENTATION_ITEM, "applies_to": {"job_roles": ["engineer"]}}])
    service.reconcile()
    db.session.commit()
    assert b"No security awareness orientation applies" in client.get("/people/orientation").data
    assert orientation.gate_applies(world.people["sales"]) is False
    assert orientation.gate_applies(world.people["engineer"]) is True
    with pytest.raises(orientation.OrientationError):
        orientation.complete(world.people["sales"], "x", set(), True)
    bot = team_service.create_member("Bot", "bot@example.com", "agent", actor=team_service.OPERATOR)
    login(client, bot)
    assert client.get("/people/orientation", headers=HTML).status_code == 302


def test_an_orientation_item_is_created_when_the_page_is_opened(world):
    load_requirements([ORIENTATION_ITEM])  # no reconcile
    sales = world.people["sales"]
    assert orientation.obligation_of(sales) is None and orientation.gate_applies(sales) is True
    client = world.test_client()
    login(client, sales)
    assert client.get("/people/orientation").status_code == 200
    assert orientation.obligation_of(sales) is not None


def test_completing_twice_or_when_waived_is_refused(world):
    with_orientation(world)
    sales = world.people["sales"]
    complete(sales)
    with pytest.raises(orientation.OrientationError):
        complete(sales)
    item = obligation(world.people["engineer"], "orientation")
    admin = world.people["admin"]
    service.waive_obligation(admin, world.people["engineer"], item, "exempt")
    db.session.commit()
    with pytest.raises(orientation.OrientationError):
        complete(world.people["engineer"])
    assert orientation.gate_applies(world.people["engineer"]) is False  # waived: not gated


def test_the_obligation_is_missing_during_a_race(world):
    load_requirements([ORIENTATION_ITEM])
    with pytest.raises(orientation.OrientationError) as caught:
        orientation.complete(world.people["sales"], "x", set(), True)
    assert caught.value.status == 409


# --- B7: the gate ---

def test_the_gate_redirects_pages_and_refuses_api_calls_until_the_orientation_is_complete(world):
    with_orientation(world)
    sales = world.people["sales"]
    client = world.test_client()
    login(client, sales)
    page = client.get("/me", headers=HTML)
    assert page.status_code == 302 and page.headers["Location"].endswith("/people/orientation")
    api = client.get("/api/me/obligations", headers={"X-API-Key": sales.issued_api_key})
    body = api.get_json()
    assert api.status_code == 403 and body["error"] == "complete the security awareness orientation first"
    assert body["orientation_url"].endswith("/people/orientation")
    # reachable: sign-out, the orientation, the health endpoint
    assert client.get("/people/orientation").status_code == 200
    assert client.get("/api/health").status_code == 200
    assert client.post("/people/logout").status_code == 302
    complete(sales)
    assert client.get("/api/me/obligations", headers={"X-API-Key": sales.issued_api_key}).status_code == 200


def test_the_gate_covers_humans_and_managers_pages_but_never_agent_or_report_keys(world):
    with_orientation(world)
    admin = world.people["admin"]
    client = world.test_client()
    denied = client.get("/api/people", headers={"X-API-Key": admin.issued_api_key})
    assert denied.status_code == 403 and "orientation_url" in denied.get_json()
    login(client, admin)
    page = client.get("/admin/team", headers=HTML)
    assert page.status_code == 302 and page.headers["Location"].endswith("/people/orientation")
    bot = team_service.create_member("Bot", "bot@example.com", "agent", is_compliance_admin=True,
                                     actor=team_service.OPERATOR)
    assert client.get("/api/people", headers={"X-API-Key": bot.issued_api_key}).status_code == 200
    assert client.get("/admin/team", headers={"X-API-Key": bot.issued_api_key, **HTML}).status_code == 200
    reviewer = team_service.create_member("Rev", "rev@example.com", "client", actor=team_service.OPERATOR)
    response = client.get("/api/compliance-score", headers={"X-API-Key": reviewer.issued_api_key})
    assert response.status_code == 200
    assert orientation.gate_applies(bot) is False and orientation.gate_applies(reviewer) is False


# --- C3: reminders ---

def test_the_reminders_treat_an_expired_orientation_like_any_renewal(world):
    with_orientation(world)
    sales = world.people["sales"]
    complete(sales)
    submission = PersonSubmission.query.filter_by(kind="orientation").one()
    submission.submitted_at = datetime.now(timezone.utc) - timedelta(days=400)
    submission.valid_until = submission.submitted_at + timedelta(days=365)
    db.session.commit()
    ob = obligation(sales, "orientation")
    state = service.evaluate(ob, db.session.get(PersonRequirement, "orientation"), sales)
    assert state["status"] == "expired"
    now = datetime.now(timezone.utc) + timedelta(days=2)
    standing = reminders.collect_standings(now)[sales.id]
    assert any(e.name == "Security awareness orientation" for e in standing.items)
    assert not any(e.name == "Security awareness orientation" for s in reminders.collect_standings(now).values()
                   if s.recipient.id != sales.id for e in s.records)


# --- D: a failed check ---

def record(world, subject, outcome):
    admin = world.people["admin"]
    ob = obligation(subject, "check-identity")
    submission = service.submit(admin, subject, ob, {"fields": {"outcome": outcome}})
    db.session.commit()
    return submission


def test_a_failed_check_is_stored_as_rejected_and_fails_its_test_while_the_person_is_active(world):
    sales = world.people["sales"]
    rolled = db.session.get(TestRecord, "t-HR-C")
    failed = record(world, sales, "fail")
    assert failed.review_status == "rejected" and failed.review_note == "Check failed"
    assert failed.reviewed_by == world.people["admin"].id
    ob = obligation(sales, "check-identity")
    state = service.evaluate(ob, db.session.get(PersonRequirement, "check-identity"), sales)
    assert state["status"] == "rejected" and state["check_failed"] is True
    db.session.refresh(rolled)
    assert rolled.execution_outcome == "failure" and "1 failed check" in rolled.finding
    # the item stays open: a later pass records approval and clears the failure
    passed = record(world, sales, "pass")
    assert passed.review_status == "approved"
    state = service.evaluate(ob, db.session.get(PersonRequirement, "check-identity"), sales)
    assert state["status"] == "satisfied" and state["check_failed"] is False


def test_a_failed_check_overrides_an_earlier_pass_and_leaves_with_the_person(world):
    sales = world.people["sales"]
    record(world, sales, "pass")
    record(world, sales, "fail")
    ob = obligation(sales, "check-identity")
    requirement = db.session.get(PersonRequirement, "check-identity")
    assert service.evaluate(ob, requirement, sales)["status"] == "rejected"
    team_service.deactivate_member(sales.id, actor=world.people["admin"])
    service.reconcile()
    db.session.commit()
    others = [m for k, m in world.people.items() if k != "sales"]
    assert all(db.session.get(TeamMember, m.id).is_active for m in others)
    row = db.session.get(TestRecord, "t-HR-C")
    db.session.refresh(row)
    assert "failed check" not in (row.finding or "")  # the other three people's items are merely overdue


def test_a_failed_check_by_the_admin_for_themselves_is_still_rejected(world):
    admin = world.people["admin"]
    submission = service.submit(admin, admin, obligation(admin, "check-identity"), {"fields": {"outcome": "fail"}})
    assert submission.review_status == "rejected"
    assert uuid.UUID(submission.id)


# --- the excerpt form ---

LIST_BODY = "# Acceptable Use\n\n## Passwords\n\n**Rules:**\n- Use a manager.\n  - Never reuse.\n- Rotate on breach.\n\nDone.\n"


def test_an_excerpt_is_a_source_line_carrying_the_heading_then_a_blockquote(world):
    rendered = orientation.render(TEMPLATE)
    markdown = rendered.sections[0]["markdown"]
    lines = markdown.split("\n")
    assert lines[0] == "**[Acceptable Use, version 2.1](/policies/p1) \u00b7 Passwords**"
    assert lines[1] == "" and lines[2] == "> Use a password manager."
    from app.security import render_markdown

    html = str(render_markdown(markdown))
    assert html.startswith("<p><strong>") and 'href="/policies/p1"' in html
    assert html.index("Passwords</strong></p>") < html.index("<blockquote>")


def test_two_excerpts_in_a_row_stay_two_blockquotes(world):
    world.bodies["p1"] = "# T\n\n## First\n\nOne.\n\n## Second\n\nTwo.\n"
    rendered = orientation.render('## S\n\n{{policy "Acceptable Use" section "First"}}\n\n'
                                  '{{policy "Acceptable Use" section "Second"}}\n')
    assert rendered.problems == []
    from app.security import render_markdown

    html = str(render_markdown(rendered.sections[0]["markdown"]))
    assert html.count("<blockquote>") == 2
    assert html.index("First</strong>") < html.index("One.") < html.index("Second</strong>") < html.index("Two.")


def test_a_heading_with_markdown_specials_is_escaped_in_the_source_line(world):
    world.bodies["p1"] = "# T\n\n## A *b* [c]\n\ntext\n"
    rendered = orientation.render('## S\n\n{{policy "Acceptable Use" section "A *b* [c]"}}\n')
    assert rendered.problems == []
    assert "\u00b7 A \\*b\\* \\[c\\]**" in rendered.sections[0]["markdown"]


def test_a_list_in_an_excerpt_renders_as_a_list_inside_the_blockquote(world):
    world.bodies["p1"] = LIST_BODY
    rendered = orientation.render('## S\n\n{{policy "Acceptable Use" section "Passwords"}}\n')
    from app.security import render_markdown

    html = str(render_markdown(rendered.sections[0]["markdown"]))
    quote = html[html.index("<blockquote>"):html.index("</blockquote>")]
    assert quote.count("<ul>") == 2 and quote.count("<li>") == 3 and "Never reuse." in quote
    assert "Done." in quote


def test_completion_with_the_hash_of_the_old_excerpt_form_is_refused(world):
    with_orientation(world)
    sales = world.people["sales"]
    rendered = orientation.render()
    old = orientation.Rendered(preamble=rendered.preamble, sections=[
        {"title": s["title"], "markdown": s["markdown"].replace("**[", "[From ", 1)} for s in rendered.sections])
    assert old.sha256 != rendered.sha256
    with pytest.raises(orientation.OrientationError) as caught:
        orientation.complete(sales, old.sha256, {0, 1}, True)
    assert caught.value.status == 409 and "changed while you were reading it" in str(caught.value)


def test_a_completed_orientation_stays_valid_when_the_policy_text_changes(world):
    with_orientation(world)
    sales = world.people["sales"]
    complete(sales)
    world.bodies["p1"] = POLICY_BODY.replace("Use a password manager.", "- Use a hardware key.")
    assert orientation.state_of(sales)[2]["status"] == "satisfied"
    assert orientation.gate_applies(sales) is False
