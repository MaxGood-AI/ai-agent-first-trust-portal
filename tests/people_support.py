"""Shared builders for the per-person compliance tests (generic names only)."""

from datetime import datetime, timezone

from app.models import Control, Policy, System, TestRecord, db
from app.services import team_service
from app.services.evidence_import import import_dataset_file

STATEMENT = "I confirm this item is complete."

REQUIREMENTS = [
    {"id": "nda", "name": "Confidentiality agreement", "phase": "onboarding", "kind": "file",
     "statement": STATEMENT, "subject": "once", "approver": "manager",
     "due": {"days_after_start": 0}, "test": {"control_id_short": "HR-A"}},
    {"id": "mfa", "name": "Multi-factor authentication", "phase": "ongoing", "kind": "attestation",
     "statement": STATEMENT, "subject": "per_system",
     "systems_by_role": {"engineer": ["git", "cloud"], "sales": ["crm"]},
     "fields": [{"key": "account_email", "label": "Account email", "type": "text", "required": True}],
     "renew": {"every_days": 365}, "due": {"days_after_start": 14},
     "test": {"control_id_short": "AUTH-A", "per_system": True}},
    {"id": "policies", "name": "Policy acknowledgement", "phase": "ongoing", "kind": "attestation",
     "statement": STATEMENT, "subject": "policy_set",
     "renew": {"every_days": 365, "on_policy_change_days": 30}, "due": {"days_after_start": 7},
     "test": {"control_id_short": "HR-B"}},
    {"id": "device", "name": "Compliant device", "phase": "ongoing", "kind": "attestation",
     "statement": STATEMENT, "subject": "per_device", "renew": {"every_days": 365},
     "fields": [{"key": "os", "label": "Operating system", "type": "choice", "choices": ["macos", "linux"],
                 "required": True}],
     "test": {"control_id_short": "IT-A"}},
    {"id": "check-identity", "name": "Identity check", "phase": "onboarding", "kind": "admin_record",
     "subject": "once", "visibility": "admin_only", "approver": "admin",
     "fields": [{"key": "outcome", "label": "Outcome", "type": "choice", "choices": ["pass", "fail"],
                 "required": True}, {"key": "method", "label": "Method", "type": "text"}],
     "test": {"control_id_short": "HR-C"}},
    {"id": "ai-review", "name": "Agent governance review", "phase": "onboarding", "kind": "attestation",
     "statement": STATEMENT, "subject": "once", "applies_to": {"job_roles": ["engineer"]}},
    {"id": "offboard", "name": "Access removed", "phase": "offboarding", "kind": "attestation",
     "statement": STATEMENT, "subject": "once", "due": {"hours_after_end": 24}},
]


def load_requirements(items=None):
    counts = import_dataset_file("people-requirements", "people-requirements.json", items or REQUIREMENTS)
    db.session.commit()
    return counts


def add_tests():
    """Controls and self-assessment tests the requirements feed."""
    tests = {}
    for short in ("HR-A", "AUTH-A", "HR-B", "IT-A", "HR-C"):
        control = Control(id=f"c-{short}", name=f"Control {short}", category="security", control_id_short=short)
        db.session.add(control)
        tests[short] = TestRecord(id=f"t-{short}", control_id=control.id, name=f"Test {short}",
                                  test_type="self_assessment", status="pending")
        db.session.add(tests[short])
    for system in ("git", "cloud", "crm"):
        db.session.add(System(id=f"s-{system}", name=system.title(), short_name=system))
    db.session.flush()
    for system in ("git", "cloud", "crm"):
        db.session.add(TestRecord(id=f"t-AUTH-A-{system}", control_id="c-AUTH-A", name="MFA",
                                  test_type="self_assessment", status="pending", system_id=f"s-{system}"))
    db.session.commit()
    return tests


def add_policy(policy_id="p1", version="1.0", effective=None):
    policy = db.session.get(Policy, policy_id) or Policy(id=policy_id, title=f"Policy {policy_id}",
                                                         category="security")
    policy.version = version
    policy.status = "approved"
    policy.effective_date = effective or datetime(2026, 1, 1, tzinfo=timezone.utc)
    db.session.add(policy)
    db.session.commit()
    return policy


def make_world():
    """admin (no manager) -> manager -> two members; returns the members with their keys."""
    admin = team_service.create_member("Ada Admin", "ada@example.com", "human", is_compliance_admin=True,
                                       person={"job_role": "owner"}, actor=team_service.OPERATOR)
    manager = team_service.create_member("Max Manager", "max@example.com", "human",
                                         person={"job_role": "lead", "manager_id": admin.id}, actor=team_service.OPERATOR)
    sales = team_service.create_member("Sam Sales", "sam@example.com", "member",
                                       person={"job_role": "sales", "manager_id": manager.id,
                                               "start_date": "2026-01-01"}, actor=team_service.OPERATOR)
    engineer = team_service.create_member("Eve Engineer", "eve@example.com", "member",
                                          person={"job_role": "engineer", "manager_id": admin.id,
                                                  "start_date": "2026-01-01"}, actor=team_service.OPERATOR)
    return {"admin": admin, "manager": manager, "sales": sales, "engineer": engineer}


def obligation(member, requirement_id, subject_key=""):
    from app.models import PersonObligation

    return PersonObligation.query.filter_by(member_id=member.id, requirement_id=requirement_id,
                                            subject_key=subject_key).one()
