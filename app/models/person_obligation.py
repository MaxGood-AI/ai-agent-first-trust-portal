"""A requirement that applies to one person (and one subject such as a system or device)."""

from datetime import datetime, timezone

from app.models import db

STATUSES = ("open", "pending_review", "satisfied", "rejected", "expired", "waived", "not_applicable")


class PersonObligation(db.Model):
    """One person's obligation to satisfy one requirement for one subject.

    Created and closed by ``people_service.reconcile``. ``subject_key`` is ``''`` for a
    requirement that applies once, otherwise a system short name, a device label or ``policies``.
    """
    __tablename__ = "person_obligations"
    __table_args__ = (
        db.UniqueConstraint("member_id", "requirement_id", "subject_key", name="uq_person_obligations_subject"),
    )

    id = db.Column(db.String(36), primary_key=True)
    member_id = db.Column(db.String(36), db.ForeignKey("team_members.id"), nullable=False, index=True)
    requirement_id = db.Column(db.String(64), db.ForeignKey("person_requirements.id"), nullable=False, index=True)
    subject_key = db.Column(db.String(255), nullable=False, default="", server_default="")
    status = db.Column(db.String(20), nullable=False, default="open", server_default="open",
                       comment="open, pending_review, satisfied, rejected, expired, waived or not_applicable")
    due_at = db.Column(db.DateTime(timezone=True))
    satisfied_until = db.Column(db.DateTime(timezone=True))
    current_submission_id = db.Column(db.String(36), comment="The approved submission that satisfies the obligation")
    waiver_reason = db.Column(db.Text, comment="Why an admin waived or removed the item (set with waived_by)")
    waived_by = db.Column(db.String(36), db.ForeignKey("team_members.id"), comment="The admin who waived the item")
    waived_at = db.Column(db.DateTime(timezone=True))
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc),
                           onupdate=lambda: datetime.now(timezone.utc))

    member = db.relationship("TeamMember", foreign_keys=[member_id])
    requirement = db.relationship("PersonRequirement")

    def __repr__(self):
        return f"<PersonObligation {self.requirement_id}/{self.subject_key} {self.status}>"
