"""Evidence a person (or the person's manager) submitted for an obligation."""

from datetime import datetime, timezone

from app.models import db

REVIEW_STATUSES = ("pending", "approved", "rejected", "self_attested")


class PersonSubmission(db.Model):
    """One submission, append-only: a resubmission adds a row.

    ``statement_sha256`` is the digest of the exact statement text the person accepted.
    ``review_status`` is ``self_attested`` when the submitter was also the only possible
    approver, so no second person reviewed it. The application role cannot delete rows.
    """
    __tablename__ = "person_submissions"

    id = db.Column(db.String(36), primary_key=True)
    obligation_id = db.Column(db.String(36), db.ForeignKey("person_obligations.id"), nullable=False, index=True)
    submitted_by = db.Column(db.String(36), db.ForeignKey("team_members.id"), nullable=False)
    submitted_at = db.Column(db.DateTime(timezone=True), nullable=False,
                             default=lambda: datetime.now(timezone.utc))
    kind = db.Column(db.String(20), nullable=False, comment="attestation, file, link or admin_record")
    statement = db.Column(db.Text, comment="The statement text the submitter accepted")
    statement_sha256 = db.Column(db.String(64))
    fields = db.Column(db.JSON, comment="Structured answers (account email, device details, outcome, ...)")
    url = db.Column(db.String(1000))
    file_name = db.Column(db.String(255))
    file_mime_type = db.Column(db.String(100))
    file_data = db.Column(db.LargeBinary, comment="Uploaded file; recorded in the audit log as a digest only")
    review_status = db.Column(db.String(20), nullable=False, default="pending", server_default="pending",
                              comment="pending, approved, rejected or self_attested")
    reviewed_by = db.Column(db.String(36), db.ForeignKey("team_members.id"))
    reviewed_at = db.Column(db.DateTime(timezone=True))
    review_note = db.Column(db.Text)
    valid_until = db.Column(db.DateTime(timezone=True), comment="End of the submission's validity (renewal rule)")

    obligation = db.relationship("PersonObligation", backref=db.backref("submissions", lazy="dynamic"))

    @property
    def is_approved(self) -> bool:
        return self.review_status in ("approved", "self_attested")

    def __repr__(self):
        return f"<PersonSubmission {self.id} {self.review_status}>"
