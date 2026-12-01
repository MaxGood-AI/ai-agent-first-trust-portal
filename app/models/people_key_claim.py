"""Single-use key links (``app.services.people_keylinks``)."""

from datetime import datetime, timezone

from app.models import db

KINDS = ("issue", "yearly", "resend")
DELIVERIES = ("email", "link")


def _now():
    return datetime.now(timezone.utc)


class PeopleKeyClaim(db.Model):
    """One link that lets a person claim a new API key.

    The token itself is never stored: ``token_hash`` is its SHA-256. A claim is *open* while it is not
    claimed, invalidated or expired. ``previous_key_hash`` (a human compliance admin's claim only) is the
    digest of the key the claim replaced, kept for the one check that the claimant knows it. Rows are
    evidence of who was issued a key and when, and are never deleted.
    """
    __tablename__ = "people_key_claims"
    __table_args__ = (
        db.CheckConstraint("kind IN ('issue', 'yearly', 'resend')", name="ck_people_key_claims_kind"),
        db.CheckConstraint("delivery IN ('email', 'link')", name="ck_people_key_claims_delivery"),
        db.Index("uq_people_key_claims_token", "token_hash", unique=True),
        db.Index("ix_people_key_claims_member", "member_id"),
        db.Index("uq_people_key_claims_yearly_basis", "member_id", "basis_submission_id", unique=True,
                 postgresql_where=db.text("kind = 'yearly'"), sqlite_where=db.text("kind = 'yearly'")),
    )

    id = db.Column(db.String(36), primary_key=True)
    member_id = db.Column(db.String(36), db.ForeignKey("team_members.id"), nullable=False)
    token_hash = db.Column(db.String(64), nullable=False)
    kind = db.Column(db.String(16), nullable=False)
    delivery = db.Column(db.String(16), nullable=False)
    previous_key_hash = db.Column(db.String(64))
    failed_attempts = db.Column(db.SmallInteger, nullable=False, default=0, server_default="0")
    lock_count = db.Column(db.SmallInteger, nullable=False, default=0, server_default="0")
    locked_until = db.Column(db.DateTime(timezone=True))
    is_retry = db.Column(db.Boolean, nullable=False, default=False, server_default=db.text("false"))
    revoked_at = db.Column(db.DateTime(timezone=True))
    basis_submission_id = db.Column(db.String(36))
    created_by = db.Column(db.String(36), db.ForeignKey("team_members.id"))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    sent_at = db.Column(db.DateTime(timezone=True))
    send_error = db.Column(db.String(100))
    claimed_at = db.Column(db.DateTime(timezone=True))
    invalidated_at = db.Column(db.DateTime(timezone=True))
    expired_at = db.Column(db.DateTime(timezone=True))

    def __repr__(self):
        return f"<PeopleKeyClaim {self.id} {self.kind}>"
