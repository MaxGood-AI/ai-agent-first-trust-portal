"""A per-person compliance requirement, loaded from the ``people-requirements`` dataset."""

from datetime import datetime, timezone

from app.models import db

PHASES = ("onboarding", "ongoing", "offboarding")
KINDS = ("attestation", "file", "link", "admin_record", "orientation")


class PersonRequirement(db.Model):
    """One requirement item (for example "Multi-factor authentication").

    The row is written only by the dataset import. ``config`` holds the rest of
    the dataset item: statement, fields, applicability, subjects, renewal, due
    rule, approver, visibility and the test it feeds (see ``docs/evidence-repo-spec.md``).
    """
    __tablename__ = "person_requirements"

    id = db.Column(db.String(64), primary_key=True)
    name = db.Column(db.String(255), nullable=False)
    phase = db.Column(db.String(20), nullable=False, default="ongoing", server_default="ongoing",
                      comment="onboarding, ongoing or offboarding")
    kind = db.Column(db.String(20), nullable=False, default="attestation", server_default="attestation",
                     comment="attestation, file, link, admin_record or orientation")
    config = db.Column(db.JSON, comment="The dataset item's rules (statement, fields, applies_to, subject, renew, ...)")
    active = db.Column(db.Boolean, nullable=False, default=True, server_default=db.text("true"))
    other_data = db.Column(db.JSON, server_default="{}", comment="Unmapped fields from data imports")
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc),
                           onupdate=lambda: datetime.now(timezone.utc))

    @property
    def rules(self) -> dict:
        """The rule document, never None."""
        return self.config if isinstance(self.config, dict) else {}

    def __repr__(self):
        return f"<PersonRequirement {self.id}>"
