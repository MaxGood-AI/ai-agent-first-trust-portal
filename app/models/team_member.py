"""Team member model — tracks humans, self-service members, AI agents and client reviewers with API key access.

API keys are never stored: the SHA-256 hex digest of a key lives in ``api_key_hash``
(roles ``human``, ``agent``, ``client``) or in ``member_key_hash`` (role ``member`` only);
``key_digest`` names the column that holds the digest for the member's role. A check
constraint keeps ``api_key_hash`` NULL for a ``member`` (and ``member_key_hash`` NULL for every
other role), so a release that knows only ``api_key_hash`` can authenticate no member key.
A key is shown exactly once, when it is issued (``issued_api_key`` is a transient attribute
set by ``team_service`` on the returned object).
"""

import hashlib
import secrets
from datetime import datetime, time, timezone

from app.models import db

ROLES = ("human", "agent", "client", "member")
WRITER_ROLES = ("human", "agent")
# Roles that are people with per-person compliance items (agents and clients have none).
PERSON_ROLES = ("human", "member")
# An erased person (``app.services.people_erasure``) is named and addressed with these: ``.invalid`` is reserved
# (RFC 2606), so the address never delivers mail and is no real person's.
ERASED_NAME = "Removed person"
ERASED_EMAIL_DOMAIN = "removed.invalid"


def generate_api_key() -> str:
    """A new random API key (256 bits of entropy, URL-safe)."""
    return secrets.token_urlsafe(32)


def hash_api_key(api_key: str) -> str:
    """SHA-256 hex digest used to store and look up API keys."""
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


class TeamMember(db.Model):
    """A human, AI agent or client reviewer with API key access."""
    __tablename__ = "team_members"

    id = db.Column(db.String(36), primary_key=True)
    name = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, comment="human, agent, client or member")
    api_key_hash = db.Column(db.String(64), unique=True, nullable=True, index=True,
                             comment="SHA-256 hex digest of the API key; NULL = no usable key")
    member_key_hash = db.Column(db.String(64), unique=True, nullable=True, index=True,
                                comment="SHA-256 hex digest of a member's API key (role member only); "
                                        "api_key_hash stays NULL for a member")
    session_epoch = db.Column(db.Integer, nullable=False, default=0, server_default="0",
                              comment="Incremented on logout; sessions of an earlier epoch are invalid")
    key_rotation_required = db.Column(db.Boolean, default=False, nullable=False,
                                      server_default=db.text("false"),
                                      comment="True until an admin issues this member a new key")
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    is_compliance_admin = db.Column(db.Boolean, default=False, nullable=False,
                                    comment="Grants access to portal configuration and admin routes")
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    expires_at = db.Column(db.DateTime(timezone=True))
    company = db.Column(db.String(255))
    manager_id = db.Column(db.String(36), db.ForeignKey("team_members.id"), nullable=True, index=True,
                           comment="Direct manager (another team member); NULL = none")
    job_role = db.Column(db.String(64), comment="Job role key that selects the person's requirement items")
    start_date = db.Column(db.Date, comment="First day of the person's engagement")
    end_date = db.Column(db.Date, comment="Last day of the person's engagement")
    systems = db.Column(db.JSON, comment="Systems (short names) the person uses; NULL = the job role's default list")

    __table_args__ = (
        db.CheckConstraint(
            "(role = 'member' AND api_key_hash IS NULL) OR (role <> 'member' AND member_key_hash IS NULL)",
            name="ck_team_members_key_column"),
    )

    # Set only on the object returned when a key is issued; never persisted.
    issued_api_key = None

    @property
    def key_digest(self):
        """The SHA-256 digest of the current key: ``member_key_hash`` for a member, else ``api_key_hash``."""
        return self.member_key_hash if self.role == "member" else self.api_key_hash

    def set_key_digest(self, digest) -> None:
        """Store ``digest`` (None revokes the key) in the column that holds this role's key digest."""
        if self.role == "member":
            self.api_key_hash, self.member_key_hash = None, digest
        else:
            self.api_key_hash, self.member_key_hash = digest, None

    @property
    def has_usable_key(self) -> bool:
        return bool(self.key_digest)

    @property
    def key_fingerprint(self) -> str:
        """Short, non-secret identifier of the current key (invalidates sessions on rotation)."""
        return (self.key_digest or "")[:16]

    @property
    def is_person(self) -> bool:
        """True for a human or self-service member: the roles that carry per-person compliance items."""
        return self.role in PERSON_ROLES

    @property
    def is_erased(self) -> bool:
        """True for a person whose name and email were replaced (``people_erasure.erase``)."""
        return (self.email or "").lower().endswith("@" + ERASED_EMAIL_DOMAIN)

    @property
    def can_write(self) -> bool:
        return self.role in WRITER_ROLES

    @property
    def access_ends_at(self):
        """The moment access ends, a timezone-aware UTC datetime, or None when it never ends.

        The earlier of ``expires_at`` (a naive value is UTC) and, for a person (``is_person``) with an
        ``end_date``, 23:59:59 UTC on that date.
        """
        return self.access_ends_at_with(self.end_date)

    def access_ends_at_with(self, end_date):
        """The moment access would end with ``end_date`` as this member's End date (see ``access_ends_at``)."""
        moments = []
        if self.expires_at:
            expires = self.expires_at
            # Handle naive datetimes from SQLite (test environment)
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            moments.append(expires)
        if self.is_person and end_date:
            moments.append(datetime.combine(end_date, time(23, 59, 59), tzinfo=timezone.utc))
        return min(moments) if moments else None

    @property
    def is_expired(self):
        """True once the current time is after ``access_ends_at``."""
        ends = self.access_ends_at
        return ends is not None and datetime.now(timezone.utc) > ends

    @property
    def has_left(self):
        """True for a person who is deactivated or whose access has ended."""
        return (not self.is_active) or self.is_expired

    def __repr__(self):
        return f"<TeamMember {self.name} ({self.role})>"
