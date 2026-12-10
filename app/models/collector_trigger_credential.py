"""The credential that lets an external event queue one run of one collector (``app.services.collector_triggers``)."""

from datetime import datetime, timezone

from app.models import db


def _now():
    return datetime.now(timezone.utc)


class CollectorTriggerCredential(db.Model):
    """A trigger credential of one collector.

    The secret itself is never stored: ``secret_hash`` is its SHA-256. A credential is *active* while
    ``revoked_at`` is empty; at most one credential per collector is active. It authenticates exactly one
    request, ``POST /api/collectors/<name>/trigger``, and nothing else. Rows are never deleted.
    """
    __tablename__ = "collector_trigger_credentials"
    __table_args__ = (
        db.Index("uq_collector_trigger_credentials_secret", "secret_hash", unique=True),
        db.Index("uq_collector_trigger_credentials_active", "collector_config_id", unique=True,
                 postgresql_where=db.text("revoked_at IS NULL"), sqlite_where=db.text("revoked_at IS NULL")),
    )

    id = db.Column(db.String(36), primary_key=True)
    collector_config_id = db.Column(db.String(36), db.ForeignKey("collector_config.id"), nullable=False)
    secret_hash = db.Column(db.String(64), nullable=False)
    created_by_id = db.Column(db.String(36), db.ForeignKey("team_members.id"))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now)
    last_used_at = db.Column(db.DateTime(timezone=True))
    revoked_at = db.Column(db.DateTime(timezone=True))
    revoked_by_id = db.Column(db.String(36), db.ForeignKey("team_members.id"))

    def __repr__(self):
        return f"<CollectorTriggerCredential {self.id} active={self.revoked_at is None}>"
