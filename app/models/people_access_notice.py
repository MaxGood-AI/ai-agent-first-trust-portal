"""The record of the notices that a person's portal access is about to end (``app.services.people_access_notices``)."""

from datetime import datetime, timezone

from app.models import db


def _now():
    return datetime.now(timezone.utc)


class PeopleAccessNotice(db.Model):
    """One notice (1: seven days before, 2: the day before) about one person's End date to one recipient.

    A row is claimed before the send and marked ``sent`` or ``failed`` after it; a ``claimed`` or ``sent`` row
    is never sent again, a ``failed`` row is tried again at the next run while its notice is still the latest
    one due. ``end_date`` is part of the key, so a moved End date has its own notices. ``claimed_at`` is the
    first attempt (it never changes), ``attempted_at`` the latest.
    Ids, dates, notice, status, error code and times only.
    """
    __tablename__ = "people_access_notices"
    __table_args__ = (
        db.CheckConstraint("notice IN (1, 2)", name="ck_people_access_notices_notice"),
        db.CheckConstraint("status IN ('claimed', 'sent', 'failed')", name="ck_people_access_notices_status"),
        db.Index("uq_people_access_notices_key", "person_id", "end_date", "notice", "recipient_id", unique=True),
        db.Index("ix_people_access_notices_person", "person_id"),
    )

    id = db.Column(db.String(36), primary_key=True)
    person_id = db.Column(db.String(36), db.ForeignKey("team_members.id"), nullable=False)
    end_date = db.Column(db.Date, nullable=False)
    notice = db.Column(db.SmallInteger, nullable=False)
    recipient_id = db.Column(db.String(36), db.ForeignKey("team_members.id"), nullable=False)
    status = db.Column(db.String(16), nullable=False, default="claimed", server_default="claimed")
    error_class = db.Column(db.String(100))
    claimed_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now)
    attempted_at = db.Column(db.DateTime(timezone=True))
    sent_at = db.Column(db.DateTime(timezone=True))
