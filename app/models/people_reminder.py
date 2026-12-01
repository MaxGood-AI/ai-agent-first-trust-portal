"""The records behind escalating compliance reminders (``app.services.people_reminders``)."""

from datetime import datetime, timezone

from app.models import db


def _now():
    return datetime.now(timezone.utc)


class PeopleReminderEpisode(db.Model):
    """A stretch in which one recipient has something outstanding.

    ``started_at`` is the earliest moment the recipient had something outstanding; ``ended_at`` is
    set when nothing is outstanding any more. A person has at most one open episode.
    """
    __tablename__ = "people_reminder_episodes"
    __table_args__ = (
        db.CheckConstraint("resume_step IS NULL OR resume_step IN (2, 3)", name="ck_people_reminder_episodes_resume_step"),
        db.Index("ix_people_reminder_episodes_recipient", "recipient_id"),
        db.Index("uq_people_reminder_episodes_one_open", "recipient_id", unique=True,
                 postgresql_where=db.text("ended_at IS NULL"), sqlite_where=db.text("ended_at IS NULL")),
    )

    id = db.Column(db.String(36), primary_key=True)
    recipient_id = db.Column(db.String(36), db.ForeignKey("team_members.id"), nullable=False)
    started_at = db.Column(db.DateTime(timezone=True), nullable=False)
    ended_at = db.Column(db.DateTime(timezone=True))
    resume_step = db.Column(db.SmallInteger)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now)


class PeopleReminderSend(db.Model):
    """One email step (1 or 2, by episode) or one hourly Discord post (step 3, by hour ``slot``).

    A row is claimed before the send and marked ``sent`` or ``failed`` after it; a ``claimed`` row is
    never sent again, a ``failed`` row is tried again at the next run. ``claimed_at`` is the first attempt
    (it never changes), ``attempted_at`` the latest; ``parts_done`` counts the Discord messages posted and
    ``posted_ids`` holds the recipient ids already named in the hour's post.
    Ids, step, channel, error code and times only.
    """
    __tablename__ = "people_reminder_sends"
    __table_args__ = (
        db.CheckConstraint("channel IN ('email', 'discord')", name="ck_people_reminder_sends_channel"),
        db.CheckConstraint("status IN ('claimed', 'sent', 'failed')", name="ck_people_reminder_sends_status"),
        db.CheckConstraint(
            "(channel = 'email' AND episode_id IS NOT NULL AND slot IS NULL AND step IN (1, 2)) OR "
            "(channel = 'discord' AND episode_id IS NULL AND slot IS NOT NULL AND step = 3)",
            name="ck_people_reminder_sends_shape"),
        db.Index("uq_people_reminder_sends_email_step", "episode_id", "step", unique=True,
                 postgresql_where=db.text("channel = 'email'"), sqlite_where=db.text("channel = 'email'")),
        db.Index("uq_people_reminder_sends_discord_slot", "slot", unique=True,
                 postgresql_where=db.text("channel = 'discord'"), sqlite_where=db.text("channel = 'discord'")),
    )

    id = db.Column(db.String(36), primary_key=True)
    episode_id = db.Column(db.String(36), db.ForeignKey("people_reminder_episodes.id"))
    channel = db.Column(db.String(16), nullable=False)
    step = db.Column(db.SmallInteger, nullable=False)
    slot = db.Column(db.DateTime(timezone=True))
    status = db.Column(db.String(16), nullable=False, default="claimed", server_default="claimed")
    error_class = db.Column(db.String(100))
    parts_done = db.Column(db.SmallInteger, nullable=False, default=0, server_default="0")
    posted_ids = db.Column(db.JSON)
    claimed_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now)
    attempted_at = db.Column(db.DateTime(timezone=True))
    sent_at = db.Column(db.DateTime(timezone=True))
