"""Escalating compliance reminders: episodes and the record of every send.

Creates ``people_reminder_episodes`` (one row per stretch in which a person has
something outstanding; at most one open row per person) and
``people_reminder_sends`` (one row per email step and per hourly Discord post, claimed
before it is sent so a restart or a second worker never sends it twice). Both tables are
audited and hold ids, steps, channels and times only: no names, email addresses or item
contents.

Expand-only: two new tables the previous release never reads.

Revision ID: 027
Revises: 026
"""

from importlib import import_module

from alembic import op
import sqlalchemy as sa

revision = "027"
down_revision = "026"
branch_labels = None
depends_on = None

AUDITED = ("people_reminder_episodes", "people_reminder_sends")


def _ts(name, nullable=True, default_now=False):
    kwargs = {"nullable": nullable}
    if default_now:
        kwargs["server_default"] = sa.text("now()")
    return sa.Column(name, sa.DateTime(timezone=True), **kwargs)


def upgrade():
    op.create_table(
        "people_reminder_episodes",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("recipient_id", sa.String(36), sa.ForeignKey("team_members.id"), nullable=False),
        _ts("started_at", nullable=False),
        _ts("ended_at"),
        _ts("created_at", nullable=False, default_now=True),
    )
    op.create_index("ix_people_reminder_episodes_recipient", "people_reminder_episodes", ["recipient_id"])
    op.create_index(
        "uq_people_reminder_episodes_one_open", "people_reminder_episodes", ["recipient_id"], unique=True,
        postgresql_where=sa.text("ended_at IS NULL"), sqlite_where=sa.text("ended_at IS NULL"))

    op.create_table(
        "people_reminder_sends",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("episode_id", sa.String(36), sa.ForeignKey("people_reminder_episodes.id")),
        sa.Column("channel", sa.String(16), nullable=False),
        sa.Column("step", sa.SmallInteger, nullable=False),
        _ts("slot"),
        sa.Column("status", sa.String(16), nullable=False, server_default="claimed"),
        sa.Column("error_class", sa.String(100)),
        sa.Column("parts_done", sa.SmallInteger, nullable=False, server_default="0"),
        sa.Column("posted_ids", sa.JSON),
        _ts("claimed_at", nullable=False, default_now=True),
        _ts("attempted_at"),
        _ts("sent_at"),
        sa.CheckConstraint("channel IN ('email', 'discord')", name="ck_people_reminder_sends_channel"),
        sa.CheckConstraint("status IN ('claimed', 'sent', 'failed')", name="ck_people_reminder_sends_status"),
        sa.CheckConstraint(
            "(channel = 'email' AND episode_id IS NOT NULL AND slot IS NULL AND step IN (1, 2)) OR "
            "(channel = 'discord' AND episode_id IS NULL AND slot IS NOT NULL AND step = 3)",
            name="ck_people_reminder_sends_shape"),
    )
    op.create_index(
        "uq_people_reminder_sends_email_step", "people_reminder_sends", ["episode_id", "step"], unique=True,
        postgresql_where=sa.text("channel = 'email'"), sqlite_where=sa.text("channel = 'email'"))
    op.create_index(
        "uq_people_reminder_sends_discord_slot", "people_reminder_sends", ["slot"], unique=True,
        postgresql_where=sa.text("channel = 'discord'"), sqlite_where=sa.text("channel = 'discord'"))

    if op.get_bind().dialect.name == "postgresql":
        audit_table_sql = import_module("migrations.versions.016_audit_log_v2").audit_table_sql
        for table in AUDITED:
            for statement in audit_table_sql(table, ()):
                op.execute(statement)


def downgrade():
    for table in reversed(AUDITED):
        op.execute(f"DROP TRIGGER IF EXISTS audit_{table} ON {table};")
        op.execute(f"DROP TRIGGER IF EXISTS audit_lock_{table} ON {table};")
    op.drop_table("people_reminder_sends")
    op.drop_table("people_reminder_episodes")
