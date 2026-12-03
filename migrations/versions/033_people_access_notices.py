"""The notice before a person's portal access ends: the record of every send.

Creates ``people_access_notices`` (one row per person, End date, notice and recipient, claimed before
the email is sent so a restart or a second worker never sends it twice). The table is audited and
holds ids, dates, the notice number, the status, the error code and times only; the audit trigger
records ``end_date`` as a keyed ``hmac-sha256:`` digest (the trigger function of revision 029, reused
unchanged, reads the per-deployment key).

Expand-only: a new table the previous release never reads.

Revision ID: 033
Revises: 032
"""

from importlib import import_module

from alembic import op
import sqlalchemy as sa

revision = "033"
down_revision = "032"
branch_labels = None
depends_on = None

TABLE = "people_access_notices"


def _ts(name, nullable=True, default_now=False):
    kwargs = {"nullable": nullable}
    if default_now:
        kwargs["server_default"] = sa.text("now()")
    return sa.Column(name, sa.DateTime(timezone=True), **kwargs)


def upgrade():
    op.create_table(
        TABLE,
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("person_id", sa.String(36), sa.ForeignKey("team_members.id"), nullable=False),
        sa.Column("end_date", sa.Date, nullable=False),
        sa.Column("notice", sa.SmallInteger, nullable=False),
        sa.Column("recipient_id", sa.String(36), sa.ForeignKey("team_members.id"), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="claimed"),
        sa.Column("error_class", sa.String(100)),
        _ts("claimed_at", nullable=False, default_now=True),
        _ts("attempted_at"),
        _ts("sent_at"),
        sa.CheckConstraint("notice IN (1, 2)", name="ck_people_access_notices_notice"),
        sa.CheckConstraint("status IN ('claimed', 'sent', 'failed')", name="ck_people_access_notices_status"),
    )
    op.create_index("uq_people_access_notices_key", TABLE, ["person_id", "end_date", "notice", "recipient_id"],
                    unique=True)
    op.create_index("ix_people_access_notices_person", TABLE, ["person_id"])

    if op.get_bind().dialect.name == "postgresql":
        audit_table_sql = import_module("migrations.versions.016_audit_log_v2").audit_table_sql
        for statement in audit_table_sql(TABLE, ("hmac:end_date",)):
            op.execute(statement)


def downgrade():
    op.execute(f"DROP TRIGGER IF EXISTS audit_{TABLE} ON {TABLE};")
    op.execute(f"DROP TRIGGER IF EXISTS audit_lock_{TABLE} ON {TABLE};")
    op.drop_table(TABLE)
