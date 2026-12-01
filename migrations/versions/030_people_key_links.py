"""Key links, the security orientation template and the escalation resume step.

- ``people_key_claims``: one row per single-use key link. The token is stored only as its SHA-256
  (``token_hash``); an administrator's claim also keeps the hash of the previous key
  (``previous_key_hash``) for the one check that proves the previous key. Both digests are recorded in
  the audit log as digests of the digest. Wrong previous keys lock the claim with a doubling back-off
  (``failed_attempts``, ``lock_count``, ``locked_until``), audited like every other change of the row.
  ``revoked_at`` records a revocation of the person's keys (it ends every resend of that renewal) and
  ``is_retry`` marks a resend the hourly run sent again after a failed email. A row's insert, ``sent_at``, ``claimed_at`` and ``expired_at``
  are the audited issued, emailed, claimed and expired events. A yearly re-keying carries the id of the
  orientation completion it follows (``basis_submission_id``), unique per person, so a renewal re-keys a
  person once.
- ``people_orientation_templates``: the single stored security orientation template (Markdown) that the
  ``people-orientation`` dataset loads, with the problem that kept the latest file out and the last
  successful rendering (``last_render``: text, policy versions, control ids and digest) that people complete
  while the current template cannot render, and the day each human compliance admin last passed the
  orientation gate on a template problem (``gate_exemptions``, an audited update naming the admin).
- ``people_reminder_episodes.resume_step``: the step (2 or 3) at which an episode that opened within 14
  days of the previous one's end resumes.

Expand-only: two new tables and a nullable column the previous release never reads.

Revision ID: 030
Revises: 029
"""

from importlib import import_module

from alembic import op
import sqlalchemy as sa

revision = "030"
down_revision = "029"
branch_labels = None
depends_on = None

AUDITED = {
    "people_key_claims": ("token_hash", "previous_key_hash"),
    "people_orientation_templates": ("content", "last_render"),
}


def _ts(name, nullable=True, default_now=False):
    kwargs = {"nullable": nullable}
    if default_now:
        kwargs["server_default"] = sa.text("now()")
    return sa.Column(name, sa.DateTime(timezone=True), **kwargs)


def upgrade():
    op.create_table(
        "people_key_claims",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("member_id", sa.String(36), sa.ForeignKey("team_members.id"), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("delivery", sa.String(16), nullable=False),
        sa.Column("previous_key_hash", sa.String(64)),
        sa.Column("failed_attempts", sa.SmallInteger, nullable=False, server_default="0"),
        sa.Column("lock_count", sa.SmallInteger, nullable=False, server_default="0"),
        _ts("locked_until"),
        sa.Column("is_retry", sa.Boolean, nullable=False, server_default=sa.text("false")),
        _ts("revoked_at"),
        sa.Column("basis_submission_id", sa.String(36)),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("team_members.id")),
        _ts("created_at", nullable=False, default_now=True),
        _ts("expires_at", nullable=False),
        _ts("sent_at"),
        sa.Column("send_error", sa.String(100)),
        _ts("claimed_at"),
        _ts("invalidated_at"),
        _ts("expired_at"),
        sa.CheckConstraint("kind IN ('issue', 'yearly', 'resend')", name="ck_people_key_claims_kind"),
        sa.CheckConstraint("delivery IN ('email', 'link')", name="ck_people_key_claims_delivery"),
    )
    op.create_index("uq_people_key_claims_token", "people_key_claims", ["token_hash"], unique=True)
    op.create_index("ix_people_key_claims_member", "people_key_claims", ["member_id"])
    op.create_index(
        "uq_people_key_claims_yearly_basis", "people_key_claims", ["member_id", "basis_submission_id"],
        unique=True, postgresql_where=sa.text("kind = 'yearly'"), sqlite_where=sa.text("kind = 'yearly'"))

    op.create_table(
        "people_orientation_templates",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("content", sa.Text),
        sa.Column("content_sha256", sa.String(64)),
        sa.Column("source_path", sa.String(500)),
        sa.Column("problem", sa.Text),
        sa.Column("last_render", sa.JSON),
        sa.Column("gate_exemptions", sa.JSON),
        _ts("updated_at", nullable=False, default_now=True),
    )

    op.add_column("people_reminder_episodes", sa.Column("resume_step", sa.SmallInteger))
    op.create_check_constraint("ck_people_reminder_episodes_resume_step", "people_reminder_episodes",
                               "resume_step IS NULL OR resume_step IN (2, 3)")

    if op.get_bind().dialect.name == "postgresql":
        audit_table_sql = import_module("migrations.versions.016_audit_log_v2").audit_table_sql
        for table, digested in AUDITED.items():
            for statement in audit_table_sql(table, digested):
                op.execute(statement)


def downgrade():
    op.drop_constraint("ck_people_reminder_episodes_resume_step", "people_reminder_episodes", type_="check")
    op.drop_column("people_reminder_episodes", "resume_step")
    for table in reversed(list(AUDITED)):
        op.execute(f"DROP TRIGGER IF EXISTS audit_{table} ON {table};")
        op.execute(f"DROP TRIGGER IF EXISTS audit_lock_{table} ON {table};")
    op.drop_table("people_orientation_templates")
    op.drop_table("people_key_claims")
