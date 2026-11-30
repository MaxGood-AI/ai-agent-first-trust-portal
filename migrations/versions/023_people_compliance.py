"""Per-person compliance: people on team members, requirements, obligations and submissions.

- ``team_members``: nullable ``manager_id`` (self foreign key), ``job_role``,
  ``start_date``, ``end_date`` and ``systems``. The ``member`` role needs no change
  (``role`` is a string column).
- ``person_requirements``: the requirement items loaded from the ``people-requirements``
  dataset (rules only, no personal data).
- ``person_obligations``: which requirement applies to which person and subject.
- ``person_submissions``: the evidence people submit, append-only (the application
  role cannot delete rows). ``file_data`` is recorded in the audit log as a digest only.

Expand-only: new nullable columns and new tables the previous release never reads, so
it runs against the new schema. The three new tables get both audit triggers through
``audit_table_sql``, the way ``019_git_sources.py`` does; the audit trigger on
``team_members`` records every column through ``to_jsonb``, so the new columns are
audited without a trigger change.

Revision ID: 023
Revises: 022
"""

from alembic import op
import sqlalchemy as sa

revision = "023"
down_revision = "022"
branch_labels = None
depends_on = None

AUDITED = {
    "person_requirements": (),
    "person_obligations": (),
    "person_submissions": ("file_data",),
}


def _ts(name, nullable=True, default_now=False):
    kwargs = {"nullable": nullable}
    if default_now:
        kwargs["server_default"] = sa.text("now()")
    return sa.Column(name, sa.DateTime(timezone=True), **kwargs)


def upgrade():
    op.add_column("team_members", sa.Column(
        "manager_id", sa.String(36), nullable=True, comment="Direct manager (another team member); NULL = none"))
    op.create_foreign_key("fk_team_members_manager", "team_members", "team_members", ["manager_id"], ["id"])
    op.create_index("ix_team_members_manager_id", "team_members", ["manager_id"])
    op.add_column("team_members", sa.Column(
        "job_role", sa.String(64), nullable=True, comment="Job role key that selects the person's requirement items"))
    op.add_column("team_members", sa.Column(
        "start_date", sa.Date, nullable=True, comment="First day of the person's engagement"))
    op.add_column("team_members", sa.Column(
        "end_date", sa.Date, nullable=True, comment="Last day of the person's engagement"))
    op.add_column("team_members", sa.Column(
        "systems", sa.JSON, nullable=True,
        comment="Systems (short names) the person uses; NULL = the job role's default list"))

    op.create_table(
        "person_requirements",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("phase", sa.String(20), nullable=False, server_default="ongoing"),
        sa.Column("kind", sa.String(20), nullable=False, server_default="attestation"),
        sa.Column("config", sa.JSON),
        sa.Column("active", sa.Boolean, nullable=False, server_default=sa.text("true")),
        sa.Column("other_data", sa.JSON, server_default="{}"),
        sa.Column("created_at", sa.DateTime, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime, server_default=sa.text("now()")),
    )

    op.create_table(
        "person_obligations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("member_id", sa.String(36), sa.ForeignKey("team_members.id"), nullable=False),
        sa.Column("requirement_id", sa.String(64), sa.ForeignKey("person_requirements.id"), nullable=False),
        sa.Column("subject_key", sa.String(255), nullable=False, server_default=""),
        sa.Column("status", sa.String(20), nullable=False, server_default="open"),
        _ts("due_at"),
        _ts("satisfied_until"),
        sa.Column("current_submission_id", sa.String(36)),
        _ts("created_at", default_now=True),
        _ts("updated_at", default_now=True),
        sa.UniqueConstraint("member_id", "requirement_id", "subject_key", name="uq_person_obligations_subject"),
    )
    op.create_index("ix_person_obligations_member_id", "person_obligations", ["member_id"])
    op.create_index("ix_person_obligations_requirement_id", "person_obligations", ["requirement_id"])

    op.create_table(
        "person_submissions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("obligation_id", sa.String(36), sa.ForeignKey("person_obligations.id"), nullable=False),
        sa.Column("submitted_by", sa.String(36), sa.ForeignKey("team_members.id"), nullable=False),
        _ts("submitted_at", nullable=False, default_now=True),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("statement", sa.Text),
        sa.Column("statement_sha256", sa.String(64)),
        sa.Column("fields", sa.JSON),
        sa.Column("url", sa.String(1000)),
        sa.Column("file_name", sa.String(255)),
        sa.Column("file_mime_type", sa.String(100)),
        sa.Column("file_data", sa.LargeBinary),
        sa.Column("review_status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("reviewed_by", sa.String(36), sa.ForeignKey("team_members.id")),
        _ts("reviewed_at"),
        sa.Column("review_note", sa.Text),
        _ts("valid_until"),
    )
    op.create_index("ix_person_submissions_obligation_id", "person_submissions", ["obligation_id"])

    if op.get_bind().dialect.name == "postgresql":
        from importlib import import_module
        audit_table_sql = import_module("migrations.versions.016_audit_log_v2").audit_table_sql
        for table, digested in AUDITED.items():
            for statement in audit_table_sql(table, digested):
                op.execute(statement)


def downgrade():
    # The release before this one gates only the roles it knows: a `member` key would read
    # everything there. Revoke every member key (re-issued after the roll-forward).
    op.execute("UPDATE team_members SET api_key_hash = NULL, key_rotation_required = true, "
               "session_epoch = session_epoch + 1 WHERE role = 'member'")
    for table in reversed(list(AUDITED)):
        op.execute(f"DROP TRIGGER IF EXISTS audit_{table} ON {table};")
        op.execute(f"DROP TRIGGER IF EXISTS audit_lock_{table} ON {table};")
    op.drop_table("person_submissions")
    op.drop_table("person_obligations")
    op.drop_table("person_requirements")
    op.drop_column("team_members", "systems")
    op.drop_column("team_members", "end_date")
    op.drop_column("team_members", "start_date")
    op.drop_column("team_members", "job_role")
    op.drop_index("ix_team_members_manager_id", table_name="team_members")
    op.drop_constraint("fk_team_members_manager", "team_members", type_="foreignkey")
    op.drop_column("team_members", "manager_id")
