"""Clients, signed client agreements and problem notifications.

Creates ``clients``, ``client_agreements`` (the signed PDF is kept in the database, like evidence
files), ``client_agreement_downloads`` (one row per download: the audit entry for a read) and
``problem_notifications`` (one row per control or test that turned to failing or recovered, claimed
before it is posted so a restart or a second worker never posts it twice). All four are audited;
``client_agreements.file_data`` is digested in the audit log. The application role never deletes from
them (``cli.db_cmd.NO_DELETE_TABLES``).

Expand-only: four new tables the previous release never reads.

Revision ID: 028
Revises: 027
"""

from importlib import import_module

from alembic import op
import sqlalchemy as sa

revision = "028"
down_revision = "027"
branch_labels = None
depends_on = None

AUDITED = {
    "clients": (),
    "client_agreements": ("file_data",),
    "client_agreement_downloads": (),
    "problem_notifications": (),
}


def _ts(name, nullable=True, default_now=False):
    kwargs = {"nullable": nullable}
    if default_now:
        kwargs["server_default"] = sa.text("now()")
    return sa.Column(name, sa.DateTime(timezone=True), **kwargs)


def upgrade():
    op.create_table(
        "clients",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("notify_about_problems", sa.Boolean, nullable=False, server_default=sa.text("false")),
        _ts("removed_at"),
        _ts("created_at", nullable=False, default_now=True),
        _ts("updated_at", nullable=False, default_now=True),
    )
    op.create_table(
        "client_agreements",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("client_id", sa.String(36), sa.ForeignKey("clients.id"), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("signed_on", sa.Date, nullable=False),
        sa.Column("file_name", sa.String(255), nullable=False),
        sa.Column("file_size", sa.Integer, nullable=False),
        sa.Column("file_sha256", sa.String(64), nullable=False),
        sa.Column("file_data", sa.LargeBinary, nullable=False),
        sa.Column("uploaded_by", sa.String(36)),
        _ts("removed_at"),
        _ts("created_at", nullable=False, default_now=True),
    )
    op.create_index("ix_client_agreements_client", "client_agreements", ["client_id"])
    op.create_table(
        "client_agreement_downloads",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("agreement_id", sa.String(36), sa.ForeignKey("client_agreements.id"), nullable=False),
        sa.Column("downloaded_by", sa.String(36)),
        _ts("downloaded_at", nullable=False, default_now=True),
    )
    op.create_index("ix_client_agreement_downloads_agreement", "client_agreement_downloads", ["agreement_id"])
    op.create_table(
        "problem_notifications",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("subject_kind", sa.String(16), nullable=False),
        sa.Column("subject_id", sa.String(36), nullable=False),
        sa.Column("subject_name", sa.String(255), nullable=False),
        sa.Column("control_id", sa.String(36)),
        sa.Column("new_state", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("error_class", sa.String(100)),
        _ts("created_at", nullable=False, default_now=True),
        _ts("claimed_at"),
        _ts("sent_at"),
        sa.CheckConstraint("subject_kind IN ('test', 'control')", name="ck_problem_notifications_kind"),
        sa.CheckConstraint("new_state IN ('failing', 'recovered')", name="ck_problem_notifications_state"),
        sa.CheckConstraint("status IN ('pending', 'claimed', 'sent', 'failed', 'skipped', 'expired')",
                           name="ck_problem_notifications_status"),
    )
    op.create_index("ix_problem_notifications_open", "problem_notifications", ["status", "created_at"])

    if op.get_bind().dialect.name == "postgresql":
        audit_table_sql = import_module("migrations.versions.016_audit_log_v2").audit_table_sql
        for table, digested in AUDITED.items():
            for statement in audit_table_sql(table, digested):
                op.execute(statement)


def downgrade():
    for table in reversed(list(AUDITED)):
        op.execute(f"DROP TRIGGER IF EXISTS audit_{table} ON {table};")
        op.execute(f"DROP TRIGGER IF EXISTS audit_lock_{table} ON {table};")
    op.drop_table("problem_notifications")
    op.drop_table("client_agreement_downloads")
    op.drop_table("client_agreements")
    op.drop_table("clients")
