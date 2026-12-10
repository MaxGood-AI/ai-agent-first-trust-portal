"""Event-triggered collector runs: the trigger credentials and the follow-up request.

Creates ``collector_trigger_credentials`` (one row per credential; the secret is stored only as its
SHA-256, at most one active credential per collector) and adds ``collector_config.follow_up_requested_at``
(a trigger that arrives while a run is active asks for exactly one more run). The new table is audited;
the audit trigger records ``secret_hash`` as a digest.

Expand-only: a new table and a nullable column the previous release never reads.

Revision ID: 034
Revises: 033
"""

from importlib import import_module

from alembic import op
import sqlalchemy as sa

revision = "034"
down_revision = "033"
branch_labels = None
depends_on = None

TABLE = "collector_trigger_credentials"


def upgrade():
    op.add_column(
        "collector_config",
        sa.Column("follow_up_requested_at", sa.DateTime(timezone=True), nullable=True,
                  comment="A trigger arrived while a run was active: one more run follows it"),
    )
    op.create_table(
        TABLE,
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("collector_config_id", sa.String(36), sa.ForeignKey("collector_config.id"), nullable=False),
        sa.Column("secret_hash", sa.String(64), nullable=False),
        sa.Column("created_by_id", sa.String(36), sa.ForeignKey("team_members.id")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_by_id", sa.String(36), sa.ForeignKey("team_members.id")),
    )
    op.create_index("uq_collector_trigger_credentials_secret", TABLE, ["secret_hash"], unique=True)
    op.create_index("uq_collector_trigger_credentials_active", TABLE, ["collector_config_id"], unique=True,
                    postgresql_where=sa.text("revoked_at IS NULL"), sqlite_where=sa.text("revoked_at IS NULL"))

    if op.get_bind().dialect.name == "postgresql":
        audit_table_sql = import_module("migrations.versions.016_audit_log_v2").audit_table_sql
        for statement in audit_table_sql(TABLE, ("secret_hash",)):
            op.execute(statement)


def downgrade():
    op.execute(f"DROP TRIGGER IF EXISTS audit_{TABLE} ON {TABLE};")
    op.execute(f"DROP TRIGGER IF EXISTS audit_lock_{TABLE} ON {TABLE};")
    op.drop_table(TABLE)
    op.drop_column("collector_config", "follow_up_requested_at")
