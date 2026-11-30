"""Audit digests for waiver reasons and the personal columns of team members.

The audit trigger of ``person_obligations`` records ``waiver_reason`` (free text an admin
writes about a person) as a digest, and the trigger of ``team_members`` records ``manager_id``,
``job_role``, ``start_date``, ``end_date`` and ``systems`` as digests beside the key columns
(the way 024 digests the submission fields): the audit log proves that a value changed and
which value it was to anyone who holds the value (an unkeyed SHA-256 digest; revision 029 keys it).

Expand-only: trigger definitions the previous release never reads. A rollback below 026
leaves these columns in clear in the audit rows written afterwards.

Revision ID: 026
Revises: 025
"""

from importlib import import_module

from alembic import op

revision = "026"
down_revision = "025"
branch_labels = None
depends_on = None

TEAM_BEFORE = ("api_key", "api_key_hash", "member_key_hash")
TEAM_AFTER = TEAM_BEFORE + ("manager_id", "job_role", "start_date", "end_date", "systems")
OBLIGATIONS_BEFORE = ()
OBLIGATIONS_AFTER = ("waiver_reason",)


def _audit(table, digested):
    audit_table_sql = import_module("migrations.versions.016_audit_log_v2").audit_table_sql
    for statement in audit_table_sql(table, digested):
        op.execute(statement)


def upgrade():
    if op.get_bind().dialect.name != "postgresql":
        return
    _audit("team_members", TEAM_AFTER)
    _audit("person_obligations", OBLIGATIONS_AFTER)


def downgrade():
    if op.get_bind().dialect.name != "postgresql":
        return
    _audit("person_obligations", OBLIGATIONS_BEFORE)
    _audit("team_members", TEAM_BEFORE)
