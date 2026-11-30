"""Per-person compliance hardening: waiver columns, digested personal columns, submission guard.

- ``person_obligations``: ``waiver_reason``, ``waived_by`` and ``waived_at`` record why an admin
  waived an item or removed a device (nullable columns, audited with the row).
- ``person_submissions``: the audit trigger records ``fields``, ``statement``, ``url``,
  ``file_name`` and ``review_note`` as digests (as it already does ``file_data``), so the audit
  log never carries a person's answers, account emails, links or rejection reasons.
- ``person_submissions_guard`` (every role, row and TRUNCATE triggers, the pattern of
  migration 021): refuses DELETE and TRUNCATE, and refuses every UPDATE except a pending
  submission's review (``review_status`` to approved or rejected with its reviewer, time and
  note). The submission's identity, answers, file and validity never change.

Expand-only: nullable columns and triggers the previous release never touches.

Revision ID: 024
Revises: 023
"""

from importlib import import_module

from alembic import op
import sqlalchemy as sa

revision = "024"
down_revision = "023"
branch_labels = None
depends_on = None

DIGESTED = ("file_data", "fields", "statement", "url", "file_name", "review_note")

GUARD_FUNCTION = """
CREATE OR REPLACE FUNCTION public.person_submissions_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE'
       AND NEW.id = OLD.id AND NEW.obligation_id = OLD.obligation_id
       AND NEW.submitted_by = OLD.submitted_by AND NEW.submitted_at = OLD.submitted_at
       AND NEW.kind = OLD.kind
       AND NEW.statement IS NOT DISTINCT FROM OLD.statement
       AND NEW.statement_sha256 IS NOT DISTINCT FROM OLD.statement_sha256
       AND NEW.fields::text IS NOT DISTINCT FROM OLD.fields::text
       AND NEW.url IS NOT DISTINCT FROM OLD.url
       AND NEW.file_name IS NOT DISTINCT FROM OLD.file_name
       AND NEW.file_mime_type IS NOT DISTINCT FROM OLD.file_mime_type
       AND NEW.file_data IS NOT DISTINCT FROM OLD.file_data
       AND NEW.valid_until IS NOT DISTINCT FROM OLD.valid_until
       AND (
            (NEW.review_status = OLD.review_status AND NEW.reviewed_by IS NOT DISTINCT FROM OLD.reviewed_by
             AND NEW.reviewed_at IS NOT DISTINCT FROM OLD.reviewed_at
             AND NEW.review_note IS NOT DISTINCT FROM OLD.review_note)
            OR (OLD.review_status = 'pending' AND NEW.review_status IN ('approved', 'rejected')
                AND NEW.reviewed_by IS NOT NULL)
       ) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'person_submissions: submissions are evidence (% refused)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;
"""


def _audit(digested):
    audit_table_sql = import_module("migrations.versions.016_audit_log_v2").audit_table_sql
    for statement in audit_table_sql("person_submissions", digested):
        op.execute(statement)


def upgrade():
    op.add_column("person_obligations", sa.Column(
        "waiver_reason", sa.Text, nullable=True,
        comment="Why an admin waived or removed the item (set with waived_by)"))
    op.add_column("person_obligations", sa.Column(
        "waived_by", sa.String(36), sa.ForeignKey("team_members.id"), nullable=True,
        comment="The admin who waived the item"))
    op.add_column("person_obligations", sa.Column("waived_at", sa.DateTime(timezone=True), nullable=True))
    if op.get_bind().dialect.name != "postgresql":
        return
    _audit(DIGESTED)
    guard_sql = import_module("migrations.versions.021_evidence_store").guard_sql
    for statement in guard_sql("person_submissions", GUARD_FUNCTION):
        op.execute(statement)


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS person_submissions_guard ON person_submissions;")
        op.execute("DROP TRIGGER IF EXISTS person_submissions_no_truncate ON person_submissions;")
        op.execute("DROP FUNCTION IF EXISTS public.person_submissions_guard();")
        _audit(("file_data",))
    op.drop_column("person_obligations", "waived_at")
    op.drop_column("person_obligations", "waived_by")
    op.drop_column("person_obligations", "waiver_reason")
