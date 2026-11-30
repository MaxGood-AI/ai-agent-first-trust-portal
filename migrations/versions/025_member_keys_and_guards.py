"""Member keys in their own column, and guards on the per-person evidence tables.

- ``team_members.member_key_hash``: the SHA-256 digest of a ``member`` account's API key.
  Releases before 023 authenticate only through ``api_key_hash`` and gate only the role
  ``client``, so a member key they could look up would read the whole portal. This revision
  moves every member's digest into the new column (``api_key_hash`` becomes NULL) and a check
  constraint (``ck_team_members_key_column``) keeps ``api_key_hash`` NULL for every member and
  ``member_key_hash`` NULL for every other role: no earlier release can authenticate a member
  key, and one that re-keys a member row fails the constraint instead of re-opening the hole.
  The audit trigger of ``team_members`` records the new column as a digest.
- ``person_submissions_guard`` (replaces 024's): an INSERT is refused unless the row is
  ``pending`` with no reviewer; the review is a separate UPDATE (pending to ``approved``,
  ``rejected``, or ``self_attested`` by the submitter), so a row never enters as approved.
- ``person_obligations_guard``: DELETE and TRUNCATE are refused for every role (obligations
  are evidence of what was required; they close, they are never removed).

Expand-only: a nullable column, a constraint no earlier release violates on its own writes,
and guards on tables the previous release never reads.

Revision ID: 025
Revises: 024
"""

from importlib import import_module

from alembic import op
import sqlalchemy as sa

revision = "025"
down_revision = "024"
branch_labels = None
depends_on = None

AUDITED_TEAM_ORIGINAL = ("api_key", "api_key_hash")
AUDITED_TEAM_NEW = ("api_key", "api_key_hash", "member_key_hash")
CONSTRAINT = "ck_team_members_key_column"

SUBMISSIONS_GUARD = """
CREATE OR REPLACE FUNCTION public.person_submissions_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.review_status = 'pending' AND NEW.reviewed_by IS NULL AND NEW.reviewed_at IS NULL THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'person_submissions: a submission enters pending; a review is a separate update'
            USING ERRCODE = 'insufficient_privilege';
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
            OR (OLD.review_status = 'pending' AND NEW.review_status = 'self_attested'
                AND NEW.reviewed_by = OLD.submitted_by)
       ) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'person_submissions: submissions are evidence (% refused)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;
"""

OBLIGATIONS_GUARD = """
CREATE OR REPLACE FUNCTION public.person_obligations_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'person_obligations: obligations are evidence (% refused)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;
"""


def _audit_team(digested):
    audit_table_sql = import_module("migrations.versions.016_audit_log_v2").audit_table_sql
    for statement in audit_table_sql("team_members", digested):
        op.execute(statement)


def upgrade():
    op.add_column("team_members", sa.Column(
        "member_key_hash", sa.String(64), nullable=True,
        comment="SHA-256 hex digest of a member's API key (role member only); api_key_hash stays NULL for a member"))
    op.create_index("ix_team_members_member_key_hash", "team_members", ["member_key_hash"], unique=True)
    postgres = op.get_bind().dialect.name == "postgresql"
    if postgres:
        _audit_team(AUDITED_TEAM_NEW)
    # Move every member key to the new column before the constraint exists.
    op.execute("UPDATE team_members SET member_key_hash = api_key_hash, api_key_hash = NULL "
               "WHERE role = 'member' AND api_key_hash IS NOT NULL")
    op.create_check_constraint(
        CONSTRAINT, "team_members",
        "(role = 'member' AND api_key_hash IS NULL) OR (role <> 'member' AND member_key_hash IS NULL)")
    if not postgres:
        return
    op.execute("DROP TRIGGER IF EXISTS person_submissions_guard ON person_submissions;")
    op.execute("DROP TRIGGER IF EXISTS person_submissions_no_truncate ON person_submissions;")
    guard_sql = import_module("migrations.versions.021_evidence_store").guard_sql
    for statement in guard_sql("person_submissions", SUBMISSIONS_GUARD):
        op.execute(statement)
    for statement in guard_sql("person_obligations", OBLIGATIONS_GUARD):
        op.execute(statement)


def downgrade():
    postgres = op.get_bind().dialect.name == "postgresql"
    if postgres:
        op.execute("DROP TRIGGER IF EXISTS person_obligations_guard ON person_obligations;")
        op.execute("DROP TRIGGER IF EXISTS person_obligations_no_truncate ON person_obligations;")
        op.execute("DROP FUNCTION IF EXISTS public.person_obligations_guard();")
        op.execute("DROP TRIGGER IF EXISTS person_submissions_guard ON person_submissions;")
        op.execute("DROP TRIGGER IF EXISTS person_submissions_no_truncate ON person_submissions;")
        guard_sql = import_module("migrations.versions.021_evidence_store").guard_sql
        previous = import_module("migrations.versions.024_people_hardening").GUARD_FUNCTION
        for statement in guard_sql("person_submissions", previous):
            op.execute(statement)
    # A member key never moves back to the column an earlier release reads: revoke it, re-issue it
    # after the roll-forward.
    op.execute("UPDATE team_members SET member_key_hash = NULL, key_rotation_required = true, "
               "session_epoch = session_epoch + 1 WHERE role = 'member'")
    op.drop_constraint(CONSTRAINT, "team_members", type_="check")
    if postgres:
        _audit_team(AUDITED_TEAM_ORIGINAL)
    op.drop_index("ix_team_members_member_key_hash", table_name="team_members")
    op.drop_column("team_members", "member_key_hash")
