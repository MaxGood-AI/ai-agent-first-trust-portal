"""Keyed audit digests for the personal columns of team members and waiver reasons.

The audit trigger records ``team_members.manager_id``, ``job_role``, ``start_date``, ``end_date``
and ``systems`` and ``person_obligations.waiver_reason`` as ``hmac-sha256:<hex>`` digests: HMAC-SHA256
under a random per-deployment key that this revision generates (32 bytes from pgcrypto) and stores in
``audit_digest_keys``. A trigger argument ``hmac:<column>`` selects the keyed digest; every other
digested column (``sha256:<hex>``, as before) is untouched. The key is held in an owner-only table:
the SECURITY DEFINER trigger function reads it, and the application role holds no privilege on it
(``cli.db_cmd.OWNER_ONLY_TABLES``). The table is not audited, so the key never reaches the audit log.

A digest therefore proves that a value changed, and which value it was to anyone holding the value and
the key; a reader of the audit log without the key cannot recover a value by enumerating candidates.
Whoever holds the key (the database owner, a database dump) can.

Expand-only: a new table and a trigger function the previous release never reads. The downgrade
restores the unkeyed trigger function and the 026 trigger arguments and keeps the key table, so
digests already written stay verifiable and a later upgrade reuses the same key.

Revision ID: 029
Revises: 028
"""

from importlib import import_module

from alembic import op

revision = "029"
down_revision = "028"
branch_labels = None
depends_on = None

KEYED_TEAM = ("manager_id", "job_role", "start_date", "end_date", "systems")
TEAM_PLAIN = ("api_key", "api_key_hash", "member_key_hash")
TEAM_BEFORE = TEAM_PLAIN + KEYED_TEAM
TEAM_AFTER = TEAM_PLAIN + tuple(f"hmac:{column}" for column in KEYED_TEAM)
OBLIGATIONS_BEFORE = ("waiver_reason",)
OBLIGATIONS_AFTER = ("hmac:waiver_reason",)

KEY_TABLE = """
CREATE TABLE IF NOT EXISTS public.audit_digest_keys (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    key BYTEA NOT NULL CHECK (pg_catalog.length(key) >= 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
)
"""


def _v2():
    return import_module("migrations.versions.016_audit_log_v2")


def _pgcrypto_schema(bind):
    """The schema pgcrypto is installed in (created by revision 014; created here if absent)."""
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")
    schema = bind.exec_driver_sql(
        "SELECT n.nspname FROM pg_catalog.pg_extension AS e "
        "JOIN pg_catalog.pg_namespace AS n ON n.oid = e.extnamespace WHERE e.extname = 'pgcrypto'").scalar()
    return '"' + schema.replace('"', '""') + '"'


def _trigger_function(schema):
    """The 016 trigger function, with the keyed digest (``hmac:<column>`` trigger arguments) added."""
    source = _v2().TRIGGER_FUNCTION
    source = source.replace("    row_data TEXT;\nBEGIN", "    row_data TEXT;\n    arg TEXT;\n"
                            "    keyed BOOLEAN;\n    digest_key BYTEA;\nBEGIN", 1)
    for side in ("old", "new"):
        plain = f"""                {side}_json := pg_catalog.jsonb_set({side}_json, ARRAY[col], pg_catalog.to_jsonb(
                    'sha256:'::text {_v2().CAT} pg_catalog.encode(pg_catalog.sha256(CASE WHEN col_is_bytea
                        THEN pg_catalog.decode(pg_catalog.substr({side}_json ->> col, 3), 'hex')
                        ELSE pg_catalog.convert_to({side}_json ->> col, 'UTF8') END), 'hex')));"""
        keyed = f"""                {side}_json := pg_catalog.jsonb_set({side}_json, ARRAY[col], pg_catalog.to_jsonb(
                    CASE WHEN keyed THEN
                        'hmac-sha256:'::text {_v2().CAT} pg_catalog.encode({schema}.hmac(
                            pg_catalog.convert_to({side}_json ->> col, 'UTF8'), digest_key, 'sha256'), 'hex')
                    ELSE
                        'sha256:'::text {_v2().CAT} pg_catalog.encode(pg_catalog.sha256(CASE WHEN col_is_bytea
                            THEN pg_catalog.decode(pg_catalog.substr({side}_json ->> col, 3), 'hex')
                            ELSE pg_catalog.convert_to({side}_json ->> col, 'UTF8') END), 'hex') END));"""
        if plain not in source:
            raise RuntimeError("audit_trigger_func in revision 016 no longer matches revision 029")
        source = source.replace(plain, keyed, 1)
    loop = "        FOREACH col IN ARRAY TG_ARGV LOOP\n"
    if loop not in source:
        raise RuntimeError("audit_trigger_func in revision 016 no longer matches revision 029")
    source = source.replace(loop, f"""        FOREACH arg IN ARRAY TG_ARGV LOOP
            keyed := pg_catalog.left(arg, 5) = 'hmac:';
            col := CASE WHEN keyed THEN pg_catalog.substr(arg, 6) ELSE arg END;
            IF keyed AND digest_key IS NULL THEN
                SELECT k.key INTO digest_key FROM public.audit_digest_keys AS k WHERE k.id = 1;
                IF digest_key IS NULL THEN
                    RAISE EXCEPTION 'audit_digest_keys holds no key' USING ERRCODE = 'insufficient_privilege';
                END IF;
            END IF;
""", 1)
    return source


def _audit(table, digested):
    for statement in _v2().audit_table_sql(table, digested):
        op.execute(statement)


def upgrade():
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    schema = _pgcrypto_schema(bind)
    op.execute(KEY_TABLE)
    op.execute("REVOKE ALL ON TABLE public.audit_digest_keys FROM PUBLIC")
    op.execute(f"INSERT INTO public.audit_digest_keys (id, key) VALUES (1, {schema}.gen_random_bytes(32)) "
               "ON CONFLICT (id) DO NOTHING")
    op.execute(_trigger_function(schema))
    op.execute("REVOKE EXECUTE ON FUNCTION public.audit_trigger_func() FROM PUBLIC")
    _audit("team_members", TEAM_AFTER)
    _audit("person_obligations", OBLIGATIONS_AFTER)


def downgrade():
    if op.get_bind().dialect.name != "postgresql":
        return
    _audit("person_obligations", OBLIGATIONS_BEFORE)
    _audit("team_members", TEAM_BEFORE)
    op.execute(_v2().TRIGGER_FUNCTION)
    op.execute("REVOKE EXECUTE ON FUNCTION public.audit_trigger_func() FROM PUBLIC")
