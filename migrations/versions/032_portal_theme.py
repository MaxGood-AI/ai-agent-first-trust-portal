"""Portal theme: design-token overrides, a theme stylesheet and a logo.

- ``portal_settings.theme_tokens``: a JSON object of the design tokens an admin set (key -> value);
  NULL means every token at its default.
- ``portal_settings.theme_css`` with ``theme_css_sha256`` and ``theme_css_length``: the theme stylesheet.
- ``portal_settings.logo_data`` with ``logo_media_type``, ``logo_sha256`` and ``logo_length``: the logo.

The values are validated by ``app.services.theme`` on write and again on render. The audit trigger of
``portal_settings`` records ``theme_css`` and ``logo_data`` as ``sha256:<hex>`` digests, so an audit
row never holds the image bytes or the full stylesheet; the digest and length columns beside them are
recorded in the clear.

Expand-only: eight nullable columns that the previous release never reads, and a trigger definition
with two more digested columns. Existing installations render as before.

Revision ID: 032
Revises: 031
"""

from importlib import import_module

from alembic import op
import sqlalchemy as sa

revision = "032"
down_revision = "031"
branch_labels = None
depends_on = None

DIGESTED_BEFORE = ()
DIGESTED_AFTER = ("theme_css", "logo_data")


def _audit(digested):
    audit_table_sql = import_module("migrations.versions.016_audit_log_v2").audit_table_sql
    for statement in audit_table_sql("portal_settings", digested):
        op.execute(statement)


def upgrade():
    op.add_column("portal_settings", sa.Column(
        "theme_tokens", sa.JSON, nullable=True, comment="Design-token overrides {key: value}; NULL = all defaults"))
    op.add_column("portal_settings", sa.Column("theme_css", sa.Text, nullable=True, comment="Theme stylesheet"))
    op.add_column("portal_settings", sa.Column("theme_css_sha256", sa.String(64), nullable=True))
    op.add_column("portal_settings", sa.Column("theme_css_length", sa.Integer, nullable=True))
    op.add_column("portal_settings", sa.Column("logo_data", sa.LargeBinary, nullable=True, comment="Logo image bytes"))
    op.add_column("portal_settings", sa.Column("logo_media_type", sa.String(50), nullable=True))
    op.add_column("portal_settings", sa.Column("logo_sha256", sa.String(64), nullable=True))
    op.add_column("portal_settings", sa.Column("logo_length", sa.Integer, nullable=True))
    if op.get_bind().dialect.name == "postgresql":
        _audit(DIGESTED_AFTER)


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        _audit(DIGESTED_BEFORE)
    for column in ("logo_length", "logo_sha256", "logo_media_type", "logo_data", "theme_css_length",
                   "theme_css_sha256", "theme_css", "theme_tokens"):
        op.drop_column("portal_settings", column)
