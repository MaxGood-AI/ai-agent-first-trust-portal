"""GDPR and ISO/IEC 27001:2022 reference columns on controls.

``controls.gdpr_references`` and ``controls.iso27001_references`` hold arrays of
``{"referenceId", "description"}`` objects, like ``soc2_references``. A control whose
``other_data`` holds a key of the same name has the value moved into the column in this
step, and the key is removed from ``other_data``.

Expand-only: two nullable columns the previous release never reads.

Revision ID: 031
Revises: 030
"""
import json

from alembic import op
import sqlalchemy as sa

revision = "031"
down_revision = "030"
branch_labels = None
depends_on = None

COLUMNS = ("gdpr_references", "iso27001_references")


def moved_values(other_data):
    """Split a control's ``other_data`` into (remaining other_data, {column: value}).

    ``other_data`` may be a dict or a JSON string; only a list value moves to its column.
    Returns ``(None, {})`` when nothing moves.
    """
    if isinstance(other_data, str):
        try:
            other_data = json.loads(other_data)
        except ValueError:
            return None, {}
    if not isinstance(other_data, dict):
        return None, {}
    moved = {key: other_data[key] for key in COLUMNS if isinstance(other_data.get(key), list)}
    if not moved:
        return None, {}
    remaining = {k: v for k, v in other_data.items() if k not in moved}
    return remaining, moved


def upgrade():
    for column in COLUMNS:
        op.add_column("controls", sa.Column(column, sa.JSON))

    bind = op.get_bind()
    controls = sa.table(
        "controls",
        sa.column("id", sa.String),
        sa.column("other_data", sa.JSON),
        sa.column("gdpr_references", sa.JSON),
        sa.column("iso27001_references", sa.JSON),
    )
    for control_id, other_data in bind.execute(sa.select(controls.c.id, controls.c.other_data)).fetchall():
        remaining, moved = moved_values(other_data)
        if not moved:
            continue
        bind.execute(
            sa.update(controls).where(controls.c.id == control_id).values(other_data=remaining, **moved)
        )


def downgrade():
    for column in reversed(COLUMNS):
        op.drop_column("controls", column)
