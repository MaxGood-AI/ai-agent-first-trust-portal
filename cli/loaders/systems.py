"""Loader for systems.json → System model."""

from app.models import System
from app.models import db
from cli.loaders.base import BaseLoader


class SystemsLoader(BaseLoader):
    dataset = "systems"
    model_class = System
    file_name = "systems.json"

    # JSON `type` maps to model `system_type` (avoids Python keyword conflict)
    field_map = {
        "type": "system_type",
    }

    def resolve_references(self, item, record, ctx):
        """A sync leaves the name the per-person rollup joins on as it is for a system it uses."""
        from app.services import people_rollup

        stored = db.session.get(System, record["id"]) if record.get("id") else None
        if stored is not None:
            people_rollup.keeps_join_names(record, stored)
        return None
