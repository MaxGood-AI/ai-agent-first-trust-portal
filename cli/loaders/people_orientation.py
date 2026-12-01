"""Loader for orientation.md → the stored security orientation template.

The ``people-orientation`` dataset is one Markdown file, not a JSON list: the import engine hands its text to
:meth:`PeopleOrientationLoader.import_text`, which validates the template's directives against the stored
policies and controls (``app.services.people_orientation``) and keeps the stored template when the file has a
problem. See ``docs/evidence-repo-spec.md`` -> "people-orientation".
"""

from app.models import PeopleOrientationTemplate


class PeopleOrientationLoader:
    dataset = "people-orientation"
    model_class = PeopleOrientationTemplate
    file_name = "orientation.md"
    text_dataset = True
    three_way_merge = False

    def import_text(self, path, data, ctx):
        """Import the template file ``data`` (bytes or text); returns the import counts."""
        from app.services import people_orientation

        return people_orientation.store_template(path, data, ctx)
