"""The stored security orientation template (the ``people-orientation`` dataset)."""

from datetime import datetime, timezone

from app.models import db

TEMPLATE_ID = "current"


class PeopleOrientationTemplate(db.Model):
    """The one stored orientation template.

    ``content`` is the Markdown of the latest valid ``orientation.md`` (NULL until one is loaded: the
    portal then uses its shipped default). ``problem`` names why the latest file was refused, and is
    cleared by the next valid file; ``content`` keeps the previous valid template meanwhile.
    """
    __tablename__ = "people_orientation_templates"

    id = db.Column(db.String(36), primary_key=True)
    content = db.Column(db.Text)
    content_sha256 = db.Column(db.String(64))
    source_path = db.Column(db.String(500))
    problem = db.Column(db.Text)
    last_render = db.Column(db.JSON)
    gate_exemptions = db.Column(db.JSON)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False,
                           default=lambda: datetime.now(timezone.utc))

    def __repr__(self):
        return f"<PeopleOrientationTemplate {self.id}>"
