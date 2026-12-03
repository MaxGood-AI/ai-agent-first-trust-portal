"""Portal settings model — single-row table for configurable portal data."""

from sqlalchemy.orm import deferred

from app.models import db


class PortalSettings(db.Model):
    __tablename__ = "portal_settings"

    id = db.Column(db.Integer, primary_key=True, default=1)
    # Company info (#646)
    company_legal_name = db.Column(db.String(255))
    company_brand_name = db.Column(db.String(255))
    contact_email = db.Column(db.String(255))
    physical_address = db.Column(db.Text)
    website_url = db.Column(db.String(1000))
    # SOC 2 journey (#650)
    soc2_current_stage = db.Column(db.String(50), server_default="not_started")
    soc2_stage_dates = db.Column(db.JSON, server_default="{}")
    # Legal page (#649)
    legal_content_md = db.Column(db.Text)
    legal_external_url = db.Column(db.String(1000))
    # AI transparency (#647)
    ai_transparency_md = db.Column(db.Text)
    # Public sections (NULL = default set; the risk register is private by default)
    public_sections = db.Column(db.JSON)
    # Fonts: a plain CSS font-family list; NULL = the default system stack
    heading_font = db.Column(db.String(300))
    text_font = db.Column(db.String(300))
    # Theme: stored design-token overrides ({key: value}), the theme stylesheet and the logo.
    # The stylesheet and logo bytes are audited as SHA-256 digests; their digest and length columns
    # are recorded in the clear.
    theme_tokens = db.Column(db.JSON)
    theme_css = db.Column(db.Text)
    theme_css_sha256 = db.Column(db.String(64))
    theme_css_length = db.Column(db.Integer)
    logo_data = deferred(db.Column(db.LargeBinary))
    logo_media_type = db.Column(db.String(50))
    logo_sha256 = db.Column(db.String(64))
    logo_length = db.Column(db.Integer)
    # Metadata
    updated_at = db.Column(db.DateTime(timezone=True))
    updated_by = db.Column(db.String(36))
