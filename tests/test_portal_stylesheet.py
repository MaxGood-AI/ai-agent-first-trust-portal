"""The portal stylesheet is built on design tokens and the templates carry its hooks."""

import re
from types import SimpleNamespace
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parent.parent
CSS_PATH = ROOT / "app" / "static" / "css" / "portal.css"
TEMPLATES = ROOT / "app" / "templates"

SANS = '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif'

TOKEN_DEFAULTS = {
    "color-brand": "#1a365d",
    "color-brand-dark": "#2a4a7f",
    "color-brand-medium": "#90a4c0",
    "color-brand-light": "#ebf0f7",
    "color-accent": "#2b6cb0",
    "color-on-brand": "#ffffff",
    "color-text": "#2d3748",
    "color-text-muted": "#718096",
    "color-heading": "#2d3748",
    "color-background": "#ffffff",
    "color-surface": "#ffffff",
    "color-surface-alt": "#f7fafc",
    "color-border": "#e2e8f0",
    "color-header-background": "#ffffff",
    "color-header-text": "#2d3748",
    "color-footer-background": "#2d3748",
    "color-footer-text": "#ffffff",
    "color-success": "#276749",
    "color-warning": "#c05621",
    "color-danger": "#c53030",
    "font-mono": "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
    "font-size-base": "1rem",
    "font-size-small": "0.875rem",
    "font-size-h1": "2rem",
    "font-size-h2": "1.5rem",
    "font-size-h3": "1.25rem",
    "font-size-h4": "1.125rem",
    "line-height-text": "1.6",
    "line-height-heading": "1.25",
    "font-weight-heading": "700",
    "width-page": "1200px",
    "width-reading": "900px",
    "space-page": "2rem",
    "space-block": "1rem",
    "radius-control": "6px",
    "radius-card": "8px",
    "rule-header": "2px",
    "rule-footer": "3px",
    "logo-height": "48px",
    "heading-font": SANS,
    "text-font": SANS,
}

COLOUR_NAMES = (
    "white|black|red|green|blue|gray|grey|orange|yellow|purple|pink|silver|navy|teal|maroon|"
    "olive|lime|aqua|fuchsia|brown|gold|crimson|indigo|violet|tan|beige|ivory|coral"
)


def _css():
    return CSS_PATH.read_text(encoding="utf-8")


def _split_root(css):
    """Return (root block body, the stylesheet with comments and the root block removed)."""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    match = re.search(r":root\s*\{(.*?)\}", css, flags=re.S)
    assert match, "portal.css has no :root block"
    return match.group(1), css[:match.start()] + css[match.end():]


def _declarations(root_body):
    return {name: value.strip() for name, value in re.findall(r"--([a-z0-9-]+)\s*:\s*([^;]+);", root_body)}


def test_root_declares_every_token_with_its_default():
    declared = _declarations(_split_root(_css())[0])
    for name, default in TOKEN_DEFAULTS.items():
        assert declared.get(name) == default, name


def test_no_colour_literal_outside_root():
    _, rest = _split_root(_css())
    assert not re.findall(r"#[0-9a-fA-F]{3,8}\b", rest)
    assert not re.findall(r"\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch)\(", rest)
    assert not re.findall(r"(?<![\w-])(?:%s)(?![\w-])\s*[;,)}]" % COLOUR_NAMES, rest, flags=re.I)


def test_only_declared_variables_are_used():
    body, rest = _split_root(_css())
    declared = set(_declarations(body))
    used = set(re.findall(r"var\(--([a-z0-9-]+)", rest))
    assert used <= declared, used - declared


def test_prose_and_orientation_excerpt_rules_exist():
    css = _css()
    for selector in (".prose", ".orientation-body blockquote",
                     ".orientation-body p:has(+ blockquote)", ".brand-logo"):
        assert selector in css, selector


def _render_base(portal, endpoint="portal.index"):
    env = Environment(loader=FileSystemLoader(str(TEMPLATES)), autoescape=True)
    template = env.get_template("base.html")
    return template.render(
        portal=portal, session={}, csrf_token=lambda: "t",
        request=SimpleNamespace(endpoint=endpoint),
        url_for=lambda endpoint, **kw: "/static/" + kw["filename"] if endpoint == "static" else "/" + endpoint,
    )


def _portal(**extra):
    portal = {
        "heading_font": SANS, "text_font": SANS, "company_brand_name": "Example",
        "company_legal_name": "Example Inc.", "contact_email": "a@example.com",
        "physical_address": "", "website_url": "", "public_sections": ["overview", "legal"],
        "theme_css_url": None, "logo_url": None,
    }
    portal.update(extra)
    return portal


def test_base_links_theme_stylesheet_after_portal_css():
    html = _render_base(_portal(theme_css_url="/theme.css?v=0123456789ab"))
    assert html.index("css/portal.css") < html.index("/theme.css?v=0123456789ab")


def test_base_omits_theme_link_without_url():
    assert "theme.css" not in _render_base(_portal())


def test_logo_image_only_with_a_logo():
    assert "brand-logo" not in _render_base(_portal())
    html = _render_base(_portal(logo_url="/logo?v=abcdef012345"))
    assert 'class="brand-logo" src="/logo?v=abcdef012345" alt="Example"' in html
    assert "Trust Portal" in html


def test_markdown_templates_carry_prose():
    expected = {
        "portal/legal.html": "{{ content }}",
        "portal/ai_transparency.html": "{{ content }}",
        "portal/policy_detail.html": "{{ html_content }}",
        "admin/governance_file.html": "{{ rendered }}",
        "people/orientation.html": "{{ preamble_html }}",
    }
    for name, output in expected.items():
        text = (TEMPLATES / name).read_text(encoding="utf-8")
        tag = re.search(r"<div class=\"([^\"]*)\">\s*(?:\{%[^%]*%\})?\s*" + re.escape(output), text)
        assert tag and "prose" in tag.group(1).split(), name
    orientation = (TEMPLATES / "people/orientation.html").read_text(encoding="utf-8")
    assert re.search(r'class="orientation-body prose">\{\{ section\.html \}\}', orientation)


def test_plain_submit_buttons_share_the_primary_button_style():
    css = _css()
    assert re.search(r'button:where\(\[type="submit"\]:not\(\.link-button, \.btn-secondary\)\),\s*\.btn-primary\s*\{', css)
    for selector in (".btn-small {", ".btn-danger {", ".btn-danger:hover {"):
        assert selector in css, selector


def test_current_page_is_marked_in_the_navigation():
    sections = ["overview", "controls", "policies", "legal"]
    html = _render_base(_portal(public_sections=sections), endpoint="portal.policy_detail")
    assert html.count('aria-current="page"') == 1
    assert '"/portal.policies" aria-current="page">Policies<' in html
    assert 'aria-current' not in _render_base(_portal(public_sections=sections), endpoint="admin.dashboard")
