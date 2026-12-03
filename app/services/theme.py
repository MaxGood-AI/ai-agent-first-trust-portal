"""Portal theme: design tokens, the theme stylesheet and the logo.

An organisation sets the portal's look through configuration. Three parts, all stored in
``portal_settings`` and edited through Admin > Portal Settings or ``PUT /api/settings``:

* **Design tokens** (:data:`TOKENS`): named colours, fonts, sizes and widths. Each token is the CSS
  custom property ``--`` + its key with ``_`` replaced by ``-`` (``color_brand`` is ``--color-brand``).
  A stored override replaces the token's default; a token without an override uses its default.
* **Theme stylesheet**: CSS text for anything the tokens do not cover.
* **Logo**: a PNG, JPEG or WebP image shown in the header.

``/theme.css`` serves a ``:root`` block declaring every token at its effective value, followed by the
theme stylesheet. Every stored value is validated on write and validated again when rendered; a stored
value that no longer validates renders as the token's default (or, for the stylesheet, not at all), so
stored data cannot inject CSS or markup.

Token kinds
-----------
``color``  ``#rgb``, ``#rrggbb`` or ``#rrggbbaa``, stored lower-case.
``length`` ``0``; a number (up to 4 decimals, optional sign) with a unit from ``px rem em % vw vh ch``;
           or ``clamp()``, ``min()``, ``max()`` or ``calc()`` built only from such lengths, unitless
           numbers, ``+ - * /``, commas, spaces and balanced parentheses. At most 160 characters.
``number`` a unitless number from 0 to 10 (up to 4 decimals).
``weight`` an integer from 100 to 900 in steps of 100.
``font``   a plain ``font-family`` list (``settings_service.validate_font_stack``).
"""

import base64
import binascii
import hashlib
import re
from collections import namedtuple
from decimal import Decimal

Token = namedtuple("Token", "key kind default description")

MAX_LENGTH_CHARS = 160
MAX_THEME_CSS_CHARS = 262_144
MAX_LOGO_BYTES = 524_288
FORBIDDEN_CSS = ("@import", "url(", "<", "\\", "expression(", "javascript:", "behavior:", "-moz-binding", "\x00")

TOKENS = (
    Token("color_brand", "color", "#1a365d", "Links, primary buttons, focus outline and the current navigation item."),
    Token("color_brand_dark", "color", "#2a4a7f", "Hover and pressed state of links and buttons."),
    Token("color_brand_medium", "color", "#90a4c0", "Form field borders and the focus ring."),
    Token("color_brand_light", "color", "#ebf0f7", "Tinted panels: excerpt blocks, notes and banners."),
    Token("color_accent", "color", "#2b6cb0", "Header and footer rules and the excerpt bar."),
    Token("color_on_brand", "color", "#ffffff", "Text on brand-coloured buttons."),
    Token("color_text", "color", "#2d3748", "Body text."),
    Token("color_text_muted", "color", "#718096", "Secondary text."),
    Token("color_heading", "color", "#2d3748", "Headings."),
    Token("color_background", "color", "#ffffff", "Page background."),
    Token("color_surface", "color", "#ffffff", "Cards, tables and panels."),
    Token("color_surface_alt", "color", "#f7fafc", "Table header row, code background and alternate panels."),
    Token("color_border", "color", "#e2e8f0", "Borders and dividers."),
    Token("color_header_background", "color", "#ffffff", "Site header background."),
    Token("color_header_text", "color", "#2d3748", "Site header links and brand text."),
    Token("color_footer_background", "color", "#2d3748", "Site footer background."),
    Token("color_footer_text", "color", "#ffffff", "Site footer text and links."),
    Token("color_success", "color", "#276749", "Passed and approved states."),
    Token("color_warning", "color", "#c05621", "Warning states."),
    Token("color_danger", "color", "#c53030", "Failed and error states."),
    Token("font_mono", "font", "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          "Monospace font for code and identifiers."),
    Token("font_size_base", "length", "1rem", "Body text size."),
    Token("font_size_small", "length", "0.875rem", "Small text size."),
    Token("font_size_h1", "length", "2rem", "Level 1 heading size."),
    Token("font_size_h2", "length", "1.5rem", "Level 2 heading size."),
    Token("font_size_h3", "length", "1.25rem", "Level 3 heading size."),
    Token("font_size_h4", "length", "1.125rem", "Level 4 heading size."),
    Token("line_height_text", "number", "1.6", "Line height of body text."),
    Token("line_height_heading", "number", "1.25", "Line height of headings."),
    Token("font_weight_heading", "weight", "700", "Font weight of headings."),
    Token("width_page", "length", "1200px", "Maximum width of the page container."),
    Token("width_reading", "length", "900px", "Maximum width of rendered text."),
    Token("space_page", "length", "2rem", "Page side padding."),
    Token("space_block", "length", "1rem", "Space between paragraphs, lists and blocks in rendered text."),
    Token("radius_control", "length", "6px", "Corner radius of buttons and form fields."),
    Token("radius_card", "length", "8px", "Corner radius of cards, panels and excerpt blocks."),
    Token("rule_header", "length", "2px", "Thickness of the accent rule under the header."),
    Token("rule_footer", "length", "3px", "Thickness of the accent rule above the footer."),
    Token("logo_height", "length", "48px", "Height of the header logo."),
)
TOKEN_KINDS = {token.key: token.kind for token in TOKENS}


class ThemeError(ValueError):
    """A theme value that is refused; the message names the token or field."""


def css_variable(key):
    """The CSS custom property of a token key (``color_brand`` -> ``--color-brand``)."""
    return "--" + key.replace("_", "-")


def token_groups():
    """The tokens grouped for the admin form: [(group title, [Token, ...]), ...]."""
    groups = (("Colours", []), ("Fonts and type", []), ("Layout", []))
    for token in TOKENS:
        if token.key.startswith("color_"):
            groups[0][1].append(token)
        elif token.key.startswith(("font_", "line_height_")):
            groups[1][1].append(token)
        else:
            groups[2][1].append(token)
    return groups


# --- token validators ---

_COLOR = re.compile(r"#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})")
_NUMBER = re.compile(r"\d+(?:\.\d{1,4})?")
_SIMPLE_LENGTH = re.compile(r"[+-]?(?:\d+(?:\.\d{1,4})?|\.\d{1,4})(?:px|rem|em|%|vw|vh|ch)")
_LENGTH_TOKENS = (
    ("open", re.compile(r"(?:clamp|min|max|calc)?\(")),
    ("close", re.compile(r"\)")),
    ("number", re.compile(r"[+-]?(?:\d+(?:\.\d{1,4})?|\.\d{1,4})(?:px|rem|em|%|vw|vh|ch)?(?![\w.%])")),
    ("other", re.compile(r"[+\-*/, ]")),
)
_LENGTH_FUNCTION = re.compile(r"(?:clamp|min|max|calc)\(")


def _refuse(key, what):
    raise ThemeError(f"{key} must be {what}")


def _blank(value):
    return value is None or (isinstance(value, str) and value.strip(" ") == "")


def _color(key, value):
    if not isinstance(value, str) or not _COLOR.fullmatch(value.strip(" ")):
        _refuse(key, "a hex colour (#rgb, #rrggbb or #rrggbbaa)")
    return value.strip(" ").lower()


def _length(key, value):
    problem = ("a length: 0, a number with a unit (px rem em % vw vh ch), or clamp(), min(), max() or calc() "
               f"of such lengths, at most {MAX_LENGTH_CHARS} characters")
    if not isinstance(value, str):
        _refuse(key, problem)
    text = value.strip(" ").lower()
    if not text or len(text) > MAX_LENGTH_CHARS:
        _refuse(key, problem)
    if text == "0" or _SIMPLE_LENGTH.fullmatch(text):
        return text
    if not _LENGTH_FUNCTION.match(text):
        _refuse(key, problem)
    depth, position = 0, 0
    while position < len(text):
        for name, pattern in _LENGTH_TOKENS:
            match = pattern.match(text, position)
            if match:
                break
        else:
            _refuse(key, problem)
        position = match.end()
        if name == "open":
            depth += 1
        elif name == "close":
            depth -= 1
            if depth < 0 or (depth == 0 and position != len(text)):
                _refuse(key, problem)
    if depth != 0 or not re.search(r"\d", text):
        _refuse(key, problem)
    return text


def _number(key, value):
    problem = "a number from 0 to 10 (up to 4 decimals)"
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        _refuse(key, problem)
    text = value.strip(" ") if isinstance(value, str) else repr(value)
    if not _NUMBER.fullmatch(text):
        _refuse(key, problem)
    number = Decimal(text)
    if number > 10:
        _refuse(key, problem)
    return format(number.normalize(), "f") if number != 0 else "0"


def _weight(key, value):
    problem = "a font weight: 100, 200, ... 900"
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        _refuse(key, problem)
    text = value.strip(" ") if isinstance(value, str) else str(value)
    if not re.fullmatch(r"[1-9]00", text):
        _refuse(key, problem)
    return text


def _font(key, value):
    from app.services.settings_service import validate_font_stack

    try:
        return validate_font_stack(value, key)
    except ValueError as exc:
        raise ThemeError(str(exc)) from None


_VALIDATORS = {"color": _color, "length": _length, "number": _number, "weight": _weight, "font": _font}


def validate_token(key, value):
    """The canonical stored form of one token value; None when blank (use the default).

    Raises :class:`ThemeError` naming ``key`` when the key is unknown or the value is refused.
    """
    kind = TOKEN_KINDS.get(key)
    if kind is None:
        raise ThemeError(f"{key} is not a theme token")
    if _blank(value):
        return None
    return _VALIDATORS[kind](key, value)


def validate_theme(overrides):
    """The canonical stored form of a ``theme`` object: {key: value} in registry order.

    ``None`` is an empty object. An unknown key or a refused value raises :class:`ThemeError` naming
    it. A blank or null value means "use the default" and is not stored.
    """
    if overrides is None:
        return {}
    if not isinstance(overrides, dict):
        raise ThemeError("theme must be an object of token keys and values")
    unknown = sorted(key for key in overrides if key not in TOKEN_KINDS)
    if unknown:
        raise ThemeError(f"theme: {', '.join(str(key) for key in unknown)} is not a theme token")
    stored = {}
    for token in TOKENS:
        if token.key in overrides:
            value = validate_token(token.key, overrides[token.key])
            if value is not None:
                stored[token.key] = value
    return stored


def stored_overrides(stored):
    """The valid overrides of a stored value (anything invalid is left out)."""
    if not isinstance(stored, dict):
        return {}
    result = {}
    for token in TOKENS:
        if token.key in stored:
            try:
                value = validate_token(token.key, stored[token.key])
            except ThemeError:
                continue
            if value is not None:
                result[token.key] = value
    return result


def effective_tokens(stored):
    """{key: value} for every token, in registry order: the valid stored override, else the default."""
    overrides = stored_overrides(stored)
    return {token.key: overrides.get(token.key, token.default) for token in TOKENS}


# --- theme stylesheet ---

def validate_theme_css(text):
    """The canonical stored theme stylesheet: the text, or None when empty.

    Raises :class:`ThemeError` naming ``theme_css`` when the value is not a string, is over
    :data:`MAX_THEME_CSS_CHARS` characters or contains ``@import``, ``url(``, ``<``, a backslash,
    ``expression(``, ``javascript:``, ``behavior:``, ``-moz-binding`` or a NUL (compared case-insensitively).
    """
    if text is None or text == "":
        return None
    if not isinstance(text, str):
        raise ThemeError("theme_css must be a string or null")
    if len(text) > MAX_THEME_CSS_CHARS:
        raise ThemeError(f"theme_css must be at most {MAX_THEME_CSS_CHARS} characters")
    lowered = text.lower()
    for forbidden in FORBIDDEN_CSS:
        if forbidden in lowered:
            shown = "NUL" if forbidden == "\x00" else forbidden
            raise ThemeError(f"theme_css must not contain {shown}")
    return text


def valid_theme_css_or_none(text):
    """The stored stylesheet when it still validates, else None."""
    try:
        return validate_theme_css(text)
    except ThemeError:
        return None


def theme_css_body(stored_overrides_value, theme_css):
    """The body of ``/theme.css``: a ``:root`` block of every token, then the valid theme stylesheet."""
    lines = [f"  {css_variable(key)}:{value};" for key, value in effective_tokens(stored_overrides_value).items()]
    body = ":root{\n" + "\n".join(lines) + "\n}\n"
    css = valid_theme_css_or_none(theme_css)
    if css:
        body += css + "\n"
    return body


def version_of(data):
    """The first 12 hex characters of the SHA-256 of ``data`` (str or bytes): the ``v`` of a cacheable URL."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()[:12]


def theme_css_url(stored_overrides_value, theme_css):
    """``/theme.css?v=<version of the body served>``."""
    return "/theme.css?v=" + version_of(theme_css_body(stored_overrides_value, theme_css))


# --- logo ---

_MAX_LOGO_BASE64 = 4 * -(-MAX_LOGO_BYTES // 3)


def sniff_logo(data):
    """The media type of logo bytes, from the bytes alone: PNG, JPEG or WebP.

    Raises :class:`ThemeError` naming ``logo`` for empty, oversize (over :data:`MAX_LOGO_BYTES`) or
    any other kind of data.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ThemeError("logo must be a PNG, JPEG or WebP image")
    if len(data) > MAX_LOGO_BYTES:
        raise ThemeError(f"logo must be at most {MAX_LOGO_BYTES} bytes")
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    raise ThemeError("logo must be a PNG, JPEG or WebP image")


def decode_logo(value):
    """The image bytes of a ``logo`` value ``{"content_base64": "..."}``; :class:`ThemeError` when refused."""
    encoded = value.get("content_base64") if isinstance(value, dict) else None
    if not isinstance(encoded, str) or not encoded:
        raise ThemeError('logo must be {"content_base64": "<base64 image>"} or null')
    if len(encoded) > _MAX_LOGO_BASE64:
        raise ThemeError(f"logo must be at most {MAX_LOGO_BYTES} bytes")
    try:
        return base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise ThemeError("logo content_base64 is not valid base64") from None
