"""Portal theme: design tokens, the theme stylesheet and the logo; their validation,
storage, API, admin form, the public ``/theme.css`` and ``/logo`` routes."""

import base64
import hashlib
import re
from pathlib import Path

import pytest

from app import create_app
from app.config import TestConfig
from app.models import db
from app.models.portal_settings import PortalSettings
from app.services import team_service, theme
from app.services.settings_service import get_portal_settings, update_portal_settings

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 24
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 24
WEBP = b"RIFF\x1c\x00\x00\x00WEBPVP8 " + b"\x00" * 16
FLUID = "clamp(14px, 0.875rem + ((1vw - 3.2px) * 0.156), 16px)"
CSS_FILE = Path(__file__).resolve().parent.parent / "app" / "static" / "css" / "portal.css"


@pytest.fixture
def app_ctx():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app_ctx):
    return app_ctx.test_client()


@pytest.fixture
def headers(app_ctx):
    admin = team_service.create_member("Admin", "admin@example.com", "human", is_compliance_admin=True, actor=team_service.OPERATOR)
    return {"X-API-Key": admin.issued_api_key}


def b64(data):
    return base64.b64encode(data).decode()


# --- the registry ---

def test_registry_lists_every_token_of_the_contract_in_order():
    keys = [t.key for t in theme.TOKENS]
    assert len(keys) == 39 and len(set(keys)) == 39
    assert keys[0] == "color_brand" and keys[19] == "color_danger"
    assert keys[20] == "font_mono" and keys[-1] == "logo_height"
    kinds = {t.key: t.kind for t in theme.TOKENS}
    assert kinds["color_brand"] == "color" and kinds["font_mono"] == "font"
    assert kinds["font_size_h1"] == "length" and kinds["line_height_text"] == "number"
    assert kinds["font_weight_heading"] == "weight" and kinds["width_page"] == "length"
    defaults = {t.key: t.default for t in theme.TOKENS}
    assert defaults["color_brand"] == "#1a365d" and defaults["width_reading"] == "900px"
    assert defaults["font_mono"] == "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    assert all(t.description for t in theme.TOKENS)


def test_every_default_passes_its_own_validator():
    for token in theme.TOKENS:
        assert theme.validate_token(token.key, token.default) == token.default


def test_css_variable_names():
    assert theme.css_variable("color_brand_dark") == "--color-brand-dark"


# --- validators ---

@pytest.mark.parametrize("value, stored", [
    ("#fff", "#fff"), ("#ABCDEF", "#abcdef"), ("#12345678", "#12345678"), ("  #1A365D ", "#1a365d"),
])
def test_color_accepts(value, stored):
    assert theme.validate_token("color_brand", value) == stored


@pytest.mark.parametrize("value", [
    "red", "#ff", "#fffff", "#fffffffff", "#ggg", "fff", "rgb(0,0,0)", "#fff;", "#fff}", "url(#fff)",
    "#fff\n", "", 5, ["#fff"], True,
])
def test_color_refuses(value):
    if value == "":
        assert theme.validate_token("color_brand", value) is None
        return
    with pytest.raises(theme.ThemeError, match="color_brand"):
        theme.validate_token("color_brand", value)


@pytest.mark.parametrize("value", [
    "0", "1rem", "16px", "-2px", "+3.5em", "50%", "100vw", "90vh", "60ch", ".5rem", "1.2345rem",
    FLUID, "min(100%, 900px)", "max(1rem, 2vw)", "calc(100% - 2rem)", "calc((1vw + 2px) * 3 / 2)",
    "clamp(1rem, calc(1rem + 2vw), 3rem)", "CALC(1REM + 2PX)",
])
def test_length_accepts(value):
    assert theme.validate_token("width_page", value) == value.strip().lower()


@pytest.mark.parametrize("value", [
    "1", "12", "1pt", "1cm", "1rem 2rem", "auto", "url(x)", "1rem;", "1rem}", "1rem{", "expression(1)",
    "calc(1rem + url(x))", "calc(1rem", "calc(1rem))", "1rem)", "calc(1rem) + 2px", "clamp(1rem,", "var(--x)",
    "calc(1rem + \\31)", "1.23456rem", "1e3px", "calc(1rem + attr(x))", "javascript:1", "calc()x",
    "px", "-", "1" * 161 + "px", "calc(" + "1px + " * 40 + "1px)", "1rem\n", "rem1", "1 rem",
])
def test_length_refuses(value):
    with pytest.raises(theme.ThemeError, match="width_page"):
        theme.validate_token("width_page", value)


def test_length_limit_is_160_characters():
    ok = "calc(" + "+".join(["1px"] * 38) + ")"
    assert len(ok) <= 160
    theme.validate_token("width_page", ok)
    too_long = "calc(" + "1px+" * 40 + "1px)"
    assert len(too_long) > 160
    with pytest.raises(theme.ThemeError):
        theme.validate_token("width_page", too_long)


@pytest.mark.parametrize("value, stored", [("1.6", "1.6"), ("0", "0"), ("10", "10"), ("1.50", "1.5"), (2, "2"), (1.25, "1.25")])
def test_number_accepts(value, stored):
    assert theme.validate_token("line_height_text", value) == stored


@pytest.mark.parametrize("value", ["-1", "10.1", "11", "1rem", "1.23456", "abc", "1e1", "1,5", True, [1]])
def test_number_refuses(value):
    with pytest.raises(theme.ThemeError, match="line_height_text"):
        theme.validate_token("line_height_text", value)


@pytest.mark.parametrize("value, stored", [("100", "100"), ("700", "700"), (900, "900"), (" 400 ", "400")])
def test_weight_accepts(value, stored):
    assert theme.validate_token("font_weight_heading", value) == stored


@pytest.mark.parametrize("value", ["0", "50", "150", "1000", "bold", "700.0", "-100", True, 7.5])
def test_weight_refuses(value):
    with pytest.raises(theme.ThemeError, match="font_weight_heading"):
        theme.validate_token("font_weight_heading", value)


def test_font_uses_the_font_stack_validator():
    assert theme.validate_token("font_mono", "Menlo ,  monospace") == "Menlo, monospace"
    for bad in ("Menlo; color: red", "url(x)", "Menlo}", "</style>"):
        with pytest.raises(theme.ThemeError, match="font_mono"):
            theme.validate_token("font_mono", bad)


def test_blank_and_null_mean_the_default():
    assert theme.validate_token("color_brand", "") is None
    assert theme.validate_token("color_brand", None) is None
    assert theme.validate_token("color_brand", "   ") is None


# --- validate_theme ---

def test_validate_theme_returns_canonical_form_in_registry_order():
    out = theme.validate_theme({"width_page": "1100PX", "color_brand": "#ABC", "color_text": "", "font_size_h1": None})
    assert out == {"color_brand": "#abc", "width_page": "1100px"}
    assert list(out) == ["color_brand", "width_page"]


def test_validate_theme_accepts_none_as_empty():
    assert theme.validate_theme(None) == {}
    assert theme.validate_theme({}) == {}


def test_validate_theme_refuses_an_unknown_key_naming_it():
    with pytest.raises(theme.ThemeError, match="color_nope"):
        theme.validate_theme({"color_nope": "#fff"})


def test_validate_theme_refuses_a_bad_value_naming_the_token():
    with pytest.raises(theme.ThemeError, match="color_brand_dark"):
        theme.validate_theme({"color_brand": "#fff", "color_brand_dark": "blue"})


@pytest.mark.parametrize("value", ["#fff", [], 5, "x"])
def test_validate_theme_refuses_a_non_object(value):
    with pytest.raises(theme.ThemeError, match="theme"):
        theme.validate_theme(value)


# --- theme stylesheet ---

def test_theme_css_accepts_plain_css():
    css = ".card { border: 1px solid var(--color-border); }\n@media (min-width: 40rem) { h1 { margin: 0 } }"
    assert theme.validate_theme_css(css) == css


def test_theme_css_empty_and_null_mean_none():
    assert theme.validate_theme_css(None) is None
    assert theme.validate_theme_css("") is None


@pytest.mark.parametrize("css", [
    "@import 'x.css';", "@IMPORT url(x);", "a { background: url(x) }", "a { background: URL(x) }",
    "</style><script>", "<b>", "a { content: '\\41' }", "a { width: expression(1) }", "a { x: EXPRESSION(1) }",
    "a { background: javascript:alert(1) }", "a { behavior: x }", "a { -moz-binding: x }", "a { -MOZ-BINDING: x }",
    "a { x: y }\x00",
])
def test_theme_css_refuses(css):
    with pytest.raises(theme.ThemeError, match="theme_css"):
        theme.validate_theme_css(css)


def test_theme_css_size_limit():
    theme.validate_theme_css("a" * 262144)
    with pytest.raises(theme.ThemeError, match="theme_css"):
        theme.validate_theme_css("a" * 262145)


def test_theme_css_refuses_a_non_string():
    with pytest.raises(theme.ThemeError, match="theme_css"):
        theme.validate_theme_css(5)


# --- logo ---

@pytest.mark.parametrize("data, media_type", [(PNG, "image/png"), (JPEG, "image/jpeg"), (WEBP, "image/webp")])
def test_sniff_logo_accepts(data, media_type):
    assert theme.sniff_logo(data) == media_type


@pytest.mark.parametrize("data", [
    b"", b"GIF89a" + b"\x00" * 20, b"<svg xmlns='http://www.w3.org/2000/svg'/>", b"<html></html>",
    b"RIFF\x1c\x00\x00\x00WAVEfmt " + b"\x00" * 16, b"\x89PNG", b"plain text", b"\x00" * 100,
])
def test_sniff_logo_refuses(data):
    with pytest.raises(theme.ThemeError, match="logo"):
        theme.sniff_logo(data)


def test_sniff_logo_size_limit():
    theme.sniff_logo(PNG + b"\x00" * (524288 - len(PNG)))
    with pytest.raises(theme.ThemeError, match="logo"):
        theme.sniff_logo(PNG + b"\x00" * (524289 - len(PNG)))


def test_decode_logo():
    assert theme.decode_logo({"content_base64": b64(PNG)}) == PNG
    for bad in ({}, {"content_base64": 5}, {"content_base64": "!!!"}, {"content_base64": ""}, "x", []):
        with pytest.raises(theme.ThemeError, match="logo"):
            theme.decode_logo(bad)
    with pytest.raises(theme.ThemeError, match="logo"):
        theme.decode_logo({"content_base64": "A" * 800000})


# --- effective tokens and the /theme.css body ---

def test_effective_tokens_fall_back_to_defaults():
    effective = theme.effective_tokens({"color_brand": "#123456", "width_page": "bad;", "nope": "x", "color_text": 5})
    assert effective["color_brand"] == "#123456"
    assert effective["width_page"] == "1200px"
    assert effective["color_text"] == "#2d3748"
    assert list(effective) == [t.key for t in theme.TOKENS]
    assert theme.effective_tokens(None)["color_brand"] == "#1a365d"
    assert theme.effective_tokens("junk")["color_brand"] == "#1a365d"


def test_theme_css_body_declares_every_token():
    body = theme.theme_css_body({"color_brand": "#123456"}, None)
    assert body.startswith(":root{")
    declared = dict(re.findall(r"--([a-z0-9-]+):([^;}]*)", body))
    assert len(declared) == 39
    assert declared["color-brand"] == "#123456" and declared["color-brand-dark"] == "#2a4a7f"
    assert declared["font-mono"] == "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"


def test_theme_css_body_appends_the_stylesheet_when_valid_and_drops_it_when_not():
    assert theme.theme_css_body({}, ".x{color:red}").rstrip().endswith(".x{color:red}")
    assert "background:url" not in theme.theme_css_body({}, "a{background:url(x)}")


def test_theme_css_url_is_versioned_by_the_body_hash():
    body = theme.theme_css_body({}, None)
    assert theme.theme_css_url({}, None) == f"/theme.css?v={hashlib.sha256(body.encode()).hexdigest()[:12]}"
    assert theme.theme_css_url({"color_brand": "#000"}, None) != theme.theme_css_url({}, None)


# --- settings service ---

def test_defaults_in_portal_settings(app_ctx):
    settings = get_portal_settings()
    assert settings["theme"] == {} and settings["theme_css"] is None and settings["logo"] is None
    assert settings["logo_url"] is None
    assert re.fullmatch(r"/theme\.css\?v=[0-9a-f]{12}", settings["theme_css_url"])


def test_update_saves_theme_css_and_logo(app_ctx):
    update_portal_settings({"theme": {"color_brand": "#AABBCC", "color_text": ""}, "theme_css": ".x{margin:0}",
                            "logo": {"content_base64": b64(PNG)}})
    settings = get_portal_settings()
    assert settings["theme"] == {"color_brand": "#aabbcc"}
    assert settings["theme_css"] == ".x{margin:0}"
    assert settings["logo"] == {"media_type": "image/png", "sha256": hashlib.sha256(PNG).hexdigest(), "bytes": len(PNG)}
    assert settings["logo_url"] == f"/logo?v={hashlib.sha256(PNG).hexdigest()[:12]}"
    stored = db.session.get(PortalSettings, 1)
    assert stored.theme_css_length == len(".x{margin:0}")
    assert stored.theme_css_sha256 == hashlib.sha256(b".x{margin:0}").hexdigest()


def test_update_replaces_and_clears(app_ctx):
    update_portal_settings({"theme": {"color_brand": "#111111"}, "theme_css": "a{b:c}", "logo": {"content_base64": b64(PNG)}})
    update_portal_settings({"theme": {"color_text": "#222222"}})
    assert get_portal_settings()["theme"] == {"color_text": "#222222"}
    assert get_portal_settings()["theme_css"] == "a{b:c}"
    update_portal_settings({"theme": None, "theme_css": None, "logo": None})
    settings = get_portal_settings()
    assert settings["theme"] == {} and settings["theme_css"] is None and settings["logo"] is None
    stored = db.session.get(PortalSettings, 1)
    assert stored.logo_data is None and stored.logo_sha256 is None and stored.theme_css_sha256 is None


@pytest.mark.parametrize("bad", [
    {"theme": {"color_brand": "blue"}}, {"theme": {"nope": "#fff"}}, {"theme_css": "a{background:url(x)}"},
    {"logo": {"content_base64": b64(b"GIF89a" + b"\x00" * 20)}},
])
def test_an_invalid_value_saves_nothing(app_ctx, bad):
    update_portal_settings({"company_legal_name": "Before", "theme": {"color_brand": "#111111"}})
    with pytest.raises(ValueError):
        update_portal_settings({"company_legal_name": "After", **bad})
    db.session.rollback()
    settings = get_portal_settings()
    assert settings["company_legal_name"] == "Before" and settings["theme"] == {"color_brand": "#111111"}


# --- API ---

def test_api_get_settings_carries_the_theme_fields(client, headers):
    body = client.get("/api/settings", headers=headers).get_json()
    assert body["theme"] == {} and body["theme_css"] is None and body["logo"] is None


def test_api_theme_tokens_registry(client, headers):
    resp = client.get("/api/settings/theme-tokens", headers=headers)
    assert resp.status_code == 200
    tokens = resp.get_json()
    assert [t["key"] for t in tokens] == [t.key for t in theme.TOKENS]
    assert tokens[0] == {"key": "color_brand", "kind": "color", "default": "#1a365d", "description": theme.TOKENS[0].description}


def test_api_theme_tokens_requires_an_admin_key(client, app_ctx):
    assert client.get("/api/settings/theme-tokens").status_code == 401
    member = team_service.create_member("Member", "m@example.com", "human", actor=team_service.OPERATOR)
    assert client.get("/api/settings/theme-tokens", headers={"X-API-Key": member.issued_api_key}).status_code == 403


def test_api_put_round_trip(client, headers):
    resp = client.put("/api/settings", headers=headers, json={
        "theme": {"color_brand": "#00FF00", "width_page": FLUID}, "theme_css": ".a{b:c}",
        "logo": {"content_base64": b64(JPEG)}})
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["theme"] == {"color_brand": "#00ff00", "width_page": FLUID}
    assert body["theme_css"] == ".a{b:c}"
    assert body["logo"]["media_type"] == "image/jpeg" and body["logo"]["bytes"] == len(JPEG)
    got = client.get("/api/settings", headers=headers).get_json()
    assert got["theme"] == body["theme"]
    resp = client.put("/api/settings", headers=headers, json={"theme": {}, "theme_css": None, "logo": None})
    assert resp.status_code == 200 and resp.get_json()["theme"] == {} and resp.get_json()["logo"] is None


def test_api_put_refusals_name_the_field_and_save_nothing(client, headers):
    for payload, needle in [
        ({"theme": {"color_brand": "blue"}}, "color_brand"),
        ({"theme": {"color_xx": "#fff"}}, "color_xx"),
        ({"theme": "x"}, "theme"),
        ({"theme_css": "a{b:url(x)}"}, "theme_css"),
        ({"theme_css": "a" * 262145}, "theme_css"),
        ({"logo": {"content_base64": b64(b"<svg/>")}}, "logo"),
        ({"logo": {"content_base64": "***"}}, "logo"),
        ({"logo": "x"}, "logo"),
    ]:
        resp = client.put("/api/settings", headers=headers, json={"company_brand_name": "Changed", **payload})
        assert resp.status_code == 400, payload
        assert needle in resp.get_json()["error"]
    assert get_portal_settings()["company_brand_name"] != "Changed"


def test_api_put_requires_admin(client, app_ctx):
    member = team_service.create_member("Member", "m@example.com", "human", actor=team_service.OPERATOR)
    resp = client.put("/api/settings", headers={"X-API-Key": member.issued_api_key}, json={"theme": {}})
    assert resp.status_code == 403


def test_api_docs_describe_the_theme_fields(app_ctx):
    spec = app_ctx.test_client().get("/apispec_1.json").get_json()
    assert "/settings/theme-tokens" in spec["paths"]
    doc = app_ctx.view_functions["api.update_settings"].__doc__
    for word in ("theme", "theme_css", "logo", "content_base64", "262144", "524288"):
        assert word in doc


# --- /theme.css ---

def test_theme_css_route_serves_defaults_without_sign_in(client):
    resp = client.get("/theme.css")
    assert resp.status_code == 200
    assert resp.content_type == "text/css; charset=utf-8"
    body = resp.get_data(as_text=True)
    assert body == theme.theme_css_body({}, None)
    assert "--color-brand:#1a365d" in body


def test_theme_css_route_serves_the_stored_theme_and_stylesheet(app_ctx, client):
    update_portal_settings({"theme": {"color_brand": "#123456"}, "theme_css": ".x{margin:0}"})
    body = client.get("/theme.css").get_data(as_text=True)
    assert "--color-brand:#123456" in body and body.rstrip().endswith(".x{margin:0}")


def test_theme_css_route_caching(app_ctx, client):
    url = get_portal_settings()["theme_css_url"]
    assert client.get(url).headers["Cache-Control"] == "public, max-age=31536000, immutable"
    assert client.get("/theme.css").headers["Cache-Control"] == "public, max-age=300"
    assert client.get("/theme.css?v=000000000000").headers["Cache-Control"] == "public, max-age=300"
    update_portal_settings({"theme": {"color_brand": "#123456"}})
    assert client.get(url).headers["Cache-Control"] == "public, max-age=300"
    assert client.get(get_portal_settings()["theme_css_url"]).headers["Cache-Control"] == "public, max-age=31536000, immutable"


def test_theme_css_route_falls_back_when_a_stored_value_is_invalid(app_ctx, client):
    update_portal_settings({"company_legal_name": "x"})
    row = db.session.get(PortalSettings, 1)
    row.theme_tokens = {"color_brand": "red;}body{display:none", "color_text": "#101010"}
    row.theme_css = "a{background:url(http://evil.test/x)}"
    db.session.commit()
    body = client.get("/theme.css").get_data(as_text=True)
    assert "--color-brand:#1a365d" in body and "--color-text:#101010" in body
    assert "evil.test" not in body and "display:none" not in body


def test_pages_link_the_theme_url_through_the_portal_context(app_ctx, client):
    settings = get_portal_settings()
    assert settings["theme_css_url"].startswith("/theme.css?v=")


# --- /logo ---

def test_logo_route_is_404_without_a_logo(client):
    assert client.get("/logo").status_code == 404


def test_logo_route_serves_the_stored_bytes(app_ctx, client):
    update_portal_settings({"logo": {"content_base64": b64(WEBP)}})
    resp = client.get("/logo")
    assert resp.status_code == 200 and resp.data == WEBP and resp.content_type == "image/webp"
    assert resp.headers["Cache-Control"] == "public, max-age=300"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    url = get_portal_settings()["logo_url"]
    resp = client.get(url)
    assert resp.headers["Cache-Control"] == "public, max-age=31536000, immutable"
    assert client.get("/logo?v=badbadbadbad").headers["Cache-Control"] == "public, max-age=300"


def test_logo_removed_is_404_again(app_ctx, client):
    update_portal_settings({"logo": {"content_base64": b64(PNG)}})
    update_portal_settings({"logo": None})
    assert client.get("/logo").status_code == 404


def test_logo_route_serves_only_bytes_that_are_still_an_image(app_ctx, client):
    from app.models import db
    from app.models.portal_settings import PortalSettings
    update_portal_settings({"logo": {"content_base64": b64(PNG)}})
    row = db.session.get(PortalSettings, 1)
    row.logo_data = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"
    row.logo_media_type = "image/svg+xml"
    db.session.commit()
    assert client.get("/logo").status_code == 404


def test_both_routes_answer_before_setup_and_without_a_session(app_ctx, client):
    assert team_service.admin_exists() is False
    assert client.get("/theme.css").status_code == 200
    assert client.get("/logo").status_code == 404


def test_both_routes_answer_a_person_whose_orientation_is_outstanding(app_ctx, client):
    from tests.conftest import login
    member = team_service.create_member("Person", "p@example.com", "human", actor=team_service.OPERATOR)
    login(client, member)
    assert client.get("/theme.css").status_code == 200
    assert client.get("/logo").status_code == 404


# --- admin form ---

@pytest.fixture
def admin_headers(headers):
    return headers


def form(**overrides):
    data = {"company_legal_name": "Co", "theme_form": "1", "soc2_current_stage": "not_started"}
    data.update(overrides)
    return data


def test_admin_page_renders_the_theme_section(client, admin_headers):
    resp = client.get("/admin/settings", headers=admin_headers)
    assert resp.status_code == 200
    page = resp.get_data(as_text=True)
    assert "<h2>Theme</h2>" in page
    for token in theme.TOKENS:
        assert f'name="theme_{token.key}"' in page
    assert 'name="theme_css"' in page and 'name="logo"' in page and 'type="file"' in page
    assert 'enctype="multipart/form-data"' in page
    assert 'placeholder="#1a365d"' in page
    assert "remove_logo" not in page


def test_admin_form_saves_tokens_stylesheet_and_logo(app_ctx, client, admin_headers):
    import io
    data = form(theme_color_brand="#ABCDEF", theme_width_page=FLUID, theme_color_text="", theme_css=".a{b:c}")
    data["logo"] = (io.BytesIO(PNG), "logo.png")
    resp = client.post("/admin/settings", headers=admin_headers, data=data, content_type="multipart/form-data")
    assert resp.status_code == 302
    settings = get_portal_settings()
    assert settings["theme"] == {"color_brand": "#abcdef", "width_page": FLUID}
    assert settings["theme_css"] == ".a{b:c}"
    assert settings["logo"]["media_type"] == "image/png"
    page = client.get("/admin/settings", headers=admin_headers).get_data(as_text=True)
    assert 'value="#abcdef"' in page and settings["logo_url"] in page and 'name="remove_logo"' in page


def test_admin_form_without_a_file_keeps_the_logo_and_remove_clears_it(app_ctx, client, admin_headers):
    update_portal_settings({"logo": {"content_base64": b64(PNG)}})
    client.post("/admin/settings", headers=admin_headers, data=form(), content_type="multipart/form-data")
    assert get_portal_settings()["logo"] is not None
    client.post("/admin/settings", headers=admin_headers, data=form(remove_logo="1"), content_type="multipart/form-data")
    assert get_portal_settings()["logo"] is None


def test_admin_form_without_the_theme_marker_leaves_the_theme_alone(app_ctx, client, admin_headers):
    update_portal_settings({"theme": {"color_brand": "#111111"}, "theme_css": ".a{b:c}"})
    client.post("/admin/settings", headers=admin_headers, data={"company_legal_name": "Co"})
    settings = get_portal_settings()
    assert settings["theme"] == {"color_brand": "#111111"} and settings["theme_css"] == ".a{b:c}"


def test_admin_form_blank_theme_restores_defaults(app_ctx, client, admin_headers):
    update_portal_settings({"theme": {"color_brand": "#111111"}, "theme_css": ".a{b:c}"})
    client.post("/admin/settings", headers=admin_headers, data=form(), content_type="multipart/form-data")
    settings = get_portal_settings()
    assert settings["theme"] == {} and settings["theme_css"] is None


@pytest.mark.parametrize("extra, needle", [
    ({"theme_color_brand": "blue"}, "color_brand"),
    ({"theme_width_page": "1rem;}"}, "width_page"),
    ({"theme_css": "a{background:url(x)}"}, "theme_css"),
])
def test_admin_form_error_names_the_field_and_saves_nothing(app_ctx, client, admin_headers, extra, needle):
    update_portal_settings({"company_legal_name": "Before"})
    resp = client.post("/admin/settings", headers=admin_headers, data=form(company_legal_name="After", **extra),
                       content_type="multipart/form-data", follow_redirects=True)
    page = resp.get_data(as_text=True)
    assert "Not saved" in page and needle in page
    assert get_portal_settings()["company_legal_name"] == "Before"


def test_admin_form_refuses_a_bad_logo(app_ctx, client, admin_headers):
    import io
    data = form(company_legal_name="After")
    data["logo"] = (io.BytesIO(b"GIF89a" + b"\x00" * 20), "logo.gif")
    resp = client.post("/admin/settings", headers=admin_headers, data=data,
                       content_type="multipart/form-data", follow_redirects=True)
    assert "Not saved" in resp.get_data(as_text=True) and "logo" in resp.get_data(as_text=True)
    assert get_portal_settings()["logo"] is None


def test_admin_form_refuses_an_oversize_logo(app_ctx, client, admin_headers):
    import io
    data = form()
    data["logo"] = (io.BytesIO(PNG + b"\x00" * 524300), "logo.png")
    resp = client.post("/admin/settings", headers=admin_headers, data=data,
                       content_type="multipart/form-data", follow_redirects=True)
    assert "Not saved" in resp.get_data(as_text=True)
    assert get_portal_settings()["logo"] is None


# --- the stylesheet declares every token ---

def test_every_token_is_declared_in_portal_css_with_its_default():
    css = CSS_FILE.read_text()
    root = re.search(r":root\s*\{(.*?)\}", css, re.S)
    assert root, "portal.css has no :root block"
    declared = {name: re.sub(r"\s+", " ", value.strip()) for name, value in re.findall(r"--([a-z0-9-]+)\s*:\s*([^;]+);", root.group(1))}
    for token in theme.TOKENS:
        name = theme.css_variable(token.key)[2:]
        assert name in declared, f"{name} is not declared in portal.css :root"
        assert declared[name].lower() == token.default.lower(), name
