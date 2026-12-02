"""Tests for the generic ``http_json`` collector: fetching, auth, checks, public table, validation."""

import base64
import hashlib
import json
import uuid
from unittest.mock import patch

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from app import create_app
from app.config import TestConfig
from app.models import CollectorConfig, Vendor, db
from app.services import team_service
from app.services.collector_encryption import encrypt_credentials
from app.services.safe_http import UnsafeURLError
from collectors.http_json_collector import (
    HttpJsonCollector,
    build_public_table,
    derive_public_key_b64,
    signing_message,
    validate_config,
    validate_settings,
)
from tests.conftest import login

URL = "https://api.example.test/inventory?view=all"


@pytest.fixture
def app_ctx(monkeypatch):
    monkeypatch.setenv("COLLECTOR_ENCRYPTION_KEY", Fernet.generate_key().decode())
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
def admin(app_ctx):
    return team_service.create_member(
        "Admin", "admin@example.com", "human", is_compliance_admin=True, actor=team_service.OPERATOR)


def _pem(key):
    return key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()


class FakeResponse:
    def __init__(self, document=None, *, status_code=200, content_type="application/json",
                 raw=None, headers=None):
        self.status_code = status_code
        body = raw if raw is not None else json.dumps(document).encode()
        self._body = body
        self.headers = {"Content-Type": content_type, **(headers or {})}
        self.closed = False

    def iter_content(self, chunk_size=1):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i:i + chunk_size]

    def close(self):
        self.closed = True


DOCUMENT = {
    "generated_at": "2026-12-02T18:00:00Z",
    "retention_parameters": {"exampleai.chat.completions": {"store": False}},
    "exampleai_apis_used": ["chat.completions", "embeddings"],
    "endpoints": [
        {"feature_label": "Chat", "provider": "exampleai", "model": "m1"},
        {"feature_label": "Voice", "provider": "private.example.test", "model": None},
    ],
}


def _target(checks, **extra):
    target = {"name": "Inventory", "url": URL, "auth": {"mode": "none"}, "checks": checks}
    target.update(extra)
    return target


def _vendor_check(**extra):
    check = {"type": "values_in_vendor_list", "check_name": "providers approved",
             "target_test_name": "T1", "items_path": ["endpoints"], "field": "provider",
             "value_map": {"exampleai": "Example AI"}, "allowed_values": ["private.example.test"]}
    check.update(extra)
    return check


def _expect_check(expect, name="expectations"):
    return {"type": "expectations", "check_name": name, "target_test_name": "T2", "expect": expect}


def _make(targets, credentials=None, mode="none", **extra):
    # One http_json configuration exists per database: a second call replaces the first.
    CollectorConfig.query.filter_by(name="http_json").delete()
    db.session.commit()
    config = CollectorConfig(
        id=str(uuid.uuid4()), name="http_json", enabled=True, credential_mode=mode,
        config={"targets": targets, **extra},
        encrypted_credentials=encrypt_credentials(credentials) if credentials else None,
    )
    db.session.add(config)
    db.session.commit()
    return config


def _run(config, response=None, side_effect=None):
    with patch("collectors.http_json_collector.safe_get") as mock_get:
        if side_effect is not None:
            mock_get.side_effect = side_effect
        else:
            mock_get.return_value = response
        results = HttpJsonCollector(config=config).run()
    return results, mock_get


def _add_vendor(name, status="active", subprocessor=True):
    db.session.add(Vendor(id=str(uuid.uuid4()), name=name, status=status, is_subprocessor=subprocessor))
    db.session.commit()


# ----- auth -----


def test_no_auth_sends_only_accept_and_releases_response(app_ctx):
    config = _make([_target([_expect_check([{"path": ["generated_at"], "exists": True}])])])
    response = FakeResponse(DOCUMENT)
    results, mock_get = _run(config, response)
    assert results[0].status == "pass"
    headers = mock_get.call_args.kwargs["headers"]
    assert set(headers) == {"Accept"}
    assert mock_get.call_args.kwargs["allow_private"] is False
    assert response.closed


def test_bearer_header_sent_and_never_leaked(app_ctx):
    target = _target([_expect_check([{"path": ["nope"], "equals": 1}])], auth={"mode": "bearer"})
    config = _make([target], credentials={"bearer_token": "tok-SECRET"}, mode="access_keys")
    results, mock_get = _run(config, FakeResponse(DOCUMENT))
    assert mock_get.call_args.kwargs["headers"]["Authorization"] == "Bearer tok-SECRET"
    assert "tok-SECRET" not in json.dumps([(r.message, r.detail, r.evidence_description) for r in results])


def test_bearer_without_stored_token_fails_every_check(app_ctx):
    target = _target([_expect_check([{"path": [], "exists": True}], "a"),
                      _expect_check([{"path": [], "exists": True}], "b")], auth={"mode": "bearer"})
    results, mock_get = _run(_make([target], credentials={"other": "x"}, mode="access_keys"), FakeResponse({}))
    assert [r.status for r in results] == ["fail", "fail"]
    mock_get.assert_not_called()


def test_signature_headers_verify_with_public_key_over_c1_message(app_ctx):
    key = Ed25519PrivateKey.generate()
    target = _target([_expect_check([{"path": [], "exists": True}])],
                     auth={"mode": "ed25519_signature", "key_id": "key-1"})
    config = _make([target], credentials={"signing_private_key": _pem(key)}, mode="access_keys")
    with patch("collectors.http_json_collector.time.time", return_value=1790000000.7):
        results, mock_get = _run(config, FakeResponse(DOCUMENT))
    assert results[0].status == "pass"
    kwargs = mock_get.call_args.kwargs
    headers = kwargs["headers"]
    assert kwargs["max_redirects"] == 0
    assert headers["X-Signature-Key-Id"] == "key-1"
    assert headers["X-Signature-Timestamp"] == "1790000000"
    expected = (
        "1790000000\nGET\n/inventory?view=all\n" + hashlib.sha256(b"").hexdigest()
    ).encode()
    assert signing_message(1790000000, "get", "/inventory?view=all") == expected
    signature = base64.b64decode(headers["X-Signature"], validate=True)
    key.public_key().verify(signature, expected)  # raises on mismatch
    assert "BEGIN" not in json.dumps([r.detail for r in results])


def test_signature_with_bad_stored_key_fails_without_request(app_ctx):
    target = _target([_expect_check([{"path": [], "exists": True}])],
                     auth={"mode": "ed25519_signature", "key_id": "k"})
    config = _make([target], credentials={"signing_private_key": "not a key"}, mode="access_keys")
    results, mock_get = _run(config, FakeResponse(DOCUMENT))
    assert results[0].status == "fail"
    assert "not a key" not in results[0].message
    mock_get.assert_not_called()


def test_public_key_derivation_matches_raw_public_key():
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    assert derive_public_key_b64(_pem(key)) == base64.b64encode(raw).decode()
    with pytest.raises(ValueError):
        derive_public_key_b64("garbage")


# ----- fetch failures -----


@pytest.mark.parametrize("response", [
    FakeResponse({}, status_code=500),
    FakeResponse(raw=b"<html>", content_type="text/html"),
    FakeResponse(raw=b"{not json", content_type="application/json"),
    FakeResponse(raw=b"[" + b"1," * (600 * 1024) + b"1]"),
    FakeResponse({}, headers={"Content-Length": str(5 * 1024 * 1024)}),
])
def test_fetch_problems_fail_every_check_and_skip_public_table(app_ctx, response):
    target = _target(
        [_expect_check([{"path": [], "exists": True}], "a"), _vendor_check(check_name="b")],
        public_table={"page": "ai_transparency", "title": "T", "items_path": ["endpoints"],
                      "columns": [{"title": "P", "field": "provider"}]},
    )
    results, _ = _run(_make([target]), response)
    assert [r.status for r in results] == ["fail", "fail"]
    assert all("public_table" not in r.detail for r in results)
    assert response.closed


def test_transport_and_unsafe_url_errors_fail_checks(app_ctx):
    config = _make([_target([_expect_check([{"path": [], "exists": True}])])])
    results, _ = _run(config, side_effect=RuntimeError("secret detail"))
    assert results[0].status == "fail" and "secret detail" not in results[0].message
    results, _ = _run(config, side_effect=UnsafeURLError("refused api.example.test: loopback"))
    assert results[0].status == "fail" and "refused" in results[0].message


def test_allow_private_is_passed_through(app_ctx):
    target = _target([_expect_check([{"path": [], "exists": True}])], allow_private=True,
                     url="http://internal.example.test/x")
    _, mock_get = _run(_make([target]), FakeResponse(DOCUMENT))
    assert mock_get.call_args.kwargs["allow_private"] is True


# ----- values_in_vendor_list -----


def test_vendor_list_pass_with_value_map_and_allowed_values(app_ctx):
    _add_vendor("Example AI")
    results, _ = _run(_make([_target([_vendor_check()])]), FakeResponse(DOCUMENT))
    assert results[0].status == "pass"
    assert results[0].target_test_name == "T1"


def test_vendor_list_fails_for_unknown_inactive_and_non_subprocessor(app_ctx):
    document = {"endpoints": [{"provider": "a"}, {"provider": "b"}, {"provider": "c"}, {}]}
    _add_vendor("Alpha", status="inactive")
    _add_vendor("Bravo", subprocessor=False)
    _add_vendor("Charlie")
    check = _vendor_check(value_map={"a": "Alpha", "b": "Bravo", "c": "Charlie"}, allowed_values=[],
                          require_subprocessor=True)
    results, _ = _run(_make([_target([check])]), FakeResponse(document))
    assert results[0].status == "fail"
    assert results[0].detail["offending_values"] == ["a", "b", "(missing)"]
    # Without require_subprocessor a non-subprocessor active vendor passes.
    check = _vendor_check(value_map={"b": "Bravo"}, allowed_values=[], require_subprocessor=False)
    results, _ = _run(_make([_target([check], name="Other")]), FakeResponse({"endpoints": [{"provider": "b"}]}))
    assert results[0].status == "pass"


def test_vendor_list_empty_or_missing_items_fail_and_offenders_are_capped(app_ctx):
    results, _ = _run(_make([_target([_vendor_check()])]), FakeResponse({"endpoints": []}))
    assert results[0].status == "fail"
    many = {"endpoints": [{"provider": f"p{i}"} for i in range(30)]}
    results, _ = _run(_make([_target([_vendor_check(allowed_values=[], value_map={})], name="B")]),
                      FakeResponse(many))
    assert len(results[0].detail["offending_values"]) == 10
    assert "+20 more" in results[0].message


def test_vendor_list_where_filters_items_and_table_keeps_all(app_ctx):
    document = {"endpoints": [
        {"provider": "bad", "key_owner": "other"},
        {"provider": "private.example.test", "key_owner": "platform"},
    ]}
    table = {"page": "ai_transparency", "title": "T", "items_path": ["endpoints"],
             "columns": [{"title": "P", "field": "provider"}]}
    check = _vendor_check(where={"key_owner": "platform"}, value_map={})
    results, _ = _run(_make([_target([check], public_table=table)]), FakeResponse(document))
    assert results[0].status == "pass"
    assert results[0].detail["items_checked"] == 1
    assert results[0].detail["public_table"]["rows"] == [["bad"], ["private.example.test"]]
    # Nothing matches: fail closed.
    check = _vendor_check(where={"key_owner": "nobody"})
    results, _ = _run(_make([_target([check], name="B")]), FakeResponse(document))
    assert results[0].status == "fail"


@pytest.mark.parametrize("where", [[], {"a": {"b": 1}}, {"a": [1]}, {"": 1},
                                   {f"k{i}": 1 for i in range(11)}])
def test_invalid_where_is_rejected(where):
    config = _valid()
    config["targets"][0]["checks"][0]["where"] = where
    assert validate_config(config)


def test_valid_where_is_accepted():
    config = _valid()
    config["targets"][0]["checks"][0]["where"] = {"key_owner": "platform", "n": 1, "b": True}
    assert validate_config(config) == []


# ----- expectations -----


@pytest.mark.parametrize("expect,status", [
    ({"path": ["retention_parameters", "exampleai.chat.completions", "store"], "equals": False}, "pass"),
    ({"path": ["retention_parameters", "exampleai.chat.completions", "store"], "equals": 0}, "fail"),
    ({"path": ["exampleai_apis_used"], "subset_of": ["chat.completions", "embeddings", "x"]}, "pass"),
    ({"path": ["exampleai_apis_used"], "subset_of": ["chat.completions"]}, "fail"),
    ({"path": ["exampleai_apis_used"], "contains": "embeddings"}, "pass"),
    ({"path": ["exampleai_apis_used"], "contains": "files"}, "fail"),
    ({"path": ["generated_at"], "contains": "2026"}, "pass"),
    ({"path": ["endpoints", 0, "provider"], "equals": "exampleai"}, "pass"),
    ({"path": ["generated_at"], "exists": True}, "pass"),
    ({"path": ["generated_at"], "exists": False}, "fail"),
    ({"path": ["absent"], "exists": False}, "pass"),
    ({"path": ["absent"], "exists": True}, "fail"),
    ({"path": ["absent"], "equals": 1}, "fail"),
    ({"path": ["endpoints", 9, "provider"], "equals": "x"}, "fail"),
])
def test_expectation_operators(app_ctx, expect, status):
    results, _ = _run(_make([_target([_expect_check([expect])])]), FakeResponse(DOCUMENT))
    assert results[0].status == status


def test_expectations_report_all_failures(app_ctx):
    check = _expect_check([{"path": ["a"], "equals": 1}, {"path": ["generated_at"], "exists": True}])
    results, _ = _run(_make([_target([check])]), FakeResponse(DOCUMENT))
    assert results[0].status == "fail"
    assert results[0].detail["expectations_failed"] == 1


# ----- public table -----


def test_public_table_on_every_check_with_labels_and_blanks(app_ctx):
    _add_vendor("Example AI")
    table = {"page": "ai_transparency", "title": "AI endpoints", "items_path": ["endpoints"],
             "columns": [{"title": "Feature", "field": "feature_label"},
                         {"title": "Provider", "field": "provider", "value_labels": {"exampleai": "Example AI"}},
                         {"title": "Model", "field": "model"}]}
    target = _target([_vendor_check(), _expect_check([{"path": ["absent"], "exists": True}])],
                     public_table=table)
    results, _ = _run(_make([target]), FakeResponse(DOCUMENT))
    assert [r.status for r in results] == ["pass", "fail"]
    expected = {"page": "ai_transparency", "title": "AI endpoints",
                "columns": ["Feature", "Provider", "Model"],
                "rows": [["Chat", "Example AI", "m1"], ["Voice", "private.example.test", ""]],
                "generated_at": "2026-12-02T18:00:00Z"}
    assert all(r.detail["public_table"] == expected for r in results)


def test_public_table_without_generated_at_or_list():
    spec = {"page": "ai_transparency", "title": "T", "items_path": ["x"],
            "columns": [{"title": "A", "field": "a"}]}
    assert build_public_table(spec, {"x": "nope"})["rows"] == []
    assert build_public_table(spec, {"x": [{"a": True}, 5]})["rows"] == [["true"], [""]]
    assert build_public_table(spec, {})["generated_at"] is None


def test_no_response_body_in_messages_or_detail(app_ctx):
    document = {"endpoints": [{"provider": "x"}], "internal_note": "TOP-SECRET-BODY"}
    results, _ = _run(_make([_target([_vendor_check(allowed_values=[])])]), FakeResponse(document))
    assert "TOP-SECRET-BODY" not in json.dumps([(r.message, r.detail) for r in results])


def test_invalid_or_empty_config_gives_single_result(app_ctx):
    config = CollectorConfig(id=str(uuid.uuid4()), name="http_json", credential_mode="none", config={})
    results = HttpJsonCollector(config=config).run()
    assert [(r.check_name, r.status) for r in results] == [("http_json_config", "fail")]
    config.config = {"targets": [{"name": "x"}]}
    assert HttpJsonCollector(config=config).run()[0].status == "error"


# ----- config validation -----


def _valid():
    return {"targets": [_target([_vendor_check(), _expect_check([{"path": ["a"], "equals": 1}])],
                                public_table={"page": "ai_transparency", "title": "T",
                                              "items_path": ["endpoints"],
                                              "columns": [{"title": "A", "field": "a"}]})]}


def test_valid_config_passes():
    assert validate_config(_valid()) == []


def _mutations():
    def mutate(fn):
        config = _valid()
        fn(config)
        return config
    yield mutate(lambda c: c.update(extra=1))
    yield mutate(lambda c: c.update(targets=[]))
    yield mutate(lambda c: c.update(targets=[c["targets"][0]] * 21))
    yield mutate(lambda c: c["targets"][0].update(url="http://api.example.test/x"))
    yield mutate(lambda c: c["targets"][0].update(url="https://u:p@api.example.test/x"))
    yield mutate(lambda c: c["targets"][0].update(auth={"mode": "basic"}))
    yield mutate(lambda c: c["targets"][0].update(auth={"mode": "ed25519_signature"}))
    yield mutate(lambda c: c["targets"][0].update(bogus=1))
    yield mutate(lambda c: c["targets"][0]["checks"][0].update(type="other"))
    yield mutate(lambda c: c["targets"][0]["checks"][0].update(bogus=1))
    yield mutate(lambda c: c["targets"][0]["checks"][1].update(check_name="providers approved"))
    yield mutate(lambda c: c["targets"][0]["checks"][1]["expect"][0].update(subset_of=[]))
    yield mutate(lambda c: c["targets"][0]["checks"][1]["expect"][0].pop("equals"))
    yield mutate(lambda c: c["targets"][0]["checks"][1]["expect"][0].update(path=[True]))
    yield mutate(lambda c: c["targets"][0]["public_table"].update(page="home"))
    yield mutate(lambda c: c["targets"][0]["public_table"].update(extra=1))
    yield mutate(lambda c: c["targets"][0]["public_table"].update(columns=[]))
    yield mutate(lambda c: c["targets"][0]["checks"][0].update(items_path=[]))


@pytest.mark.parametrize("config", list(_mutations()))
def test_invalid_configs_are_rejected(config):
    assert validate_config(config)


def test_http_allowed_only_with_allow_private():
    config = _valid()
    config["targets"][0]["url"] = "http://internal.example.test/x"
    config["targets"][0]["allow_private"] = True
    assert validate_config(config) == []


def test_settings_require_credentials_for_auth_modes():
    config = _valid()
    config["targets"][0]["auth"] = {"mode": "bearer"}
    assert validate_settings(config, "none", set())
    assert validate_settings(config, "access_keys", {"bearer_token"}) == []
    assert validate_settings(config, "access_keys", {"bearer_token", "other"})
    config["targets"][0]["auth"] = {"mode": "ed25519_signature", "key_id": "k"}
    assert validate_settings(config, "access_keys", {"signing_private_key"}, "garbage")
    assert validate_settings(
        config, "access_keys", {"signing_private_key"}, _pem(Ed25519PrivateKey.generate())) == []


# ----- API and admin save -----


def _api_headers(admin):
    return {"X-API-Key": admin.issued_api_key}


def test_api_configure_validates_http_json(client, admin):
    url = "/api/collectors/http_json/configure"
    bad = client.post(url, headers=_api_headers(admin), json={"credential_mode": "none", "config": {"targets": []}})
    assert bad.status_code == 400
    config = _valid()
    config["targets"][0]["auth"] = {"mode": "bearer"}
    missing = client.post(url, headers=_api_headers(admin), json={"credential_mode": "none", "config": config})
    assert missing.status_code == 400
    ok = client.post(url, headers=_api_headers(admin), json={
        "credential_mode": "access_keys", "credentials": {"bearer_token": "bearer-secret-value-123"}, "config": config})
    assert ok.status_code == 200
    assert "bearer-secret-value-123" not in json.dumps(ok.get_json())
    assert ok.get_json()["has_stored_credentials"] is True


def test_admin_form_saves_validated_targets_and_shows_public_key_only(client, admin):
    login(client, admin)
    key = Ed25519PrivateKey.generate()
    config = _valid()
    config["targets"][0]["auth"] = {"mode": "ed25519_signature", "key_id": "k1"}
    invalid = client.post("/admin/collectors/http_json", data={
        "credential_mode": "none", "targets_json": json.dumps(config["targets"])})
    assert invalid.status_code == 302
    assert CollectorConfig.query.filter_by(name="http_json").first() is None
    saved = client.post("/admin/collectors/http_json", data={
        "credential_mode": "access_keys", "targets_json": json.dumps(config["targets"]),
        "signing_private_key": _pem(key), "enabled": "on"})
    assert saved.status_code == 302
    stored = CollectorConfig.query.filter_by(name="http_json").one()
    assert stored.config["targets"][0]["auth"]["key_id"] == "k1"
    assert b"BEGIN" not in stored.encrypted_credentials
    page = client.get("/admin/collectors/http_json").get_data(as_text=True)
    assert derive_public_key_b64(_pem(key)) in page
    assert "BEGIN PRIVATE KEY" not in page


def test_public_table_combined_field_keys_value_labels():
    spec = {
        "page": "ai_transparency",
        "title": "Combined",
        "items_path": ["endpoints"],
        "columns": [
            {"title": "Handling", "field": ["provider", "account"],
             "value_labels": {"example-ai|platform": "Platform terms", "example-ai|owner": "Owner terms"}},
        ],
    }
    document = {"endpoints": [
        {"provider": "example-ai", "account": "platform"},
        {"provider": "example-ai", "account": "owner"},
        {"provider": "example-ai"},
        {"provider": "example-ai", "account": {"nested": True}},
    ]}
    rows = build_public_table(spec, document)["rows"]
    assert rows == [["Platform terms"], ["Owner terms"], [""], [""]]


def test_combined_field_validation():
    base = {"targets": [{
        "name": "t", "url": "https://example.test/x", "auth": {"mode": "none"},
        "checks": [{"type": "expectations", "check_name": "c", "target_test_name": "T",
                    "expect": [{"path": ["a"], "exists": True}]}],
        "public_table": {"page": "ai_transparency", "title": "T", "items_path": ["e"],
                         "columns": [{"title": "H", "field": None}]},
    }]}
    for field, ok in ((["a", "b"], True), (["a", "b", "c", "d"], False), ([], False), (["a", 1], False)):
        base["targets"][0]["public_table"]["columns"][0]["field"] = field
        errors = validate_config(base)
        assert (not errors) is ok, (field, errors)
