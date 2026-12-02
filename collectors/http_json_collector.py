"""Generic ``http_json`` collector - reads a JSON document over HTTPS and checks it.

Each configured target is fetched once per run with ``GET`` through
``app.services.safe_http.safe_get`` (no private, loopback, link-local or
metadata addresses unless the target sets ``"allow_private": true``; redirects
re-checked). The body must be a JSON document of at most 1 MiB. The checks of
the target then run against that document and each yields one ``CheckResult``.

Configuration (``collector_config.config``)::

    {
      "http_timeout_seconds": 10,
      "targets": [
        {
          "name": "Inventory",
          "url": "https://api.example.test/inventory",
          "auth": {"mode": "none"},
          "allow_private": false,
          "checks": [ ... ],
          "public_table": { ... }
        }
      ]
    }

``auth.mode`` is ``none``, ``bearer`` (stored credential ``bearer_token``) or
``ed25519_signature`` (stored credential ``signing_private_key``, a PKCS#8 PEM
Ed25519 key, plus the non-secret ``auth.key_id``). The signing scheme is
documented in ``docs/collectors-http-json.md``.

Check types:

- ``values_in_vendor_list``: every item at ``items_path`` has a ``field`` whose
  value (after ``value_map``) names a portal Vendor with status ``active`` (and
  ``is_subprocessor`` when ``require_subprocessor``), or is listed in
  ``allowed_values``. An optional ``where`` object (field to scalar value)
  limits the check to items whose fields equal those values.
- ``expectations``: every ``expect`` entry (a ``path`` and exactly one of
  ``equals``, ``subset_of``, ``contains``, ``exists``) holds.

A target's ``public_table`` is attached to every check result of the target as
``detail["public_table"]`` when the fetch succeeded.

Credentials, request headers and the response body never appear in a result's
message or detail.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import time
from typing import Any
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
)

from app.models import Vendor
from app.services.collector_encryption import decrypt_credentials
from app.services.safe_http import UnsafeURLError, release, safe_get
from collectors.base import BaseCollector, CheckResult, read_snapshot

logger = logging.getLogger(__name__)

HTTP_JSON_REQUIRED_PERMISSIONS: list[str] = []

MAX_BODY_BYTES = 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 10
MAX_TARGETS = 20
MAX_CHECKS_PER_TARGET = 20
MAX_EXPECTATIONS = 50
MAX_COLUMNS = 20
MAX_TABLE_ROWS = 500
MAX_CELL_CHARS = 500
MAX_COMBINED_FIELDS = 3
MAX_LISTED_VALUES = 10
MAX_VALUE_CHARS = 80
MAX_MAP_ENTRIES = 100
MAX_PATH_LENGTH = 10
MAX_WHERE_KEYS = 10

AUTH_MODES = ("none", "bearer", "ed25519_signature")
CHECK_TYPES = ("values_in_vendor_list", "expectations")
EXPECT_OPERATORS = ("equals", "subset_of", "contains", "exists")
# Pages a target's public_table may name; each is rendered by the public portal.
PUBLIC_TABLE_PAGES = ("ai_transparency",)
# Credential keys this collector reads.
CREDENTIAL_KEYS = ("bearer_token", "signing_private_key")
# Vendor statuses that count as "active" for values_in_vendor_list.
ACTIVE_VENDOR_STATUSES = frozenset({"active"})

SIGNATURE_KEY_ID_HEADER = "X-Signature-Key-Id"
SIGNATURE_TIMESTAMP_HEADER = "X-Signature-Timestamp"
SIGNATURE_HEADER = "X-Signature"

_TOP_KEYS = {"targets", "http_timeout_seconds"}
_TARGET_KEYS = {"name", "url", "auth", "allow_private", "checks", "public_table"}
_AUTH_KEYS = {"mode", "key_id"}
_VENDOR_CHECK_KEYS = {
    "type", "check_name", "target_test_name", "items_path", "field",
    "value_map", "allowed_values", "require_subprocessor", "where",
}
_EXPECT_CHECK_KEYS = {"type", "check_name", "target_test_name", "expect"}
_EXPECT_KEYS = {"path", *EXPECT_OPERATORS}
_TABLE_KEYS = {"page", "title", "items_path", "columns"}
_COLUMN_KEYS = {"title", "field", "value_labels"}


# ----- signing -----------------------------------------------------------


def load_signing_key(pem: Any) -> Ed25519PrivateKey:
    """Parse a PEM (PKCS#8) Ed25519 private key; raises ValueError for anything else."""
    if isinstance(pem, str):
        pem = pem.encode()
    if not isinstance(pem, (bytes, bytearray)) or not pem.strip():
        raise ValueError("the signing private key is empty")
    try:
        key = load_pem_private_key(bytes(pem), password=None)
    except (ValueError, TypeError):
        raise ValueError("the signing private key is not a valid unencrypted PEM private key") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("the signing private key is not an Ed25519 key")
    return key


def derive_public_key_b64(pem: Any) -> str:
    """The raw 32-byte Ed25519 public key (standard base64) of a PEM private key."""
    raw = load_signing_key(pem).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def signing_message(timestamp: int, method: str, path_and_query: str, body: bytes = b"") -> bytes:
    """The exact bytes signed: ``{ts}\\n{METHOD}\\n{path[?query]}\\n{sha256(body) hex}``."""
    digest = hashlib.sha256(body).hexdigest()
    return f"{timestamp}\n{method.upper()}\n{path_and_query}\n{digest}".encode("utf-8")


def signature_headers(key: Ed25519PrivateKey, key_id: str, url: str, *, now: int | None = None) -> dict[str, str]:
    """The three signature headers for a GET of ``url`` (empty body)."""
    timestamp = int(time.time()) if now is None else int(now)
    path_and_query = requests.Request("GET", url).prepare().path_url
    signature = key.sign(signing_message(timestamp, "GET", path_and_query))
    return {
        SIGNATURE_KEY_ID_HEADER: key_id,
        SIGNATURE_TIMESTAMP_HEADER: str(timestamp),
        SIGNATURE_HEADER: base64.b64encode(signature).decode("ascii"),
    }


# ----- configuration validation -----------------------------------------


def _is_str(value: Any, max_len: int = 255) -> bool:
    return isinstance(value, str) and 0 < len(value.strip()) and len(value) <= max_len


def _check_keys(obj: dict, allowed: set[str], where: str, errors: list[str]) -> None:
    for key in sorted(set(obj) - allowed, key=str):
        errors.append(f"{where}: unknown key {str(key)[:40]!r}")


def _check_path(value: Any, where: str, errors: list[str], *, allow_empty: bool = False) -> None:
    if not isinstance(value, list) or len(value) > MAX_PATH_LENGTH or (not value and not allow_empty):
        errors.append(f"{where} must be a list of 1 to {MAX_PATH_LENGTH} keys or indexes")
        return
    for part in value:
        if isinstance(part, bool) or not (isinstance(part, int) or _is_str(part, 100)):
            errors.append(f"{where} holds only keys (text) and indexes (integers)")
            return


def _check_str_map(value: Any, where: str, errors: list[str]) -> None:
    if not isinstance(value, dict) or len(value) > MAX_MAP_ENTRIES:
        errors.append(f"{where} must be an object of at most {MAX_MAP_ENTRIES} text entries")
        return
    for k, v in value.items():
        if not isinstance(k, str) or not isinstance(v, str) or len(k) > 255 or len(v) > 255:
            errors.append(f"{where} maps text to text")
            return


def _validate_check(check: Any, where: str, errors: list[str], names: set[str]) -> None:
    if not isinstance(check, dict):
        errors.append(f"{where} must be an object")
        return
    check_type = check.get("type")
    if check_type not in CHECK_TYPES:
        errors.append(f"{where}: type must be one of {', '.join(CHECK_TYPES)}")
        return
    _check_keys(check, _VENDOR_CHECK_KEYS if check_type == "values_in_vendor_list" else _EXPECT_CHECK_KEYS,
                where, errors)
    name = check.get("check_name")
    if not _is_str(name, 200):
        errors.append(f"{where}: check_name is required text")
    elif name in names:
        errors.append(f"{where}: check_name {name[:40]!r} is used twice")
    else:
        names.add(name)
    test_name = check.get("target_test_name")
    if test_name is not None and not _is_str(test_name, 300):
        errors.append(f"{where}: target_test_name must be text")
    if check_type == "values_in_vendor_list":
        _check_path(check.get("items_path"), f"{where}: items_path", errors)
        if not _is_str(check.get("field"), 100):
            errors.append(f"{where}: field is required text")
        if "value_map" in check:
            _check_str_map(check["value_map"], f"{where}: value_map", errors)
        if "allowed_values" in check:
            allowed = check["allowed_values"]
            if (not isinstance(allowed, list) or len(allowed) > MAX_MAP_ENTRIES
                    or not all(isinstance(v, str) for v in allowed)):
                errors.append(f"{where}: allowed_values must be a list of text")
        if "where" in check:
            where_filter = check["where"]
            if (not isinstance(where_filter, dict) or len(where_filter) > MAX_WHERE_KEYS
                    or not all(isinstance(k, str) and k for k in where_filter)
                    or not all(v is None or isinstance(v, (str, int, float, bool))
                               for v in where_filter.values())):
                errors.append(f"{where}: where must be an object of at most {MAX_WHERE_KEYS} "
                              "text keys to scalar values")
        if "require_subprocessor" in check and not isinstance(check["require_subprocessor"], bool):
            errors.append(f"{where}: require_subprocessor must be true or false")
        return
    expects = check.get("expect")
    if not isinstance(expects, list) or not 1 <= len(expects) <= MAX_EXPECTATIONS:
        errors.append(f"{where}: expect must be a list of 1 to {MAX_EXPECTATIONS} entries")
        return
    for index, expect in enumerate(expects, start=1):
        label = f"{where}: expect {index}"
        if not isinstance(expect, dict):
            errors.append(f"{label} must be an object")
            continue
        _check_keys(expect, _EXPECT_KEYS, label, errors)
        _check_path(expect.get("path"), f"{label}: path", errors, allow_empty=True)
        operators = [op for op in EXPECT_OPERATORS if op in expect]
        if len(operators) != 1:
            errors.append(f"{label} needs exactly one of {', '.join(EXPECT_OPERATORS)}")
        elif operators[0] == "exists" and not isinstance(expect["exists"], bool):
            errors.append(f"{label}: exists must be true or false")
        elif operators[0] == "subset_of" and not isinstance(expect["subset_of"], list):
            errors.append(f"{label}: subset_of must be a list")


def _validate_public_table(table: Any, where: str, errors: list[str], titles: set[str]) -> None:
    if not isinstance(table, dict):
        errors.append(f"{where}: public_table must be an object")
        return
    _check_keys(table, _TABLE_KEYS, f"{where}: public_table", errors)
    if table.get("page") not in PUBLIC_TABLE_PAGES:
        errors.append(f"{where}: public_table.page must be one of {', '.join(PUBLIC_TABLE_PAGES)}")
    title = table.get("title")
    if not _is_str(title, 120):
        errors.append(f"{where}: public_table.title is required text")
    elif title in titles:
        errors.append(f"{where}: public_table.title {title[:40]!r} is used twice")
    else:
        titles.add(title)
    _check_path(table.get("items_path"), f"{where}: public_table.items_path", errors)
    columns = table.get("columns")
    if not isinstance(columns, list) or not 1 <= len(columns) <= MAX_COLUMNS:
        errors.append(f"{where}: public_table.columns must be a list of 1 to {MAX_COLUMNS} columns")
        return
    for index, column in enumerate(columns, start=1):
        label = f"{where}: public_table column {index}"
        if not isinstance(column, dict):
            errors.append(f"{label} must be an object")
            continue
        _check_keys(column, _COLUMN_KEYS, label, errors)
        field = column.get("field")
        field_ok = _is_str(field, 100) or (
            isinstance(field, list)
            and 1 <= len(field) <= MAX_COMBINED_FIELDS
            and all(_is_str(name, 100) for name in field)
        )
        if not _is_str(column.get("title"), 120) or not field_ok:
            errors.append(
                f"{label} needs a text title and a field (text, or a list of 1 to "
                f"{MAX_COMBINED_FIELDS} texts)"
            )
        if "value_labels" in column:
            _check_str_map(column["value_labels"], f"{label}: value_labels", errors)


def required_credential_keys(config: dict | None) -> set[str]:
    """The stored credential keys the targets' auth modes need."""
    needed: set[str] = set()
    for target in (config or {}).get("targets") or []:
        auth = target.get("auth") if isinstance(target, dict) else None
        mode = auth.get("mode") if isinstance(auth, dict) else None
        if mode == "bearer":
            needed.add("bearer_token")
        elif mode == "ed25519_signature":
            needed.add("signing_private_key")
    return needed


def validate_config(config: Any) -> list[str]:
    """Problems with an ``http_json`` ``config`` document (an empty list when valid)."""
    errors: list[str] = []
    if not isinstance(config, dict):
        return ["config must be an object"]
    _check_keys(config, _TOP_KEYS, "config", errors)
    timeout = config.get("http_timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 60:
        errors.append("http_timeout_seconds must be an integer from 1 to 60")
    targets = config.get("targets")
    if not isinstance(targets, list) or not 1 <= len(targets) <= MAX_TARGETS:
        errors.append(f"targets must be a list of 1 to {MAX_TARGETS} targets")
        return errors
    target_names: set[str] = set()
    check_names: set[str] = set()
    table_titles: set[str] = set()
    for index, target in enumerate(targets, start=1):
        where = f"target {index}"
        if not isinstance(target, dict):
            errors.append(f"{where} must be an object")
            continue
        _check_keys(target, _TARGET_KEYS, where, errors)
        name = target.get("name")
        if not _is_str(name, 120):
            errors.append(f"{where}: name is required text")
        elif name in target_names:
            errors.append(f"{where}: name {name[:40]!r} is used twice")
        else:
            target_names.add(name)
        allow_private = target.get("allow_private", False)
        if not isinstance(allow_private, bool):
            errors.append(f"{where}: allow_private must be true or false")
            allow_private = False
        url = target.get("url")
        if not _is_str(url, 2048):
            errors.append(f"{where}: url is required text")
        else:
            try:
                parts = urlsplit(url)
                parts.port  # noqa: B018 - raises ValueError for a bad port
            except ValueError:
                errors.append(f"{where}: url is not valid")
            else:
                scheme = parts.scheme.lower()
                if scheme != "https" and not (scheme == "http" and allow_private):
                    errors.append(f"{where}: url must be https (http only with allow_private true)")
                elif not parts.hostname:
                    errors.append(f"{where}: url has no host")
                elif parts.username is not None or parts.password is not None:
                    errors.append(f"{where}: url must not carry credentials")
        auth = target.get("auth", {"mode": "none"})
        if not isinstance(auth, dict):
            errors.append(f"{where}: auth must be an object")
        else:
            _check_keys(auth, _AUTH_KEYS, f"{where}: auth", errors)
            mode = auth.get("mode", "none")
            if mode not in AUTH_MODES:
                errors.append(f"{where}: auth.mode must be one of {', '.join(AUTH_MODES)}")
            elif mode == "ed25519_signature":
                key_id = auth.get("key_id")
                if not _is_str(key_id, 128) or any(c.isspace() or not c.isprintable() for c in key_id):
                    errors.append(f"{where}: auth.key_id is required text without spaces")
            elif "key_id" in auth:
                errors.append(f"{where}: auth.key_id applies to ed25519_signature only")
        checks = target.get("checks")
        if not isinstance(checks, list) or not 1 <= len(checks) <= MAX_CHECKS_PER_TARGET:
            errors.append(f"{where}: checks must be a list of 1 to {MAX_CHECKS_PER_TARGET} checks")
        else:
            for check_index, check in enumerate(checks, start=1):
                _validate_check(check, f"{where}: check {check_index}", errors, check_names)
        if "public_table" in target:
            _validate_public_table(target["public_table"], where, errors, table_titles)
    return errors


def validate_settings(config: Any, credential_mode: str, credential_keys: set[str] | frozenset[str],
                      signing_private_key: Any = None) -> list[str]:
    """Problems with a full ``http_json`` setup: the config, and the credentials its auth modes need.

    ``credential_keys`` names the credential keys that are stored (or are about
    to be); ``signing_private_key``, when given, is parsed as an Ed25519 key.
    """
    errors = validate_config(config)
    if errors:
        return errors
    unknown = set(credential_keys) - set(CREDENTIAL_KEYS)
    if unknown:
        errors.append("credentials hold unknown keys; use bearer_token and signing_private_key only")
    missing = required_credential_keys(config) - set(credential_keys)
    if missing:
        if credential_mode != "access_keys":
            errors.append("auth modes bearer and ed25519_signature need credential mode access_keys")
        for key in sorted(missing):
            errors.append(f"the credential {key} is required by a target's auth mode")
    if signing_private_key is not None:
        try:
            load_signing_key(signing_private_key)
        except ValueError as exc:
            errors.append(str(exc))
    return errors


# ----- document helpers --------------------------------------------------

_MISSING = object()


def _walk(document: Any, path: list) -> Any:
    """The value at ``path`` (keys for objects, integers for lists), or ``_MISSING``."""
    current = document
    for part in path:
        if isinstance(current, dict) and isinstance(part, str) and part in current:
            current = current[part]
        elif (isinstance(current, list) and isinstance(part, int) and not isinstance(part, bool)
              and -len(current) <= part < len(current)):
            current = current[part]
        else:
            return _MISSING
    return current


def _json_equal(a: Any, b: Any) -> bool:
    """Equality where booleans differ from numbers (``False != 0``)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, (dict, list)) or isinstance(b, (dict, list)):
        return False
    return a == b


def _contains(items: list, value: Any) -> bool:
    return any(_json_equal(item, value) for item in items)


def _clip(value: Any, limit: int = MAX_VALUE_CHARS) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _list_values(values: list, cap: int = MAX_LISTED_VALUES) -> str:
    shown = ", ".join(_clip(v) for v in values[:cap])
    return shown + (f" (+{len(values) - cap} more)" if len(values) > cap else "")


def _cell_text(value: Any, labels: dict | None) -> str:
    if value is None or value is _MISSING or isinstance(value, (dict, list)):
        return ""
    text = str(value).lower() if isinstance(value, bool) else str(value)
    if labels and text in labels:
        text = labels[text]
    return text[:MAX_CELL_CHARS]


def _column_value(item: Any, field: str | list[str]) -> Any:
    """An item's value for a column: one field, or several joined with ``|``.

    A list ``field`` lets ``value_labels`` key on a combination of fields, for
    example ``["provider", "account"]`` looks up ``"name|owner"``. A missing or
    non-scalar part makes the whole combined value missing.
    """
    if not isinstance(item, dict):
        return _MISSING
    if isinstance(field, str):
        return item.get(field, _MISSING)
    parts = []
    for name in field:
        part = item.get(name, _MISSING)
        if part is None or part is _MISSING or isinstance(part, (dict, list)):
            return _MISSING
        parts.append(str(part).lower() if isinstance(part, bool) else str(part))
    return "|".join(parts)


def build_public_table(spec: dict, document: Any) -> dict[str, Any]:
    """The ``detail["public_table"]`` for a target's ``public_table`` spec and fetched document."""
    columns = spec["columns"]
    items = _walk(document, spec["items_path"])
    rows: list[list[str]] = []
    if isinstance(items, list):
        for item in items[:MAX_TABLE_ROWS]:
            row = []
            for column in columns:
                value = _column_value(item, column["field"])
                row.append(_cell_text(value, column.get("value_labels")))
            rows.append(row)
    generated_at = document.get("generated_at") if isinstance(document, dict) else None
    return {
        "page": spec["page"],
        "title": spec["title"],
        "columns": [column["title"] for column in columns],
        "rows": rows,
        "generated_at": generated_at if isinstance(generated_at, str) else None,
    }


# ----- the collector -----------------------------------------------------


class _FetchError(Exception):
    """A fetch, authentication or parse failure; the message is safe to record."""


class HttpJsonCollector(BaseCollector):
    """Fetches JSON documents over HTTPS and checks them against the vendor list and expectations."""

    name = "http_json"
    required_permissions = HTTP_JSON_REQUIRED_PERMISSIONS
    credential_modes_supported = ["none", "access_keys"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._vendors: list | None = None

    # -- run --

    def run(self) -> list[CheckResult]:
        config = self.config.config or {}
        errors = validate_config(config) if config.get("targets") else ["no targets configured"]
        if errors:
            return [CheckResult(
                check_name="http_json_config",
                status="fail" if errors == ["no targets configured"] else "error",
                message="Invalid http_json configuration: " + "; ".join(errors[:5]),
            )]

        credentials: dict[str, Any] = {}
        if required_credential_keys(config) and self.config.credential_mode == "access_keys":
            try:
                credentials = decrypt_credentials(self.config.encrypted_credentials)
            except Exception:  # noqa: BLE001
                logger.exception("Failed to decrypt http_json credentials")
                return [CheckResult(
                    check_name="http_json_credentials",
                    status="error",
                    message="Credential decryption failed",
                )]

        timeout = int(config.get("http_timeout_seconds", DEFAULT_TIMEOUT_SECONDS))
        results: list[CheckResult] = []
        for target in config["targets"]:
            results.extend(self._run_target(target, credentials, timeout))
        return results

    def _run_target(self, target: dict, credentials: dict, timeout: int) -> list[CheckResult]:
        name = target["name"]
        checks = target["checks"]
        try:
            document, status_code = self._fetch(target, credentials, timeout)
        except _FetchError as exc:
            message = f"{name}: {exc}"
            return [
                CheckResult(
                    check_name=check["check_name"],
                    status="fail",
                    target_test_name=check.get("target_test_name"),
                    message=message,
                    detail={"target": name, "check_type": check["type"], "fetch_error": str(exc)},
                    evidence_description=f"{check['check_name']}: {message}",
                )
                for check in checks
            ]

        public_table = (
            build_public_table(target["public_table"], document) if target.get("public_table") else None
        )
        results = []
        for check in checks:
            if check["type"] == "values_in_vendor_list":
                status, message, detail = self._check_vendor_list(check, document)
            else:
                status, message, detail = self._check_expectations(check, document)
            detail.update({"target": name, "check_type": check["type"], "http_status": status_code})
            if public_table is not None:
                detail["public_table"] = public_table
            results.append(CheckResult(
                check_name=check["check_name"],
                status=status,
                target_test_name=check.get("target_test_name"),
                message=message,
                detail=detail,
                evidence_description=f"{check['check_name']}: {message}",
            ))
        return results

    # -- fetch --

    def _fetch(self, target: dict, credentials: dict, timeout: int) -> tuple[Any, int]:
        url = target["url"]
        auth = target.get("auth") or {"mode": "none"}
        mode = auth.get("mode", "none")
        headers: dict[str, str] = {"Accept": "application/json"}
        max_redirects = 3
        if mode == "bearer":
            token = credentials.get("bearer_token")
            if not isinstance(token, str) or not token:
                raise _FetchError("the bearer_token credential is not stored")
            headers["Authorization"] = f"Bearer {token}"
        elif mode == "ed25519_signature":
            pem = credentials.get("signing_private_key")
            if not pem:
                raise _FetchError("the signing_private_key credential is not stored")
            try:
                key = load_signing_key(pem)
            except ValueError:
                raise _FetchError("the stored signing_private_key is not a valid Ed25519 PEM key") from None
            headers.update(signature_headers(key, auth["key_id"], url))
            # A redirect would carry the signature to a path it does not cover.
            max_redirects = 0

        response = None
        try:
            response = safe_get(
                url,
                headers=headers,
                timeout=timeout,
                allow_private=target.get("allow_private") is True,
                max_redirects=max_redirects,
                stream=True,
            )
            status_code = response.status_code
            if not 200 <= status_code < 300:
                raise _FetchError(f"HTTP {status_code}")
            content_type = (response.headers.get("Content-Type") or "").lower()
            if "json" not in content_type:
                raise _FetchError("the response is not JSON")
            declared = response.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
                raise _FetchError("the response is larger than 1 MiB")
            body = bytearray()
            for chunk in response.iter_content(chunk_size=65536):
                body.extend(chunk)
                if len(body) > MAX_BODY_BYTES:
                    raise _FetchError("the response is larger than 1 MiB")
        except _FetchError:
            raise
        except UnsafeURLError as exc:
            raise _FetchError(str(exc)[:200]) from None
        except requests.RequestException as exc:
            raise _FetchError(f"request failed ({type(exc).__name__})") from None
        except Exception as exc:  # noqa: BLE001
            raise _FetchError(f"request failed ({type(exc).__name__})") from None
        finally:
            if response is not None:
                release(response)
        try:
            return json.loads(bytes(body).decode("utf-8")), status_code
        except (ValueError, RecursionError):
            raise _FetchError("the response is not valid JSON") from None

    # -- checks --

    def _vendor_snapshot(self) -> list:
        if self._vendors is None:
            self._vendors = read_snapshot(Vendor.query.order_by(Vendor.name))
        return self._vendors

    def _check_vendor_list(self, check: dict, document: Any) -> tuple[str, str, dict]:
        items = _walk(document, check["items_path"])
        if not isinstance(items, list):
            return "fail", "No items found at the configured items_path", {"items_checked": 0}
        where_filter = check.get("where") or {}
        if where_filter:
            items = [
                item for item in items
                if isinstance(item, dict)
                and all(k in item and _json_equal(item[k], v) for k, v in where_filter.items())
            ]
        if not items:
            return "fail", "No items to check at the configured items_path (after where)", {"items_checked": 0}
        try:
            vendors = self._vendor_snapshot()
        except Exception:  # noqa: BLE001
            logger.exception("Failed to query vendors")
            return "error", "The vendor list could not be read", {}
        require_subprocessor = check.get("require_subprocessor") is True
        approved = {
            (v.name or "").strip().lower()
            for v in vendors
            if (v.status or "").lower() in ACTIVE_VENDOR_STATUSES
            and (v.is_subprocessor or not require_subprocessor)
        }
        value_map = check.get("value_map") or {}
        allowed = set(check.get("allowed_values") or [])
        field = check["field"]
        offending: list[str] = []
        for item in items:
            raw = item.get(field, _MISSING) if isinstance(item, dict) else _MISSING
            if not isinstance(raw, str):
                offending.append("(missing)" if raw is _MISSING else _clip(raw))
                continue
            mapped = value_map.get(raw, raw)
            if raw in allowed or mapped in allowed or mapped.strip().lower() in approved:
                continue
            offending.append(raw)
        distinct = list(dict.fromkeys(offending))
        scope = "active subprocessor vendors" if require_subprocessor else "active vendors"
        detail: dict[str, Any] = {"items_checked": len(items), "offending_values": [_clip(v) for v in distinct[:MAX_LISTED_VALUES]]}
        if distinct:
            return ("fail",
                    f"{len(distinct)} value(s) of {_clip(field)} are not {scope}: {_list_values(distinct)}",
                    detail)
        return "pass", f"All {len(items)} item(s) name {scope} or allowed values", detail

    def _check_expectations(self, check: dict, document: Any) -> tuple[str, str, dict]:
        expects = check["expect"]
        failures: list[str] = []
        for expect in expects:
            problem = _expectation_problem(expect, document)
            if problem:
                failures.append(problem)
        detail = {"expectations_checked": len(expects), "expectations_failed": len(failures)}
        if failures:
            shown = "; ".join(failures[:MAX_LISTED_VALUES])
            more = f" (+{len(failures) - MAX_LISTED_VALUES} more)" if len(failures) > MAX_LISTED_VALUES else ""
            return "fail", f"{len(failures)} of {len(expects)} expectation(s) failed: {shown}{more}", detail
        return "pass", f"All {len(expects)} expectation(s) hold", detail


def _expectation_problem(expect: dict, document: Any) -> str | None:
    """Why ``expect`` does not hold for ``document``, or None when it holds."""
    path = expect["path"]
    label = ".".join(str(p) for p in path) or "(document)"
    label = _clip(label, 100)
    actual = _walk(document, path)
    if "exists" in expect:
        present = actual is not _MISSING
        return None if present == expect["exists"] else f"{label} {'is missing' if not present else 'is present'}"
    if actual is _MISSING:
        return f"{label} is missing"
    if "equals" in expect:
        if _json_equal(actual, expect["equals"]):
            return None
        return f"{label} is {_clip(actual)}, expected {_clip(expect['equals'])}"
    if "subset_of" in expect:
        if not isinstance(actual, list):
            return f"{label} is not a list"
        extra = [v for v in actual if not _contains(expect["subset_of"], v)]
        return None if not extra else f"{label} holds unexpected value(s): {_list_values(extra)}"
    wanted = expect["contains"]
    if isinstance(actual, list):
        return None if _contains(actual, wanted) else f"{label} does not contain {_clip(wanted)}"
    if isinstance(actual, str) and isinstance(wanted, str):
        return None if wanted in actual else f"{label} does not contain {_clip(wanted)}"
    if isinstance(actual, dict) and isinstance(wanted, str):
        return None if wanted in actual else f"{label} does not contain the key {_clip(wanted)}"
    return f"{label} cannot hold {_clip(wanted)}"
