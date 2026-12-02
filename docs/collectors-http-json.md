# The `http_json` collector

The `http_json` collector fetches JSON documents over HTTPS from the APIs an organisation lists, checks each document, and records one result per check. A target can also publish a table of its data on a public page. Configure it under **Evidence Collectors** in the admin UI or with `POST /api/collectors/http_json/configure`.

## Configuration

The non-secret `config` document:

```json
{
  "http_timeout_seconds": 10,
  "targets": [
    {
      "name": "AI endpoint inventory",
      "url": "https://api.example.test/inventory",
      "auth": {"mode": "ed25519_signature", "key_id": "portal-key-1"},
      "allow_private": false,
      "checks": [
        {"type": "values_in_vendor_list",
         "check_name": "Endpoint providers are approved",
         "target_test_name": "Providers are approved subprocessors",
         "items_path": ["endpoints"], "field": "provider",
         "value_map": {"example-ai": "Example AI Inc."},
         "allowed_values": ["own-host.example.test"],
         "require_subprocessor": true},
        {"type": "expectations",
         "check_name": "Retention parameters are sent",
         "target_test_name": "Retention parameters are sent",
         "expect": [
           {"path": ["retention_parameters", "chat", "store"], "equals": false},
           {"path": ["apis_used"], "subset_of": ["chat", "embeddings"]}
         ]}
      ],
      "public_table": {
        "page": "ai_transparency",
        "title": "AI endpoints in production",
        "items_path": ["endpoints"],
        "columns": [
          {"title": "Feature", "field": "feature_label"},
          {"title": "Provider", "field": "provider", "value_labels": {"example-ai": "Example AI"}}
        ]
      }
    }
  ]
}
```

Saving validates the whole document and answers 400 (API) or flashes the problems (admin) when it is invalid:

- `targets`: 1 to 20 targets with unique names; `checks`: 1 to 20 per target with unique `check_name`s across the configuration.
- `url` is `https`; `http` is accepted only with `"allow_private": true`. A URL carries no credentials.
- `auth.mode` is `none`, `bearer` or `ed25519_signature`; the mode's stored credential must be present, and `ed25519_signature` needs `auth.key_id`.
- Each `expect` entry has a `path` and exactly one of `equals`, `subset_of`, `contains`, `exists`.
- `public_table.page` is one of the pages the portal renders (`ai_transparency`); `public_table.title` is unique across the configuration.
- Unknown keys are rejected.

## Fetching

Requests are `GET`, sent through the portal's guarded HTTP client: private, loopback, link-local and metadata addresses are refused (unless `allow_private` admits private and loopback ones), redirects are re-checked, and no proxy is used. The response must be status 2xx, a JSON content type and at most 1 MiB. A failed fetch, a non-JSON or oversized body or an authentication problem fails every check of that target with a message naming the cause; credentials, request headers and the response body never appear in a message or detail.

## Authentication

| Mode | Credential (stored encrypted, write-only) | Request |
|---|---|---|
| `none` | none | no authentication header |
| `bearer` | `bearer_token` | `Authorization: Bearer <token>` |
| `ed25519_signature` | `signing_private_key` (unencrypted PKCS#8 PEM Ed25519 key) | three signature headers, below |

Credentials need the credential mode `access_keys`. The configure page shows the public key derived from a stored signing key (raw 32 bytes, standard base64) so it can be registered with the API; the private key is never displayed.

### Request signing (`ed25519_signature`)

Headers:

- `X-Signature-Key-Id`: the configured `auth.key_id`.
- `X-Signature-Timestamp`: integer Unix seconds (UTC), as decimal text.
- `X-Signature`: standard base64, with padding, of the 64-byte Ed25519 signature.

The signed message, UTF-8 bytes:

```
{timestamp}\n{METHOD}\n{path}{?raw_query}\n{sha256_hex(body)}
```

`METHOD` is upper case (`GET`); `path` is the URL path exactly as sent, `/` for an empty path; `?raw_query` is present only when the URL has a query, written as sent; `body` is the raw request body (empty for `GET`, so the digest is `e3b0c442...b855`). A verifier recomputes the message from the request it received, verifies the signature with the public key registered for the key id, accepts a timestamp within a short window (for example 300 seconds) of its own clock, and refuses a signature it has already seen inside that window. Redirects are not followed for signed requests.

## Checks

Each check yields one result with status `pass` or `fail`, linked to the test named by `target_test_name`.

**`values_in_vendor_list`** reads the list at `items_path`; an empty or missing list fails. The optional `where` object (at most 10 text keys to scalar values, for example `{"key_owner": "platform"}`) limits the check to items whose fields equal those values; other items are ignored by the check and still appear in the public table, and a `where` that matches no item fails. Each item's `field` value, after `value_map` (raw value to vendor name), must equal (case-insensitively) the name of a portal Vendor whose status is `active` and, with `require_subprocessor`, whose `is_subprocessor` is true, or must appear in `allowed_values` (raw or mapped). A missing or non-text value is offending. The failure message lists up to 10 distinct offending values.

**`expectations`** evaluates every `expect` entry against the document. A `path` is a list of object keys (text) and list indexes (integers). A missing path fails, except `exists: false`. `equals` compares JSON values, booleans differing from numbers; `subset_of` needs a list whose every element is in the given list; `contains` finds an element in a list, a substring in text or a key in an object; `exists` is true or false.

## Public table

When a target has `public_table` and the fetch succeeded, every result of the target carries `detail["public_table"]`:

```json
{"page": "ai_transparency", "title": "...", "columns": ["Feature", "Provider"],
 "rows": [["Chat", "Example AI"]], "generated_at": "2026-12-02T18:00:00Z"}
```

A column's `field` is one field name, or a list of 1 to 3 field names whose values are joined with `|` (for example `["provider", "account"]` gives `example-ai|owner`), so `value_labels` can key on a combination; a missing or non-scalar part leaves the cell empty. Cells are plain text: a column's `value_labels` map the field's text to a label, a missing or non-scalar value is an empty cell, booleans are `true` or `false`. A table holds at most 500 rows. `generated_at` is the document's top-level `generated_at` when it is text, else `null`. No other key of a result's detail is public.
