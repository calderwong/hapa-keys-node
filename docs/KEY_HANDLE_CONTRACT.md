# Hapa key-handle custody contract

Hapa Keys Node is the private-material owner. Hapa Crypto Node is the authenticated cryptographic facade. Callers such as Hapa Red Team use Hapa Crypto and pass only an opaque `hapa-key:<32 lowercase hex>` handle; private signing material never crosses either HTTP boundary.

## Trust boundary

```text
Hapa Red Team -> Hapa Crypto :8736 -> Hapa Keys :8733 -> macOS Keychain
                     handle + canonical JSON only       private material stays here
```

Both services bind loopback by default and require their own bearer token. Hapa Crypto accepts only a loopback `http` URL for Hapa Keys and never forwards either bearer token in a response or error.

## Routes

All requests are JSON and authenticated.

| method | path | purpose |
| --- | --- | --- |
| `POST` | `/v2/key-handles/create` | Generate an Ed25519 identity under non-exportable custody. |
| `POST` | `/v2/key-handles/public` | Resolve public metadata by handle. |
| `POST` | `/v2/key-handles/sign` | Sign a canonical scope, receipt, or provenance document. |
| `POST` | `/v2/key-handles/verify` | Verify the bound signature envelope. |
| `POST` | `/v2/key-handles/rotate` | Create the next handle version and retire old signing material. |
| `POST` | `/v2/key-handles/revoke` | Revoke a handle and remove its signing material. |

Create request:

```json
{"identity_id":"avatar:sentinel","label":"Sentinel scope signer","purpose":"red-team.scope-signing"}
```

Sign request:

```json
{"actor_id":"avatar:sentinel","canonical_payload_base64":"<base64 of exact canonical JSON>","expires_at":"2026-07-13T05:00:00Z","handle":"hapa-key:<opaque>","purpose":"red-team.scope-signing","request_id":"scope-run-001"}
```

The sign response contains public identity metadata, `issued_at`, `payload_sha256`, `signature_base64`, and `signed_envelope_base64`. It never contains private material. Verification takes the sign request fields plus the returned `issued_at` and `signature_base64`; its `valid` field reports cryptographic validity while `trusted` also applies expiry and revocation state.

## Canonical payload

`hapa-canonical-json/v1` is UTF-8 JSON serialized with lexicographically sorted object keys, no insignificant whitespace, no duplicate keys, no floating-point values, and a maximum encoded payload size of 65,536 bytes. The Base64 spelling must also be canonical. The signature envelope binds:

- handle, identity, key version, and purpose;
- requesting actor and globally unique request ID;
- issue time and optional expiry;
- the exact canonical payload bytes and schema.

Reusing a request ID with the exact same fields returns the existing deterministic receipt. Reusing it with any changed field returns `409`.

## Rotation and revocation

Only an active handle can sign. Rotation creates a new opaque handle and increments the key version; the old private material is removed. Historical signatures from a rotated handle can still be cryptographically valid. Revocation also removes signing material, and verification then reports `valid: true` only for an intact historical signature but `trusted: false`.

## Adapter configuration

Hapa Crypto resolves its Hapa Keys dependency from:

- `HAPA_KEYS_NODE_URL` (default `http://127.0.0.1:8733`);
- `HAPA_KEYS_NODE_TOKEN`, or a local token file referenced by `HAPA_KEYS_NODE_TOKEN_FILE` / `HAPA_KEYS_NODE_ROOT`.

If custody or authentication is unavailable, the facade fails closed with `503`. It never falls back to caller-supplied private material.
