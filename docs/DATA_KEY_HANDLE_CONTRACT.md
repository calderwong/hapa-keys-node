# Opaque evidence data-key contract

Hapa Keys owns per-run AES-256-GCM evidence keys. Callers receive only opaque
`hapa-data-key:<32 lowercase hex>` handles, public lifecycle metadata, encrypted
envelopes, and destruction tombstones. No route accepts, returns, backs up, or
logs raw data-key bytes.

This is the native custody boundary for Hapa Red Team evidence. Hapa Crypto is
the loopback facade; Red Team must not call legacy raw-key encryption routes.

## Authenticated API

All routes require `Authorization: Bearer <Hapa Keys token>` and JSON bodies.

| Method | Route | Purpose |
|---|---|---|
| POST | `/v2/data-key-handles/create` | Create one non-exportable key for an exact run/principal/purpose/classification. |
| POST | `/v2/data-key-handles/public` | Read public custody and lifecycle metadata. |
| GET | `/v2/data-key-handles/{handle}` | Equivalent public lookup. |
| POST | `/v2/data-key-handles/encrypt` | Encrypt bounded evidence with canonical, run-bound AAD. |
| POST | `/v2/data-key-handles/decrypt` | Decrypt and append an access receipt while custody is active. |
| POST | `/v2/data-key-handles/destroy` | Terminally delete material and preserve a non-secret tombstone. |

Create request:

```json
{"classification":"restricted","label":"Run evidence","principal_id":"avatar-scribe","purpose":"red-team.evidence","request_id":"create-run-001","retention_days":30,"run_id":"run-001"}
```

Create is idempotent only when the request ID and the full run/principal/policy
contract match. `(run_id, purpose, classification)` is unique. Conflicts return
`409`; they never mint a second key silently.

## Associated-data contract

Every encrypt and decrypt request carries canonical Base64 for this exact JSON
shape (`hapa.evidence.aad.v1`):

```json
{"artifact_id":"artifact-001","classification":"restricted","content_sha256":"<64 lowercase hex>","principal_id":"avatar-scribe","run_id":"run-001","schema":"hapa.evidence.aad.v1","scope_grant_id":"grant-001"}
```

Keys checks the run, principal, classification, and plaintext digest against
custody metadata. A changed grant, artifact, actor, classification, content, or
AAD spelling fails authentication or policy. AAD is signed neither by this API
nor promoted as authority; the evidence manifest/checkpoint signer owns that
separate provenance claim.

Encrypt request fields are `handle`, `request_id`, `principal_id`,
`plaintext_base64`, `plaintext_sha256`, and `aad_base64`. The response schema is
`hapa-data-key-encryption/v1` and contains ciphertext, 96-bit nonce, 128-bit tag,
digests, handle, run, principal, request, algorithm, and issue time. The nonce is
deterministically derived under the secret data key from the unique request ID,
handle, AAD digest, and plaintext digest. Exact replay reproduces the same
envelope; a conflicting replay fails closed.

Decrypt supplies the same handle/principal/AAD/digest plus ciphertext, nonce,
tag, and a new request ID. Success returns `hapa-data-key-decryption/v1` and
persists only a bounded access receipt—not plaintext.

## Bounds and lifecycle

- Algorithm: AES-256-GCM.
- Plaintext/ciphertext: at most 8 MiB per operation.
- Entire HTTP request body: at most 12 MiB before JSON decoding; duplicate or
  invalid `Content-Length` and unknown request fields fail closed.
- Canonical AAD: at most 64 KiB, no floats, duplicate keys, or alternate JSON
  spelling.
- Classification: `internal`, `confidential`, or `restricted`.
- Retention: 1–3650 days; expired handles cannot encrypt or decrypt.
- Principal/run identifiers: bounded safe identifiers.
- Keychain is the macOS default. The explicit `aes-gcm-file` test/local fallback
  stores only wrapped material and uses a separate mode-`0600` master key. Its
  confirmed logical deletion is not evidence of forensic erasure from SQLite
  WAL/history, snapshots, backups, or storage media; production erasure
  acceptance requires a live Keychain (or stronger custody backend) proof.

Create first commits a non-secret `create_pending` reservation, then stores and
reads back the generated key before activating the handle. A crash before
activation therefore leaves recoverable metadata rather than orphaned material;
an exact retry resumes the same handle.

Encrypt, decrypt, and destroy share a mode-`0600`, owner-checked, cross-process
lifecycle lock. This makes terminal deletion linearizable with custody use and
the operating system releases the lock if a process dies.

Destroy is a two-phase, retryable terminal operation. The handle becomes
`destroy_pending` before backend deletion; only a confirmed backend delete sets
`status=destroyed` and `material_destroyed=true`. The tombstone retains reason,
time, policy metadata, and handle but no material. Ciphertext can be called
cryptographically erased only after that owner result and only when no other
copy of the key exists.

The `hapa-data-key:` namespace is rejected by all legacy value routes, including
authenticated `GET /v1/keys/{service}/value`.

## Failure behavior

- `400`: malformed, non-canonical, oversized, digest/AAD, tag, or policy field.
- `401`: missing/invalid bearer token.
- `403`: reserved namespace used through a legacy value route.
- `404`: unknown handle.
- `409`: replay conflict, actor/AAD mismatch, expired/pending/destroyed custody.
- `503`: custody backend unavailable or deletion could not be confirmed.
- `413`: request body exceeds the transport ceiling.
- `422`: request shape/type failure. Validation responses never echo rejected
  input, because it may contain attempted raw key material or evidence.

Verification:

```bash
.venv/bin/python -m pytest -q tests/test_data_keys.py
```
