# Security and secret handling

<!-- HAPA_GITHUB_SECRET_SAFETY -->

This repository should be pushed to GitHub only after local secret checks pass. Do not commit real `.env` files, private keys, access tokens, API keys, local runtime tokens, database sidecars, or credential JSON.

Allowed examples: `.env.example`, `.env.sample`, `.env.template`, and documentation containing placeholder values only. Store live values in local untracked files or GitHub Actions secrets.

Before publishing, run:

```bash
git status --short
git ls-files | grep -Ei '(^|/)(\.env($|\.)|\.node_token$|.*\.pem$|.*\.key$|id_rsa|id_ed25519|.*credentials\.(json|yaml|yml|toml|ini)|.*secrets\.(json|yaml|yml|toml|ini))'
```

If a real credential was ever committed, rotate the credential and rewrite history before making the repository public.

## Non-exportable key handles

The `hapa-key:` namespace is reserved for Ed25519 identities whose signing material is never returned by API, CLI, health, capability, error, or documentation surfaces. On macOS, signing material is held in Keychain. The explicit `aes-gcm-file` fallback is intended for isolated local/test operation and uses a mode-`0600` master-key file plus AES-GCM ciphertext; it is weaker than hardware-backed or user-presence-enforced Keychain custody and should be treated accordingly.

All handle routes remain bearer-authenticated and the node remains loopback-bound by default. Signatures are over a domain-separated canonical envelope, not arbitrary bytes. Payloads are exact canonical JSON, limited to 64 KiB, and bound to identity, purpose, actor, request ID, key version, issue time, and optional expiry. Rotation and revocation remove signing material while public metadata remains available for historical verification.

Generated node-token files are created atomically with exclusive, no-symlink,
owner-only semantics. Existing token files are accepted only as regular files
owned by the current user and are tightened to mode `0600` before use.

Evidence data-key creation uses a durable pending reservation before material is stored, so crash recovery cannot lose the only reference to a custody object. Encrypt, decrypt, and terminal destroy are serialized by a crash-releasing local lifecycle lock. Destruction remains pending until the backend independently confirms the handle is absent; only then may the tombstone claim `material_destroyed=true`. API request bodies are capped before decoding, unknown fields are rejected, and validation errors do not echo rejected input.

For the encrypted SQLite fallback, `material_destroyed=true` proves logical
absence from the active custody backend, not forensic erasure from WAL history,
snapshots, SSD remanence, or backups. Production erasure acceptance therefore
requires a live proof against the macOS Keychain backend (or a stronger external
custody backend) plus confirmation that no independent key copy exists.
