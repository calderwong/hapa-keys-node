# Hapa Keys Node Agent Guide

## Node Role

`hapa-keys-node` is the local, loopback-first key-management node for Hapa. It centralizes provider keys and local service tokens so adjacent nodes do not scatter secrets through `.env` files, scripts, browser state, or docs.

## Source Of Truth

- `README.md` defines the API, CLI, env vars, auth behavior, and storage paths.
- `hapa_keys_node/` owns the FastAPI service, CLI commands, config, and SQLite-backed key store.
- `tests/` covers service behavior.
- `web/index.html` is the local key-management UI.
- `SECURITY.md` defines pre-publication secret checks.
- `Makefile` contains install, test, and start helpers.

## Safe Edit Boundaries

- Keep the default bind host on `127.0.0.1`.
- Keep query-string token auth disabled unless the operator explicitly enables it for a local test.
- Never commit `.node_token`, `.env`, SQLite key stores, runtime JSON markers, logs, provider keys, credential JSON, or raw key values in fixtures.
- Do not print raw stored key values in health, capability, list, docs, screenshots, or smoke output.
- Preserve metadata/value separation: unauthenticated and list endpoints should reveal presence/status, not secret values.
- Treat `hapa-key:` as a permanently non-exportable namespace. Private handle material may exist only in the selected custody backend and transient signing memory; never add a raw-value, backup-response, debug, or migration export path.
- Treat `hapa-data-key:` as a permanently non-exportable evidence-key namespace. Preserve exact run/principal/classification/AAD binding, bounded payloads, access receipts, expiry, two-phase terminal destruction, and the rule that `material_destroyed=true` is set only after the custody backend confirms deletion.
- Preserve canonical-payload bounds, purpose separation, request-ID replay conflict checks, rotation lineage, and revoked-key trust semantics on every `/v2/key-handles/*` change.

## Hapa Connectivity

- Reads provider key values from authenticated CLI/API calls or approved environment fallbacks.
- Produces stored key metadata, authenticated key retrieval, health, capabilities, and key-management UI state.
- Related nodes: `hapa-crypto-node`, `hapa-mlx-station`, `hapa-luminastem-station`, `hapa-telemetry-node`, and Overwatch operations.
- The repo should publish source, docs, tests, and tiny placeholders only. Durable key stores belong in local private storage, not `hapa-vault` transfer batches.

## Completion Commit Protocol

- A source or documentation task is not complete until its intended changes are verified and recorded in a focused commit.
- Before committing, inspect the worktree and staged diff, then stage only the files intended for the task.
- Never commit credentials, runtime databases, logs, generated media, build outputs, private payloads, or workstation-specific absolute paths.
- Use a focused commit message, preserve the repository's configured identity, and never rewrite global Git identity settings.
- A commit does not authorize a push, merge, deployment, or other external action; those require the task's explicit authority.
- If required verification fails, the task is not complete: keep the failure visible and report the blocker.

## Verification

```bash
python3 -m compileall hapa_keys_node tests
make test
python -m hapa_keys_node health
```

Before public release, run a tracked secret-path scan and inspect history if any credential-like filename has ever been committed.
