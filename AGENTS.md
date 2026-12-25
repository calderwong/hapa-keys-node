# Hapa Keys Node Agent Guide

<!-- HAPA_ECOSYSTEM_AGENT_CONTEXT_START -->
## Ecosystem stage and claim discipline

- Treat this repository's Hapa-facing work as **First Pass / Prototype Stage** unless the owning docs explicitly declare a narrower, evidence-backed maturity for the capability in scope. Never imply a general stability, compatibility, availability, support, or production-readiness guarantee.
- `Core` means important to current ecosystem operation, not production-ready. Preserve explicit local states such as released, verified, MVP, scaffold, deprecated, or archive/reference, and keep each claim bounded to its evidence.
- Use Hapa as an artist kit: apps/nodes are work surfaces or specialized paints, Cards/Decks are reusable swatches and recipes, agents are paintbrushes, and protocols keep the canvas attributable and reversible. Begin from the nearest existing app, Card, agent pattern, or protocol as a jump-off point; inspect it, adapt it, verify it, and write useful evidence back.
- Preserve origin ownership, custody, authority, privacy, licenses, upstream attribution, and lineage. Hapa presence or integration never transfers upstream ownership.
- The open invite to for-profit and nonprofit teams is exploratory. Do not imply partnership, endorsement, acceptance, compatibility, decentralization, funding, nonprofit status, commerce capability, or commercial terms without separate evidence and explicit human approval.
- Canonical guidance: `$HAPA_FRONT_DOOR_ROOT/docs/ECOSYSTEM_STAGE_AND_PARTICIPATION.md` ([public copy](https://github.com/calderwong/hapa/blob/main/docs/ECOSYSTEM_STAGE_AND_PARTICIPATION.md)).
<!-- HAPA_ECOSYSTEM_AGENT_CONTEXT_END -->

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
- Push what you commit, at once. Code and documentation always sync to this repository's home on GitHub, public or private, and nobody asks Calder about it. Data that a running copy made follows `.hapa/sync.json`; without a rule it stays. Keys never go. Never force. The rule: [Code, documentation and data](https://github.com/calderwong/hapa/blob/main/docs/CODE_DOCS_AND_DATA.md).
- If required verification fails, the task is not complete: keep the failure visible and report the blocker.

## Verification

```bash
python3 -m compileall hapa_keys_node tests
make test
python -m hapa_keys_node health
```

Before a commit, look for credential-like files: a key never goes into Git.


## New Application Build Gate

Whenever an agent picks up, resumes, or receives a handoff for a new application build task, it MUST complete this gate before implementation:

1. Re-read `$HAPA_FRONT_DOOR_ROOT/docs/HAPA_PROTOCOL_STANDARDS.md` on every pickup, resume, or handoff; a prior task review does not carry forward.
2. Confirm the intended app root and repository boundary. Every new standalone app MUST be initialized as its own Git repository before implementation files are created. If the app intentionally belongs in a monorepo, verify that the app path is tracked by that repository before implementation; do not create an accidental nested repository.
3. Inspect `git status --short --branch`, then establish or update the app README and `AGENTS.md` so Hapa standards remain visible inside the repository.
4. Record the standards review and verified repository root in the task, handoff, session note, or append-only board evidence.
