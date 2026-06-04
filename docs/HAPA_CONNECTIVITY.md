<!-- HAPA-CONNECTIVITY-DOC:BEGIN -->
# Hapa Connectivity

Generated: 2026-06-03T23:17:21.544Z

This file is a publication-safe cross-link for humans and AIs. It describes how this repo fits into the Hapa system without embedding private local paths, secrets, heavy assets, DB payloads, or generated media.

## Identity

- Node id: `hapa-keys-node`
- Repo name: `hapa-keys-node`
- Hapa system group: `nodes/trust` (Nodes / Trust)
- Target assembly path: `hapa-system/nodes/trust/hapa-keys-node`
- Link mode: `local_workspace_pointer_until_remote_exists`

## Role

This node handles trust, keys, crypto, or authorization boundaries; local secrets must stay outside public source.

## Reads From

- Hapa ecosystem docs and node manifests.
- Wiki pages or operations docs when this node needs canonical human context.
- Second Brain relation exports or memory summaries when this node needs durable recall.
- Operator-provided secrets through environment variables or local ignored files.

## Writes To

- Source-safe docs, schemas, manifests, or small fixtures that can pass publication preflight.
- Verification artifacts or public key metadata, not private keys or tokens.

## Related Hapa Nodes

| Node | Relationship |
| --- | --- |
| `hapa` | Front door and ecosystem map. |
| `Hapa_Worldbuilding_Wiki` | Canonical wiki and operations knowledge. |
| `hapa_second_brain` | Durable memory, SQLite relation exports, and recall surface. |
| `hapa-overwatch-kanban` | Append-only project board and event protocol. |
| `hapa-quest-keeper` | Consolidated Quest board overview and board coverage audit. |
| `hapa-crypto-node` | Shares the Nodes / Trust module group. |

## Shared Control Surfaces

- `hapa`: front door, operator map, and ecosystem entry point.
- `Hapa_Worldbuilding_Wiki`: canonical human-readable lore, operations, and node documentation.
- `hapa_second_brain`: durable memory, relation exports, and local-first recall surface.
- `hapa-overwatch-kanban`: append-only board/event protocol for node work.
- `hapa-quest-keeper`: consolidated board overview and app coverage audit.
- `$HAPA_VAULT_ROOT`: private companion root for heavy assets, runtime DBs, generated media, and relation exports.

## Publication Boundary

- Publication strategy: `prepublish_secret_filename_review_required`
- Publication wave: `wave_2_small_dirty_no_remote`
- Current assembly gate: `local_pointer_after_review`

Source code, docs, schemas, and tiny fixtures are Git candidates after preflight. Runtime DBs, WAL/SHM files, local tokens, generated media, model weights, logs, app bundles, and vault exports stay out of public Git and should be represented by pointer manifests or rebuild instructions.

## Open Gates

- Review 4 dirty working-tree entries before pinning.
- Choose GitHub owner, repo name, and private/public visibility before remote creation.

## Safe Next Commands

- `git status --short`
- `Commit only intentional docs/source changes after reviewing the dirty worktree.`
- `Choose GitHub owner, repo name, and private/public visibility before remote creation.`
- `Run gitleaks/history scan before public release.`
- `Do not move repos, create remotes, push, purge, copy heavy assets, or rewrite history without the matching approval gate.`

## Verification

Run the fastest local checks that exist for this repo before publication or assembly:

```bash
git status --short
python -m compileall .
```

<!-- HAPA-CONNECTIVITY-DOC:END -->
