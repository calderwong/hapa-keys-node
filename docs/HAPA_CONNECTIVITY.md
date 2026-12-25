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

- Source-safe docs, schemas, manifests, or small fixtures without keys or runtime data.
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

## What goes to GitHub

Code and documentation always sync, at once and without a question, to a public home as well as to a private one. Runtime
databases, WAL/SHM files, tokens, generated media, model weights, logs, app bundles and vault exports are data: they stay out of
Git unless `.hapa/sync.json` says otherwise, and are represented by pointers or rebuild instructions. The rule: [Code, documentation and data](https://github.com/calderwong/hapa/blob/main/docs/CODE_DOCS_AND_DATA.md).

## Safe Next Commands

- `git status --short`
- `git push` after every commit

## Verification

Run the fastest local checks that exist for this repo before a commit:

```bash
git status --short
python -m compileall .
```

<!-- HAPA-CONNECTIVITY-DOC:END -->
