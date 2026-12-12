# Hapa Keys Node

[Interface coverage and verification](docs/FEATURE_PARITY.md)

<!-- HAPA_ECOSYSTEM_CONTEXT_START -->
## Hapa ecosystem context

Unless this repository explicitly declares a narrower, evidence-backed maturity for a particular capability, treat its Hapa-facing work as **First Pass / Prototype Stage**. Interfaces and workflows may change. There is no general promise of stability, compatibility, uptime, production support, or fitness for a particular use. A label such as **Core** describes current ecosystem importance, not production readiness; a declared release, verified state, MVP, scaffold, or archive status applies only to the named surface and supporting evidence.

Use Hapa as an artist kit. Apps and nodes are work surfaces or specialized paints; Cards and Decks are reusable swatches, recipes, constraints, and remembered techniques; agents are paintbrushes that apply and combine them; Hapa protocols keep the canvas attributable, bounded, and reversible. Start from the closest existing app, Card, agent pattern, or protocol as a **jump-off point**, adapt that pre-existing wisdom to the new problem, verify the result, and preserve source ownership, custody, licenses, attribution, and lineage.

Calder welcomes **for-profit and nonprofit teams and organizations** to suggest a clearly attributed ecosystem presence, service integration, public-interest pilot, connector, Card/Deck, agent route, or future decentralized-commerce experiment. This is an open invitation to explore, not a promise of partnership, acceptance, compatibility, decentralization, funding, commerce capability, or commercial outcome. Canonical guidance: `$HAPA_FRONT_DOOR_ROOT/docs/ECOSYSTEM_STAGE_AND_PARTICIPATION.md` ([public copy](https://github.com/calderwong/hapa/blob/main/docs/ECOSYSTEM_STAGE_AND_PARTICIPATION.md)).
<!-- HAPA_ECOSYSTEM_CONTEXT_END -->

Hapa Keys Node is a local, loopback-by-default key-management service for the Hapa node ecosystem. It provides a small FastAPI HTTP API, CLI helpers, and a browser UI for checking which external-service keys are configured without exposing those key values on public endpoints.

Verified from this repository:

- Python/FastAPI service package: `hapa_keys_node/`
- Browser UI served from `web/index.html` at `GET /`
- CLI entry points: `python -m hapa_keys_node ...` and local `./hapa-keys ...`
- Tests: `tests/test_app.py`
- Default bind: `127.0.0.1:8733`
- Default storage: SQLite at `data/hapa_keys_node.sqlite3` unless overridden
- Default auth token source: `HAPA_KEYS_NODE_TOKEN`, `HAPA_KEYS_NODE_TOKEN_FILE`, or generated `.node_token`
- Non-exportable Ed25519 custody: opaque `hapa-key:` handles under the authenticated `/v2/key-handles/*` API
- Default handle backend on macOS: Keychain; permission-bounded AES-GCM file custody is the explicit local fallback
- Non-exportable per-run AES-256-GCM evidence custody: opaque `hapa-data-key:` handles with canonical AAD, access receipts, expiry, and terminal destruction

Inferred ecosystem role: this node acts as a local secret/key registry for adjacent Hapa tools that need service credentials for providers such as Gemini, OpenAI, AIMLAPI, Firebase, or Revid. It should be treated as local infrastructure, not a public internet service, unless the operator explicitly changes bind/auth settings.

## Hapa links

- Global wiki vault: `${HAPA_SYSTEM_ROOT}/canon/wiki/hapa-worldbuilding-wiki/SOURCE`
- Repository note: `${HAPA_SYSTEM_ROOT}/canon/wiki/hapa-worldbuilding-wiki/SOURCE/Development/Nodes/Hapa Keys Node.md`
- Related wiki concepts: `[[Repository State Matrix]]`, `[[Second Pass Connections and Taxonomy]]`, `[[Hapa]]`, `[[Campfire Ritual]]`

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python -m hapa_keys_node start
```

Equivalent Makefile flow:

```bash
make venv
make install
make start
```

The CLI prints the base URL and tells you where the token is expected. If no token is provided by environment or file, the service generates one and persists it to `.node_token`.

## CLI commands

```bash
python -m hapa_keys_node start [--host 127.0.0.1] [--port 8733] [--daemon]
python -m hapa_keys_node stop
python -m hapa_keys_node status
python -m hapa_keys_node health [--base-url http://127.0.0.1:8733]
python -m hapa_keys_node capabilities --token <token>
python -m hapa_keys_node list --token <token>
python -m hapa_keys_node get <service> --token <token>
python -m hapa_keys_node get-value <service> --token <token> [--raw]
python -m hapa_keys_node set <service> --token <token> [--value <secret>]
python -m hapa_keys_node delete <service> --token <token>
python -m hapa_keys_node self-test --token <token>
```

`./hapa-keys ...` is a local wrapper around the same CLI module.

## API surface

Public endpoints:

- `GET /` — HTML UI from `web/index.html`
- `GET /health` — returns service name, API version, UTC time, stored-key count, and environment-configured-key count

Bearer-authenticated endpoints:

- `GET /capabilities` — service/API metadata and feature flags
- `GET /v1/keys` — list known and stored key metadata; does not return key values
- `GET /v1/keys/{service}` — metadata for one service
- `GET /v1/keys/{service}/value` — returns the key value for authenticated callers
- `PUT /v1/keys/{service}` with JSON `{ "value": "..." }` — store/update a key
- `DELETE /v1/keys/{service}` — delete a stored key

Authenticated non-exportable key-handle endpoints:

- `POST /v2/key-handles/create` — create an Ed25519 identity handle for one identity and purpose
- `POST /v2/key-handles/public` — return public metadata for an opaque handle
- `GET /v2/key-handles/{handle}` — equivalent public-metadata lookup
- `POST /v2/key-handles/sign` — sign bounded canonical JSON with identity, purpose, actor, request, and expiry metadata bound into the signature envelope
- `POST /v2/key-handles/verify` — verify the same envelope and report cryptographic validity separately from current trust
- `POST /v2/key-handles/rotate` — replace an active handle, retain the public verification lineage, and destroy the old signing material
- `POST /v2/key-handles/revoke` — revoke a handle and destroy its signing material

Authenticated non-exportable evidence data-key endpoints:

- `POST /v2/data-key-handles/create` — create one run/principal/policy-bound AES-256-GCM handle
- `POST /v2/data-key-handles/public` — return public custody metadata
- `POST /v2/data-key-handles/encrypt` — encrypt up to 8 MiB with canonical run-bound AAD
- `POST /v2/data-key-handles/decrypt` — decrypt while active and record bounded access metadata
- `POST /v2/data-key-handles/destroy` — terminally remove material and preserve a tombstone

See [`docs/DATA_KEY_HANDLE_CONTRACT.md`](docs/DATA_KEY_HANDLE_CONTRACT.md). Raw
data-key bytes are never accepted or returned. The reserved `hapa-data-key:`
namespace is blocked from every legacy value route.

Key handles are never accepted by `GET /v1/keys/{service}/value`, `PUT /v1/keys/{service}`, or the other legacy value routes. Those routes return `403` for the reserved `hapa-key:` namespace. See [`docs/KEY_HANDLE_CONTRACT.md`](docs/KEY_HANDLE_CONTRACT.md) for the Hapa Crypto and Hapa Red Team adapter contract.

Authentication uses `Authorization: Bearer <token>`. Query-string token auth is disabled by default and only enabled when `HAPA_KEYS_NODE_ALLOW_QUERY_TOKEN` or `HAPA_KEYS_ALLOW_QUERY_TOKEN` is truthy.

## Configuration

Environment variables read by the service include:

| variable | purpose | default |
| --- | --- | --- |
| `HAPA_KEYS_NODE_HOST` | bind host | `127.0.0.1` |
| `HAPA_KEYS_NODE_PORT` | bind port | `8733` |
| `HAPA_KEYS_NODE_ALLOW_NON_LOOPBACK` / `HAPA_KEYS_ALLOW_NON_LOOPBACK` | allow non-loopback bind | false |
| `HAPA_KEYS_NODE_TOKEN` | bearer token | unset |
| `HAPA_KEYS_NODE_TOKEN_FILE` | token file | `.node_token` at repo root |
| `HAPA_KEYS_NODE_ALLOW_QUERY_TOKEN` / `HAPA_KEYS_ALLOW_QUERY_TOKEN` | allow `?token=` auth | false |
| `HAPA_KEYS_NODE_STORAGE_DIR` | storage directory | `data/` under current working directory |
| `HAPA_KEYS_NODE_DB_PATH` | SQLite DB path | `<storage_dir>/hapa_keys_node.sqlite3` |
| `HAPA_KEYS_NODE_KEY_HANDLE_BACKEND` | `macos-keychain` or explicit `aes-gcm-file` fallback | Keychain on macOS |
| `HAPA_KEYS_NODE_KEY_HANDLE_MASTER_KEY_FILE` | mode-`0600` AES-GCM fallback master-key path | `<storage_dir>/key_handle_master.key` |

Known service environment fallbacks are defined in `hapa_keys_node/app.py`:

- `gemini`: `HAPA_KEYS_NODE_GEMINI_API_KEY`, `HAPA_KEYS_GEMINI_API_KEY`, `HAPA_LUMINASTEM_GEMINI_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `API_KEY`
- `openai`: `HAPA_KEYS_NODE_OPENAI_API_KEY`, `OPENAI_API_KEY`
- `aimlapi`: `HAPA_KEYS_NODE_AIMLAPI_API_KEY`, `AIMLAPI_API_KEY`, `AIMLAPI_KEY`
- `firebase`: `HAPA_KEYS_NODE_FIREBASE_API_KEY`, `FIREBASE_API_KEY`, `FIREBASE_WEB_API_KEY`
- `revid`: `HAPA_KEYS_NODE_REVID_API_KEY`, `REVID_API_KEY`

## Data inputs and outputs

Inputs:

- Bearer token from environment/file/generated `.node_token`
- Optional `.env` loaded by `python-dotenv`
- API key values submitted over authenticated HTTP/CLI calls
- Provider key fallbacks from environment variables listed above

Outputs/state:

- SQLite key store at `data/hapa_keys_node.sqlite3` by default
- Key-handle metadata and replay receipts in the same local SQLite store; no private signing material appears in metadata or receipts
- Evidence data-key metadata, encryption/decryption receipts, and destruction tombstones in SQLite; no raw data key or evidence plaintext appears there
- Non-exportable handle material in macOS Keychain by default; the explicit fallback stores only AES-GCM ciphertext in SQLite and a separate mode-`0600` local master-key file
- Generated token file at `.node_token` when no token already exists
- Runtime marker at `~/.hapa_keys_node_runtime.json` when started with `--daemon`
- Optional self-test JSON when `self-test --output <path>` is used

Security notes:

- `.node_token`, SQLite databases, `.env`, and logs are ignored by git in this repo.
- The service forces loopback binding unless non-loopback is explicitly allowed by environment.
- Authenticated `get-value` returns raw secret values; keep the bearer token local/private.
- The reserved `hapa-key:` namespace is non-exportable even to an authenticated legacy value caller.
- Handle signing accepts at most 64 KiB of exact `hapa-canonical-json/v1`; purpose, actor, request ID, identity, key version, issue time, and optional expiry are cryptographically bound.
- A replay with the same request ID is idempotent only when every bound field matches; conflicts fail closed.

## Development and verification

Install dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Run tests:

```bash
make test
# or
. .venv/bin/activate && pytest -q
```

Cheap syntax check:

```bash
python3 -m compileall hapa_keys_node tests
```

Smoke check after starting the service:

```bash
python -m hapa_keys_node start --daemon
python -m hapa_keys_node status
python -m hapa_keys_node health
python -m hapa_keys_node stop
```

Current documentation sweep verification is recorded in `CAMPFIRE.md`.

## License and attribution

Project-level license: MIT under `Hapa.ai / Calder Wong`. See `LICENSE`.

Bananas attribution option: contributors may opt into Bananas work-contribution tracking for attribution. Bananas participation is optional and additive; it does not change the MIT license grant and should not be used to record private secrets, raw credentials, or sensitive personal data.

Third-party dependencies retain their own licenses and notices. Do not remove dependency license notices when vendoring or redistributing third-party code.

<!-- HAPA-README-SCREENSHOT-2026-05-22 -->

## Screenshot

![hapa-keys-node UI screenshot](docs/assets/screenshots/readme-hapa-keys-node.png)

Hapa Keys Node key-management console.


<!-- HAPA-README-QUALITY-PASS-2026-05-22 -->

## Hapa ecosystem diagram

<p>
  <img src="docs/assets/hapa-ecosystem-context/overview.jpg" alt="Hapa ecosystem context visual showing modular nodes, human and AI-agent interfaces, Hapa Cards, avatar-agents, Second Brain, and wiki enrichment loop" width="100%">
</p>

See the [interface guide](docs/INTERFACES.md).

### Purpose

Loopback-first key vault for local Hapa services so node tokens and provider keys are managed centrally instead of scattered across apps.

### Current status

- Status: **active key-management node**.
- Local source root: `${HAPA_NODE_ROOT}`.
- This README is intended to be useful to both human operators and future agents: it should explain what the node is for, what it consumes, what it emits, how it connects to other Hapa nodes, and what should stay out of git.

### Inputs

- Bearer token, service names, key values, and key lookup requests

### Outputs

- Stored/retrieved key metadata, service key responses, self-test signals

### Interfaces

- FastAPI backend
- SQLite key store
- Browser key-management UI
- CLI

### Related Hapa nodes

- [Hapa AG / Dev Proto](https://github.com/calderwong/hapa-dev-proto-private) — Primary local-first app; many nodes feed it cards, assets, chat, debug, or projection data.
- [Hapa Worldbuilding Wiki](https://github.com/calderwong/hapa-worldbuilding-wiki) — Canonical Markdown graph for lore, nodes, names, cards, systems, and provenance.
- [Overwatch](https://github.com/calderwong/overwatch) — Operations map: inventory, source index, task inbox, protocols, and runbooks.
- [Hapa Telemetry Node](https://github.com/calderwong/hapa-telemetry-node) — Discovery/monitoring hub for node health, capabilities, launchers, and relationships.
- [Hapa Lore Node](https://github.com/calderwong/hapa-lore-node) — Chronicle/canon service for daily progress, lore, and searchable wisdom.
- [Hapa Anvil Node](https://github.com/calderwong/hapa-anvil-node) — Card standardization/evaluation/forge node for turning raw card ideas into usable artifacts.
- [Hapa Janus World Node](https://github.com/calderwong/hapa-janus-world-node) — World-state truth kernel and event tape for Janus/desktop simulation work.
- [Hapa MLX Station](https://github.com/calderwong/hapa-mlx-station) — Apple Silicon media-generation station that produces visual/audio assets for cards, wiki, and production runs.
- [Hapa Lance Node](https://github.com/calderwong/hapa-lance-node) — Local indexing/projection layer for cards, wiki chunks, embeddings, and multimodal records.

### Operating contract

- Treat generated media, local databases, model weights, dependency folders, build outputs, app bundles, and secrets as runtime artifacts unless this README explicitly says otherwise.
- Prefer loopback/local operation first; expose network services only with explicit auth and operator intent.
- When this node produces artifacts for another node, record enough provenance for the receiving node or wiki page to recover the source path, command, prompt, or API request.
- Keep `README.md`, `LICENSE`, `NOTICE.md` where applicable, and repo-local screenshots current as the node evolves.

<!-- HAPA_NODE_ATLAS_DEMO:START -->
## See It In Action

<a href="https://calderwong.github.io/hapa-node-atlas/">
  <img src="https://calderwong.github.io/hapa-node-atlas/assets/atalas-hero-loop-poster.jpg" alt="Hapa Node Atlas live demo" width="360">
</a>

[Open the Hapa Node Atlas demo](https://calderwong.github.io/hapa-node-atlas/)
<!-- HAPA_NODE_ATLAS_DEMO:END -->
