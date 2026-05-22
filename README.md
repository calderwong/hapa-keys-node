# Hapa Keys Node

Hapa Keys Node is a local, loopback-by-default key-management service for the Hapa node ecosystem. It provides a small FastAPI HTTP API, CLI helpers, and a browser UI for checking which external-service keys are configured without exposing those key values on public endpoints.

Verified from this repository:

- Python/FastAPI service package: `hapa_keys_node/`
- Browser UI served from `web/index.html` at `GET /`
- CLI entry points: `python -m hapa_keys_node ...` and local `./hapa-keys ...`
- Tests: `tests/test_app.py`
- Default bind: `127.0.0.1:8733`
- Default storage: SQLite at `data/hapa_keys_node.sqlite3` unless overridden
- Default auth token source: `HAPA_KEYS_NODE_TOKEN`, `HAPA_KEYS_NODE_TOKEN_FILE`, or generated `.node_token`

Inferred ecosystem role: this node acts as a local secret/key registry for adjacent Hapa tools that need service credentials for providers such as Gemini, OpenAI, AIMLAPI, Firebase, or Revid. It should be treated as local infrastructure, not a public internet service, unless the operator explicitly changes bind/auth settings.

## Hapa links

- Global wiki vault: `/Users/calderwong/Desktop/Hapa_Worldbuilding_Wiki`
- Repository note: `/Users/calderwong/Desktop/Hapa_Worldbuilding_Wiki/Development/Nodes/Hapa Keys Node.md`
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
- Generated token file at `.node_token` when no token already exists
- Runtime marker at `~/.hapa_keys_node_runtime.json` when started with `--daemon`
- Optional self-test JSON when `self-test --output <path>` is used

Security notes:

- `.node_token`, SQLite databases, `.env`, and logs are ignored by git in this repo.
- The service forces loopback binding unless non-loopback is explicitly allowed by environment.
- Authenticated `get-value` returns raw secret values; keep the bearer token local/private.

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
