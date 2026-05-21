# Campfire — Hapa Keys Node

Date: 2026-05-21
Repository: `/Users/calderwong/Desktop/hapa-keys-node`
Display name: Hapa Keys Node

## Campfire claim

Hapa Keys Node is a local Hapa infrastructure node for storing and resolving API/service keys behind a loopback-by-default FastAPI service. Its current verified implementation is a Python service, CLI, browser UI, SQLite store, and pytest suite.

## Verified facts

- Service package: `hapa_keys_node/`
- UI: `web/index.html`, served by `GET /`
- API framework: FastAPI via `hapa_keys_node/app.py`
- CLI: `python -m hapa_keys_node ...` plus local `./hapa-keys ...`
- Default host/port: `127.0.0.1:8733`
- Public endpoints: `GET /`, `GET /health`
- Authenticated endpoints: `/capabilities`, `/v1/keys`, `/v1/keys/{service}`, `/v1/keys/{service}/value`
- Auth mode: bearer token; token source is env/file/generated `.node_token`
- Default persistent store: SQLite database under `data/`
- Tests: `tests/test_app.py`
- Dependencies: `fastapi`, `uvicorn[standard]`, `httpx`, `python-dotenv`, `pytest`

## Inferred role in Hapa

This node likely functions as a local key registry for other Hapa nodes and tools. It can report whether provider credentials are configured and can return raw values only to authenticated local callers. Because it handles secrets, its safest ecosystem position is local-only infrastructure unless an operator explicitly changes non-loopback and token settings.

## Current commands

Setup:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Run:

```bash
python -m hapa_keys_node start
# or
python -m hapa_keys_node start --daemon
```

Stop/status:

```bash
python -m hapa_keys_node status
python -m hapa_keys_node stop
```

Tests/checks:

```bash
python3 -m compileall hapa_keys_node tests
. .venv/bin/activate && pytest -q
```

## Ports, auth, data

- Port: `8733` by default (`HAPA_KEYS_NODE_PORT` overrides).
- Host: `127.0.0.1` by default (`HAPA_KEYS_NODE_HOST` overrides, but non-loopback is forced back to loopback unless explicitly allowed).
- Auth: `Authorization: Bearer <token>`; query-token auth is off unless explicitly enabled.
- Inputs: env vars, `.env`, bearer token, authenticated key writes.
- Outputs: `.node_token`, SQLite DB, daemon runtime marker at `~/.hapa_keys_node_runtime.json`, optional self-test JSON.

## Documentation sweep changes

- Expanded `README.md` with role, verified API surface, commands, config, storage, security notes, and Hapa wiki links.
- Added `CAMPFIRE.md` as repo-local orientation for future Hapa agents.
- Added project-level MIT `LICENSE` under `Hapa.ai / Calder Wong`.
- Documented optional Bananas contribution-attribution tracking.
- Added global wiki note: `/Users/calderwong/Desktop/Hapa_Worldbuilding_Wiki/Development/Nodes/Hapa Keys Node.md`.

## Open risks / next sharpening tests

- No packaging metadata (`pyproject.toml`/`setup.py`) is present; CLI use currently depends on running from this repo or installing path-aware wrappers.
- Secret values are stored in SQLite as plaintext; acceptable for local prototype use only if filesystem access is trusted.
- Runtime integration with adjacent Hapa nodes was not proven by this sweep; only repository-local tests/checks should be claimed unless a separate integration smoke is run.
