# Hapa Keys Node Interface Contract

Loopback service at `http://127.0.0.1:8733`. `GET /health` is public; authenticated `/capabilities` and key operations reveal metadata/status only unless an explicit authenticated retrieval is requested. Query-string auth stays disabled by default.

CLI: `python3 -m hapa_keys_node` has `start`, `stop`, `status`, `health`, `capabilities`, `list`, `get`, `get-value`, `set`, `delete`, and `self-test`; `./hapa-keys` wraps it. Never place raw key values in docs or test evidence.
