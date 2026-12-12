# Keys Node interfaces

Use `python -m hapa_keys_node` before these [CLI commands](../hapa_keys_node/cli.py). The [service](../hapa_keys_node/app.py) hosts the [local console](../web/index.html). Use isolated fixtures for checks. Keep real secrets, private stores and bearer values out of command output, screenshots and reports.

| Capability | API | CLI | UI | Data source | Auth | Verification | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Discover service | `GET /health`, `GET /capabilities` | `health`, `capabilities` | Connect | Local configuration and supported operations | Public health, bearer for capabilities | Check capability names without retrieving a stored value. | partial |
| Inspect registered services | `GET /v1/keys` | `list` | Refresh Keys | Local service-key store | Bearer | Use a synthetic record. Compare the service label and confirm metadata carries no raw key. | partial |
| Inspect a signing handle | `GET /v2/key-handles/{handle}` | No dedicated handle command | No dedicated handle panel verified | Non-exportable identity custody | Bearer and owner policy | Use `make test` and check public metadata only. A list of provider keys does not verify this path. | partial |
| Inspect evidence custody | `GET /v2/data-key-handles/{handle}` | No dedicated handle command | No dedicated handle panel verified | Per-run key metadata | Bearer and scoped access | Verify the expected run and classification with synthetic fixtures. Never export the key. | partial |

The current connection controls are not proof of automatic same-machine session creation. A passing health check does not establish backend custody.
