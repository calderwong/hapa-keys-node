import base64
import hashlib
import json
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from hapa_keys_node.app import create_app
from hapa_keys_node.key_handles import KeyHandleUnavailable


@pytest.fixture()
def data_key_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    storage = tmp_path / "data"
    monkeypatch.setenv("HAPA_KEYS_NODE_TOKEN", "test-token")
    monkeypatch.setenv("HAPA_KEYS_NODE_STORAGE_DIR", str(storage))
    monkeypatch.setenv("HAPA_KEYS_NODE_KEY_HANDLE_BACKEND", "aes-gcm-file")
    monkeypatch.setenv(
        "HAPA_KEYS_NODE_KEY_HANDLE_MASTER_KEY_FILE", str(storage / "key_handle_master.key")
    )
    app = create_app()
    with TestClient(app) as client:
        yield client, storage


def _auth():
    return {"Authorization": "Bearer test-token"}


def _create_payload(**changes):
    value = {
        "request_id": "create-evidence-run-001",
        "run_id": "run-evidence-001",
        "principal_id": "avatar-scribe-001",
        "purpose": "red-team.evidence",
        "classification": "restricted",
        "retention_days": 30,
        "label": "Run evidence",
    }
    value.update(changes)
    return value


def _create(client: TestClient, **changes):
    response = client.post(
        "/v2/data-key-handles/create", headers=_auth(), json=_create_payload(**changes)
    )
    assert response.status_code == 200, response.text
    return response.json()


def _aad(*, content_sha256: str, **changes) -> str:
    value = {
        "artifact_id": "artifact-evidence-001",
        "classification": "restricted",
        "content_sha256": content_sha256,
        "principal_id": "avatar-scribe-001",
        "run_id": "run-evidence-001",
        "schema": "hapa.evidence.aad.v1",
        "scope_grant_id": "grant-evidence-001",
    }
    value.update(changes)
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return base64.b64encode(raw).decode()


def _encrypt(client: TestClient, handle: str, plaintext: bytes, **changes):
    digest = hashlib.sha256(plaintext).hexdigest()
    value = {
        "handle": handle,
        "request_id": "encrypt-evidence-001",
        "principal_id": "avatar-scribe-001",
        "plaintext_base64": base64.b64encode(plaintext).decode(),
        "plaintext_sha256": digest,
        "aad_base64": _aad(content_sha256=digest),
    }
    value.update(changes)
    return client.post("/v2/data-key-handles/encrypt", headers=_auth(), json=value), value


def test_data_key_routes_require_auth_and_capability_is_truthful(data_key_client):
    client, _storage = data_key_client
    denied = client.post("/v2/data-key-handles/create", json=_create_payload())
    assert denied.status_code == 401
    capability = client.get("/capabilities", headers=_auth()).json()["features"][
        "data_key_handles"
    ]
    assert capability == {
        "aad_schema": "hapa.evidence.aad.v1",
        "algorithm": "aes-256-gcm",
        "api_version": "v2",
        "classifications": ["internal", "confidential", "restricted"],
        "custody": "hapa-keys-node",
        "exportable": False,
        "max_plaintext_bytes": 8 * 1024 * 1024,
        "storage_backend": "aes-gcm-file",
        "terminal_destroy": True,
    }


def test_create_is_non_exportable_idempotent_and_conflict_safe(data_key_client):
    client, storage = data_key_client
    first = _create(client)
    second = _create(client)
    assert first == second
    assert first["handle"].startswith("hapa-data-key:")
    assert first["algorithm"] == "aes-256-gcm"
    assert first["exportable"] is False
    assert first["custody"] == "hapa-keys-node"
    assert first["status"] == "active"
    assert "key" not in first

    conflict = client.post(
        "/v2/data-key-handles/create",
        headers=_auth(),
        json=_create_payload(retention_days=31),
    )
    assert conflict.status_code == 409

    db = storage / "hapa_keys_node.sqlite3"
    with sqlite3.connect(db) as conn:
        material = conn.execute(
            "SELECT nonce, ciphertext FROM key_handle_material WHERE handle = ?", (first["handle"],)
        ).fetchone()
    assert material is not None
    assert len(material[0]) == 12
    assert len(material[1]) > 32
    assert first["handle"].encode() not in material[1]
    assert (storage / "key_handle_master.key").stat().st_mode & 0o777 == 0o600

    raw_route = client.get(
        f"/v1/keys/{first['handle']}/value", headers=_auth()
    )
    assert raw_route.status_code == 403


def test_encrypt_decrypt_replay_and_aad_binding(data_key_client):
    client, storage = data_key_client
    created = _create(client)
    plaintext = b"private evidence: token-looking material never enters metadata"
    encrypted, request = _encrypt(client, created["handle"], plaintext)
    assert encrypted.status_code == 200, encrypted.text
    envelope = encrypted.json()
    replay, _ = _encrypt(client, created["handle"], plaintext)
    assert replay.status_code == 200
    assert replay.json() == envelope
    assert plaintext not in json.dumps(envelope).encode()
    assert envelope["schema"] == "hapa-data-key-encryption/v1"
    assert envelope["plaintext_sha256"] == hashlib.sha256(plaintext).hexdigest()

    decrypt_payload = {
        "handle": created["handle"],
        "request_id": "decrypt-evidence-001",
        "principal_id": "avatar-scribe-001",
        "ciphertext_base64": envelope["ciphertext_base64"],
        "nonce_base64": envelope["nonce_base64"],
        "tag_base64": envelope["tag_base64"],
        "plaintext_sha256": request["plaintext_sha256"],
        "aad_base64": request["aad_base64"],
    }
    decrypted = client.post(
        "/v2/data-key-handles/decrypt", headers=_auth(), json=decrypt_payload
    )
    assert decrypted.status_code == 200, decrypted.text
    assert base64.b64decode(decrypted.json()["plaintext_base64"]) == plaintext
    replay_decrypt = client.post(
        "/v2/data-key-handles/decrypt", headers=_auth(), json=decrypt_payload
    )
    assert replay_decrypt.json() == decrypted.json()

    wrong_principal = dict(decrypt_payload, principal_id="avatar-other-001")
    assert client.post(
        "/v2/data-key-handles/decrypt", headers=_auth(), json=wrong_principal
    ).status_code == 409
    wrong_aad = dict(
        decrypt_payload,
        aad_base64=_aad(
            content_sha256=request["plaintext_sha256"],
            scope_grant_id="grant-other-001",
        ),
        request_id="decrypt-wrong-aad-001",
    )
    assert client.post(
        "/v2/data-key-handles/decrypt", headers=_auth(), json=wrong_aad
    ).status_code == 400
    tag = bytearray(base64.b64decode(envelope["tag_base64"]))
    tag[0] ^= 1
    tampered = dict(
        decrypt_payload,
        request_id="decrypt-tampered-001",
        tag_base64=base64.b64encode(tag).decode(),
    )
    assert client.post(
        "/v2/data-key-handles/decrypt", headers=_auth(), json=tampered
    ).status_code == 400

    database_bytes = (storage / "hapa_keys_node.sqlite3").read_bytes()
    assert plaintext not in database_bytes


def test_terminal_destroy_confirms_material_erasure_and_denies_decrypt(data_key_client):
    client, storage = data_key_client
    created = _create(client)
    plaintext = b"evidence destroyed by deleting its only data key"
    encrypted, request = _encrypt(client, created["handle"], plaintext)
    assert encrypted.status_code == 200
    envelope = encrypted.json()
    destroy_payload = {
        "handle": created["handle"],
        "principal_id": "avatar-scribe-001",
        "request_id": "destroy-evidence-001",
        "reason": "retention elapsed and no legal hold",
    }
    destroyed = client.post(
        "/v2/data-key-handles/destroy", headers=_auth(), json=destroy_payload
    )
    assert destroyed.status_code == 200, destroyed.text
    tombstone = destroyed.json()
    assert tombstone["status"] == "destroyed"
    assert tombstone["material_destroyed"] is True
    assert tombstone["destroyed_at"]
    assert client.post(
        "/v2/data-key-handles/destroy", headers=_auth(), json=destroy_payload
    ).json() == tombstone

    with sqlite3.connect(storage / "hapa_keys_node.sqlite3") as conn:
        material = conn.execute(
            "SELECT 1 FROM key_handle_material WHERE handle = ?", (created["handle"],)
        ).fetchone()
    assert material is None

    decrypt = {
        "handle": created["handle"],
        "request_id": "decrypt-after-destroy-001",
        "principal_id": "avatar-scribe-001",
        "ciphertext_base64": envelope["ciphertext_base64"],
        "nonce_base64": envelope["nonce_base64"],
        "tag_base64": envelope["tag_base64"],
        "plaintext_sha256": request["plaintext_sha256"],
        "aad_base64": request["aad_base64"],
    }
    denied = client.post("/v2/data-key-handles/decrypt", headers=_auth(), json=decrypt)
    assert denied.status_code == 409


def test_concurrent_create_has_one_custody_winner(data_key_client):
    client, _storage = data_key_client

    def create():
        response = client.post(
            "/v2/data-key-handles/create", headers=_auth(), json=_create_payload()
        )
        return response.status_code, response.json()

    with ThreadPoolExecutor(max_workers=20) as pool:
        outcomes = list(pool.map(lambda _index: create(), range(20)))
    successes = [body for status, body in outcomes if status == 200]
    conflicts = [body for status, body in outcomes if status == 409]
    assert successes
    assert len({item["handle"] for item in successes}) == 1
    assert len(successes) + len(conflicts) == 20


class _BackendProxy:
    def __init__(self, delegate):
        self.delegate = delegate
        self.name = delegate.name

    def store(self, handle, private_key):
        return self.delegate.store(handle, private_key)

    def load(self, handle):
        return self.delegate.load(handle)

    def delete(self, handle):
        return self.delegate.delete(handle)

    def contains(self, handle):
        return self.delegate.contains(handle)


class _CrashAfterStoreBackend(_BackendProxy):
    def __init__(self, delegate):
        super().__init__(delegate)
        self.crash_once = True

    def store(self, handle, private_key):
        self.delegate.store(handle, private_key)
        if self.crash_once:
            self.crash_once = False
            raise KeyHandleUnavailable("simulated crash after custody store")


class _CrashAfterDeleteBackend(_BackendProxy):
    def __init__(self, delegate):
        super().__init__(delegate)
        self.crash_once = True

    def delete(self, handle):
        self.delegate.delete(handle)
        if self.crash_once:
            self.crash_once = False
            raise KeyHandleUnavailable("simulated crash after custody delete")


class _BlockingLoadBackend(_BackendProxy):
    def __init__(self, delegate):
        super().__init__(delegate)
        self.entered = threading.Event()
        self.release = threading.Event()

    def load(self, handle):
        self.entered.set()
        if not self.release.wait(timeout=5):
            raise AssertionError("test did not release the blocked custody read")
        return self.delegate.load(handle)


class _PretendDeleteBackend(_BackendProxy):
    def delete(self, handle):
        return None


def test_create_recovers_material_stored_before_activation(data_key_client):
    client, storage = data_key_client
    vault = client.app.state.data_key_vault
    native_backend = vault.backend
    vault.backend = _CrashAfterStoreBackend(native_backend)

    failed = client.post(
        "/v2/data-key-handles/create", headers=_auth(), json=_create_payload()
    )
    assert failed.status_code == 503
    with sqlite3.connect(storage / "hapa_keys_node.sqlite3") as conn:
        pending = conn.execute(
            "SELECT handle, status FROM data_key_handles WHERE request_id = ?",
            ("create-evidence-run-001",),
        ).fetchone()
        material = conn.execute(
            "SELECT 1 FROM key_handle_material WHERE handle = ?", (pending[0],)
        ).fetchone()
    assert pending[1] == "create_pending"
    assert material is not None

    vault.backend = native_backend
    recovered = _create(client)
    assert recovered["handle"] == pending[0]
    assert recovered["status"] == "active"


def test_destroy_recovers_after_material_delete_before_tombstone(data_key_client):
    client, storage = data_key_client
    created = _create(client)
    vault = client.app.state.data_key_vault
    native_backend = vault.backend
    vault.backend = _CrashAfterDeleteBackend(native_backend)
    payload = {
        "handle": created["handle"],
        "principal_id": "avatar-scribe-001",
        "request_id": "destroy-evidence-001",
        "reason": "retention elapsed and no legal hold",
    }

    failed = client.post(
        "/v2/data-key-handles/destroy", headers=_auth(), json=payload
    )
    assert failed.status_code == 503
    with sqlite3.connect(storage / "hapa_keys_node.sqlite3") as conn:
        state = conn.execute(
            "SELECT status, material_destroyed FROM data_key_handles WHERE handle = ?",
            (created["handle"],),
        ).fetchone()
        material = conn.execute(
            "SELECT 1 FROM key_handle_material WHERE handle = ?", (created["handle"],)
        ).fetchone()
    assert state == ("destroy_pending", 0)
    assert material is None

    vault.backend = native_backend
    recovered = client.post(
        "/v2/data-key-handles/destroy", headers=_auth(), json=payload
    )
    assert recovered.status_code == 200
    assert recovered.json()["material_destroyed"] is True


def test_destroy_refuses_false_erasure_claim(data_key_client):
    client, storage = data_key_client
    created = _create(client)
    vault = client.app.state.data_key_vault
    native_backend = vault.backend
    vault.backend = _PretendDeleteBackend(native_backend)
    response = client.post(
        "/v2/data-key-handles/destroy",
        headers=_auth(),
        json={
            "handle": created["handle"],
            "principal_id": "avatar-scribe-001",
            "request_id": "destroy-evidence-001",
            "reason": "retention elapsed and no legal hold",
        },
    )
    assert response.status_code == 503
    with sqlite3.connect(storage / "hapa_keys_node.sqlite3") as conn:
        state = conn.execute(
            "SELECT status, material_destroyed FROM data_key_handles WHERE handle = ?",
            (created["handle"],),
        ).fetchone()
        material = conn.execute(
            "SELECT 1 FROM key_handle_material WHERE handle = ?", (created["handle"],)
        ).fetchone()
    assert state == ("destroy_pending", 0)
    assert material is not None


def test_terminal_destroy_waits_for_inflight_custody_operation(data_key_client):
    client, _storage = data_key_client
    created = _create(client)
    vault = client.app.state.data_key_vault
    native_backend = vault.backend
    blocking = _BlockingLoadBackend(native_backend)
    vault.backend = blocking
    plaintext = b"linearized evidence operation"
    destroy_payload = {
        "handle": created["handle"],
        "principal_id": "avatar-scribe-001",
        "request_id": "destroy-evidence-001",
        "reason": "retention elapsed and no legal hold",
    }

    with ThreadPoolExecutor(max_workers=2) as pool:
        encrypt_future = pool.submit(_encrypt, client, created["handle"], plaintext)
        assert blocking.entered.wait(timeout=2)
        destroy_future = pool.submit(
            client.post,
            "/v2/data-key-handles/destroy",
            headers=_auth(),
            json=destroy_payload,
        )
        time.sleep(0.05)
        assert not destroy_future.done()
        blocking.release.set()
        encrypted, _request = encrypt_future.result(timeout=5)
        destroyed = destroy_future.result(timeout=5)

    assert encrypted.status_code == 200
    assert destroyed.status_code == 200
    assert destroyed.json()["material_destroyed"] is True


def test_request_shapes_and_transport_size_fail_closed(data_key_client):
    client, _storage = data_key_client
    injected_secret = "raw-secret-must-not-be-accepted-or-reflected"
    unknown = client.post(
        "/v2/data-key-handles/create",
        headers=_auth(),
        json=_create_payload(key_base64=injected_secret),
    )
    assert unknown.status_code == 422
    assert injected_secret not in unknown.text

    boolean_retention = client.post(
        "/v2/data-key-handles/create",
        headers=_auth(),
        json=_create_payload(retention_days=True),
    )
    assert boolean_retention.status_code == 422

    oversized = client.post(
        "/v2/data-key-handles/create",
        headers={**_auth(), "content-length": str(12 * 1024 * 1024 + 1)},
        content=b"{}",
    )
    assert oversized.status_code == 413
    assert oversized.json() == {"detail": "Request body is too large"}
