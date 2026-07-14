from __future__ import annotations

import base64
import datetime
import json
import os
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hapa_keys_node.app import ENV_FALLBACKS, create_app


@pytest.fixture()
def key_handle_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    storage_dir = tmp_path / "data"
    monkeypatch.setenv("HAPA_KEYS_NODE_TOKEN", "test-token")
    monkeypatch.setenv("HAPA_KEYS_NODE_STORAGE_DIR", str(storage_dir))
    monkeypatch.setenv("HAPA_KEYS_NODE_KEY_HANDLE_BACKEND", "aes-gcm-file")
    monkeypatch.setenv(
        "HAPA_KEYS_NODE_KEY_HANDLE_MASTER_KEY_FILE", str(storage_dir / "key_handle_master.key")
    )
    for names in ENV_FALLBACKS.values():
        for name in names:
            monkeypatch.delenv(name, raising=False)
    app = create_app()
    with TestClient(app) as client:
        yield client, storage_dir


def _auth() -> dict[str, str]:
    return {"Authorization": "Bearer test-token"}


def _canonical(value: Any) -> str:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(data).decode("ascii")


def _create(client: TestClient, *, purpose: str = "red-team.scope-signing") -> dict[str, Any]:
    response = client.post(
        "/v2/key-handles/create",
        headers=_auth(),
        json={"identity_id": "avatar:sentinel", "purpose": purpose, "label": "Sentinel scope signer"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _sign(
    client: TestClient,
    handle: str,
    *,
    request_id: str = "scope-run-001",
    payload: Any = None,
    purpose: str = "red-team.scope-signing",
) -> tuple[dict[str, Any], dict[str, Any]]:
    request_payload = {
        "actor_id": "avatar:sentinel",
        "canonical_payload_base64": _canonical(payload or {"scope_id": "scope-001", "targets": ["local"]}),
        "handle": handle,
        "purpose": purpose,
        "request_id": request_id,
    }
    response = client.post("/v2/key-handles/sign", headers=_auth(), json=request_payload)
    assert response.status_code == 200, response.text
    return response.json(), request_payload


def _assert_no_private_fields(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            assert "private" not in str(key).lower()
            _assert_no_private_fields(item)
    elif isinstance(value, list):
        for item in value:
            _assert_no_private_fields(item)


def test_v2_requires_bearer_auth(key_handle_client):
    client, _storage_dir = key_handle_client
    response = client.post(
        "/v2/key-handles/create",
        json={"identity_id": "avatar:sentinel", "purpose": "red-team.scope-signing"},
    )
    assert response.status_code == 401


def test_capability_truth_declares_non_exportable_custody(key_handle_client):
    client, _storage_dir = key_handle_client
    response = client.get("/capabilities", headers=_auth())
    assert response.status_code == 200
    handles = response.json()["features"]["key_handles"]
    assert handles == {
        "api_version": "v2",
        "algorithm": "ed25519",
        "canonical_schema": "hapa-canonical-json/v1",
        "custody": "hapa-keys-node",
        "exportable": False,
        "max_payload_bytes": 65536,
        "storage_backend": "aes-gcm-file",
    }
    _assert_no_private_fields(handles)


def test_create_public_and_legacy_namespace_non_exportable(key_handle_client):
    client, _storage_dir = key_handle_client
    created = _create(client)
    assert created["handle"].startswith("hapa-key:")
    assert created["algorithm"] == "ed25519"
    assert created["custody"] == "hapa-keys-node"
    assert created["exportable"] is False
    assert created["status"] == "active"
    _assert_no_private_fields(created)

    public = client.post(
        "/v2/key-handles/public", headers=_auth(), json={"handle": created["handle"]}
    )
    assert public.status_code == 200
    assert public.json() == created

    legacy_read = client.get(f"/v1/keys/{created['handle']}/value", headers=_auth())
    assert legacy_read.status_code == 403
    assert "value" not in legacy_read.json()

    legacy_write = client.put(
        f"/v1/keys/{created['handle']}", headers=_auth(), json={"value": "forbidden"}
    )
    assert legacy_write.status_code == 403

    listed = client.get("/v1/keys", headers=_auth())
    assert listed.status_code == 200
    assert created["handle"] not in {item["service"] for item in listed.json()["items"]}


def test_sign_verify_binds_payload_purpose_actor_and_replay_metadata(key_handle_client):
    client, _storage_dir = key_handle_client
    created = _create(client)
    signed, request_payload = _sign(client, created["handle"])
    _assert_no_private_fields(signed)
    assert signed["identity_id"] == "avatar:sentinel"
    assert signed["request_id"] == request_payload["request_id"]
    assert signed["schema"] == "hapa-key-signature/v1"

    verify_payload = {
        **request_payload,
        "issued_at": signed["issued_at"],
        "signature_base64": signed["signature_base64"],
    }
    verified = client.post("/v2/key-handles/verify", headers=_auth(), json=verify_payload)
    assert verified.status_code == 200
    assert verified.json()["valid"] is True
    assert verified.json()["trusted"] is True

    tampered = dict(verify_payload)
    tampered["canonical_payload_base64"] = _canonical({"scope_id": "scope-evil", "targets": ["local"]})
    invalid = client.post("/v2/key-handles/verify", headers=_auth(), json=tampered)
    assert invalid.status_code == 200
    assert invalid.json()["valid"] is False

    wrong_actor = dict(verify_payload)
    wrong_actor["actor_id"] = "avatar:other"
    invalid_actor = client.post("/v2/key-handles/verify", headers=_auth(), json=wrong_actor)
    assert invalid_actor.status_code == 200
    assert invalid_actor.json()["valid"] is False

    wrong_purpose = dict(verify_payload)
    wrong_purpose["purpose"] = "red-team.other-purpose"
    invalid_purpose = client.post("/v2/key-handles/verify", headers=_auth(), json=wrong_purpose)
    assert invalid_purpose.status_code == 200
    assert invalid_purpose.json()["valid"] is False


def test_signing_is_idempotent_but_replay_conflicts_fail_closed(key_handle_client):
    client, _storage_dir = key_handle_client
    created = _create(client)
    signed, request_payload = _sign(client, created["handle"])

    replay = client.post("/v2/key-handles/sign", headers=_auth(), json=request_payload)
    assert replay.status_code == 200
    assert replay.json() == signed

    conflict_payload = dict(request_payload)
    conflict_payload["canonical_payload_base64"] = _canonical({"scope_id": "scope-002"})
    conflict = client.post("/v2/key-handles/sign", headers=_auth(), json=conflict_payload)
    assert conflict.status_code == 409
    assert "replay" in conflict.json()["detail"].lower()


def test_noncanonical_invalid_and_oversized_payloads_are_rejected(key_handle_client):
    client, _storage_dir = key_handle_client
    created = _create(client)
    base_request = {
        "actor_id": "avatar:sentinel",
        "handle": created["handle"],
        "purpose": "red-team.scope-signing",
        "request_id": "scope-run-invalid",
    }

    noncanonical = base64.b64encode(b'{"b": 2, "a": 1}').decode("ascii")
    response = client.post(
        "/v2/key-handles/sign",
        headers=_auth(),
        json={**base_request, "canonical_payload_base64": noncanonical},
    )
    assert response.status_code == 400
    assert "not canonical" in response.json()["detail"]

    invalid = client.post(
        "/v2/key-handles/sign",
        headers=_auth(),
        json={**base_request, "request_id": "scope-run-bad-b64", "canonical_payload_base64": "%%%"},
    )
    assert invalid.status_code == 400

    oversized = _canonical({"blob": "x" * (64 * 1024)})
    too_large = client.post(
        "/v2/key-handles/sign",
        headers=_auth(),
        json={**base_request, "request_id": "scope-run-large", "canonical_payload_base64": oversized},
    )
    assert too_large.status_code == 400
    assert "exceeds" in too_large.json()["detail"]


def test_rotation_and_revocation_preserve_verification_but_stop_signing(key_handle_client):
    client, _storage_dir = key_handle_client
    created = _create(client)
    old_signature, old_request = _sign(client, created["handle"], request_id="scope-before-rotate")

    rotated_response = client.post(
        "/v2/key-handles/rotate", headers=_auth(), json={"handle": created["handle"]}
    )
    assert rotated_response.status_code == 200, rotated_response.text
    rotated = rotated_response.json()
    assert rotated["handle"] != created["handle"]
    assert rotated["key_version"] == 2
    assert rotated["previous_handle"] == created["handle"]

    old_sign = client.post(
        "/v2/key-handles/sign",
        headers=_auth(),
        json={
            **old_request,
            "request_id": "scope-after-rotate-old-key",
        },
    )
    assert old_sign.status_code == 409

    old_verify = client.post(
        "/v2/key-handles/verify",
        headers=_auth(),
        json={
            **old_request,
            "issued_at": old_signature["issued_at"],
            "signature_base64": old_signature["signature_base64"],
        },
    )
    assert old_verify.status_code == 200
    assert old_verify.json()["valid"] is True
    assert old_verify.json()["trusted"] is True
    assert old_verify.json()["key_status"] == "rotated"

    new_signature, new_request = _sign(
        client, rotated["handle"], request_id="scope-after-rotate-new-key"
    )
    revoked_response = client.post(
        "/v2/key-handles/revoke", headers=_auth(), json={"handle": rotated["handle"]}
    )
    assert revoked_response.status_code == 200
    assert revoked_response.json()["status"] == "revoked"

    revoked_sign = client.post(
        "/v2/key-handles/sign",
        headers=_auth(),
        json={**new_request, "request_id": "scope-after-revoke"},
    )
    assert revoked_sign.status_code == 409

    revoked_verify = client.post(
        "/v2/key-handles/verify",
        headers=_auth(),
        json={
            **new_request,
            "issued_at": new_signature["issued_at"],
            "signature_base64": new_signature["signature_base64"],
        },
    )
    assert revoked_verify.status_code == 200
    assert revoked_verify.json()["valid"] is True
    assert revoked_verify.json()["trusted"] is False
    assert revoked_verify.json()["key_status"] == "revoked"


def test_fallback_material_is_encrypted_and_permission_bounded(key_handle_client):
    client, storage_dir = key_handle_client
    created = _create(client)
    master_path = storage_dir / "key_handle_master.key"
    db_path = storage_dir / "hapa_keys_node.sqlite3"
    assert master_path.stat().st_mode & 0o777 == 0o600
    assert db_path.stat().st_mode & 0o777 == 0o600

    with sqlite3.connect(str(db_path)) as conn:
        row = conn.execute(
            "SELECT nonce, ciphertext FROM key_handle_material WHERE handle = ?", (created["handle"],)
        ).fetchone()
    assert row is not None
    nonce, ciphertext = bytes(row[0]), bytes(row[1])
    assert len(nonce) == 12
    assert len(ciphertext) > 32
    assert base64.b64encode(ciphertext).decode("ascii") != created["public_key_base64"]


def test_expired_signing_metadata_is_rejected(key_handle_client):
    client, _storage_dir = key_handle_client
    created = _create(client)
    expired = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=1)).isoformat()
    response = client.post(
        "/v2/key-handles/sign",
        headers=_auth(),
        json={
            "actor_id": "avatar:sentinel",
            "canonical_payload_base64": _canonical({"scope_id": "expired"}),
            "expires_at": expired,
            "handle": created["handle"],
            "purpose": "red-team.scope-signing",
            "request_id": "scope-expired",
        },
    )
    assert response.status_code == 400
    assert "future" in response.json()["detail"]
