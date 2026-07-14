from __future__ import annotations

import datetime
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, StrictInt

from .auth import verify_request_token
from .config import Settings, load_settings
from .data_keys import (
    CreateDataKeyRequest,
    DataKeyVault,
    DecryptDataKeyRequest,
    EncryptDataKeyRequest,
    MAX_EVIDENCE_PLAINTEXT_BYTES,
)
from .key_handles import (
    KeyHandleConflict,
    KeyHandleError,
    KeyHandleNotFound,
    KeyHandleUnavailable,
    KeyHandleVault,
    SignRequest,
    VerifyRequest,
    build_key_material_backend,
    is_reserved_handle_namespace,
)
from .store import KeyStore


KNOWN_SERVICES = [
    "gemini",
    "openai",
    "aimlapi",
    "firebase",
    "revid",
]

MAX_REQUEST_BODY_BYTES = 12 * 1024 * 1024


class StrictRequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BoundedRequestBodyMiddleware:
    """Reject oversized HTTP bodies before FastAPI/Pydantic allocate decoded fields."""

    def __init__(self, app, maximum_bytes: int):
        self.app = app
        self.maximum_bytes = maximum_bytes

    async def _reject(self, send, status: int, detail: str) -> None:
        body = (f'{{"detail":"{detail}"}}').encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        raw_lengths = [
            value
            for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]
        has_transfer_encoding = any(
            name.lower() == b"transfer-encoding"
            for name, _value in scope.get("headers", [])
        )
        if raw_lengths and has_transfer_encoding:
            await self._reject(send, 400, "Ambiguous request framing")
            return
        if raw_lengths:
            try:
                lengths = [int(value.decode("ascii")) for value in raw_lengths]
            except (UnicodeDecodeError, ValueError):
                await self._reject(send, 400, "Invalid Content-Length")
                return
            if any(value < 0 for value in lengths) or len(set(lengths)) != 1:
                await self._reject(send, 400, "Invalid Content-Length")
                return
            if lengths[0] > self.maximum_bytes:
                await self._reject(send, 413, "Request body is too large")
                return

        messages: list[dict[str, Any]] = []
        received = 0
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                return
            if message.get("type") != "http.request":
                continue
            body = bytes(message.get("body") or b"")
            received += len(body)
            if received > self.maximum_bytes:
                await self._reject(send, 413, "Request body is too large")
                return
            messages.append(
                {
                    "type": "http.request",
                    "body": body,
                    "more_body": bool(message.get("more_body", False)),
                }
            )
            if not message.get("more_body", False):
                break

        index = 0

        async def bounded_receive():
            nonlocal index
            if index < len(messages):
                message = messages[index]
                index += 1
                return message
            return {"type": "http.disconnect"}

        await self.app(scope, bounded_receive, send)

ENV_FALLBACKS: dict[str, list[str]] = {
    "gemini": [
        "HAPA_KEYS_NODE_GEMINI_API_KEY",
        "HAPA_KEYS_GEMINI_API_KEY",
        "HAPA_LUMINASTEM_GEMINI_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "API_KEY",
    ],
    "openai": [
        "HAPA_KEYS_NODE_OPENAI_API_KEY",
        "OPENAI_API_KEY",
    ],
    "aimlapi": [
        "HAPA_KEYS_NODE_AIMLAPI_API_KEY",
        "AIMLAPI_API_KEY",
        "AIMLAPI_KEY",
    ],
    "firebase": [
        "HAPA_KEYS_NODE_FIREBASE_API_KEY",
        "FIREBASE_API_KEY",
        "FIREBASE_WEB_API_KEY",
    ],
    "revid": [
        "HAPA_KEYS_NODE_REVID_API_KEY",
        "REVID_API_KEY",
    ],
}


class PutKeyRequest(StrictRequestModel):
    value: str


class CreateKeyHandleRequest(StrictRequestModel):
    identity_id: str
    purpose: str
    label: str = ""


class KeyHandleReferenceRequest(StrictRequestModel):
    handle: str


class SignKeyHandleRequest(StrictRequestModel):
    handle: str
    purpose: str
    actor_id: str
    request_id: str
    canonical_payload_base64: str
    expires_at: Optional[str] = None


class VerifyKeyHandleRequest(SignKeyHandleRequest):
    issued_at: str
    signature_base64: str


class CreateDataKeyHandleRequest(StrictRequestModel):
    request_id: str
    run_id: str
    principal_id: str
    purpose: str
    classification: str
    retention_days: StrictInt
    label: str = ""


class DataKeyHandleReferenceRequest(StrictRequestModel):
    handle: str


class EncryptDataKeyHandleRequest(StrictRequestModel):
    handle: str
    request_id: str
    principal_id: str
    plaintext_base64: str
    plaintext_sha256: str
    aad_base64: str


class DecryptDataKeyHandleRequest(StrictRequestModel):
    handle: str
    request_id: str
    principal_id: str
    ciphertext_base64: str
    nonce_base64: str
    tag_base64: str
    plaintext_sha256: str
    aad_base64: str


class DestroyDataKeyHandleRequest(StrictRequestModel):
    handle: str
    principal_id: str
    request_id: str
    reason: str


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _resolve_from_env(service: str) -> tuple[Optional[str], Optional[str]]:
    service = str(service or "").strip().lower()
    for name in ENV_FALLBACKS.get(service, []):
        value = str(os.environ.get(name) or "").strip()
        if value:
            return value, name
    return None, None


def _key_info(service: str, *, store: KeyStore) -> dict[str, Any]:
    service = str(service or "").strip().lower()
    stored = store.get(service)
    if stored:
        return {
            "service": service,
            "configured": True,
            "source": "stored",
            "created_at": stored.get("created_at"),
            "updated_at": stored.get("updated_at"),
        }

    env_val, env_name = _resolve_from_env(service)
    if env_val:
        return {
            "service": service,
            "configured": True,
            "source": f"env:{env_name}",
            "created_at": None,
            "updated_at": None,
        }

    return {
        "service": service,
        "configured": False,
        "source": "missing",
        "created_at": None,
        "updated_at": None,
    }


def _key_value(service: str, *, store: KeyStore) -> tuple[Optional[str], Optional[str]]:
    service = str(service or "").strip().lower()
    stored = store.get(service)
    if stored:
        return str(stored.get("value") or ""), "stored"

    env_val, env_name = _resolve_from_env(service)
    if env_val:
        return env_val, f"env:{env_name}"

    return None, None


def create_app() -> FastAPI:
    load_dotenv(override=False)

    @asynccontextmanager
    async def _lifespan(app: FastAPI):
        settings = load_settings()
        app.state.settings = settings
        store = KeyStore(settings.db_path)
        app.state.store = store
        backend = build_key_material_backend(db_path=settings.db_path, storage_dir=settings.storage_dir)
        app.state.key_handle_vault = KeyHandleVault(settings.db_path, backend)
        app.state.data_key_vault = DataKeyVault(settings.db_path, backend)

        yield

    app = FastAPI(lifespan=_lifespan)
    app.add_middleware(
        BoundedRequestBodyMiddleware, maximum_bytes=MAX_REQUEST_BODY_BYTES
    )

    @app.exception_handler(RequestValidationError)
    async def _request_validation_error(
        _request: Request, _exc: RequestValidationError
    ) -> JSONResponse:
        # Pydantic's default response echoes invalid input, which can include raw keys,
        # bearer-like evidence, or plaintext. Keep the public error deterministic.
        return JSONResponse(status_code=422, content={"detail": "Invalid request body"})

    def _require_auth(request: Request) -> None:
        settings: Settings = request.app.state.settings
        verify_request_token(request, settings.token, allow_query_token=settings.allow_query_token)

    def _raise_key_handle_http_error(exc: Exception) -> None:
        if isinstance(exc, KeyHandleNotFound):
            raise HTTPException(status_code=404, detail=str(exc))
        if isinstance(exc, KeyHandleConflict):
            raise HTTPException(status_code=409, detail=str(exc))
        if isinstance(exc, KeyHandleError):
            raise HTTPException(status_code=400, detail=str(exc))
        if isinstance(exc, KeyHandleUnavailable):
            raise HTTPException(status_code=503, detail="key-handle custody is unavailable")
        raise exc

    def _deny_reserved_handle_namespace(service: str) -> None:
        if is_reserved_handle_namespace(service):
            raise HTTPException(
                status_code=403,
                detail="Reserved Hapa key-handle namespace is non-exportable",
            )

    @app.get("/", response_class=HTMLResponse)
    def get_index() -> HTMLResponse:
        ui_path = Path(__file__).parent.parent / "web" / "index.html"
        if ui_path.exists():
            return HTMLResponse(ui_path.read_text(encoding="utf-8"))
        return HTMLResponse("<h1>Hapa Keys Node</h1>")

    @app.get("/health")
    def get_health(request: Request) -> dict[str, Any]:
        settings: Settings = request.app.state.settings
        store: KeyStore = request.app.state.store
        env_configured = 0
        for svc in KNOWN_SERVICES:
            v, _name = _resolve_from_env(svc)
            if v:
                env_configured += 1
        return {
            "ok": True,
            "service": settings.service_name,
            "api_version": settings.api_version,
            "time": _utc_now_iso(),
            "keys_stored": store.count(),
            "keys_env_configured": env_configured,
        }

    @app.get("/capabilities", dependencies=[Depends(_require_auth)])
    def get_capabilities(request: Request) -> dict[str, Any]:
        settings: Settings = request.app.state.settings
        return {
            "service": settings.service_name,
            "api_version": settings.api_version,
            "time": _utc_now_iso(),
            "features": {
                "known_services": KNOWN_SERVICES,
                "env_fallbacks": True,
                "key_handles": {
                    "api_version": "v2",
                    "algorithm": "ed25519",
                    "canonical_schema": "hapa-canonical-json/v1",
                    "custody": "hapa-keys-node",
                    "exportable": False,
                    "max_payload_bytes": 65536,
                    "storage_backend": request.app.state.key_handle_vault.backend.name,
                },
                "data_key_handles": {
                    "aad_schema": "hapa.evidence.aad.v1",
                    "algorithm": "aes-256-gcm",
                    "api_version": "v2",
                    "classifications": ["internal", "confidential", "restricted"],
                    "custody": "hapa-keys-node",
                    "exportable": False,
                    "max_plaintext_bytes": MAX_EVIDENCE_PLAINTEXT_BYTES,
                    "storage_backend": request.app.state.data_key_vault.backend.name,
                    "terminal_destroy": True,
                },
            },
        }

    @app.get("/v1/keys", dependencies=[Depends(_require_auth)])
    def list_keys(request: Request) -> dict[str, Any]:
        store: KeyStore = request.app.state.store
        stored = store.list()
        stored_services = {str(r.get("service") or "").strip().lower() for r in stored}

        items: list[dict[str, Any]] = []
        for r in stored:
            svc = str(r.get("service") or "").strip().lower()
            if not svc or is_reserved_handle_namespace(svc):
                continue
            items.append(
                {
                    "service": svc,
                    "configured": True,
                    "source": "stored",
                    "created_at": r.get("created_at"),
                    "updated_at": r.get("updated_at"),
                }
            )

        for svc in KNOWN_SERVICES:
            if svc in stored_services:
                continue
            items.append(_key_info(svc, store=store))

        items.sort(key=lambda x: str(x.get("service") or ""))
        return {"items": items}

    @app.get("/v1/keys/{service}", dependencies=[Depends(_require_auth)])
    def get_key(service: str, request: Request) -> dict[str, Any]:
        store: KeyStore = request.app.state.store
        service = str(service or "").strip().lower()
        if not service:
            raise HTTPException(status_code=400, detail="Missing service")
        _deny_reserved_handle_namespace(service)

        if service not in KNOWN_SERVICES and service not in {r.get("service") for r in store.list()}:
            env_val, _env_name = _resolve_from_env(service)
            if not env_val:
                raise HTTPException(status_code=404, detail="Not found")

        return _key_info(service, store=store)

    @app.get("/v1/keys/{service}/value", dependencies=[Depends(_require_auth)])
    def get_key_value(service: str, request: Request) -> dict[str, Any]:
        store: KeyStore = request.app.state.store
        _deny_reserved_handle_namespace(service)
        value, source = _key_value(service, store=store)
        if not value or not source:
            raise HTTPException(status_code=404, detail="Not found")
        return {"service": str(service or "").strip().lower(), "value": value, "source": source}

    @app.put("/v1/keys/{service}", dependencies=[Depends(_require_auth)])
    def put_key(service: str, payload: PutKeyRequest, request: Request) -> dict[str, Any]:
        store: KeyStore = request.app.state.store
        service = str(service or "").strip().lower()
        if not service:
            raise HTTPException(status_code=400, detail="Missing service")
        _deny_reserved_handle_namespace(service)

        value = str(payload.value or "").strip()
        if not value:
            raise HTTPException(status_code=400, detail="Missing value")

        try:
            store.upsert(service, value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        return _key_info(service, store=store)

    @app.delete("/v1/keys/{service}", dependencies=[Depends(_require_auth)])
    def delete_key(service: str, request: Request) -> dict[str, Any]:
        store: KeyStore = request.app.state.store
        service = str(service or "").strip().lower()
        if not service:
            raise HTTPException(status_code=400, detail="Missing service")
        _deny_reserved_handle_namespace(service)

        deleted = store.delete(service)
        return {"service": service, "deleted": bool(deleted)}

    @app.post("/v2/key-handles/create", dependencies=[Depends(_require_auth)])
    def create_key_handle(payload: CreateKeyHandleRequest, request: Request) -> dict[str, Any]:
        vault: KeyHandleVault = request.app.state.key_handle_vault
        try:
            return vault.create(identity_id=payload.identity_id, purpose=payload.purpose, label=payload.label)
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    @app.post("/v2/key-handles/public", dependencies=[Depends(_require_auth)])
    def get_key_handle_public(payload: KeyHandleReferenceRequest, request: Request) -> dict[str, Any]:
        vault: KeyHandleVault = request.app.state.key_handle_vault
        try:
            return vault.get_public(payload.handle)
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    @app.post("/v2/key-handles/sign", dependencies=[Depends(_require_auth)])
    def sign_with_key_handle(payload: SignKeyHandleRequest, request: Request) -> dict[str, Any]:
        vault: KeyHandleVault = request.app.state.key_handle_vault
        try:
            return vault.sign(
                SignRequest(
                    handle=payload.handle,
                    purpose=payload.purpose,
                    actor_id=payload.actor_id,
                    request_id=payload.request_id,
                    canonical_payload_base64=payload.canonical_payload_base64,
                    expires_at=payload.expires_at,
                )
            )
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    @app.post("/v2/key-handles/verify", dependencies=[Depends(_require_auth)])
    def verify_with_key_handle(payload: VerifyKeyHandleRequest, request: Request) -> dict[str, Any]:
        vault: KeyHandleVault = request.app.state.key_handle_vault
        try:
            return vault.verify(
                VerifyRequest(
                    handle=payload.handle,
                    purpose=payload.purpose,
                    actor_id=payload.actor_id,
                    request_id=payload.request_id,
                    issued_at=payload.issued_at,
                    canonical_payload_base64=payload.canonical_payload_base64,
                    signature_base64=payload.signature_base64,
                    expires_at=payload.expires_at,
                )
            )
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    @app.post("/v2/key-handles/rotate", dependencies=[Depends(_require_auth)])
    def rotate_key_handle(payload: KeyHandleReferenceRequest, request: Request) -> dict[str, Any]:
        vault: KeyHandleVault = request.app.state.key_handle_vault
        try:
            return vault.rotate(payload.handle)
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    @app.post("/v2/key-handles/revoke", dependencies=[Depends(_require_auth)])
    def revoke_key_handle(payload: KeyHandleReferenceRequest, request: Request) -> dict[str, Any]:
        vault: KeyHandleVault = request.app.state.key_handle_vault
        try:
            return vault.revoke(payload.handle)
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    @app.get("/v2/key-handles/{handle}", dependencies=[Depends(_require_auth)])
    def get_key_handle(handle: str, request: Request) -> dict[str, Any]:
        vault: KeyHandleVault = request.app.state.key_handle_vault
        try:
            return vault.get_public(handle)
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    @app.post("/v2/data-key-handles/create", dependencies=[Depends(_require_auth)])
    def create_data_key_handle(
        payload: CreateDataKeyHandleRequest, request: Request
    ) -> dict[str, Any]:
        vault: DataKeyVault = request.app.state.data_key_vault
        try:
            return vault.create(
                CreateDataKeyRequest(
                    request_id=payload.request_id,
                    run_id=payload.run_id,
                    principal_id=payload.principal_id,
                    purpose=payload.purpose,
                    classification=payload.classification,
                    retention_days=payload.retention_days,
                    label=payload.label,
                )
            )
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    @app.post("/v2/data-key-handles/public", dependencies=[Depends(_require_auth)])
    def get_data_key_handle_public(
        payload: DataKeyHandleReferenceRequest, request: Request
    ) -> dict[str, Any]:
        vault: DataKeyVault = request.app.state.data_key_vault
        try:
            return vault.get_public(payload.handle)
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    @app.post("/v2/data-key-handles/encrypt", dependencies=[Depends(_require_auth)])
    def encrypt_with_data_key_handle(
        payload: EncryptDataKeyHandleRequest, request: Request
    ) -> dict[str, Any]:
        vault: DataKeyVault = request.app.state.data_key_vault
        try:
            return vault.encrypt(
                EncryptDataKeyRequest(
                    handle=payload.handle,
                    request_id=payload.request_id,
                    principal_id=payload.principal_id,
                    plaintext_base64=payload.plaintext_base64,
                    plaintext_sha256=payload.plaintext_sha256,
                    aad_base64=payload.aad_base64,
                )
            )
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    @app.post("/v2/data-key-handles/decrypt", dependencies=[Depends(_require_auth)])
    def decrypt_with_data_key_handle(
        payload: DecryptDataKeyHandleRequest, request: Request
    ) -> dict[str, Any]:
        vault: DataKeyVault = request.app.state.data_key_vault
        try:
            return vault.decrypt(
                DecryptDataKeyRequest(
                    handle=payload.handle,
                    request_id=payload.request_id,
                    principal_id=payload.principal_id,
                    ciphertext_base64=payload.ciphertext_base64,
                    nonce_base64=payload.nonce_base64,
                    tag_base64=payload.tag_base64,
                    plaintext_sha256=payload.plaintext_sha256,
                    aad_base64=payload.aad_base64,
                )
            )
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    @app.post("/v2/data-key-handles/destroy", dependencies=[Depends(_require_auth)])
    def destroy_data_key_handle(
        payload: DestroyDataKeyHandleRequest, request: Request
    ) -> dict[str, Any]:
        vault: DataKeyVault = request.app.state.data_key_vault
        try:
            return vault.destroy(
                payload.handle,
                principal_id=payload.principal_id,
                request_id=payload.request_id,
                reason=payload.reason,
            )
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    @app.get("/v2/data-key-handles/{handle}", dependencies=[Depends(_require_auth)])
    def get_data_key_handle(handle: str, request: Request) -> dict[str, Any]:
        vault: DataKeyVault = request.app.state.data_key_vault
        try:
            return vault.get_public(handle)
        except Exception as exc:
            _raise_key_handle_http_error(exc)
            raise AssertionError("unreachable")

    return app


app = create_app()
