from __future__ import annotations

import base64
import datetime
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .key_handles import (
    KeyHandleConflict,
    KeyHandleError,
    KeyHandleNotFound,
    KeyHandleUnavailable,
    KeyMaterialBackend,
    _parse_iso8601,
    _require_identifier,
    _require_purpose,
    decode_canonical_payload,
    utc_now_iso,
)


DATA_KEY_HANDLE_PREFIX = "hapa-data-key:"
DATA_KEY_HANDLE_PATTERN = re.compile(r"^hapa-data-key:[0-9a-f]{32}$")
DATA_KEY_ALGORITHM = "aes-256-gcm"
DATA_KEY_AAD_SCHEMA = "hapa.evidence.aad.v1"
DATA_KEY_ENCRYPTION_SCHEMA = "hapa-data-key-encryption/v1"
MAX_EVIDENCE_PLAINTEXT_BYTES = 8 * 1024 * 1024
CLASSIFICATIONS = frozenset({"internal", "confidential", "restricted"})


def _require_data_key_handle(value: str) -> str:
    text = str(value or "").strip().lower()
    if not DATA_KEY_HANDLE_PATTERN.fullmatch(text):
        raise KeyHandleError("invalid Hapa data-key handle")
    return text


def is_reserved_data_key_namespace(value: str) -> bool:
    return str(value or "").strip().lower().startswith(DATA_KEY_HANDLE_PREFIX)


def _canonical_json_bytes(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _decode_base64(value: str, *, field: str, maximum: int) -> bytes:
    encoded = str(value or "").strip()
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except Exception as exc:
        raise KeyHandleError(f"{field} must be valid base64") from exc
    if base64.b64encode(decoded).decode("ascii") != encoded:
        raise KeyHandleError(f"{field} must use canonical base64 encoding")
    if len(decoded) > maximum:
        raise KeyHandleError(f"{field} exceeds {maximum} bytes")
    return decoded


def _require_sha256(value: str, *, field: str) -> str:
    text = str(value or "").strip()
    if len(text) != 64 or text != text.lower() or any(ch not in "0123456789abcdef" for ch in text):
        raise KeyHandleError(f"{field} must be a lowercase SHA-256 digest")
    return text


def _classification(value: str) -> str:
    text = str(value or "").strip().lower()
    if text not in CLASSIFICATIONS:
        raise KeyHandleError("classification must be internal, confidential, or restricted")
    return text


def _decode_aad(value: str) -> tuple[bytes, str, dict[str, Any]]:
    raw, digest = decode_canonical_payload(value)
    parsed = json.loads(raw)
    required = {
        "artifact_id",
        "classification",
        "content_sha256",
        "principal_id",
        "run_id",
        "schema",
        "scope_grant_id",
    }
    if not isinstance(parsed, dict) or set(parsed) != required:
        raise KeyHandleError("evidence AAD fields do not match the v1 contract")
    if parsed.get("schema") != DATA_KEY_AAD_SCHEMA:
        raise KeyHandleError("evidence AAD schema is unsupported")
    _require_identifier(parsed["artifact_id"], field="artifact_id")
    _require_identifier(parsed["principal_id"], field="principal_id")
    _require_identifier(parsed["run_id"], field="run_id")
    _require_identifier(parsed["scope_grant_id"], field="scope_grant_id")
    _require_sha256(parsed["content_sha256"], field="content_sha256")
    _classification(parsed["classification"])
    return raw, digest, parsed


@dataclass(frozen=True)
class CreateDataKeyRequest:
    request_id: str
    run_id: str
    principal_id: str
    purpose: str
    classification: str
    retention_days: int
    label: str = ""


@dataclass(frozen=True)
class EncryptDataKeyRequest:
    handle: str
    request_id: str
    principal_id: str
    plaintext_base64: str
    plaintext_sha256: str
    aad_base64: str


@dataclass(frozen=True)
class DecryptDataKeyRequest:
    handle: str
    request_id: str
    principal_id: str
    ciphertext_base64: str
    nonce_base64: str
    tag_base64: str
    plaintext_sha256: str
    aad_base64: str


class DataKeyVault:
    """Opaque per-run AES-GCM custody.

    Key bytes live only in the configured Hapa Keys material backend and in
    transient AES-GCM operation memory. SQLite stores public lifecycle metadata
    and replay/access receipts, never raw key bytes or plaintext.
    """

    def __init__(self, db_path: Path, backend: KeyMaterialBackend):
        self.db_path = Path(db_path)
        self.backend = backend
        self.lock_path = self.db_path.with_suffix(self.db_path.suffix + ".data-key.lock")
        self._thread_lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        return conn

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS data_key_handles ("
                "handle TEXT PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, run_id TEXT NOT NULL, "
                "principal_id TEXT NOT NULL, label TEXT NOT NULL, purpose TEXT NOT NULL, "
                "classification TEXT NOT NULL, retention_days INTEGER NOT NULL, "
                "algorithm TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, "
                "expires_at TEXT NOT NULL, destroyed_at TEXT, destruction_reason TEXT, "
                "destruction_request_id TEXT, material_destroyed INTEGER NOT NULL DEFAULT 0, "
                "UNIQUE(run_id, purpose, classification))"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS data_key_encryption_receipts ("
                "request_id TEXT PRIMARY KEY, handle TEXT NOT NULL, principal_id TEXT NOT NULL, "
                "plaintext_sha256 TEXT NOT NULL, plaintext_size INTEGER NOT NULL, "
                "aad_sha256 TEXT NOT NULL, issued_at TEXT NOT NULL, envelope_sha256 TEXT NOT NULL, "
                "FOREIGN KEY(handle) REFERENCES data_key_handles(handle))"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS data_key_decryption_receipts ("
                "request_id TEXT PRIMARY KEY, handle TEXT NOT NULL, principal_id TEXT NOT NULL, "
                "plaintext_sha256 TEXT NOT NULL, aad_sha256 TEXT NOT NULL, "
                "ciphertext_sha256 TEXT NOT NULL, accessed_at TEXT NOT NULL, "
                "FOREIGN KEY(handle) REFERENCES data_key_handles(handle))"
            )
            conn.commit()
        try:
            self.db_path.chmod(0o600)
        except OSError:
            pass

    @contextmanager
    def _lifecycle_lock(self):
        """Cross-process, crash-releasing lock for custody use and terminal deletion."""

        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT
        flags |= getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        with self._thread_lock:
            try:
                fd = os.open(str(self.lock_path), flags, 0o600)
            except OSError as exc:
                raise KeyHandleUnavailable("data-key lifecycle lock is unavailable") from exc
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                    raise KeyHandleUnavailable("data-key lifecycle lock is unsafe")
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            except KeyHandleUnavailable:
                raise
            except OSError as exc:
                raise KeyHandleUnavailable("data-key lifecycle lock failed") from exc
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(fd)

    @contextmanager
    def _operation_connection(self):
        with self._lifecycle_lock():
            with self._connect() as conn:
                yield conn

    def _row(self, handle: str) -> sqlite3.Row:
        handle = _require_data_key_handle(handle)
        with self._connect() as conn:
            row = self._row_in_connection(conn, handle)
        return row

    @staticmethod
    def _row_in_connection(conn: sqlite3.Connection, handle: str) -> sqlite3.Row:
        row = conn.execute(
            "SELECT * FROM data_key_handles WHERE handle = ?", (handle,)
        ).fetchone()
        if row is None:
            raise KeyHandleNotFound("data-key handle was not found")
        return row

    @staticmethod
    def _expired(row: sqlite3.Row) -> bool:
        return datetime.datetime.fromisoformat(row["expires_at"]) <= datetime.datetime.now(
            datetime.timezone.utc
        )

    def _public_metadata(self, row: sqlite3.Row) -> dict[str, Any]:
        expired = self._expired(row)
        effective_status = "expired" if row["status"] == "active" and expired else row["status"]
        return {
            "algorithm": row["algorithm"],
            "classification": row["classification"],
            "created_at": row["created_at"],
            "custody": "hapa-keys-node",
            "destroyed_at": row["destroyed_at"],
            "destruction_reason": row["destruction_reason"],
            "expires_at": row["expires_at"],
            "exportable": False,
            "handle": row["handle"],
            "label": row["label"],
            "material_destroyed": bool(row["material_destroyed"]),
            "principal_id": row["principal_id"],
            "purpose": row["purpose"],
            "retention_days": int(row["retention_days"]),
            "run_id": row["run_id"],
            "status": effective_status,
        }

    def get_public(self, handle: str) -> dict[str, Any]:
        return self._public_metadata(self._row(handle))

    def create(self, request: CreateDataKeyRequest) -> dict[str, Any]:
        request_id = _require_identifier(request.request_id, field="request_id")
        run_id = _require_identifier(request.run_id, field="run_id")
        principal_id = _require_identifier(request.principal_id, field="principal_id")
        purpose = _require_purpose(request.purpose)
        classification = _classification(request.classification)
        if not isinstance(request.retention_days, int) or isinstance(request.retention_days, bool):
            raise KeyHandleError("retention_days must be an integer")
        if not 1 <= request.retention_days <= 3650:
            raise KeyHandleError("retention_days is outside policy")
        label = str(request.label or "").strip()
        if len(label) > 128:
            raise KeyHandleError("label must be at most 128 characters")

        handle: str
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT * FROM data_key_handles WHERE request_id = ? OR "
                "(run_id = ? AND purpose = ? AND classification = ?)",
                (request_id, run_id, purpose, classification),
            ).fetchone()
            if existing is not None:
                exact = (
                    existing["request_id"] == request_id
                    and existing["run_id"] == run_id
                    and existing["principal_id"] == principal_id
                    and existing["purpose"] == purpose
                    and existing["classification"] == classification
                    and int(existing["retention_days"]) == request.retention_days
                    and existing["label"] == label
                )
                if not exact:
                    raise KeyHandleConflict(
                        "data-key create replay conflicts with existing custody"
                    )
                if existing["status"] != "create_pending":
                    conn.commit()
                    return self._public_metadata(existing)
                handle = existing["handle"]
                conn.commit()
            else:
                handle = f"{DATA_KEY_HANDLE_PREFIX}{uuid.uuid4().hex}"
                now = datetime.datetime.now(datetime.timezone.utc)
                created_at = now.isoformat()
                expires_at = (now + datetime.timedelta(days=request.retention_days)).isoformat()
                conn.execute(
                    "INSERT INTO data_key_handles (handle, request_id, run_id, principal_id, label, "
                    "purpose, classification, retention_days, algorithm, status, created_at, expires_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'create_pending', ?, ?)",
                    (
                        handle,
                        request_id,
                        run_id,
                        principal_id,
                        label,
                        purpose,
                        classification,
                        request.retention_days,
                        DATA_KEY_ALGORITHM,
                        created_at,
                        expires_at,
                    ),
                )
                conn.commit()

        return self._resume_pending_create(handle)

    def _resume_pending_create(self, handle: str) -> dict[str, Any]:
        """Finish a durable reservation without ever orphaning untracked material.

        The metadata reservation is committed before external custody is touched. Holding
        an IMMEDIATE transaction while recovering serializes exact retries across processes.
        If the process dies after storing material, the next exact retry finds the same
        pending handle, confirms the existing bytes, and completes activation.
        """

        with self._lifecycle_lock():
            with self._connect() as conn:
                row = self._row_in_connection(conn, handle)
            if row["status"] != "create_pending":
                return self._public_metadata(row)

            key_bytes: bytes
            stored_new_material = False
            try:
                if self.backend.contains(handle):
                    key_bytes = self.backend.load(handle)
                else:
                    key_bytes = secrets.token_bytes(32)
                    self.backend.store(handle, key_bytes)
                    stored_new_material = True
                if len(key_bytes) != 32:
                    raise KeyHandleUnavailable("data-key material is unavailable")
                if stored_new_material:
                    confirmed = self.backend.load(handle)
                    try:
                        if len(confirmed) != 32 or not hmac.compare_digest(
                            confirmed, key_bytes
                        ):
                            raise KeyHandleUnavailable(
                                "data-key material could not be confirmed"
                            )
                    finally:
                        confirmed = b""
            finally:
                key_bytes = b""

            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                current = self._row_in_connection(conn, handle)
                if current["status"] != "create_pending":
                    conn.commit()
                    return self._public_metadata(current)
                updated = conn.execute(
                    "UPDATE data_key_handles SET status = 'active' "
                    "WHERE handle = ? AND status = 'create_pending'",
                    (handle,),
                )
                if updated.rowcount != 1:
                    raise KeyHandleUnavailable("data-key activation was not committed")
                conn.commit()
                return self._public_metadata(self._row_in_connection(conn, handle))

    def _authorize_active(
        self,
        conn: sqlite3.Connection,
        handle: str,
        principal_id: str,
        aad: dict[str, Any],
    ) -> sqlite3.Row:
        row = self._row_in_connection(conn, handle)
        if row["principal_id"] != principal_id:
            raise KeyHandleConflict("data-key handle principal does not match")
        if row["status"] != "active" or self._expired(row):
            raise KeyHandleConflict("data-key handle is not active")
        if (
            aad["run_id"] != row["run_id"]
            or aad["principal_id"] != principal_id
            or aad["classification"] != row["classification"]
        ):
            raise KeyHandleConflict("evidence AAD does not match data-key custody")
        return row

    def encrypt(self, request: EncryptDataKeyRequest) -> dict[str, Any]:
        handle = _require_data_key_handle(request.handle)
        request_id = _require_identifier(request.request_id, field="request_id")
        principal_id = _require_identifier(request.principal_id, field="principal_id")
        plaintext = _decode_base64(
            request.plaintext_base64,
            field="plaintext_base64",
            maximum=MAX_EVIDENCE_PLAINTEXT_BYTES,
        )
        if not plaintext:
            raise KeyHandleError("evidence plaintext must not be empty")
        plaintext_sha256 = _require_sha256(
            request.plaintext_sha256, field="plaintext_sha256"
        )
        if not hmac.compare_digest(hashlib.sha256(plaintext).hexdigest(), plaintext_sha256):
            raise KeyHandleError("plaintext_sha256 does not match plaintext")
        aad, aad_sha256, aad_doc = _decode_aad(request.aad_base64)
        if not hmac.compare_digest(aad_doc["content_sha256"], plaintext_sha256):
            raise KeyHandleConflict("evidence AAD content digest does not match plaintext")

        with self._operation_connection() as conn:
            # Serialize authorization, custody use, receipt creation, and terminal
            # destruction across processes. The OS releases the lifecycle lock on death.
            row = self._authorize_active(conn, handle, principal_id, aad_doc)
            receipt = conn.execute(
                "SELECT * FROM data_key_encryption_receipts WHERE request_id = ?", (request_id,)
            ).fetchone()
            if receipt is not None:
                exact = (
                    receipt["handle"] == handle
                    and receipt["principal_id"] == principal_id
                    and receipt["plaintext_sha256"] == plaintext_sha256
                    and int(receipt["plaintext_size"]) == len(plaintext)
                    and receipt["aad_sha256"] == aad_sha256
                )
                if not exact:
                    raise KeyHandleConflict(
                        "encryption request replay conflicts with its receipt"
                    )

            key = self.backend.load(handle)
            if len(key) != 32:
                key = b""
                raise KeyHandleUnavailable("data-key material is unavailable")
            nonce_document = _canonical_json_bytes(
                {
                    "aad_sha256": aad_sha256,
                    "handle": handle,
                    "plaintext_sha256": plaintext_sha256,
                    "request_id": request_id,
                    "schema": "hapa-data-key-nonce/v1",
                }
            )
            nonce = hmac.new(key, nonce_document, hashlib.sha256).digest()[:12]
            try:
                sealed = AESGCM(key).encrypt(nonce, plaintext, aad)
            finally:
                key = b""
            ciphertext, tag = sealed[:-16], sealed[-16:]
            issued_at = receipt["issued_at"] if receipt is not None else utc_now_iso()
            response = {
                "aad_sha256": aad_sha256,
                "algorithm": DATA_KEY_ALGORITHM,
                "ciphertext_base64": base64.b64encode(ciphertext).decode("ascii"),
                "handle": handle,
                "issued_at": issued_at,
                "nonce_base64": base64.b64encode(nonce).decode("ascii"),
                "plaintext_sha256": plaintext_sha256,
                "principal_id": row["principal_id"],
                "request_id": request_id,
                "run_id": row["run_id"],
                "schema": DATA_KEY_ENCRYPTION_SCHEMA,
                "tag_base64": base64.b64encode(tag).decode("ascii"),
            }
            envelope_sha256 = hashlib.sha256(_canonical_json_bytes(response)).hexdigest()
            if receipt is None:
                conn.execute(
                    "INSERT INTO data_key_encryption_receipts (request_id, handle, principal_id, "
                    "plaintext_sha256, plaintext_size, aad_sha256, issued_at, envelope_sha256) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        request_id,
                        handle,
                        principal_id,
                        plaintext_sha256,
                        len(plaintext),
                        aad_sha256,
                        issued_at,
                        envelope_sha256,
                    ),
                )
            elif not hmac.compare_digest(receipt["envelope_sha256"], envelope_sha256):
                raise KeyHandleUnavailable(
                    "encryption replay did not reproduce its receipt"
                )
            conn.commit()
            return response

    def decrypt(self, request: DecryptDataKeyRequest) -> dict[str, Any]:
        handle = _require_data_key_handle(request.handle)
        request_id = _require_identifier(request.request_id, field="request_id")
        principal_id = _require_identifier(request.principal_id, field="principal_id")
        plaintext_sha256 = _require_sha256(
            request.plaintext_sha256, field="plaintext_sha256"
        )
        aad, aad_sha256, aad_doc = _decode_aad(request.aad_base64)
        if not hmac.compare_digest(aad_doc["content_sha256"], plaintext_sha256):
            raise KeyHandleConflict("evidence AAD content digest does not match expected plaintext")
        ciphertext = _decode_base64(
            request.ciphertext_base64,
            field="ciphertext_base64",
            maximum=MAX_EVIDENCE_PLAINTEXT_BYTES,
        )
        nonce = _decode_base64(request.nonce_base64, field="nonce_base64", maximum=12)
        tag = _decode_base64(request.tag_base64, field="tag_base64", maximum=16)
        if len(nonce) != 12 or len(tag) != 16:
            raise KeyHandleError("AES-GCM nonce or tag length is invalid")
        ciphertext_sha256 = hashlib.sha256(ciphertext + tag).hexdigest()
        with self._operation_connection() as conn:
            self._authorize_active(conn, handle, principal_id, aad_doc)
            receipt = conn.execute(
                "SELECT * FROM data_key_decryption_receipts WHERE request_id = ?", (request_id,)
            ).fetchone()
            if receipt is not None:
                exact = (
                    receipt["handle"] == handle
                    and receipt["principal_id"] == principal_id
                    and receipt["plaintext_sha256"] == plaintext_sha256
                    and receipt["aad_sha256"] == aad_sha256
                    and receipt["ciphertext_sha256"] == ciphertext_sha256
                )
                if not exact:
                    raise KeyHandleConflict(
                        "decryption request replay conflicts with its receipt"
                    )
            key = self.backend.load(handle)
            if len(key) != 32:
                key = b""
                raise KeyHandleUnavailable("data-key material is unavailable")
            try:
                plaintext = AESGCM(key).decrypt(nonce, ciphertext + tag, aad)
            except Exception as exc:
                raise KeyHandleError("evidence ciphertext authentication failed") from exc
            finally:
                key = b""
            if not hmac.compare_digest(
                hashlib.sha256(plaintext).hexdigest(), plaintext_sha256
            ):
                raise KeyHandleError("decrypted evidence digest does not match")
            accessed_at = receipt["accessed_at"] if receipt is not None else utc_now_iso()
            if receipt is None:
                conn.execute(
                    "INSERT INTO data_key_decryption_receipts (request_id, handle, principal_id, "
                    "plaintext_sha256, aad_sha256, ciphertext_sha256, accessed_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        request_id,
                        handle,
                        principal_id,
                        plaintext_sha256,
                        aad_sha256,
                        ciphertext_sha256,
                        accessed_at,
                    ),
                )
            response = {
                "accessed_at": accessed_at,
                "handle": handle,
                "plaintext_base64": base64.b64encode(plaintext).decode("ascii"),
                "plaintext_sha256": plaintext_sha256,
                "request_id": request_id,
                "schema": "hapa-data-key-decryption/v1",
            }
            conn.commit()
            return response

    def destroy(
        self,
        handle: str,
        *,
        principal_id: str,
        request_id: str,
        reason: str,
    ) -> dict[str, Any]:
        handle = _require_data_key_handle(handle)
        principal_id = _require_identifier(principal_id, field="principal_id")
        request_id = _require_identifier(request_id, field="request_id")
        reason = str(reason or "").strip()
        if not reason or len(reason) > 160:
            raise KeyHandleError("destruction reason is required and must be at most 160 characters")
        with self._lifecycle_lock():
            return self._destroy_locked(
                handle,
                principal_id=principal_id,
                request_id=request_id,
                reason=reason,
            )

    def _destroy_locked(
        self,
        handle: str,
        *,
        principal_id: str,
        request_id: str,
        reason: str,
    ) -> dict[str, Any]:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            current = self._row_in_connection(conn, handle)
            if current["principal_id"] != principal_id:
                raise KeyHandleConflict("data-key handle principal does not match")
            if current["status"] == "destroyed":
                if (
                    current["destruction_request_id"] != request_id
                    or current["destruction_reason"] != reason
                    or not bool(current["material_destroyed"])
                ):
                    raise KeyHandleConflict(
                        "data-key destruction replay conflicts with tombstone"
                    )
                conn.commit()
                return self._public_metadata(current)
            if current["status"] not in {"active", "destroy_pending"}:
                raise KeyHandleConflict(
                    "data-key handle cannot be destroyed from its current state"
                )
            if current["status"] == "destroy_pending" and (
                current["destruction_request_id"] != request_id
                or current["destruction_reason"] != reason
            ):
                raise KeyHandleConflict("another destruction request owns this handle")
            conn.execute(
                "UPDATE data_key_handles SET status = 'destroy_pending', destruction_reason = ?, "
                "destruction_request_id = ? WHERE handle = ?",
                (reason, request_id, handle),
            )
            conn.commit()
        self.backend.delete(handle)
        if self.backend.contains(handle):
            raise KeyHandleUnavailable(
                "data-key material deletion was not confirmed by custody"
            )
        destroyed_at = utc_now_iso()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            current = self._row_in_connection(conn, handle)
            if current["status"] == "destroyed":
                if (
                    current["destruction_request_id"] == request_id
                    and current["destruction_reason"] == reason
                    and bool(current["material_destroyed"])
                ):
                    conn.commit()
                    return self._public_metadata(current)
                raise KeyHandleUnavailable(
                    "data-key destruction ownership changed before tombstone"
                )
            if (
                current["status"] != "destroy_pending"
                or current["destruction_request_id"] != request_id
                or current["destruction_reason"] != reason
            ):
                raise KeyHandleUnavailable(
                    "data-key destruction ownership changed before tombstone"
                )
            updated = conn.execute(
                "UPDATE data_key_handles SET status = 'destroyed', destroyed_at = ?, "
                "material_destroyed = 1 WHERE handle = ? AND status = 'destroy_pending' "
                "AND destruction_request_id = ?",
                (destroyed_at, handle, request_id),
            )
            if updated.rowcount != 1:
                raise KeyHandleUnavailable(
                    "data-key destruction tombstone was not committed"
                )
            conn.commit()
            result = self._public_metadata(self._row_in_connection(conn, handle))
        if result["status"] != "destroyed" or result["material_destroyed"] is not True:
            raise KeyHandleUnavailable("data-key destruction tombstone was not committed")
        return result


__all__ = [
    "CLASSIFICATIONS",
    "CreateDataKeyRequest",
    "DATA_KEY_AAD_SCHEMA",
    "DATA_KEY_ALGORITHM",
    "DATA_KEY_ENCRYPTION_SCHEMA",
    "DATA_KEY_HANDLE_PREFIX",
    "DataKeyVault",
    "DecryptDataKeyRequest",
    "EncryptDataKeyRequest",
    "MAX_EVIDENCE_PLAINTEXT_BYTES",
    "is_reserved_data_key_namespace",
]
