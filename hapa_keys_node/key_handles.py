from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


HANDLE_PREFIX = "hapa-key:"
DATA_KEY_HANDLE_PREFIX = "hapa-data-key:"
HANDLE_PATTERN = re.compile(r"^hapa-key:[0-9a-f]{32}$")
IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{1,127}$")
PURPOSE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._:/-]{2,127}$")
MAX_CANONICAL_PAYLOAD_BYTES = 64 * 1024
MAX_JSON_DEPTH = 32
SIGNATURE_SCHEMA = "hapa-key-signature/v1"
CANONICAL_SCHEMA = "hapa-canonical-json/v1"


class KeyHandleError(ValueError):
    pass


class KeyHandleNotFound(KeyHandleError):
    pass


class KeyHandleConflict(KeyHandleError):
    pass


class KeyHandleUnavailable(RuntimeError):
    pass


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _parse_iso8601(value: Optional[str], *, field: str) -> Optional[str]:
    if value is None:
        return None
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise KeyHandleError(f"{field} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise KeyHandleError(f"{field} must include a timezone")
    return parsed.astimezone(datetime.timezone.utc).isoformat()


def _require_identifier(value: str, *, field: str) -> str:
    text = str(value or "").strip()
    if not IDENTIFIER_PATTERN.fullmatch(text):
        raise KeyHandleError(f"{field} must be 2-128 safe identifier characters")
    return text


def _require_purpose(value: str) -> str:
    text = str(value or "").strip().lower()
    if not PURPOSE_PATTERN.fullmatch(text):
        raise KeyHandleError("purpose must be a 3-128 character lowercase purpose identifier")
    return text


def _require_handle(value: str) -> str:
    text = str(value or "").strip().lower()
    if not HANDLE_PATTERN.fullmatch(text):
        raise KeyHandleError("invalid Hapa key handle")
    return text


def is_reserved_handle_namespace(value: str) -> bool:
    normalized = str(value or "").strip().lower()
    return normalized.startswith(HANDLE_PREFIX) or normalized.startswith(
        DATA_KEY_HANDLE_PREFIX
    )


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise KeyHandleError("canonical JSON must not contain duplicate object keys")
        result[key] = value
    return result


def _validate_json_value(value: Any, *, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise KeyHandleError("canonical JSON exceeds maximum nesting depth")
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        raise KeyHandleError("canonical JSON floating-point values are not supported")
    if isinstance(value, list):
        for item in value:
            _validate_json_value(item, depth=depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise KeyHandleError("canonical JSON object keys must be strings")
            _validate_json_value(item, depth=depth + 1)
        return
    raise KeyHandleError("canonical JSON contains an unsupported value")


def decode_canonical_payload(value: str) -> tuple[bytes, str]:
    encoded = str(value or "").strip()
    try:
        payload = base64.b64decode(encoded, validate=True)
    except Exception as exc:
        raise KeyHandleError("canonical_payload_base64 must be valid base64") from exc
    if base64.b64encode(payload).decode("ascii") != encoded:
        raise KeyHandleError("canonical_payload_base64 must use canonical base64 encoding")
    if not payload:
        raise KeyHandleError("canonical payload must not be empty")
    if len(payload) > MAX_CANONICAL_PAYLOAD_BYTES:
        raise KeyHandleError(f"canonical payload exceeds {MAX_CANONICAL_PAYLOAD_BYTES} bytes")
    try:
        text = payload.decode("utf-8")
        parsed = json.loads(text, object_pairs_hook=_reject_duplicate_pairs)
    except KeyHandleError:
        raise
    except Exception as exc:
        raise KeyHandleError("canonical payload must be UTF-8 JSON") from exc
    _validate_json_value(parsed)
    canonical = json.dumps(
        parsed,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    if canonical != payload:
        raise KeyHandleError(f"payload is not canonical {CANONICAL_SCHEMA}")
    return payload, hashlib.sha256(payload).hexdigest()


def _canonical_json_bytes(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _signature_envelope(
    *,
    handle: str,
    identity_id: str,
    purpose: str,
    actor_id: str,
    request_id: str,
    issued_at: str,
    expires_at: Optional[str],
    key_version: int,
    canonical_payload_base64: str,
) -> bytes:
    return _canonical_json_bytes(
        {
            "actor_id": actor_id,
            "canonical_payload_base64": canonical_payload_base64,
            "canonical_schema": CANONICAL_SCHEMA,
            "expires_at": expires_at,
            "handle": handle,
            "identity_id": identity_id,
            "issued_at": issued_at,
            "key_version": int(key_version),
            "purpose": purpose,
            "request_id": request_id,
            "schema": SIGNATURE_SCHEMA,
        }
    )


class KeyMaterialBackend(Protocol):
    name: str

    def store(self, handle: str, private_key: bytes) -> None: ...

    def load(self, handle: str) -> bytes: ...

    def delete(self, handle: str) -> None: ...

    def contains(self, handle: str) -> bool: ...


class MacOSKeychainBackend:
    name = "macos-keychain"
    _signing_service = "com.hapa.keys-node.ed25519.v1"
    _data_key_service = "com.hapa.keys-node.aes256.v1"

    @classmethod
    def _service_for_handle(cls, handle: str) -> str:
        return (
            cls._data_key_service
            if str(handle).startswith(DATA_KEY_HANDLE_PREFIX)
            else cls._signing_service
        )

    def _run(self, args: list[str], *, capture_stdout: bool = False) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                ["/usr/bin/security", *args],
                check=True,
                text=True,
                stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=10,
            )
        except Exception as exc:
            raise KeyHandleUnavailable("macOS Keychain operation failed") from exc

    def store(self, handle: str, private_key: bytes) -> None:
        encoded = base64.b64encode(private_key).decode("ascii")
        self._run(
            [
                "add-generic-password",
                "-a",
                handle,
                "-s",
                self._service_for_handle(handle),
                "-w",
                encoded,
            ]
        )

    def load(self, handle: str) -> bytes:
        result = self._run(
            [
                "find-generic-password",
                "-a",
                handle,
                "-s",
                self._service_for_handle(handle),
                "-w",
            ],
            capture_stdout=True,
        )
        try:
            return base64.b64decode((result.stdout or "").strip(), validate=True)
        except Exception as exc:
            raise KeyHandleUnavailable("macOS Keychain returned invalid key material") from exc

    def delete(self, handle: str) -> None:
        try:
            result = subprocess.run(
                [
                    "/usr/bin/security",
                    "delete-generic-password",
                    "-a",
                    handle,
                    "-s",
                    self._service_for_handle(handle),
                ],
                check=False,
                text=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=10,
            )
        except Exception as exc:
            raise KeyHandleUnavailable("macOS Keychain deletion failed") from exc
        if result.returncode == 0:
            return
        error_text = str(result.stderr or "").lower()
        if "could not be found" in error_text or "-25300" in error_text:
            return
        raise KeyHandleUnavailable("macOS Keychain deletion failed")

    def contains(self, handle: str) -> bool:
        try:
            result = subprocess.run(
                [
                    "/usr/bin/security",
                    "find-generic-password",
                    "-a",
                    handle,
                    "-s",
                    self._service_for_handle(handle),
                ],
                check=False,
                text=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=10,
            )
        except Exception as exc:
            raise KeyHandleUnavailable("macOS Keychain presence check failed") from exc
        if result.returncode == 0:
            return True
        error_text = str(result.stderr or "").lower()
        if "could not be found" in error_text or "-25300" in error_text:
            return False
        raise KeyHandleUnavailable("macOS Keychain presence check failed")


class EncryptedFileBackend:
    """Permission-bounded AES-GCM fallback for non-macOS and isolated tests."""

    name = "aes-gcm-file"

    def __init__(self, db_path: Path, master_key_path: Path):
        self.db_path = Path(db_path)
        self.master_key_path = Path(master_key_path)
        self._init_store()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_store(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.db_path.parent, 0o700)
        except Exception:
            pass
        with self._connect() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS key_handle_material ("
                "handle TEXT PRIMARY KEY, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL)"
            )
            conn.commit()
        if not self.master_key_path.exists():
            self.master_key_path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            fd = os.open(str(self.master_key_path), flags, 0o600)
            try:
                os.write(fd, secrets.token_bytes(32))
            finally:
                os.close(fd)
        try:
            os.chmod(self.master_key_path, 0o600)
        except Exception:
            pass

    def _master_key(self) -> bytes:
        key = self.master_key_path.read_bytes()
        if len(key) != 32:
            raise KeyHandleUnavailable("key-handle master key is unavailable")
        return key

    def store(self, handle: str, private_key: bytes) -> None:
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(self._master_key()).encrypt(nonce, private_key, handle.encode("utf-8"))
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO key_handle_material (handle, nonce, ciphertext) VALUES (?, ?, ?)",
                (handle, nonce, ciphertext),
            )
            conn.commit()

    def load(self, handle: str) -> bytes:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT nonce, ciphertext FROM key_handle_material WHERE handle = ?", (handle,)
            ).fetchone()
        if not row:
            raise KeyHandleUnavailable("key material is unavailable")
        try:
            return AESGCM(self._master_key()).decrypt(
                bytes(row["nonce"]), bytes(row["ciphertext"]), handle.encode("utf-8")
            )
        except Exception as exc:
            raise KeyHandleUnavailable("key material could not be decrypted") from exc

    def delete(self, handle: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM key_handle_material WHERE handle = ?", (handle,))
            conn.commit()

    def contains(self, handle: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM key_handle_material WHERE handle = ?", (handle,)
            ).fetchone()
        return row is not None


def build_key_material_backend(*, db_path: Path, storage_dir: Path) -> KeyMaterialBackend:
    requested = str(os.environ.get("HAPA_KEYS_NODE_KEY_HANDLE_BACKEND") or "").strip().lower()
    if not requested:
        requested = "macos-keychain" if sys.platform == "darwin" else "aes-gcm-file"
    if requested in {"macos-keychain", "keychain"}:
        if sys.platform != "darwin" or not Path("/usr/bin/security").exists():
            raise KeyHandleUnavailable("macOS Keychain backend is not available")
        return MacOSKeychainBackend()
    if requested in {"aes-gcm-file", "encrypted-file"}:
        master_path = Path(
            os.environ.get("HAPA_KEYS_NODE_KEY_HANDLE_MASTER_KEY_FILE")
            or (Path(storage_dir) / "key_handle_master.key")
        ).expanduser().resolve()
        return EncryptedFileBackend(db_path, master_path)
    raise KeyHandleUnavailable("unsupported key-handle custody backend")


@dataclass(frozen=True)
class SignRequest:
    handle: str
    purpose: str
    actor_id: str
    request_id: str
    canonical_payload_base64: str
    expires_at: Optional[str] = None


@dataclass(frozen=True)
class VerifyRequest:
    handle: str
    purpose: str
    actor_id: str
    request_id: str
    issued_at: str
    canonical_payload_base64: str
    signature_base64: str
    expires_at: Optional[str] = None


class KeyHandleVault:
    def __init__(self, db_path: Path, backend: KeyMaterialBackend):
        self.db_path = Path(db_path)
        self.backend = backend
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS key_handles ("
                "handle TEXT PRIMARY KEY, identity_id TEXT NOT NULL, label TEXT NOT NULL, "
                "purpose TEXT NOT NULL, public_key_base64 TEXT NOT NULL, algorithm TEXT NOT NULL, "
                "key_version INTEGER NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, "
                "rotated_from TEXT, rotated_to TEXT, revoked_at TEXT)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS key_handle_signing_receipts ("
                "request_id TEXT PRIMARY KEY, handle TEXT NOT NULL, purpose TEXT NOT NULL, "
                "actor_id TEXT NOT NULL, issued_at TEXT NOT NULL, expires_at TEXT, "
                "payload_sha256 TEXT NOT NULL, canonical_payload_base64 TEXT NOT NULL, "
                "signature_base64 TEXT NOT NULL, signed_envelope_base64 TEXT NOT NULL, "
                "FOREIGN KEY(handle) REFERENCES key_handles(handle))"
            )
            conn.commit()
        try:
            os.chmod(self.db_path, 0o600)
        except Exception:
            pass

    def _row(self, handle: str) -> sqlite3.Row:
        handle = _require_handle(handle)
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM key_handles WHERE handle = ?", (handle,)).fetchone()
        if not row:
            raise KeyHandleNotFound("key handle was not found")
        return row

    def _public_metadata(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "algorithm": row["algorithm"],
            "created_at": row["created_at"],
            "custody": "hapa-keys-node",
            "exportable": False,
            "handle": row["handle"],
            "identity_id": row["identity_id"],
            "key_version": int(row["key_version"]),
            "label": row["label"],
            "public_key_base64": row["public_key_base64"],
            "purpose": row["purpose"],
            "revoked_at": row["revoked_at"],
            "rotated_from": row["rotated_from"],
            "rotated_to": row["rotated_to"],
            "status": row["status"],
        }

    def get_public(self, handle: str) -> dict[str, Any]:
        return self._public_metadata(self._row(handle))

    def create(self, *, identity_id: str, purpose: str, label: str = "") -> dict[str, Any]:
        identity_id = _require_identifier(identity_id, field="identity_id")
        purpose = _require_purpose(purpose)
        label = str(label or "").strip()
        if len(label) > 128:
            raise KeyHandleError("label must be at most 128 characters")

        handle = f"{HANDLE_PREFIX}{uuid.uuid4().hex}"
        private_key = Ed25519PrivateKey.generate()
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        created_at = utc_now_iso()
        self.backend.store(handle, private_bytes)
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO key_handles (handle, identity_id, label, purpose, public_key_base64, "
                    "algorithm, key_version, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        handle,
                        identity_id,
                        label,
                        purpose,
                        base64.b64encode(public_key).decode("ascii"),
                        "ed25519",
                        1,
                        "active",
                        created_at,
                    ),
                )
                conn.commit()
        except Exception:
            try:
                self.backend.delete(handle)
            except Exception:
                pass
            raise
        return self.get_public(handle)

    def rotate(self, handle: str) -> dict[str, Any]:
        previous = self._row(handle)
        if previous["status"] != "active":
            raise KeyHandleConflict("only an active key handle can be rotated")
        new_handle = f"{HANDLE_PREFIX}{uuid.uuid4().hex}"
        private_key = Ed25519PrivateKey.generate()
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        created_at = utc_now_iso()
        self.backend.store(new_handle, private_bytes)
        try:
            with self._connect() as conn:
                current = conn.execute(
                    "SELECT status FROM key_handles WHERE handle = ?", (handle,)
                ).fetchone()
                if not current or current["status"] != "active":
                    raise KeyHandleConflict("key handle status changed during rotation")
                conn.execute(
                    "INSERT INTO key_handles (handle, identity_id, label, purpose, public_key_base64, "
                    "algorithm, key_version, status, created_at, rotated_from) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        new_handle,
                        previous["identity_id"],
                        previous["label"],
                        previous["purpose"],
                        base64.b64encode(public_key).decode("ascii"),
                        "ed25519",
                        int(previous["key_version"]) + 1,
                        "active",
                        created_at,
                        handle,
                    ),
                )
                conn.execute(
                    "UPDATE key_handles SET status = 'rotated', rotated_to = ? WHERE handle = ?",
                    (new_handle, handle),
                )
                conn.commit()
        except Exception:
            try:
                self.backend.delete(new_handle)
            except Exception:
                pass
            raise
        self.backend.delete(handle)
        result = self.get_public(new_handle)
        result["previous_handle"] = handle
        return result

    def revoke(self, handle: str) -> dict[str, Any]:
        row = self._row(handle)
        if row["status"] == "revoked":
            self.backend.delete(handle)
            return self._public_metadata(row)
        revoked_at = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                "UPDATE key_handles SET status = 'revoked', revoked_at = ? WHERE handle = ?",
                (revoked_at, handle),
            )
            conn.commit()
        self.backend.delete(handle)
        return self.get_public(handle)

    def _existing_receipt(self, request_id: str) -> Optional[sqlite3.Row]:
        with self._connect() as conn:
            return conn.execute(
                "SELECT * FROM key_handle_signing_receipts WHERE request_id = ?", (request_id,)
            ).fetchone()

    def _sign_response(self, key_row: sqlite3.Row, receipt: sqlite3.Row) -> dict[str, Any]:
        return {
            "actor_id": receipt["actor_id"],
            "algorithm": "ed25519",
            "canonical_schema": CANONICAL_SCHEMA,
            "expires_at": receipt["expires_at"],
            "handle": receipt["handle"],
            "identity_id": key_row["identity_id"],
            "issued_at": receipt["issued_at"],
            "key_version": int(key_row["key_version"]),
            "payload_sha256": receipt["payload_sha256"],
            "public_key_base64": key_row["public_key_base64"],
            "purpose": receipt["purpose"],
            "request_id": receipt["request_id"],
            "schema": SIGNATURE_SCHEMA,
            "signature_base64": receipt["signature_base64"],
            "signed_envelope_base64": receipt["signed_envelope_base64"],
        }

    def sign(self, request: SignRequest) -> dict[str, Any]:
        handle = _require_handle(request.handle)
        purpose = _require_purpose(request.purpose)
        actor_id = _require_identifier(request.actor_id, field="actor_id")
        request_id = _require_identifier(request.request_id, field="request_id")
        expires_at = _parse_iso8601(request.expires_at, field="expires_at")
        if expires_at and datetime.datetime.fromisoformat(expires_at) <= datetime.datetime.now(datetime.timezone.utc):
            raise KeyHandleError("expires_at must be in the future")
        _payload, payload_hash = decode_canonical_payload(request.canonical_payload_base64)
        key_row = self._row(handle)
        if key_row["status"] != "active":
            raise KeyHandleConflict("key handle is not active")
        if key_row["purpose"] != purpose:
            raise KeyHandleConflict("key handle purpose does not match signing purpose")

        existing = self._existing_receipt(request_id)
        if existing:
            exact = (
                existing["handle"] == handle
                and existing["purpose"] == purpose
                and existing["actor_id"] == actor_id
                and existing["expires_at"] == expires_at
                and existing["payload_sha256"] == payload_hash
                and existing["canonical_payload_base64"] == request.canonical_payload_base64
            )
            if not exact:
                raise KeyHandleConflict("request_id replay conflicts with the original signing request")
            return self._sign_response(key_row, existing)

        issued_at = utc_now_iso()
        envelope = _signature_envelope(
            handle=handle,
            identity_id=key_row["identity_id"],
            purpose=purpose,
            actor_id=actor_id,
            request_id=request_id,
            issued_at=issued_at,
            expires_at=expires_at,
            key_version=int(key_row["key_version"]),
            canonical_payload_base64=request.canonical_payload_base64,
        )
        private_bytes = self.backend.load(handle)
        try:
            signature = Ed25519PrivateKey.from_private_bytes(private_bytes).sign(envelope)
        finally:
            private_bytes = b""
        signature_base64 = base64.b64encode(signature).decode("ascii")
        envelope_base64 = base64.b64encode(envelope).decode("ascii")
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO key_handle_signing_receipts (request_id, handle, purpose, actor_id, "
                    "issued_at, expires_at, payload_sha256, canonical_payload_base64, "
                    "signature_base64, signed_envelope_base64) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        request_id,
                        handle,
                        purpose,
                        actor_id,
                        issued_at,
                        expires_at,
                        payload_hash,
                        request.canonical_payload_base64,
                        signature_base64,
                        envelope_base64,
                    ),
                )
                conn.commit()
        except sqlite3.IntegrityError as exc:
            raise KeyHandleConflict("request_id was concurrently consumed") from exc
        receipt = self._existing_receipt(request_id)
        if not receipt:
            raise KeyHandleUnavailable("signing receipt could not be persisted")
        return self._sign_response(key_row, receipt)

    def verify(self, request: VerifyRequest) -> dict[str, Any]:
        handle = _require_handle(request.handle)
        purpose = _require_purpose(request.purpose)
        actor_id = _require_identifier(request.actor_id, field="actor_id")
        request_id = _require_identifier(request.request_id, field="request_id")
        issued_at = _parse_iso8601(request.issued_at, field="issued_at")
        if not issued_at:
            raise KeyHandleError("issued_at is required")
        expires_at = _parse_iso8601(request.expires_at, field="expires_at")
        _payload, payload_hash = decode_canonical_payload(request.canonical_payload_base64)
        try:
            signature = base64.b64decode(str(request.signature_base64 or "").strip(), validate=True)
        except Exception as exc:
            raise KeyHandleError("signature_base64 must be valid base64") from exc
        if len(signature) != 64:
            raise KeyHandleError("signature_base64 must encode an Ed25519 signature")
        key_row = self._row(handle)
        purpose_matches = key_row["purpose"] == purpose
        envelope = _signature_envelope(
            handle=handle,
            identity_id=key_row["identity_id"],
            purpose=purpose,
            actor_id=actor_id,
            request_id=request_id,
            issued_at=issued_at,
            expires_at=expires_at,
            key_version=int(key_row["key_version"]),
            canonical_payload_base64=request.canonical_payload_base64,
        )
        valid = False
        if purpose_matches:
            try:
                public_bytes = base64.b64decode(key_row["public_key_base64"], validate=True)
                Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature, envelope)
                valid = True
            except (InvalidSignature, ValueError):
                valid = False
        expired = bool(
            expires_at
            and datetime.datetime.fromisoformat(expires_at) <= datetime.datetime.now(datetime.timezone.utc)
        )
        key_status = str(key_row["status"])
        return {
            "actor_id": actor_id,
            "algorithm": "ed25519",
            "canonical_schema": CANONICAL_SCHEMA,
            "expired": expired,
            "handle": handle,
            "identity_id": key_row["identity_id"],
            "issued_at": issued_at,
            "key_status": key_status,
            "key_version": int(key_row["key_version"]),
            "payload_sha256": payload_hash,
            "purpose": purpose,
            "request_id": request_id,
            "schema": SIGNATURE_SCHEMA,
            "trusted": bool(valid and not expired and key_status != "revoked"),
            "valid": valid,
        }
