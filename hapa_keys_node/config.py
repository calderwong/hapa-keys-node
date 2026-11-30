from __future__ import annotations

import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .auth import env_truthy


def _default_token_file() -> Path:
    return (Path(__file__).resolve().parent.parent / ".node_token").resolve()


def _is_loopback_host(host: str) -> bool:
    host = str(host or "").strip().lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    if host.startswith("127."):
        return True
    return False


def _read_text_file(path: Path) -> Optional[str]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(str(path), flags)
    except OSError:
        return None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            return None
        os.fchmod(descriptor, 0o600)
        payload = bytearray()
        while len(payload) <= 512:
            chunk = os.read(descriptor, min(513 - len(payload), 128))
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > 512:
            return None
        text = bytes(payload).decode("utf-8").strip()
        return text or None
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        os.close(descriptor)


def _write_text_file_exclusively(path: Path, value: str) -> bool:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(str(path), flags, 0o600)
    except OSError:
        return False
    succeeded = False
    try:
        payload = value.encode("utf-8")
        offset = 0
        while offset < len(payload):
            written = os.write(descriptor, payload[offset:])
            if written <= 0:
                raise OSError("token write did not make progress")
            offset += written
        os.fsync(descriptor)
        succeeded = True
        return True
    except OSError:
        return False
    finally:
        os.close(descriptor)
        if not succeeded:
            try:
                path.unlink()
            except OSError:
                pass


def _env_path(name: str, default: Path) -> Path:
    value = os.environ.get(name)
    if not value:
        return default
    return Path(value).expanduser()


@dataclass(frozen=True)
class Settings:
    api_version: str
    service_name: str
    host: str
    port: int
    token: str
    token_is_generated: bool
    token_file: Path
    allow_query_token: bool
    storage_dir: Path
    db_path: Path


def load_settings() -> Settings:
    host = str(os.environ.get("HAPA_KEYS_NODE_HOST", "127.0.0.1") or "").strip() or "127.0.0.1"
    allow_non_loopback = env_truthy(os.environ.get("HAPA_KEYS_NODE_ALLOW_NON_LOOPBACK")) or env_truthy(
        os.environ.get("HAPA_KEYS_ALLOW_NON_LOOPBACK")
    )
    if not allow_non_loopback and not _is_loopback_host(host):
        host = "127.0.0.1"

    port = int(os.environ.get("HAPA_KEYS_NODE_PORT", "8733"))

    default_token_file = _default_token_file()
    token_file = Path(os.environ.get("HAPA_KEYS_NODE_TOKEN_FILE", str(default_token_file))).expanduser()
    if not token_file.is_absolute():
        token_file = Path.cwd() / token_file
    # Resolve the directory but never dereference the token-file leaf. The secure
    # open below must see and reject a symlink rather than silently following it.
    token_file = token_file.parent.resolve() / token_file.name

    token = str(os.environ.get("HAPA_KEYS_NODE_TOKEN") or "").strip() or None
    token_is_generated = False
    if not token:
        file_tok = _read_text_file(token_file)
        if file_tok:
            token = file_tok

    if not token:
        token = secrets.token_hex(16)
        token_is_generated = True
        if not _write_text_file_exclusively(token_file, token):
            # Another process may have won the exclusive-create race. Reuse only
            # an owner-controlled regular file; otherwise retain the ephemeral token.
            token = _read_text_file(token_file) or token

    allow_query_token = env_truthy(os.environ.get("HAPA_KEYS_NODE_ALLOW_QUERY_TOKEN")) or env_truthy(
        os.environ.get("HAPA_KEYS_ALLOW_QUERY_TOKEN")
    )

    storage_dir = _env_path("HAPA_KEYS_NODE_STORAGE_DIR", Path.cwd() / "data").resolve()
    db_path = _env_path("HAPA_KEYS_NODE_DB_PATH", storage_dir / "hapa_keys_node.sqlite3").resolve()

    return Settings(
        api_version="v1",
        service_name="hapa-keys-node",
        host=host,
        port=port,
        token=token,
        token_is_generated=token_is_generated,
        token_file=token_file,
        allow_query_token=allow_query_token,
        storage_dir=storage_dir,
        db_path=db_path,
    )
