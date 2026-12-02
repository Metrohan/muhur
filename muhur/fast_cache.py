"""Sub-millisecond AES-256-GCM local cache bound to exact KDBX path and SHA-256."""

from base64 import b64decode, b64encode
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import gi

gi.require_version("Secret", "1")
from gi.repository import GLib, Secret  # noqa: E402

from keepass_reader import Entry  # noqa: E402

DEFAULT_FAST_CACHE_FILE = Path.home() / ".config" / "parola-kasasi" / "fast-cache.enc"

CACHE_KEY_SCHEMA = Secret.Schema.new(
    "dev.metrohan.ParolaKasasi.FastCacheKey",
    Secret.SchemaFlags.NONE,
    {"vault_path": Secret.SchemaAttributeType.STRING},
)


def _aad(vault_path: Path, kdbx_sha256: str) -> bytes:
    return f"muhur/fast-cache/1:{vault_path.resolve()}:{kdbx_sha256}".encode("utf-8")


def get_or_create_cache_key(vault_path: Path) -> bytes:
    """Retrieve or generate a 32-byte AES-256-GCM cache key stored in GNOME Keyring."""
    resolved = str(vault_path.resolve())
    try:
        existing = Secret.password_lookup_sync(CACHE_KEY_SCHEMA, {"vault_path": resolved}, None)
        if existing:
            raw = b64decode(existing)
            if len(raw) == 32:
                return raw
    except (GLib.Error, ValueError):
        pass

    key = os.urandom(32)
    Secret.password_store_sync(
        CACHE_KEY_SCHEMA,
        {"vault_path": resolved},
        Secret.COLLECTION_DEFAULT,
        f"Mühür hızlı önbellek · {vault_path.name}",
        b64encode(key).decode("ascii"),
        None,
    )
    return key


def lookup_cache_key(vault_path: Path) -> bytes | None:
    resolved = str(vault_path.resolve())
    try:
        existing = Secret.password_lookup_sync(CACHE_KEY_SCHEMA, {"vault_path": resolved}, None)
        if not existing:
            return None
        raw = b64decode(existing)
        return raw if len(raw) == 32 else None
    except (GLib.Error, ValueError):
        return None


def clear_fast_cache(vault_path: Path, cache_file: Path = DEFAULT_FAST_CACHE_FILE) -> None:
    resolved = str(vault_path.resolve())
    try:
        Secret.password_clear_sync(CACHE_KEY_SCHEMA, {"vault_path": resolved}, None)
    except GLib.Error:
        pass
    try:
        cache_file.unlink(missing_ok=True)
    except OSError:
        pass


def save_fast_cache(
    vault_path: Path,
    kdbx_sha256: str,
    entries: list[Entry],
    key: bytes,
    cache_file: Path = DEFAULT_FAST_CACHE_FILE,
) -> None:
    """Atomically write AES-256-GCM encrypted entries bound to (vault_path, kdbx_sha256)."""
    if len(key) != 32:
        raise ValueError("Invalid fast cache key length")
    payload = json.dumps(
        [
            {
                "title": e.title,
                "group": e.group,
                "username": e.username,
                "url": e.url,
                "password": e.password,
                "notes": e.notes,
                "uuid": e.uuid,
                "cli_path": e.cli_path,
            }
            for e in entries
        ],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

    nonce = os.urandom(12)
    ciphertext = nonce + AESGCM(key).encrypt(nonce, payload, _aad(vault_path, kdbx_sha256))

    cache_file.parent.mkdir(parents=True, exist_ok=True)
    cache_file.parent.chmod(0o700)
    tmp = cache_file.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(ciphertext)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, cache_file)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def load_fast_cache(
    vault_path: Path,
    kdbx_sha256: str,
    key: bytes,
    cache_file: Path = DEFAULT_FAST_CACHE_FILE,
) -> list[Entry] | None:
    """Decrypt fast cache if and only if path, sha256, and key match."""
    if len(key) != 32 or not cache_file.exists():
        return None
    try:
        raw = cache_file.read_bytes()
        if len(raw) < 28:
            return None
        plain = AESGCM(key).decrypt(raw[:12], raw[12:], _aad(vault_path, kdbx_sha256))
        items = json.loads(plain.decode("utf-8"))
        return [
            Entry(
                title=str(i.get("title") or "Başlıksız"),
                group=str(i.get("group") or ""),
                username=str(i.get("username") or ""),
                url=str(i.get("url") or ""),
                password=str(i.get("password") or ""),
                notes=str(i.get("notes") or ""),
                uuid=str(i.get("uuid") or ""),
                cli_path=str(i.get("cli_path") or ""),
            )
            for i in items
        ]
    except Exception:
        return None
