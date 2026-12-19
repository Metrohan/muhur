"""Client-side E2EE HTTP sync client for the Rust parola-sync server."""

from base64 import b64decode, b64encode
from dataclasses import dataclass, field
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from keepass_reader import Entry
from record_v1 import open_record, seal
import sodium
from tls_context import tls_context

DEFAULT_CONFIG_DIR = Path.home() / ".config" / "parola-kasasi"
DEFAULT_SERVER_URL = "http://127.0.0.1:8732"
DEFAULT_TOKEN_FILE = DEFAULT_CONFIG_DIR / "evnode.token"
DEFAULT_SYNC_STATE_FILE = DEFAULT_CONFIG_DIR / "sync.json"


class SyncError(ValueError):
    """Raised on network, auth, rollback, or protocol errors during remote sync."""


@dataclass
class SyncConfig:
    server_url: str = DEFAULT_SERVER_URL
    token_file: str = str(DEFAULT_TOKEN_FILE)
    vault_id: str = ""
    last_seq: int = 0
    pushed_revisions: dict[str, str] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path = DEFAULT_SYNC_STATE_FILE) -> "SyncConfig":
        if not path.exists():
            cfg = cls(vault_id=secrets.token_hex(16))
            return cfg
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise SyncError("Senkronizasyon yapılandırması okunamadı.") from error
        vault_id = str(data.get("vault_id") or "")
        if len(vault_id) != 32:
            vault_id = secrets.token_hex(16)
        return cls(
            server_url=str(data.get("server_url") or DEFAULT_SERVER_URL).rstrip("/"),
            token_file=str(data.get("token_file") or DEFAULT_TOKEN_FILE),
            vault_id=vault_id,
            last_seq=int(data.get("last_seq") or 0),
            pushed_revisions=dict(data.get("pushed_revisions") or {}),
        )

    def save(self, path: Path = DEFAULT_SYNC_STATE_FILE) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.parent.chmod(0o700)
        payload = json.dumps(
            {
                "server_url": self.server_url.rstrip("/"),
                "token_file": self.token_file,
                "vault_id": self.vault_id,
                "last_seq": self.last_seq,
                "pushed_revisions": self.pushed_revisions,
            },
            indent=2,
        ) + "\n"
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, path)
        finally:
            if tmp.exists():
                tmp.unlink(missing_ok=True)

    def read_token(self) -> str:
        token_path = Path(self.token_file)
        if not token_path.exists():
            raise SyncError("Cihaz belirteci bulunamadı. Önce cihaz eşleştir veya bootstrap yap.")
        token = token_path.read_text(encoding="utf-8").strip()
        if len(token) != 43:
            raise SyncError("Cihaz belirteci geçersiz biçimde.")
        return token

    def write_token(self, token: str) -> None:
        token_path = Path(self.token_file)
        token_path.parent.mkdir(parents=True, exist_ok=True)
        token_path.parent.chmod(0o700)
        fd = os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(token.strip() + "\n")
            stream.flush()
            os.fsync(stream.fileno())


@dataclass(frozen=True)
class PushResult:
    pushed: int
    skipped: int
    latest_seq: int


@dataclass(frozen=True)
class PullResult:
    entries: dict[str, Entry]
    latest_seq: int
    total_revisions: int
    failed_decrypt: int
    deleted_record_ids: frozenset[str] = frozenset()


def derive_sync_key(master_password: str, vault_id: str) -> bytes:
    """Derive a 32-byte AES-256-GCM record key from master password and vault_id."""
    if not master_password:
        raise SyncError("Senkron anahtarı için ana parola gerekli.")
    if len(vault_id) != 32:
        raise SyncError("Geçersiz kasa kimliği (vault_id).")
    salt = sha256(f"parola-kasasi/sync-key/v1:{vault_id}".encode("ascii")).digest()[:16]
    return sodium.derive(master_password.encode("utf-8"), salt)


def entry_record_id(entry: Entry) -> str:
    stable = entry.uuid or entry.cli_path or f"{entry.group}\0{entry.title}"
    return sha256(f"record:{stable}".encode("utf-8")).hexdigest()[:32]


def entry_payload_bytes(entry: Entry) -> bytes:
    obj = {
        "title": entry.title,
        "group": entry.group,
        "username": entry.username,
        "url": entry.url,
        "password": entry.password,
        "notes": entry.notes,
        "uuid": entry.uuid,
    }
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def entry_tombstone_bytes(entry: Entry) -> bytes:
    obj = {
        "deleted": True,
        "title": "",
        "group": "",
        "username": "",
        "url": "",
        "password": "",
        "notes": "",
        "uuid": entry.uuid,
    }
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def entry_revision_id(payload: bytes) -> str:
    return sha256(payload).hexdigest()[:32]


def decode_entry_payload(payload: bytes) -> Entry:
    obj = json.loads(payload.decode("utf-8"))
    return Entry(
        title=str(obj.get("title") or "Başlıksız"),
        group=str(obj.get("group") or ""),
        username=str(obj.get("username") or ""),
        url=str(obj.get("url") or ""),
        password=str(obj.get("password") or ""),
        notes=str(obj.get("notes") or ""),
        uuid=str(obj.get("uuid") or ""),
    )


class RemoteSyncClient:
    def __init__(self, server_url: str, token: str | None = None, timeout: float = 5.0):
        self.server_url = server_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _request(self, method: str, path: str, body: dict | None = None, auth: bool = True):
        headers = {"Content-Type": "application/json"}
        if auth:
            if not self.token:
                raise SyncError("Cihaz belirteci eksik.")
            headers["Authorization"] = f"Bearer {self.token}"
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = Request(self.server_url + path, data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=self.timeout, context=tls_context()) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else None)
        except HTTPError as error:
            code = error.code
            error.close()
            if code == 401:
                raise SyncError("Yetkisiz erişim (401). Cihaz belirtecini veya eşleştirme kodunu kontrol et.") from error
            if code == 409:
                raise SyncError("Sunucu revizyon çakışması bildirdi (409).") from error
            raise SyncError(f"Sunucu hatası (HTTP {code}).") from error
        except (URLError, TimeoutError, OSError) as error:
            raise SyncError("Senkronizasyon sunucusuna ulaşılamadı.") from error

    def health(self) -> bool:
        try:
            status, _ = self._request("GET", "/health", body=None, auth=False)
            return status == 204
        except SyncError:
            return False

    def create_pairing_code(self) -> str:
        _, data = self._request("POST", "/v1/pair", body={}, auth=True)
        code = str((data or {}).get("code") or "")
        if len(code) != 43:
            raise SyncError("Sunucu geçerli eşleştirme kodu döndürmedi.")
        return code

    def join_with_code(self, code: str) -> str:
        cleaned = code.strip()
        if len(cleaned) != 43:
            raise SyncError("Eşleştirme kodu 43 karakter olmalı.")
        _, data = self._request("POST", "/v1/join", body={"code": cleaned}, auth=False)
        token = str((data or {}).get("token") or "")
        if len(token) != 43:
            raise SyncError("Sunucu geçerli cihaz belirteci döndürmedi.")
        self.token = token
        return token

    def revoke_self(self) -> None:
        self._request("POST", "/v1/revoke-self", body={}, auth=True)

    def list_devices(self) -> list[dict]:
        _, data = self._request("GET", "/v1/devices", auth=True)
        return list(data) if isinstance(data, list) else []

    def revoke_device(self, device_id: str) -> None:
        self._request("POST", "/v1/devices/revoke", body={"id": device_id.strip()}, auth=True)

    def push_entries(
        self,
        entries: list[Entry],
        key: bytes,
        vault_id: str,
        pushed_revisions: dict[str, str],
    ) -> PushResult:
        pushed = 0
        skipped = 0
        latest_seq = 0
        for entry in entries:
            rec_id = entry_record_id(entry)
            payload = entry_payload_bytes(entry)
            rev_id = entry_revision_id(payload)
            if pushed_revisions.get(rec_id) == rev_id:
                skipped += 1
                continue
            envelope = seal(key, payload, vault_id, rec_id, rev_id)
            _, data = self._request(
                "POST",
                "/v1/append",
                body={
                    "record": rec_id,
                    "revision": rev_id,
                    "envelope": b64encode(envelope).decode("ascii"),
                },
                auth=True,
            )
            seq = int((data or {}).get("seq") or 0)
            latest_seq = max(latest_seq, seq)
            pushed_revisions[rec_id] = rev_id
            pushed += 1
        return PushResult(pushed=pushed, skipped=skipped, latest_seq=latest_seq)

    def push_tombstone(
        self,
        entry: Entry,
        key: bytes,
        vault_id: str,
        pushed_revisions: dict[str, str],
    ) -> int:
        rec_id = entry_record_id(entry)
        payload = entry_tombstone_bytes(entry)
        rev_id = entry_revision_id(payload)
        envelope = seal(key, payload, vault_id, rec_id, rev_id)
        _, data = self._request(
            "POST",
            "/v1/append",
            body={
                "record": rec_id,
                "revision": rev_id,
                "envelope": b64encode(envelope).decode("ascii"),
            },
            auth=True,
        )
        seq = int((data or {}).get("seq") or 0)
        pushed_revisions[rec_id] = rev_id
        return seq

    def pull_entries(
        self,
        key: bytes,
        vault_id: str,
        after_seq: int = 0,
        expected_min_seq: int = 0,
    ) -> PullResult:
        cursor = after_seq
        entries: dict[str, Entry] = {}
        deleted_ids: set[str] = set()
        total = 0
        failed = 0
        while True:
            _, batch = self._request("POST", "/v1/pull", body={"after": cursor}, auth=True)
            if not batch:
                break
            for item in batch:
                seq = int(item["seq"])
                rec_id = item["record"]
                rev_id = item["revision"]
                envelope = b64decode(item["envelope"])
                total += 1
                cursor = max(cursor, seq)
                try:
                    raw = open_record(key, envelope, vault_id, rec_id, rev_id)
                    obj = json.loads(raw.decode("utf-8"))
                    if isinstance(obj, dict) and obj.get("deleted") is True:
                        entries.pop(rec_id, None)
                        deleted_ids.add(rec_id)
                    else:
                        deleted_ids.discard(rec_id)
                        entries[rec_id] = decode_entry_payload(raw)
                except Exception:
                    failed += 1
            if len(batch) < 16:
                break
        if expected_min_seq > 0 and cursor < expected_min_seq and after_seq == 0:
            raise SyncError(
                f"Sunucu geri sarma uyarısı: beklenen en az seq #{expected_min_seq}, sunucu #{cursor} döndürdü."
            )
        return PullResult(
            entries=entries,
            latest_seq=cursor,
            total_revisions=total,
            failed_decrypt=failed,
            deleted_record_ids=frozenset(deleted_ids),
        )
