"""Cross-platform (Windows-first) Mühür desktop app + Chrome/Edge/Zen autofill bridge.

Runs a loopback-only HTTP server on 127.0.0.1:8733 providing:
1. Full /v1/* browser extension autofill bridge (Chrome, Edge, Brave, Zen/Firefox).
2. Dark emerald local web app UI opened in Edge/Chrome --app mode (no GTK/KeePassXC needed).
3. Direct E2EE sync (`record_v1` AES-256-GCM + Argon2id) with Cloudflare Workers / server-rust.
"""

from __future__ import annotations

from base64 import b64decode, b64encode
from dataclasses import dataclass
from hashlib import sha256
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen
import uuid
import webbrowser

from emergency_kit import (
    WINDOWS_RECOVERY_STEPS,
    create_encrypted_vault_backup,
    write_emergency_kit,
)
from import_csv import plan_import
from platform_compat import restrict_to_owner, soften_console_encoding
from tls_context import tls_context
from keepass_reader import Entry, generate_password
from qr_code import build_pairing_uri, render_qr_png
from record_v1 import open_record, seal
from remote_sync import (
    RemoteSyncClient,
    SyncError,
    decode_entry_payload,
    derive_sync_key,
    entry_payload_bytes,
    entry_record_id,
    entry_revision_id,
    entry_tombstone_bytes,
)
from security_audit import audit_entries, audit_hibp_entries
from totp import extract_totp_uri, merge_totp_into_notes, strip_totp_from_notes, totp_for_notes

APP_VERSION = "0.3.5"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8733
_MAX_JSON_BYTES = 262144
# How long a handle handed to the extension stays redeemable, and how many
# we keep at once.
MATCH_HANDLE_TTL = 300.0
MATCH_HANDLE_MAX = 512
# A password export is far larger than any other request this server takes.
_MAX_IMPORT_BYTES = 12 * 1024 * 1024
# An oversized upload is drained up to this bound before the refusal is sent,
# so the client reads the status instead of a reset connection.
_MAX_DRAIN_BYTES = 64 * 1024 * 1024
AUTO_LOCK_SECONDS = 600
GITHUB_LATEST_RELEASE_API = "https://api.github.com/repos/Metrohan/muhur/releases/latest"

_TWO_LEVEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr", "gen.tr", "biz.tr",
    "com.au", "net.au", "org.au", "co.jp", "com.br", "co.in", "co.kr",
})


def app_data_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home())
        d = base / "Muhur"
    else:
        d = Path.home() / ".config" / "muhur-desktop"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _normalize_https_origin(url: str) -> str | None:
    raw = (url or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        first_seg = raw.split("/", 1)[0]
        if ":" in first_seg:
            return None
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None or port == 443:
        return f"https://{host}"
    return f"https://{host}:{port}"


def _registrable_domain(host: str) -> str | None:
    h = (host or "").strip().lower().rstrip(".")
    if not h or h == "localhost" or ":" in h:
        return None
    parts = h.split(".")
    if len(parts) < 2 or all(p.isdigit() for p in parts):
        return None
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _origin_match_kind(page_origin: str, entry_url: str) -> str | None:
    p = _normalize_https_origin(page_origin)
    e = _normalize_https_origin(entry_url)
    if not p or not e:
        return None
    if p == e:
        return "exact"
    pp, ep = urlparse(p), urlparse(e)
    if (pp.port or 443) != (ep.port or 443):
        return None
    pd, ed = _registrable_domain(pp.hostname or ""), _registrable_domain(ep.hostname or "")
    return "subdomain" if (pd and ed and pd == ed) else None


def _extension_origin_allowed(origin: str | None) -> bool:
    if not origin:
        return True
    return origin.startswith(("moz-extension://", "chrome-extension://"))


def sync_url_is_plaintext(server_url: str) -> bool:
    """True when envelopes would travel to this address without TLS.

    The envelopes stay sealed either way, but the device token rides in an
    Authorization header, so anyone on the path can take it and then read or
    append to the whole log. Loopback is excluded: it never leaves the machine.
    """
    url = (server_url or "").strip()
    if not url:
        return False
    parsed = urlparse(url if "://" in url else "http://" + url)
    if parsed.scheme == "https":
        return False
    host = (parsed.hostname or "").lower()
    return host not in ("127.0.0.1", "::1", "localhost")


class WindowsVaultState:
    """In-memory unlocked vault + encrypted-only on-disk envelope cache."""

    def __init__(self, data_dir: Path | None = None):
        self.data_dir = data_dir or app_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.cfg_path = self.data_dir / "config.json"
        self.env_path = self.data_dir / "envelopes.json"
        self.tok_path = self.data_dir / "device.token"
        self.bridge_tok_path = self.data_dir / "bridge.token"

        self.bridge_token = self._load_or_create_bridge_token()
        self.ui_session_token = secrets.token_urlsafe(32)
        self.launch_nonce = secrets.token_urlsafe(24)

        self._lock = threading.Lock()
        self._key: bytes | None = None
        self._entries: list[Entry] = []
        self._envelopes: dict[str, dict] = {}
        self._match_handles: dict[str, tuple[float, Entry]] = {}
        self._unlocked_at: float = 0.0
        self.server_url: str = ""
        self.vault_id: str = ""
        self.last_seq: int = 0
        self._load_disk()

    def _load_or_create_bridge_token(self) -> str:
        if self.bridge_tok_path.exists():
            tok = self.bridge_tok_path.read_text(encoding="utf-8").strip()
            if len(tok) >= 32:
                return tok
        tok = secrets.token_urlsafe(32)
        self.bridge_tok_path.write_text(tok + "\n", encoding="utf-8")
        return tok

    def _load_disk(self) -> None:
        if self.cfg_path.exists():
            try:
                raw = json.loads(self.cfg_path.read_text(encoding="utf-8"))
                self.server_url = str(raw.get("server_url") or "").strip().rstrip("/")
                self.vault_id = str(raw.get("vault_id") or "").strip().lower()
                self.last_seq = int(raw.get("last_seq") or 0)
            except Exception:
                pass
        if not self.vault_id:
            self.vault_id = secrets.token_hex(16)
            self._save_config()
        # A file that is absent means a new vault. A file that is present
        # but unreadable means a DAMAGED vault, and the two must not share
        # an outcome: swallowing the parse error reported an empty vault
        # and the next save wrote over the only copy of every password.
        self.load_error = ""
        if self.env_path.exists():
            if self.env_path.stat().st_size == 0:
                self.load_error = (
                    "Kasa dosyası boş (0 bayt), yani bir yazma yarıda kalmış."
                )
            try:
                raw_env = json.loads(self.env_path.read_text(encoding="utf-8"))
            except (OSError, ValueError, UnicodeDecodeError) as error:
                if not self.load_error:
                    self.load_error = (
                        f"Kasa dosyası okunamadı ({type(error).__name__}). Dosya bozulmuş olabilir."
                    )
            else:
                if isinstance(raw_env, dict):
                    self._envelopes = raw_env
                else:
                    self.load_error = (
                        "Kasa dosyasının içeriği beklenen biçimde değil."
                    )

    def _save_config(self) -> None:
        payload = json.dumps(
            {
                "server_url": self.server_url,
                "vault_id": self.vault_id,
                "last_seq": self.last_seq,
            },
            indent=2,
        )
        self.cfg_path.write_text(payload, encoding="utf-8")

    def _save_envelopes(self) -> None:
        if self.load_error:
            raise ValueError(self.damage_report())
        tmp = self.env_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._envelopes), encoding="utf-8")
        os.replace(tmp, self.env_path)

    def read_device_token(self) -> str:
        if not self.tok_path.exists():
            return ""
        return self.tok_path.read_text(encoding="utf-8").strip()

    def write_device_token(self, token: str) -> None:
        self.tok_path.write_text(token.strip() + "\n", encoding="utf-8")

    def _expire_if_needed(self) -> None:
        if self._key is not None and (time.monotonic() - self._unlocked_at) > AUTO_LOCK_SECONDS:
            self._key = None
            self._entries = []
            self._unlocked_at = 0.0

    def is_unlocked(self) -> bool:
        with self._lock:
            self._expire_if_needed()
            return self._key is not None

    def lock(self) -> None:
        with self._lock:
            self._key = None
            self._entries = []
            self._match_handles.clear()
            self._unlocked_at = 0.0

    def _decrypt_all_locked(self, key: bytes) -> tuple[list[Entry], int]:
        out: list[Entry] = []
        failed = 0
        for rec_id, item in self._envelopes.items():
            try:
                env = b64decode(item["envelope"])
                raw = open_record(key, env, self.vault_id, item["record"], item["revision"])
                obj = json.loads(raw.decode("utf-8"))
                if isinstance(obj, dict) and obj.get("deleted") is True:
                    continue
                out.append(decode_entry_payload(raw))
            except Exception:
                failed += 1
        out.sort(key=lambda e: e.title.casefold())
        return out, failed

    def damage_report(self) -> str:
        """Why the vault file could not be read, or an empty string."""
        if not self.load_error:
            return ""
        backups = self.env_path.parent / "muhur-backups"
        return (
            f"{self.load_error} Dosya: {self.env_path}."
            f" Üzerine hiçbir şey yazılmadı."
            f" Yedek varsa {backups} klasöründen bu dosyanın"
            f" üzerine kopyala."
            + (
                " Yedek yoksa ve bu kasada hiç kaydın yoktuysa, sıfırdan"
                " kurmak için dosyayı silebilirsin."
                if self.env_path.exists() and self.env_path.stat().st_size == 0
                else ""
            )
        )

    def unlock(self, master_password: str, server_url: str = "", vault_id: str = "", device_token: str = "") -> dict:
        if not master_password:
            raise ValueError("Ana parola gerekli.")
        if self.load_error:
            raise ValueError(self.damage_report())
        with self._lock:
            if server_url.strip():
                self.server_url = server_url.strip().rstrip("/")
            if vault_id.strip():
                vid = vault_id.strip().lower()
                if len(vid) != 32:
                    raise ValueError("vault_id 32 hex karakter olmalı.")
                self.vault_id = vid
            if device_token.strip():
                self.write_device_token(device_token.strip())
            self._save_config()

            key = derive_sync_key(master_password, self.vault_id)
            entries, failed = self._decrypt_all_locked(key)
            if self._envelopes and not entries and failed > 0:
                raise ValueError("Ana parola yanlış veya kayıtlar açılamadı.")
            self._key = key
            self._entries = entries
            self._unlocked_at = time.monotonic()

        sync_msg = ""
        if self.server_url and self.read_device_token():
            try:
                pulled = self.sync_now()
                sync_msg = f" · Senkron tamamlandı ({pulled} kayıt)"
            except Exception as err:
                sync_msg = f" · Çevrimdışı ({err})"
        return {"ok": True, "count": len(self._entries), "message": f"Kasa açıldı{sync_msg}"}

    def sync_now(self) -> int:
        with self._lock:
            self._expire_if_needed()
            if self._key is None:
                raise ValueError("Kasa kilitli.")
            key = self._key
            url = self.server_url
            vid = self.vault_id
            cur_envelopes = dict(self._envelopes)
        tok = self.read_device_token()
        if not url or not tok:
            raise ValueError("Sunucu adresi ve cihaz belirteci ayarlanmadı.")

        client = RemoteSyncClient(url, tok, timeout=10.0)
        # 1. Push any local envelopes not yet on server (seq == 0)
        for rec_id, item in list(cur_envelopes.items()):
            if int(item.get("seq") or 0) == 0:
                _, data = client._request(
                    "POST",
                    "/v1/append",
                    body={
                        "record": item["record"],
                        "revision": item["revision"],
                        "envelope": item["envelope"],
                    },
                    auth=True,
                )
                item["seq"] = int((data or {}).get("seq") or 0)
                cur_envelopes[rec_id] = item

        # 2. Pull revisions newer than the highest seq we have already
        # stored. A device with nothing stored starts from zero, so a
        # fresh install still gets the whole log.
        cursor = self.last_seq if cur_envelopes else 0
        while True:
            _, batch = client._request("POST", "/v1/pull", body={"after": cursor}, auth=True)
            if not batch:
                break
            for item in batch:
                seq = int(item["seq"])
                cursor = max(cursor, seq)
                cur_envelopes[item["record"]] = {
                    "seq": seq,
                    "record": item["record"],
                    "revision": item["revision"],
                    "envelope": item["envelope"],
                }
            if len(batch) < 16:
                break

        with self._lock:
            self._envelopes = cur_envelopes
            self.last_seq = max(self.last_seq, cursor)
            self._save_envelopes()
            self._save_config()
            entries, _ = self._decrypt_all_locked(key)
            self._entries = entries
            self._unlocked_at = time.monotonic()
            return len(entries)

    def upsert_entry(
        self,
        title: str,
        username: str,
        url: str,
        password: str,
        notes: str = "",
        totp_raw: str = "",
        existing_uuid: str = "",
        defer_sync: bool = False,
    ) -> Entry:
        clean_title = (title or "").strip()
        if not clean_title or not password:
            raise ValueError("Başlık ve parola boş olamaz.")
        merged_notes = merge_totp_into_notes(notes, totp_raw, title=clean_title, username=username)
        with self._lock:
            self._expire_if_needed()
            if self._key is None:
                raise ValueError("Kasa kilitli.")
            key = self._key
            entry_uuid = existing_uuid.strip() or uuid.uuid4().hex
            entry = Entry(
                title=clean_title,
                group="Passwords",
                username=(username or "").strip(),
                url=(url or "").strip(),
                password=password,
                notes=merged_notes,
                uuid=entry_uuid,
            )
            payload = entry_payload_bytes(entry)
            rec_id = entry_record_id(entry)
            rev_id = entry_revision_id(payload)
            sealed = seal(key, payload, self.vault_id, rec_id, rev_id)
            # Prove the record reads back before it reaches disk. Otherwise a
            # record this machine cannot open is dropped silently from the list
            # (see _decrypt_all_locked) and the user just sees no entry.
            try:
                if open_record(key, sealed, self.vault_id, rec_id, rev_id) != payload:
                    raise ValueError("içerik uyuşmadı")
            except Exception as error:
                raise ValueError(
                    f"Kayıt şifrelendi ama geri açılamadı ({type(error).__name__}: {error}). Kaydedilmedi."
                ) from error
            b64 = b64encode(sealed).decode("ascii")
            self._envelopes[rec_id] = {"seq": 0, "record": rec_id, "revision": rev_id, "envelope": b64}
            self._save_envelopes()
            self._entries, _ = self._decrypt_all_locked(key)
            if not any(e.uuid == entry.uuid for e in self._entries):
                raise ValueError("Kayıt diske yazıldı ama listede okunamadı. Dosya: " + str(self.env_path))
            self._unlocked_at = time.monotonic()
        if not defer_sync and self.server_url and self.read_device_token():
            try:
                self.sync_now()
            except Exception:
                pass
        return entry

    def import_credentials(self, name: str, data_b64: str) -> dict:
        """Add entries from an Apple Passwords, Chrome, Bitwarden or Firefox export.

        The export is parsed in memory and every new entry is sealed into this
        vault's own record store, so the plaintext never reaches disk and the
        KDBX-only import path is not involved.
        """
        try:
            raw = b64decode(data_b64.encode("ascii"), validate=True)
        except Exception as error:
            raise ValueError("İçe aktarılan dosya okunamadı.") from error
        if not raw:
            raise ValueError("İçe aktarılacak dosya boş.")
        with self._lock:
            self._expire_if_needed()
            if self._key is None:
                raise ValueError("Kasa kilitli.")
            existing = list(self._entries)

        source_format, to_add, skipped_duplicates, skipped_invalid = plan_import(
            name, raw, existing
        )
        imported = 0
        for entry in to_add:
            self.upsert_entry(
                entry.title,
                entry.username,
                entry.url,
                entry.password,
                notes=strip_totp_from_notes(entry.notes),
                totp_raw=extract_totp_uri(entry.notes) or "",
                defer_sync=True,
            )
            imported += 1
        if imported and self.server_url and self.read_device_token():
            try:
                self.sync_now()
            except Exception:
                pass
        return {
            "ok": True,
            "source_format": source_format,
            "imported": imported,
            "skipped_duplicates": skipped_duplicates,
            "skipped_invalid": skipped_invalid,
        }

    def delete_entry(self, target_uuid: str) -> None:
        with self._lock:
            self._expire_if_needed()
            if self._key is None:
                raise ValueError("Kasa kilitli.")
            key = self._key
            match = next((e for e in self._entries if e.uuid == target_uuid), None)
            if match is None:
                raise ValueError("Kayıt bulunamadı.")
            payload = entry_tombstone_bytes(match)
            rec_id = entry_record_id(match)
            rev_id = entry_revision_id(payload)
            b64 = b64encode(seal(key, payload, self.vault_id, rec_id, rev_id)).decode("ascii")
            self._envelopes[rec_id] = {"seq": 0, "record": rec_id, "revision": rev_id, "envelope": b64}
            self._save_envelopes()
            self._entries, _ = self._decrypt_all_locked(key)
            self._unlocked_at = time.monotonic()
        if self.server_url and self.read_device_token():
            try:
                self.sync_now()
            except Exception:
                pass

    def make_pairing_qr_png(self) -> bytes:
        with self._lock:
            self._expire_if_needed()
            if self._key is None:
                raise ValueError("Önce kasayı aç.")
            key_hex = self._key.hex()
            url = self.server_url
            vid = self.vault_id
        tok = self.read_device_token()
        if not url or not tok:
            raise ValueError("QR üretmek için sunucu ve cihaz belirteci gerekli.")
        code = RemoteSyncClient(url, tok, timeout=10.0).create_pairing_code()
        uri = build_pairing_uri(url, code, vid, key_hex)
        return render_qr_png(uri, scale=5, border=4)

    # --- Browser Bridge (/v1/*) ---

    def bridge_status(self) -> dict:
        with self._lock:
            self._expire_if_needed()
            return {
                "locked": self._key is None,
                "vault": "Mühür (Windows)",
                "entry_count": len(self._entries),
                "fingerprint_available": False,
                "sensor": "",
            }

    def write_kit_and_backup(self, out_dir: Path | None = None) -> dict:
        """Write the printable Emergency Kit plus a copy of the encrypted store.

        The copy is the on-disk ciphertext, untouched. It is worth keeping even
        though it cannot be opened on its own: with the master password and the
        same vault_id it restores the vault, and without them nothing does.
        """
        with self._lock:
            self._expire_if_needed()
            if self._key is None:
                raise ValueError("Kasa kilitli.")
            count = len(self._entries)
            vault_id = self.vault_id
            server_url = self.server_url
        directory = out_dir or (self.data_dir / "kit")
        directory.mkdir(parents=True, exist_ok=True)
        restrict_to_owner(directory, directory=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        kit = write_emergency_kit(
            directory / f"muhur-acil-durum-kiti-{stamp}.html",
            vault_name="Mühür (Windows)",
            vault_path=str(self.env_path),
            server_url=server_url or "(senkron kurulmadı)",
            vault_id=vault_id or "(kurulmadı)",
            entry_count=count,
            recovery_steps=WINDOWS_RECOVERY_STEPS,
        )
        backup = ""
        if self.env_path.exists():
            backup = str(create_encrypted_vault_backup(self.env_path))
        return {"kit": str(kit), "backup": backup, "entry_count": count}

    def audit_hibp(self, fetcher=None) -> dict:
        """Opt-in k-anonymity breach check. Only the first 5 SHA-1 hex chars leave."""
        with self._lock:
            self._expire_if_needed()
            if self._key is None:
                raise ValueError("Kasa kilitli.")
            entries = list(self._entries)
        hits = audit_hibp_entries(entries, fetcher=fetcher)
        return {
            "checked": len({e.password for e in entries if e.password}),
            "breached": [
                {"title": e.title, "username": e.username, "count": count}
                for e, count in hits
            ],
        }

    def _prune_handles_locked(self) -> None:
        now = time.monotonic()
        for handle in [h for h, (born, _) in self._match_handles.items()
                       if now - born > MATCH_HANDLE_TTL]:
            del self._match_handles[handle]
        while len(self._match_handles) > MATCH_HANDLE_MAX:
            self._match_handles.pop(next(iter(self._match_handles)))

    def _mint_handle_locked(self, entry: Entry) -> str:
        handle = secrets.token_urlsafe(18)
        self._match_handles[handle] = (time.monotonic(), entry)
        return handle

    def _resolve_handle_locked(self, handle: str) -> Entry | None:
        """Resolve a handle minted by bridge_match.

        The handle names the entry the extension was actually shown. A list
        index cannot: the entry list is rebuilt on every change, so after a
        delete or a sync the same index names a different account.
        """
        item = self._match_handles.get(str(handle))
        if item is None:
            return None
        born, entry = item
        if time.monotonic() - born > MATCH_HANDLE_TTL:
            del self._match_handles[str(handle)]
            return None
        return entry

    def bridge_match(self, origin: str) -> tuple[int, dict]:
        with self._lock:
            self._expire_if_needed()
            if self._key is None:
                return 423, {"error": "Kasa kilitli. Mühür penceresinden kilidi aç."}
            norm = _normalize_https_origin(origin)
            if norm is None:
                return 400, {"error": "Yalnız HTTPS origin adresleri desteklenir."}
            self._unlocked_at = time.monotonic()
            exact, sub = [], []
            self._prune_handles_locked()
            for e in self._entries:
                kind = _origin_match_kind(norm, e.url)
                if kind is None:
                    continue
                item = {
                    "id": self._mint_handle_locked(e),
                    "title": e.title,
                    "username": e.username,
                    "url": e.url,
                    "group": e.group,
                    "match_type": kind,
                }
                (exact if kind == "exact" else sub).append(item)
            return 200, {"origin": norm, "matches": exact + sub}

    def bridge_credential(self, entry_id: str, origin: str) -> tuple[int, dict]:
        with self._lock:
            self._expire_if_needed()
            if self._key is None:
                return 423, {"error": "Kasa kilitli."}
            norm = _normalize_https_origin(origin)
            if norm is None:
                return 400, {"error": "Yalnız HTTPS origin adresleri desteklenir."}
            shown = self._resolve_handle_locked(entry_id)
            if shown is None:
                return 404, {"error": "Kayıt bulunamadı."}
            # Serve what the vault holds now, not the snapshot: an entry
            # deleted since the match must not stay readable.
            entry = next((e for e in self._entries if e.uuid == shown.uuid), None)
            if entry is None:
                return 404, {"error": "Kayıt bulunamadı."}
            if _origin_match_kind(norm, entry.url) is None:
                return 403, {"error": "Origin uyuşmazlığı."}
            self._unlocked_at = time.monotonic()
            resp = {
                "origin": norm,
                "title": entry.title,
                "username": entry.username,
                "password": entry.password,
            }
            code = totp_for_notes(entry.notes)
            if code:
                resp["totp"] = code.code
                resp["totp_remaining"] = code.remaining
            return 200, resp

    def bridge_update(
        self, entry_id: str, origin: str, username: str, password: str
    ) -> tuple[int, dict]:
        """Replace one entry's password on behalf of the extension.

        Writing needs the same origin gate as reading: without it a handle for
        one site can rewrite an entry belonging to another.
        """
        bad = (chr(13), chr(10), chr(0))
        if not password or any(c in password for c in bad):
            return 400, {"error": "Geçersiz parola."}
        with self._lock:
            self._expire_if_needed()
            if self._key is None:
                return 423, {"error": "Kasa kilitli."}
            norm = _normalize_https_origin(origin)
            if norm is None:
                return 400, {"error": "Yalnız HTTPS origin adresleri desteklenir."}
            shown = self._resolve_handle_locked(entry_id)
            if shown is None:
                return 404, {"error": "Güncellenecek kayıt bulunamadı."}
            if _origin_match_kind(norm, shown.url) is None:
                return 403, {"error": "Origin uyuşmazlığı nedeniyle güncelleme reddedildi."}
            current = next((e for e in self._entries if e.uuid == shown.uuid), None)
            if current is None:
                return 404, {"error": "Güncellenecek kayıt bulunamadı."}
            self._unlocked_at = time.monotonic()
        entry = self.upsert_entry(
            current.title,
            str(username or current.username),
            current.url,
            password,
            notes=strip_totp_from_notes(current.notes),
            totp_raw=extract_totp_uri(current.notes) or "",
            existing_uuid=current.uuid,
        )
        return 200, {"ok": True, "title": entry.title, "updated": True}


# 64x64 PNG of assets/muhur-icon-rounded-256.png: the taskbar icon of the Edge/Chrome --app window.
FAVICON_DATA_URI = "data:image/png;base64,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"

UI_HTML = """<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mühür</title>
<link rel="icon" type="image/png" href="""" + FAVICON_DATA_URI + """">
<style>
  :root { --bg:#14171a; --card:#1b2026; --card2:#222830; --em:#10b981; --em2:#34d399; --txt:#f3f6f4; --mut:#9ca3af; }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif; background:var(--bg); color:var(--txt); }
  header { display:flex; align-items:center; justify-content:space-between; padding:12px 20px; background:#101316; border-bottom:1px solid rgba(255,255,255,.07); gap:10px; flex-wrap:wrap; }
  .brand { font-weight:800; font-size:17px; color:var(--em2); display:flex; align-items:center; gap:8px; }
  .bar { display:flex; gap:8px; flex-wrap:wrap; }
  button { border:0; border-radius:999px; padding:8px 14px; font:600 13px inherit; cursor:pointer; background:var(--card2); color:var(--txt); }
  button.primary { background:var(--em); color:#042016; }
  button.primary:hover { background:var(--em2); }
  button.danger { background:#7f1d1d; color:#fecaca; }
  input, textarea { width:100%; background:#111418; color:var(--txt); border:1px solid rgba(255,255,255,.1); border-radius:10px; padding:9px 12px; font:inherit; }
  .wrap { max-width:980px; margin:20px auto; padding:0 16px; }
  .card { background:var(--card); border:1px solid rgba(255,255,255,.07); border-radius:16px; padding:20px; margin-bottom:16px; }
  .grid { display:grid; grid-template-columns:minmax(0,320px) minmax(0,1fr); gap:16px; }
  .grid > .card { min-width:0; }
  @media(max-width:900px){ .grid{ grid-template-columns:minmax(0,1fr); } }
  .sub, code, h2 { overflow-wrap:anywhere; word-break:break-word; }
  .item > div:first-child { min-width:0; flex:1; }
  .item strong, .item .sub { display:block; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .list { max-height:66vh; overflow:auto; display:flex; flex-direction:column; gap:6px; margin-top:10px; }
  .item { text-align:left; padding:10px 12px; border-radius:12px; background:transparent; border:1px solid transparent; display:flex; justify-content:space-between; align-items:center; }
  .item:hover, .item.active { background:rgba(16,185,129,.14); border-color:rgba(16,185,129,.35); }
  .sub { font-size:12px; color:var(--mut); }
  .pill { background:rgba(16,185,129,.18); color:var(--em2); border-radius:999px; padding:2px 8px; font-size:11px; font-weight:700; }
  .totp { font:700 22px/1 ui-monospace,monospace; color:var(--em2); letter-spacing:2px; }
  .row { display:flex; gap:8px; align-items:center; margin-top:10px; flex-wrap:wrap; }
  .field { margin-bottom:10px; }
  .field label { display:block; font-size:12px; color:var(--mut); margin-bottom:4px; }
  #toast { position:fixed; bottom:18px; right:18px; background:#0f172a; color:var(--em2); border:1px solid rgba(16,185,129,.45); padding:10px 16px; border-radius:999px; display:none; font-weight:600; }
  .hidden { display:none !important; }
  .modal-bg { position:fixed; inset:0; background:rgba(0,0,0,.65); display:flex; align-items:center; justify-content:center; padding:16px; z-index:99; }
  .modal { background:var(--card); border:1px solid rgba(255,255,255,.12); border-radius:18px; padding:20px; width:100%; max-width:440px; }
</style>
</head>
<body>
<header>
  <div class="brand">Mühür <span class="pill" id="ver-pill">v""" + APP_VERSION + """</span></div>
  <div class="bar hidden" id="top-actions">
    <button onclick="openAdd()">+ Yeni Kayıt</button>
    <button onclick="openImport()">CSV / Apple Şifreler</button>
    <input id="csv-file" type="file" accept=".csv,.zip" style="display:none" onchange="doImport(this)">
    <button onclick="doSync()">Senkronize Et</button>
    <button onclick="showQR()">iPhone QR</button>
    <button onclick="showAudit()">Güvenlik</button>
    <button onclick="showKit()">Acil Durum Kiti</button>
    <button onclick="copyBridgeToken()">Eklenti Belirteci</button>
    <button onclick="checkUpdate()">Güncelleme</button>
    <button class="danger" onclick="doLock()">Kilitle</button>
  </div>
</header>

<div class="wrap">
  <div id="lock-view" class="card" style="max-width:460px;margin:40px auto;">
    <h2 style="margin-top:0">Kasa Kilidini Aç</h2>
    <p class="sub">Verilerin cihazda AES-256-GCM ile şifrelenir. İlk kullanımda Cloudflare Workers adresini ve cihaz belirtecini girebilirsin.</p>
    <div class="field"><label>Ana Parola</label><input id="l-pw" type="password" placeholder="Ana parolan" onkeydown="if(event.key==='Enter')doUnlock()"></div>
    <details style="margin:12px 0">
      <summary style="cursor:pointer;color:var(--em2);font-size:13px">Sunucu & Cihaz Ayarları (Cloudflare / self-host)</summary>
      <div style="margin-top:10px">
        <div class="field"><label>Sunucu Adresi (https://...workers.dev)</label><input id="l-url" placeholder="https://muhur-sync....workers.dev"></div>
        <div class="field"><label>Cihaz Belirteci (43 karakter)</label><input id="l-tok" type="password" placeholder="İsteğe bağlı (zaten kayıtlıysa boş bırak)"></div>
        <div class="field"><label>vault_id (32 hex)</label><input id="l-vid" placeholder="Otomatik üretilir veya mevcut kasanınkini gir"></div>
      </div>
    </details>
    <button class="primary" style="width:100%" onclick="doUnlock()">Kilidi Aç</button>
  </div>

  <div id="damage-warn" class="hidden" style="background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;border-radius:10px;padding:10px 14px;margin:0 0 12px;font-size:12.5px"></div>
  <div id="plain-warn" class="hidden" style="background:#78350f;color:#fde68a;border:1px solid #f59e0b;border-radius:10px;padding:10px 14px;margin:0 0 12px;font-size:12.5px"></div>
  <div id="app-view" class="grid hidden">
    <div class="card">
      <input id="q" name="muhur-filter" type="text" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="Başlık, kullanıcı, site ara…" oninput="renderList()">
      <div id="list" class="list"></div>
    </div>
    <div class="card" id="detail">
      <p class="sub">Bir kayıt seç veya yeni kayıt ekle.</p>
    </div>
  </div>
</div>

<div id="modal" class="modal-bg hidden" onclick="if(event.target===this)closeModal()">
  <div class="modal" id="modal-body"></div>
</div>
<div id="toast"></div>

<script>
let entries = [];
let selectedId = null;
let totpTimer = null;

function toast(msg){
  const t = document.getElementById('toast');
  t.textContent = msg; t.style.display = 'block';
  clearTimeout(t._tm); t._tm = setTimeout(()=>t.style.display='none', 3200);
}
async function api(path, body=null){
  const opts = body===null ? {method:'GET'} : {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)};
  const r = await fetch('/api'+path, opts);
  const d = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d.error || 'İşlem başarısız');
  return d;
}
function setDamageWarning(st){
  const el = document.getElementById('damage-warn');
  if(st && st.damaged){
    el.textContent = 'KASA DOSYASI OKUNAMADI. ' + st.damaged;
    el.classList.remove('hidden');
  } else {
    el.classList.add('hidden');
  }
}
function setPlaintextWarning(st){
  const el = document.getElementById('plain-warn');
  if(st && st.server_plaintext){
    el.textContent = 'Senkron sunucusu HTTPS değil. Kayıtların şifreli gider, ama cihaz belirteci açıkta gider: ağdaki biri onu alıp bütün zarfları çekebilir ve yenisini yazabilir. Yerel ağ dışında kullanıyorsan adresi https yap.';
    el.classList.remove('hidden');
  } else {
    el.classList.add('hidden');
  }
}
async function init(){
  const st = await api('/state');
  document.getElementById('l-url').value = st.server_url || '';
  document.getElementById('l-vid').value = st.vault_id || '';
  setPlaintextWarning(st); setDamageWarning(st);
  if(st.unlocked){ showUnlocked(st.entries || []); }
}
async function doUnlock(){
  try {
    const res = await api('/unlock', {
      password: document.getElementById('l-pw').value,
      server_url: document.getElementById('l-url').value,
      device_token: document.getElementById('l-tok').value,
      vault_id: document.getElementById('l-vid').value,
    });
    document.getElementById('l-pw').value = '';
    toast(res.message);
    const st = await api('/state');
    setPlaintextWarning(st); setDamageWarning(st);
    showUnlocked(st.entries || []);
  } catch(e){ toast(e.message); }
}
function showUnlocked(list){
  entries = list;
  document.getElementById('lock-view').classList.add('hidden');
  document.getElementById('app-view').classList.remove('hidden');
  document.getElementById('top-actions').classList.remove('hidden');
  renderList();
}
async function doLock(){
  await api('/lock', {});
  entries = []; selectedId = null;
  document.getElementById('app-view').classList.add('hidden');
  document.getElementById('top-actions').classList.add('hidden');
  document.getElementById('lock-view').classList.remove('hidden');
  toast('Kasa kilitlendi');
}
async function doSync(){
  try {
    const res = await api('/sync', {});
    entries = res.entries; renderList();
    toast('Senkronize edildi ('+entries.length+' kayıt)');
  } catch(e){ toast(e.message); }
}
async function refreshEntries(){
  if(document.getElementById('app-view').classList.contains('hidden')) return;
  if(!document.getElementById('modal').classList.contains('hidden')) return;
  try {
    const st = await api('/state');
    if(!st.unlocked){ doLockView(); return; }
    const next = st.entries || [];
    if(JSON.stringify(next) === JSON.stringify(entries)) return;
    entries = next;
    renderList();
    const cur = entries.find(x=>x.uuid===selectedId);
    if(cur) renderDetail(cur);
  } catch(_) {}
}
setInterval(()=>{ if(!document.hidden) refreshEntries(); }, 4000);
window.addEventListener('focus', refreshEntries);
function doLockView(){
  entries = []; selectedId = null;
  document.getElementById('app-view').classList.add('hidden');
  document.getElementById('top-actions').classList.add('hidden');
  document.getElementById('lock-view').classList.remove('hidden');
}
function renderList(){
  const q = (document.getElementById('q').value||'').toLowerCase().trim();
  const box = document.getElementById('list');
  box.innerHTML = '';
  const filtered = entries.filter(e => !q || (e.title+' '+e.username+' '+e.url).toLowerCase().includes(q));
  for(const e of filtered){
    const b = document.createElement('button');
    b.className = 'item' + (e.uuid===selectedId ? ' active':'');
    b.innerHTML = `<div><div><strong>${esc(e.title)}</strong></div><div class="sub">${esc(e.username||e.url||'—')}</div></div>${e.has_totp?'<span class="pill">2FA</span>':''}`;
    b.onclick = ()=>{ selectedId = e.uuid; renderList(); renderDetail(e); };
    box.appendChild(b);
  }
}
function renderDetail(e){
  clearInterval(totpTimer);
  const d = document.getElementById('detail');
  d.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
      <h2 style="margin:0">${esc(e.title)}</h2>
      <div class="row" style="margin:0">
        <button onclick='openEdit(${JSON.stringify(e.uuid)})'>Düzenle</button>
        <button class="danger" onclick='doDelete(${JSON.stringify(e.uuid)})'>Sil</button>
      </div>
    </div>
    <div class="field" style="margin-top:14px"><label>Kullanıcı adı</label><div class="row"><code>${esc(e.username||'—')}</code>${e.username?`<button onclick="copyTxt(${JSON.stringify(e.username)},'Kullanıcı adı')">Kopyala</button>`:''}</div></div>
    <div class="field"><label>Parola</label><div class="row"><code id="pw-view">••••••••</code><button onclick="togglePw(${JSON.stringify(e.uuid)})" id="pw-toggle">Göster</button><button class="primary" onclick="copyTxt(${JSON.stringify(e.password)},'Parola')">Parolayı Kopyala</button></div></div>
    <div id="totp-box"></div>
    <div class="field"><label>Site</label><div class="row" style="margin-top:0"><div class="sub" style="flex:1;min-width:0">${esc(e.url||'—')}</div>${e.url?`<button onclick="openSite(${JSON.stringify(e.url)})">Siteye Git</button>`:''}</div></div>
    ${e.plain_notes?`<div class="field"><label>Notlar</label><div class="sub" style="white-space:pre-wrap">${esc(e.plain_notes)}</div></div>`:''}
  `;
  if(e.has_totp){
    const refreshTotp = async ()=>{
      try {
        const t = await api('/totp?uuid='+encodeURIComponent(e.uuid));
        const tb = document.getElementById('totp-box');
        if(tb && t.code){
          tb.innerHTML = `<div class="field"><label>Doğrulama Kodu (2FA · ${t.remaining} sn)</label><div class="row"><span class="totp">${esc(t.formatted)}</span><button onclick="copyTxt('${t.code}','2FA kodu')">Kopyala</button></div></div>`;
        }
      } catch {}
    };
    refreshTotp();
    totpTimer = setInterval(refreshTotp, 1000);
  }
}
function openSite(raw){
  let u;
  try { u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(raw) ? raw : 'https://'+raw); } catch(_) { toast('Geçersiz adres'); return; }
  if(u.protocol !== 'https:' && u.protocol !== 'http:'){ toast('Yalnızca http/https adresleri açılır'); return; }
  window.open(u.href, '_blank', 'noopener,noreferrer');
}
function togglePw(id){
  const e = entries.find(x=>x.uuid===id); const v = document.getElementById('pw-view'); const b = document.getElementById('pw-toggle');
  if(!e || !v || !b) return;
  const shown = b.textContent === 'Gizle';
  v.textContent = shown ? '••••••••' : (e.password || '—');
  b.textContent = shown ? 'Göster' : 'Gizle';
}
function copyTxt(val, label){
  navigator.clipboard.writeText(val).then(()=>toast(label+' kopyalandı'));
}
function esc(s){ return String(s||'').replace(/[&<>"]/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
function openModal(html){ document.getElementById('modal-body').innerHTML = html; document.getElementById('modal').classList.remove('hidden'); }
function closeModal(){ document.getElementById('modal').classList.add('hidden'); }
function openAdd(){ openEntryForm(null); }
function openEdit(id){ const e = entries.find(x=>x.uuid===id); if(e) openEntryForm(e); }
function openEntryForm(e){
  openModal(`
    <h3 style="margin-top:0">${e?'Kaydı Düzenle':'Yeni Kayıt'}</h3>
    <div class="field"><label>Başlık</label><input id="f-t" value="${esc(e?.title||'')}"></div>
    <div class="field"><label>Kullanıcı adı</label><input id="f-u" value="${esc(e?.username||'')}"></div>
    <div class="field"><label>Site (https://...)</label><input id="f-url" value="${esc(e?.url||'')}"></div>
    <div class="field"><label>Parola</label><div class="row" style="margin:0"><input id="f-p" type="password" value="${esc(e?.password||'')}" style="flex:1"><button onclick="genPw()">Üret</button></div></div>
    <div class="field"><label>2FA Gizli Anahtar veya otpauth:// (isteğe bağlı)</label><input id="f-totp" value="${esc(e?.totp_uri||'')}"></div>
    <div class="field"><label>Notlar</label><textarea id="f-n" rows="2">${esc(e?.plain_notes||'')}</textarea></div>
    <div class="row"><button class="primary" onclick="saveForm('${e?.uuid||''}')">Kaydet</button><button onclick="closeModal()">Vazgeç</button></div>
  `);
}
async function genPw(){ const r = await api('/generate'); document.getElementById('f-p').value = r.password; document.getElementById('f-p').type='text'; }
async function saveForm(existingUuid){
  try {
    const res = await api('/save-entry', {
      uuid: existingUuid,
      title: document.getElementById('f-t').value,
      username: document.getElementById('f-u').value,
      url: document.getElementById('f-url').value,
      password: document.getElementById('f-p').value,
      totp: document.getElementById('f-totp').value,
      notes: document.getElementById('f-n').value,
    });
    entries = res.entries; closeModal(); renderList(); toast('Kaydedildi');
  } catch(err){ toast(err.message); }
}
function openImport(){
  document.getElementById('csv-file').click();
}
async function doImport(input){
  const file = input.files && input.files[0];
  input.value = '';
  if(!file) return;
  toast('Dosya okunuyor...');
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let binary = '';
    const step = 32768;
    for(let i=0; i<bytes.length; i+=step){
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i+step));
    }
    const res = await api('/import-csv', {name: file.name, data: btoa(binary)});
    entries = res.entries; renderList();
    toast(res.imported + ' kayıt eklendi, ' + res.skipped_duplicates
          + ' yinelenen ve ' + res.skipped_invalid + ' geçersiz atlandı ('
          + res.source_format + ')');
  } catch(err){ toast(err.message); }
}
async function doDelete(id){
  if(!confirm('Bu kayıt silinsin mi?')) return;
  const res = await api('/delete-entry', {uuid:id});
  entries = res.entries; selectedId = null; renderList();
  document.getElementById('detail').innerHTML = '<p class="sub">Kayıt silindi.</p>';
  toast('Kayıt silindi');
}
async function showQR(){
  try {
    const r = await api('/qr');
    openModal(`<h3 style="margin-top:0">iPhone QR Eşleştirme (5 dk)</h3><div style="text-align:center"><img src="data:image/png;base64,${r.png_b64}" style="max-width:260px;border-radius:12px"></div><p class="sub" style="text-align:center">iPhone'da Mühür → Eşleştir → QR Kod Tara</p><button onclick="closeModal()" style="width:100%">Kapat</button>`);
  } catch(e){ toast(e.message); }
}
async function showKit(){
  if(!confirm('Yazdırılabilir Acil Durum Kiti ve kasanın şifreli bir kopyası oluşturulacak. Devam?')) return;
  try {
    const r = await api('/emergency-kit', {});
    openModal('<h3 style="margin-top:0">Acil Durum Kiti hazır</h3>'
      + '<p class="sub">' + r.entry_count + ' kayıt. Her iki dosya da yalnız senin hesabına okunabilir.</p>'
      + '<div class="row"><span>Kit (yazdır)</span></div><p class="mono" style="word-break:break-all">' + esc(r.kit) + '</p>'
      + (r.backup ? '<div class="row"><span>Şifreli kopya</span></div><p class="mono" style="word-break:break-all">' + esc(r.backup) + '</p>' : '')
      + '<p class="sub">Kiti yazdırdıktan sonra ana parolanı yalnız kalemle yaz. Windows kasasının ana paroladan başka anahtarı yoktur.</p>'
      + '<button onclick="closeModal()" style="width:100%">Kapat</button>');
  } catch(e) { toast(e.message); }
}
async function runHibp(){
  if(!confirm('Sızıntı taraması için her parolanın SHA-1 özetinin yalnız ilk 5 karakteri '
    + 'api.pwnedpasswords.com adresine gönderilir (k-anonymity). Parolalar gönderilmez. Devam?')) return;
  toast('Taranıyor...');
  try {
    const r = await api('/audit-hibp', {});
    const rows = r.breached.length
      ? r.breached.map(b => '<div class="row"><span>' + esc(b.title) + ' / ' + esc(b.username)
          + '</span><span>' + b.count + ' sızıntı</span></div>').join('')
      : '<p class="sub">Taranan parolaların hiçbiri bilinen sızıntılarda görünmedi.</p>';
    openModal('<h3 style="margin-top:0">Sızıntı Taraması</h3><p class="sub">'
      + r.checked + ' ayrı parola tarandı · ' + r.breached.length + ' kayıt etkilenmiş</p>'
      + rows + '<button onclick="closeModal()" style="width:100%;margin-top:10px">Kapat</button>');
  } catch(e) { toast(e.message); }
}
async function showAudit(){
  const r = await api('/audit');
  openModal(`<h3 style="margin-top:0">Güvenlik Puanı: ${r.score}/100</h3><p class="sub">${r.total} kayıt · ${r.weak_count} zayıf · ${r.reused_groups} tekrarlanan grup · ${r.totp_count} adet 2FA</p><button onclick="runHibp()" class="primary" style="width:100%;margin-bottom:8px">Sızıntı Taraması (HIBP)</button><button onclick="closeModal()" style="width:100%">Kapat</button>`);
}
async function copyBridgeToken(){
  const r = await api('/bridge-token');
  copyTxt(r.token, 'Tarayıcı eklenti belirteci');
}
async function checkUpdate(){
  try {
    const r = await api('/check-update');
    if(r.has_update){
      openModal(`<h3 style="margin-top:0">Yeni Sürüm Var: ${esc(r.latest)}</h3><p class="sub">Mevcut sürüm: v${esc(r.current)}</p><a href="${esc(r.url)}" target="_blank"><button class="primary" style="width:100%">GitHub'dan İndir</button></a>`);
    } else {
      toast('Güncelsin (v'+r.current+')');
    }
  } catch(e){ toast(e.message); }
}
init();
</script>
</body>
</html>
"""


def _serialize_entries(entries: list[Entry]) -> list[dict]:
    out = []
    for e in entries:
        uri = extract_totp_uri(e.notes) or ""
        out.append({
            "uuid": e.uuid,
            "title": e.title,
            "username": e.username,
            "url": e.url,
            "password": e.password,
            "plain_notes": strip_totp_from_notes(e.notes),
            "has_totp": bool(uri),
            "totp_uri": uri,
        })
    return out


def make_handler(state: WindowsVaultState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict, cors_origin: str | None = None) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if cors_origin and _extension_origin_allowed(cors_origin):
                self.send_header("Access-Control-Allow-Origin", cors_origin)
                self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(raw)

        def _declared_length(self) -> int:
            """Content-Length as an int, or -1 when it is missing or unparsable."""
            try:
                return int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return -1

        def _refuse_body(self, status: int, message: str) -> None:
            """Drain the body being refused, then answer, so the client sees the status.

            Without the drain the response races the rest of the upload and the
            client gets a reset connection instead of the refusal.
            """
            remaining = min(max(self._declared_length(), 0), _MAX_DRAIN_BYTES)
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
            self._send_json(status, {"error": message})

        def _read_json(self, limit: int = _MAX_JSON_BYTES) -> dict | None:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return None
            if length < 0 or length > limit:
                return None
            if length == 0:
                return {}
            try:
                return json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                return None

        def _auth_bridge(self) -> bool:
            origin = self.headers.get("Origin")
            if not _extension_origin_allowed(origin):
                self._send_json(403, {"error": "Origin reddedildi."})
                return False
            tok = self.headers.get("X-Parola-Token") or ""
            if not secrets.compare_digest(tok, state.bridge_token):
                self._send_json(401, {"error": "Geçersiz köprü belirteci."}, origin)
                return False
            return True

        def _auth_ui(self) -> bool:
            cookie_hdr = self.headers.get("Cookie") or ""
            c = SimpleCookie()
            c.load(cookie_hdr)
            morsel = c.get("muhur_sid")
            if morsel and secrets.compare_digest(morsel.value, state.ui_session_token):
                return True
            self._send_json(401, {"error": "Oturum doğrulanamadı."})
            return False

        def do_OPTIONS(self):
            origin = self.headers.get("Origin")
            if not _extension_origin_allowed(origin):
                self.send_response(403)
                self.end_headers()
                return
            self.send_response(204)
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Parola-Token")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Vary", "Origin")
            self.end_headers()

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path

            # Extension bridge GET endpoints
            if path.startswith("/v1/"):
                if not self._auth_bridge():
                    return
                origin = self.headers.get("Origin")
                if path == "/v1/status":
                    self._send_json(200, state.bridge_status(), origin)
                    return
                if path == "/v1/generate":
                    self._send_json(200, {"password": generate_password(20)}, origin)
                    return
                self._send_json(404, {"error": "Bulunamadı."}, origin)
                return

            # Local UI launch with one-time nonce -> HttpOnly session cookie
            if path == "/launch":
                qs = parse_qs(parsed.query)
                if secrets.compare_digest((qs.get("t") or [""])[0], state.launch_nonce):
                    self.send_response(302)
                    self.send_header("Set-Cookie", f"muhur_sid={state.ui_session_token}; HttpOnly; SameSite=Strict; Path=/")
                    self.send_header("Location", "/")
                    self.end_headers()
                    return
                self._send_json(403, {"error": "Geçersiz başlatma anahtarı."})
                return

            if path == "/":
                if not self._auth_ui():
                    return
                body = UI_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path.startswith("/api/"):
                if not self._auth_ui():
                    return
                if path == "/api/state":
                    self._send_json(200, {
                        "unlocked": state.is_unlocked(),
                        "server_url": state.server_url,
                        "server_plaintext": sync_url_is_plaintext(state.server_url),
            "damaged": state.damage_report(),
                        "vault_id": state.vault_id,
                        "entries": _serialize_entries(state._entries) if state.is_unlocked() else [],
                    })
                    return
                if path == "/api/generate":
                    self._send_json(200, {"password": generate_password(20)})
                    return
                if path == "/api/bridge-token":
                    self._send_json(200, {"token": state.bridge_token})
                    return
                if path == "/api/totp":
                    qs = parse_qs(parsed.query)
                    uid = (qs.get("uuid") or [""])[0]
                    entry = next((e for e in state._entries if e.uuid == uid), None)
                    code = totp_for_notes(entry.notes) if entry else None
                    if not code:
                        self._send_json(404, {"error": "2FA yok."})
                        return
                    self._send_json(200, {"code": code.code, "formatted": code.formatted, "remaining": code.remaining})
                    return
                if path == "/api/qr":
                    try:
                        png = state.make_pairing_qr_png()
                        self._send_json(200, {"png_b64": b64encode(png).decode("ascii")})
                    except Exception as err:
                        self._send_json(400, {"error": str(err)})
                    return
                if path == "/api/audit":
                    rep = audit_entries(state._entries)
                    self._send_json(200, {
                        "score": rep.score,
                        "total": rep.total,
                        "weak_count": len(rep.weak),
                        "reused_groups": len(rep.reused),
                        "totp_count": rep.totp_count,
                    })
                    return
                if path == "/api/check-update":
                    try:
                        req = Request(GITHUB_LATEST_RELEASE_API, headers={"User-Agent": f"Muhur/{APP_VERSION}"})
                        with urlopen(req, timeout=5.0, context=tls_context()) as resp:
                            rel = json.loads(resp.read().decode("utf-8"))
                        latest = str(rel.get("tag_name") or "").lstrip("v")
                        url = str(rel.get("html_url") or "https://github.com/Metrohan/muhur/releases")
                        self._send_json(200, {
                            "current": APP_VERSION,
                            "latest": latest or APP_VERSION,
                            "has_update": bool(latest and latest != APP_VERSION),
                            "url": url,
                        })
                    except Exception as err:
                        self._send_json(400, {"error": f"Güncelleme kontrol edilemedi: {err}"})
                    return

            self._send_json(404, {"error": "Bulunamadı."})

        def do_POST(self):
            path = urlparse(self.path).path
            is_import = path == "/api/import-csv"
            limit = _MAX_IMPORT_BYTES if is_import else _MAX_JSON_BYTES
            declared = self._declared_length()
            if declared < 0 or declared > limit:
                if is_import:
                    self._refuse_body(
                        413, "Dosya çok büyük (en çok 12 MB) veya uzunluğu geçersiz."
                    )
                else:
                    self._refuse_body(400, "Geçersiz istek gövdesi.")
                return
            body = self._read_json(limit)
            if body is None:
                self._send_json(400, {"error": "Geçersiz JSON."})
                return

            if path.startswith("/v1/"):
                if not self._auth_bridge():
                    return
                origin = self.headers.get("Origin")
                if path == "/v1/lock":
                    state.lock()
                    self._send_json(200, {"ok": True, **state.bridge_status()}, origin)
                    return
                if path == "/v1/match":
                    st, pl = state.bridge_match(str(body.get("origin") or ""))
                    self._send_json(st, pl, origin)
                    return
                if path == "/v1/credential":
                    st, pl = state.bridge_credential(str(body.get("id") or ""), str(body.get("origin") or ""))
                    self._send_json(st, pl, origin)
                    return
                if path == "/v1/save":
                    try:
                        e = state.upsert_entry(
                            str(body.get("title") or ""),
                            str(body.get("username") or ""),
                            str(body.get("origin") or ""),
                            str(body.get("password") or ""),
                        )
                        self._send_json(200, {"ok": True, "title": e.title}, origin)
                    except Exception as err:
                        self._send_json(400, {"error": str(err)}, origin)
                    return
                if path == "/v1/update":
                    st, pl = state.bridge_update(
                        str(body.get("id") or ""),
                        str(body.get("origin") or ""),
                        str(body.get("username") or ""),
                        str(body.get("password") or ""),
                    )
                    self._send_json(st, pl, origin)
                    return
                self._send_json(404, {"error": "Bulunamadı."}, origin)
                return

            if path.startswith("/api/"):
                if not self._auth_ui():
                    return
                try:
                    if path == "/api/unlock":
                        res = state.unlock(
                            str(body.get("password") or ""),
                            str(body.get("server_url") or ""),
                            str(body.get("vault_id") or ""),
                            str(body.get("device_token") or ""),
                        )
                        self._send_json(200, res)
                        return
                    if path == "/api/lock":
                        state.lock()
                        self._send_json(200, {"ok": True})
                        return
                    if path == "/api/sync":
                        state.sync_now()
                        self._send_json(200, {"ok": True, "entries": _serialize_entries(state._entries)})
                        return
                    if path == "/api/save-entry":
                        state.upsert_entry(
                            str(body.get("title") or ""),
                            str(body.get("username") or ""),
                            str(body.get("url") or ""),
                            str(body.get("password") or ""),
                            str(body.get("notes") or ""),
                            str(body.get("totp") or ""),
                            str(body.get("uuid") or ""),
                        )
                        self._send_json(200, {"ok": True, "entries": _serialize_entries(state._entries)})
                        return
                    if path == "/api/import-csv":
                        summary = state.import_credentials(
                            str(body.get("name") or ""), str(body.get("data") or "")
                        )
                        self._send_json(
                            200, {**summary, "entries": _serialize_entries(state._entries)}
                        )
                        return
                    if path == "/api/emergency-kit":
                        self._send_json(200, state.write_kit_and_backup())
                        return
                    if path == "/api/audit-hibp":
                        self._send_json(200, state.audit_hibp())
                        return
                    if path == "/api/delete-entry":
                        state.delete_entry(str(body.get("uuid") or ""))
                        self._send_json(200, {"ok": True, "entries": _serialize_entries(state._entries)})
                        return
                except Exception as err:
                    self._send_json(400, {"error": str(err)})
                    return

            self._send_json(404, {"error": "Bulunamadı."})

    return Handler


def open_app_window(url: str) -> None:
    """Open Mühür in Edge/Chrome standalone --app window on Windows, falling back to browser."""
    if sys.platform == "win32":
        candidates = [
            Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft/Edge/Application/msedge.exe",
            Path(os.environ.get("ProgramFiles", "")) / "Microsoft/Edge/Application/msedge.exe",
            Path(os.environ.get("ProgramFiles", "")) / "Google/Chrome/Application/chrome.exe",
            Path(os.environ.get("LocalAppData", "")) / "Google/Chrome/Application/chrome.exe",
        ]
        for exe in candidates:
            if exe.exists():
                try:
                    subprocess.Popen([str(exe), f"--app={url}"])
                    return
                except OSError:
                    pass
    webbrowser.open(url)


class SingleInstanceServer(ThreadingHTTPServer):
    """Refuse to share the port with a second copy of the app.

    On Windows SO_REUSEADDR lets a process bind an address another process is
    already listening on. The installer sets up both an autostart task and a
    desktop shortcut, so the default install would end up with two instances
    on 127.0.0.1:8733, each with its own vault, its own bridge token and its
    own launch nonce, and requests landing on whichever socket Windows chose.
    """

    allow_reuse_address = False


def instance_already_running(
    host: str = DEFAULT_HOST, port: int = DEFAULT_PORT, timeout: float = 0.6
) -> bool:
    """True when something already accepts connections on the app's port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(timeout)
        return probe.connect_ex((host, port)) == 0


def main() -> int:
    soften_console_encoding()
    state = WindowsVaultState()
    launch_file = state.data_dir / "launch.url"
    if instance_already_running():
        # Hand the window to the instance that owns the port instead of
        # starting a second one.
        if "--headless" in sys.argv:
            print("Mühür zaten çalışıyor, ikinci örnek başlatılmadı.")
            return 0
        try:
            open_app_window(launch_file.read_text(encoding="utf-8").strip())
        except OSError:
            print(
                "Mühür zaten çalışıyor ama pencere adresi okunamadı. "
                "Çalışan örneği kapatıp yeniden dene."
            )
            return 1
        return 0
    server = SingleInstanceServer((DEFAULT_HOST, DEFAULT_PORT), make_handler(state))
    launch_url = f"http://{DEFAULT_HOST}:{DEFAULT_PORT}/launch?t={state.launch_nonce}"
    launch_file.write_text(launch_url + chr(10), encoding="utf-8")
    restrict_to_owner(launch_file)
    if "--headless" not in sys.argv:
        threading.Timer(0.4, open_app_window, args=(launch_url,)).start()
    else:
        # serve_forever never returns, so an unflushed line would never appear.
        print(f"Mühür köprüsü dinliyor: http://{DEFAULT_HOST}:{DEFAULT_PORT}", flush=True)
        print("Pencereyi açmak için Mühür kısayoluna bas.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        launch_file.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
