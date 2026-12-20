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

APP_VERSION = "0.3.6"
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


# 128x128 PNG of assets/muhur-icon-rounded-256.png: the taskbar icon of the Edge/Chrome --app window.
FAVICON_DATA_URI = "data:image/png;base64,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"

UI_HTML = """<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mühür</title>
<link rel="icon" type="image/png" href="__FAVICON__">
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
    <div class="field" style="margin-top:14px"><label>Kullanıcı adı</label><div class="row"><code>${esc(e.username||'—')}</code>${e.username?`<button data-act="copy" data-label="Kullanıcı adı" data-val="${esc(e.username)}">Kopyala</button>`:''}</div></div>
    <div class="field"><label>Parola</label><div class="row"><code id="pw-view">••••••••</code><button data-act="toggle-pw" data-id="${esc(e.uuid)}" id="pw-toggle">Göster</button><button class="primary" data-act="copy-pw" data-id="${esc(e.uuid)}">Parolayı Kopyala</button></div></div>
    <div id="totp-box"></div>
    <div class="field"><label>Site</label><div class="row" style="margin-top:0"><div class="sub" style="flex:1;min-width:0">${esc(e.url||'—')}</div>${e.url?`<button data-act="open-site" data-val="${esc(e.url)}">Siteye Git</button>`:''}</div></div>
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
document.addEventListener('click', ev => {
  const b = ev.target.closest && ev.target.closest('button[data-act]');
  if(!b) return;
  const act = b.dataset.act;
  if(act === 'copy') copyTxt(b.dataset.val, b.dataset.label);
  else if(act === 'copy-pw'){ const e = entries.find(x=>x.uuid===b.dataset.id); if(e) copyTxt(e.password, 'Parola'); }
  else if(act === 'toggle-pw') togglePw(b.dataset.id);
  else if(act === 'open-site') openSite(b.dataset.val);
});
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
  const fallback = () => {
    const t = document.createElement('textarea');
    t.value = val; t.style.position = 'fixed'; t.style.opacity = '0';
    document.body.appendChild(t); t.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch(_) {}
    t.remove();
    toast(ok ? label+' kopyalandı' : 'Kopyalanamadı');
  };
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(val).then(()=>toast(label+' kopyalandı'), fallback);
  } else { fallback(); }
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
UI_HTML = UI_HTML.replace("__FAVICON__", FAVICON_DATA_URI)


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
