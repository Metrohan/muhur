"""Loopback-only local autofill bridge for Zen/Firefox extension with strict origin & fingerprint gating."""

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import threading
import time
from urllib.parse import urlparse

from biometric_unlock import (
    VaultPrefs,
    is_fingerprint_available,
    lookup_vault_secret,
    uses_tpm_polkit,
    verify_fingerprint,
)
from fast_cache import (
    get_or_create_cache_key,
    load_fast_cache,
    lookup_cache_key,
    save_fast_cache,
)
from kdbx_sync import KdbxConflictError, safe_add_in_place, safe_edit_in_place, snapshot_file
from keepass_reader import Entry, generate_password, read_database
from platform_compat import soften_console_encoding
from totp import totp_for_notes

DEFAULT_BRIDGE_HOST = "127.0.0.1"
DEFAULT_BRIDGE_PORT = 8733
DEFAULT_BRIDGE_TOKEN_FILE = Path.home() / ".config" / "parola-kasasi" / "bridge.token"
AUTO_LOCK_SECONDS = 300


def normalize_https_origin(url: str) -> str | None:
    """Return canonical https://host[:port] origin, or None if not HTTPS."""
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


_TWO_LEVEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr", "gen.tr", "biz.tr",
    "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp",
    "com.br", "com.mx", "co.in", "co.kr", "com.cn", "co.nz", "co.za",
})


def _registrable_domain(host: str) -> str | None:
    """Return eTLD+1 registrable domain for safe subdomain matching, or None for IPs/localhost."""
    h = (host or "").strip().lower().rstrip(".")
    if not h or h == "localhost" or ":" in h:
        return None
    parts = h.split(".")
    if len(parts) < 2 or all(p.isdigit() for p in parts):
        return None
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def origins_match(page_origin: str, entry_url: str) -> bool:
    """Strict HTTPS exact-origin match (scheme + host + port)."""
    page_norm = normalize_https_origin(page_origin)
    entry_norm = normalize_https_origin(entry_url)
    return bool(page_norm and entry_norm and page_norm == entry_norm)


def origin_match_kind(page_origin: str, entry_url: str) -> str | None:
    """Return 'exact' for exact HTTPS origin match, 'subdomain' for same registrable domain, else None."""
    page_norm = normalize_https_origin(page_origin)
    entry_norm = normalize_https_origin(entry_url)
    if not page_norm or not entry_norm:
        return None
    if page_norm == entry_norm:
        return "exact"
    p_parsed = urlparse(page_norm)
    e_parsed = urlparse(entry_norm)
    if (p_parsed.port or 443) != (e_parsed.port or 443):
        return None
    p_dom = _registrable_domain(p_parsed.hostname or "")
    e_dom = _registrable_domain(e_parsed.hostname or "")
    if p_dom and e_dom and p_dom == e_dom:
        return "subdomain"
    return None


def load_or_create_bridge_token(path: Path = DEFAULT_BRIDGE_TOKEN_FILE) -> str:
    if path.exists():
        token = path.read_text(encoding="utf-8").strip()
        if len(token) >= 32:
            return token
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    token = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(token + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    return token


# How long a handle handed to the extension stays redeemable, and how many
# we keep at once.
MATCH_HANDLE_TTL = 300.0
MATCH_HANDLE_MAX = 512


@dataclass
class BridgeState:
    token: str
    prefs_loader: object = VaultPrefs.load
    secret_lookup: object = lookup_vault_secret
    fp_check: object = is_fingerprint_available
    fp_verify: object = verify_fingerprint
    db_reader: object = read_database
    db_adder: object = safe_add_in_place
    db_editor: object = safe_edit_in_place
    db_snapshot: object = snapshot_file
    auto_lock_seconds: int = AUTO_LOCK_SECONDS

    def __post_init__(self):
        self._lock = threading.Lock()
        self._entries: list[Entry] = []
        self._match_handles: dict[str, tuple[float, Entry]] = {}
        self._vault_name: str = ""
        self._unlocked_at: float = 0.0

    def _expire_if_needed(self) -> None:
        if self._entries and (time.monotonic() - self._unlocked_at) > self.auto_lock_seconds:
            self._entries = []
            self._unlocked_at = 0.0

    def status(self) -> dict:
        with self._lock:
            self._expire_if_needed()
            fp_ok, sensor = self.fp_check()
            prefs = self.prefs_loader()
            vault_name = self._vault_name or (Path(prefs.last_kdbx).name if prefs.last_kdbx else "")
            return {
                "locked": not bool(self._entries),
                "vault": vault_name,
                "entry_count": len(self._entries),
                "fingerprint_available": fp_ok,
                "sensor": sensor if fp_ok else "",
            }

    def lock(self) -> None:
        with self._lock:
            self._entries = []
            self._match_handles.clear()
            self._unlocked_at = 0.0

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
        """Resolve a handle minted by the match call.

        The handle names the entry the extension was actually shown. A list
        index cannot: the entry list is rebuilt on every unlock and every
        edit, so the same index can come to name a different account.
        """
        item = self._match_handles.get(str(handle))
        if item is None:
            return None
        born, entry = item
        if time.monotonic() - born > MATCH_HANDLE_TTL:
            del self._match_handles[str(handle)]
            return None
        return entry

    def unlock_with_fingerprint(self) -> tuple[bool, str]:
        prefs = self.prefs_loader()
        if not prefs.last_kdbx or not Path(prefs.last_kdbx).exists():
            return False, "Önce masaüstü uygulamasından bir KDBX kasası açıp parmak izini etkinleştir."
        vault_path = Path(prefs.last_kdbx)
        # If TPM2+polkit is installed and default secret_lookup is used, pkexec itself handles live auth
        if self.secret_lookup is lookup_vault_secret and uses_tpm_polkit():
            secret = self.secret_lookup(vault_path)
            if secret is None:
                return False, "TPM2 kimlik doğrulaması iptal edildi veya kasa mühürlü değil."
        else:
            secret = self.secret_lookup(vault_path)
            if secret is None:
                return False, "Keyring'de kayıtlı kasa parolası yok. Masaüstü uygulamasından parmak izini etkinleştir."
            ok, msg = self.fp_verify(timeout_sec=20.0)
            if not ok:
                return False, msg

        key_file = Path(prefs.last_key_file) if prefs.last_key_file else None
        if key_file and not key_file.exists():
            key_file = None

        entries = None
        snap = None
        try:
            snap = self.db_snapshot(vault_path)
            if hasattr(snap, "sha256"):
                cache_key = lookup_cache_key(vault_path)
                if cache_key is not None:
                    entries = load_fast_cache(vault_path, snap.sha256, cache_key)
        except Exception:
            snap = None

        if entries is None:
            try:
                entries = self.db_reader(vault_path, secret, key_file)
            except (ValueError, OSError) as error:
                return False, str(error)
            if snap is not None and hasattr(snap, "sha256"):
                try:
                    save_fast_cache(vault_path, snap.sha256, entries, get_or_create_cache_key(vault_path))
                except Exception:
                    pass

        with self._lock:
            self._entries = entries
            self._vault_name = vault_path.name
            self._unlocked_at = time.monotonic()
        return True, f"{vault_path.name} açıldı ({len(entries)} kayıt)."

    def match_origin(self, origin: str) -> tuple[int, dict]:
        with self._lock:
            self._expire_if_needed()
            if not self._entries:
                return 423, {"error": "Kasa kilitli."}
            norm = normalize_https_origin(origin)
            if norm is None:
                return 400, {"error": "Yalnız HTTPS origin adresleri desteklenir."}
            self._unlocked_at = time.monotonic()
            exact_matches = []
            sub_matches = []
            self._prune_handles_locked()
            for entry in self._entries:
                kind = origin_match_kind(norm, entry.url)
                if kind is None:
                    continue
                item = {
                    "id": self._mint_handle_locked(entry),
                    "title": entry.title,
                    "username": entry.username,
                    "url": entry.url,
                    "group": entry.group,
                    "match_type": kind,
                }
                if kind == "exact":
                    exact_matches.append(item)
                else:
                    sub_matches.append(item)
            return 200, {"origin": norm, "matches": exact_matches + sub_matches}

    def get_credential(self, entry_id: str, origin: str) -> tuple[int, dict]:
        with self._lock:
            self._expire_if_needed()
            if not self._entries:
                return 423, {"error": "Kasa kilitli."}
            norm = normalize_https_origin(origin)
            if norm is None:
                return 400, {"error": "Yalnız HTTPS origin adresleri desteklenir."}
            entry = self._resolve_handle_locked(entry_id)
            if entry is None:
                return 404, {"error": "Kayıt bulunamadı."}
            if origin_match_kind(norm, entry.url) is None:
                return 403, {"error": "Origin uyuşmazlığı nedeniyle doldurma reddedildi."}
            self._unlocked_at = time.monotonic()
            resp = {
                "origin": norm,
                "title": entry.title,
                "username": entry.username,
                "password": entry.password,
            }
            code = totp_for_notes(entry.notes)
            if code is not None:
                resp["totp"] = code.code
                resp["totp_remaining"] = code.remaining
            return 200, resp

    def sync_session(self, action: str) -> tuple[int, dict]:
        """Mirror desktop unlock/lock state into the bridge using fast-cache (no second fingerprint)."""
        if action == "lock":
            self.lock()
            return 200, {"ok": True, "locked": True}
        if action != "unlock":
            return 400, {"error": "Geçersiz oturum eylemi."}
        prefs = self.prefs_loader()
        if not prefs.last_kdbx or not Path(prefs.last_kdbx).exists():
            return 400, {"error": "Kayıtlı KDBX bulunamadı."}
        vault_path = Path(prefs.last_kdbx)
        try:
            snap = self.db_snapshot(vault_path)
            cache_key = lookup_cache_key(vault_path)
            entries = (
                load_fast_cache(vault_path, snap.sha256, cache_key)
                if (cache_key and hasattr(snap, "sha256"))
                else None
            )
        except Exception:
            entries = None
        if entries is None:
            return 409, {"error": "Hızlı önbellek hazır değil."}
        with self._lock:
            self._entries = entries
            self._vault_name = vault_path.name
            self._unlocked_at = time.monotonic()
        return 200, {"ok": True, "locked": False, "entry_count": len(entries)}

    def save_credential(self, origin: str, title: str, username: str, password: str) -> tuple[int, dict]:
        norm = normalize_https_origin(origin)
        if norm is None:
            return 400, {"error": "Yalnız HTTPS siteler kaydedilebilir."}
        clean_title = (title or "").strip().replace("/", "-")
        if not clean_title or clean_title.startswith("-"):
            clean_title = urlparse(norm).hostname or "Yeni Kayıt"
        if not password or any(c in password for c in "\r\n\0"):
            return 400, {"error": "Geçersiz parola."}

        prefs = self.prefs_loader()
        if not prefs.last_kdbx or not Path(prefs.last_kdbx).exists():
            return 400, {"error": "Kayıtlı KDBX kasası bulunamadı."}
        vault_path = Path(prefs.last_kdbx)
        master_pw = self.secret_lookup(vault_path)
        if master_pw is None:
            return 401, {"error": "Keyring'de kasa parolası yok; masaüstü uygulamasından parmak izini etkinleştir."}

        # Require live fingerprint confirmation only when biometric unlock is enabled & available
        fp_ok, _ = self.fp_check()
        if prefs.biometric_enabled and fp_ok:
            ok, msg = self.fp_verify(timeout_sec=20.0)
            if not ok:
                return 401, {"error": msg}
        else:
            with self._lock:
                self._expire_if_needed()
                if not self._entries:
                    return 423, {"error": "Kaydetmek için önce kasanın kilidini aç."}

        key_file = Path(prefs.last_key_file) if prefs.last_key_file else None
        if key_file and not key_file.exists():
            key_file = None

        entry = Entry(
            title=clean_title,
            group="",
            username=(username or "").strip(),
            url=norm,
            password=password,
        )
        try:
            snap = self.db_snapshot(vault_path)
            entries, new_snap = self.db_adder(vault_path, snap, master_pw, key_file, entry)
        except KdbxConflictError as conflict:
            return 409, {"error": str(conflict)}
        except (ValueError, OSError) as error:
            return 400, {"error": str(error)}

        if hasattr(new_snap, "sha256"):
            try:
                save_fast_cache(vault_path, new_snap.sha256, entries, get_or_create_cache_key(vault_path))
            except Exception:
                pass

        with self._lock:
            self._entries = entries
            self._vault_name = vault_path.name
            self._unlocked_at = time.monotonic()
        return 200, {"ok": True, "title": clean_title, "origin": norm}

    def update_credential(self, entry_id: str, origin: str, username: str, password: str) -> tuple[int, dict]:
        norm = normalize_https_origin(origin)
        if norm is None:
            return 400, {"error": "Yalnız HTTPS siteler güncellenebilir."}
        if not password or any(c in password for c in "\r\n\0"):
            return 400, {"error": "Geçersiz parola."}

        with self._lock:
            self._expire_if_needed()
            if not self._entries:
                return 423, {"error": "Kasa kilitli."}
            original = self._resolve_handle_locked(entry_id)
            if original is None:
                return 404, {"error": "Güncellenecek kayıt bulunamadı."}
            if origin_match_kind(norm, original.url) is None:
                return 403, {"error": "Origin uyuşmazlığı nedeniyle güncelleme reddedildi."}

        prefs = self.prefs_loader()
        if not prefs.last_kdbx or not Path(prefs.last_kdbx).exists():
            return 400, {"error": "Kayıtlı KDBX kasası bulunamadı."}
        vault_path = Path(prefs.last_kdbx)
        master_pw = self.secret_lookup(vault_path)
        if master_pw is None:
            return 401, {"error": "Keyring'de kasa parolası yok."}

        fp_ok, _ = self.fp_check()
        if prefs.biometric_enabled and fp_ok:
            ok, msg = self.fp_verify(timeout_sec=20.0)
            if not ok:
                return 401, {"error": msg}

        key_file = Path(prefs.last_key_file) if prefs.last_key_file else None
        if key_file and not key_file.exists():
            key_file = None

        updated = Entry(
            title=original.title,
            group=original.group,
            username=(username or original.username).strip(),
            url=original.url,
            password=password,
            notes=original.notes,
            uuid=original.uuid,
            cli_path=original.cli_path,
        )
        try:
            snap = self.db_snapshot(vault_path)
            entries, new_snap = self.db_editor(vault_path, snap, master_pw, key_file, original, updated)
        except KdbxConflictError as conflict:
            return 409, {"error": str(conflict)}
        except (ValueError, OSError) as error:
            return 400, {"error": str(error)}

        if hasattr(new_snap, "sha256"):
            try:
                save_fast_cache(vault_path, new_snap.sha256, entries, get_or_create_cache_key(vault_path))
            except Exception:
                pass

        with self._lock:
            self._entries = entries
            self._vault_name = vault_path.name
            self._unlocked_at = time.monotonic()
        return 200, {"ok": True, "title": updated.title, "origin": norm, "updated": True}


def _origin_allowed(origin_header: str | None) -> bool:
    if not origin_header:
        return True
    return origin_header.startswith(("moz-extension://", "chrome-extension://"))


def make_handler(state: BridgeState):
    class BridgeHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return  # Never log request bodies or tokens

        def _send_json(self, status: int, payload: dict) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            origin = self.headers.get("Origin")
            if origin and _origin_allowed(origin):
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(raw)

        def _authorize(self) -> bool:
            if not _origin_allowed(self.headers.get("Origin")):
                self._send_json(403, {"error": "Tarayıcı origin'i reddedildi."})
                return False
            provided = self.headers.get("X-Parola-Token") or ""
            if not secrets.compare_digest(provided, state.token):
                self._send_json(401, {"error": "Geçersiz köprü belirteci."})
                return False
            return True

        def _read_json(self) -> dict | None:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return None
            if length < 0 or length > 16384:
                return None
            if length == 0:
                return {}
            try:
                return json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return None

        def do_OPTIONS(self):
            origin = self.headers.get("Origin")
            if not _origin_allowed(origin):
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
            if not self._authorize():
                return
            if self.path == "/v1/status":
                self._send_json(200, state.status())
                return
            if self.path == "/v1/generate":
                self._send_json(200, {"password": generate_password(20)})
                return
            self._send_json(404, {"error": "Bulunamadı."})

        def do_POST(self):
            if not self._authorize():
                return
            body = self._read_json()
            if body is None:
                self._send_json(400, {"error": "Geçersiz JSON."})
                return
            if self.path == "/v1/unlock-fingerprint":
                ok, msg = state.unlock_with_fingerprint()
                self._send_json(200 if ok else 401, {"ok": ok, "message": msg, **state.status()})
                return
            if self.path == "/v1/lock":
                state.lock()
                self._send_json(200, {"ok": True, **state.status()})
                return
            if self.path == "/v1/sync-session":
                # Only local native desktop clients (no browser Origin header) may mirror session lock state
                if self.headers.get("Origin"):
                    self._send_json(403, {"error": "Yalnız yerel masaüstü istemcisi izinli."})
                    return
                status, payload = state.sync_session(str(body.get("action") or ""))
                self._send_json(status, payload)
                return
            if self.path == "/v1/match":
                status, payload = state.match_origin(str(body.get("origin") or ""))
                self._send_json(status, payload)
                return
            if self.path == "/v1/credential":
                status, payload = state.get_credential(
                    str(body.get("id") or ""),
                    str(body.get("origin") or ""),
                )
                self._send_json(status, payload)
                return
            if self.path == "/v1/save":
                status, payload = state.save_credential(
                    str(body.get("origin") or ""),
                    str(body.get("title") or ""),
                    str(body.get("username") or ""),
                    str(body.get("password") or ""),
                )
                self._send_json(status, payload)
                return
            if self.path == "/v1/update":
                status, payload = state.update_credential(
                    str(body.get("id") or ""),
                    str(body.get("origin") or ""),
                    str(body.get("username") or ""),
                    str(body.get("password") or ""),
                )
                self._send_json(status, payload)
                return
            self._send_json(404, {"error": "Bulunamadı."})

    return BridgeHandler


def create_server(state: BridgeState, host: str = DEFAULT_BRIDGE_HOST, port: int = DEFAULT_BRIDGE_PORT):
    return ThreadingHTTPServer((host, port), make_handler(state))


def main() -> int:
    soften_console_encoding()
    token = load_or_create_bridge_token()
    state = BridgeState(token=token)
    server = create_server(state)
    print(f"Parola Kasası autofill köprüsü dinliyor: http://{DEFAULT_BRIDGE_HOST}:{DEFAULT_BRIDGE_PORT}")
    print(f"Köprü belirteci dosyası (0600): {DEFAULT_BRIDGE_TOKEN_FILE}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        state.lock()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
