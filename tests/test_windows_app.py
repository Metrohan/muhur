from base64 import b64encode
import contextlib
import io
import json
import shutil
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import zipfile

from emergency_kit import create_encrypted_vault_backup
from platform_compat import owner_only, soften_console_encoding
import windows_app
from windows_app import WindowsVaultState, make_handler
from http.server import ThreadingHTTPServer


# The real shape of an Apple Passwords export: a BOM, an OTPAuth column, and a
# row with no password, which the importer must drop rather than store empty.
APPLE_CSV = """\ufeffTitle,URL,Username,Password,Notes,OTPAuth
GitHub (github.com),https://github.com/login,meto,S3cr3t!123,İş hesabı,otpauth://totp/GitHub:meto?secret=JBSWY3DPEHPK3PXP
Banka / Kart,https://banka.example.com,123456,P@ss456,,
Boş Parola,https://empty.example.com,user,,not yok,
"""


def _payload(text: str) -> str:
    return b64encode(text.encode("utf-8")).decode("ascii")


class WindowsAppTests(unittest.TestCase):
    def test_unlock_upsert_totp_bridge_match_and_tombstone_delete(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            res = state.unlock("WinMaster!2026")
            self.assertTrue(res["ok"])
            self.assertTrue(state.is_unlocked())

            e = state.upsert_entry(
                "GitHub",
                "meto",
                "https://github.com/login",
                "GhSecret!999",
                notes="İş",
                totp_raw="JBSWY3DPEHPK3PXP",
            )
            self.assertTrue(e.uuid)

            # Bridge exact + subdomain match + live TOTP
            code, matched = state.bridge_match("https://github.com")
            self.assertEqual(code, 200)
            self.assertEqual(len(matched["matches"]), 1)

            code, cred = state.bridge_credential(matched["matches"][0]["id"], "https://github.com")
            self.assertEqual(code, 200)
            self.assertEqual(cred["password"], "GhSecret!999")
            self.assertEqual(len(cred["totp"]), 6)

            # Tombstone delete hides entry even after re-unlock
            state.delete_entry(e.uuid)
            state.lock()
            state.unlock("WinMaster!2026")
            code, matched2 = state.bridge_match("https://github.com")
            self.assertEqual(code, 200)
            self.assertEqual(matched2["matches"], [])

    def test_http_bridge_status_endpoint(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                req = Request(
                    f"http://127.0.0.1:{port}/v1/status",
                    headers={
                        "X-Parola-Token": state.bridge_token,
                        "Origin": "chrome-extension://test-ext-id",
                    },
                )
                with urlopen(req, timeout=3) as resp:
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(data["locked"])
            finally:
                srv.shutdown()
                srv.server_close()


class WindowsImportTests(unittest.TestCase):
    """The Windows app keeps its own record store, so import must fill that store."""

    def _unlocked(self, tmp: str) -> WindowsVaultState:
        state = WindowsVaultState(data_dir=Path(tmp))
        state.unlock("WinMaster!2026")
        return state

    def test_apple_passwords_csv_lands_in_the_record_store_with_its_2fa(self):
        with TemporaryDirectory() as tmp:
            state = self._unlocked(tmp)
            summary = state.import_credentials("Passwords.csv", _payload(APPLE_CSV))

            self.assertEqual(summary["source_format"], "Apple Passwords")
            self.assertEqual(summary["imported"], 2)
            self.assertEqual(summary["skipped_duplicates"], 0)
            self.assertEqual(summary["skipped_invalid"], 1)

            # The password must survive a lock/unlock round trip, which proves it
            # was sealed into the store rather than only held in memory.
            state.lock()
            state.unlock("WinMaster!2026")
            code, matched = state.bridge_match("https://github.com")
            self.assertEqual(code, 200)
            self.assertEqual(len(matched["matches"]), 1)

            code, cred = state.bridge_credential(
                matched["matches"][0]["id"], "https://github.com"
            )
            self.assertEqual(code, 200)
            self.assertEqual(cred["password"], "S3cr3t!123")
            self.assertEqual(len(cred["totp"]), 6)

    def test_importing_the_same_export_twice_adds_nothing(self):
        with TemporaryDirectory() as tmp:
            state = self._unlocked(tmp)
            state.import_credentials("Passwords.csv", _payload(APPLE_CSV))
            again = state.import_credentials("Passwords.csv", _payload(APPLE_CSV))
            self.assertEqual(again["imported"], 0)
            self.assertEqual(again["skipped_duplicates"], 2)
            self.assertEqual(len(state._entries), 2)

    def test_safari_export_zip_is_accepted_without_unpacking_to_disk(self):
        with TemporaryDirectory() as tmp:
            state = self._unlocked(tmp)
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr("Safari Export/History.json", "{}")
                archive.writestr("Safari Export/Passwords.csv", APPLE_CSV)
            data = b64encode(buffer.getvalue()).decode("ascii")

            summary = state.import_credentials("Safari Export.zip", data)
            self.assertEqual(summary["source_format"], "Apple Passwords")
            self.assertEqual(summary["imported"], 2)

    def test_import_is_refused_while_the_vault_is_locked(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            with self.assertRaises(ValueError):
                state.import_credentials("Passwords.csv", _payload(APPLE_CSV))

    def test_import_rejects_a_payload_that_is_not_base64(self):
        with TemporaryDirectory() as tmp:
            state = self._unlocked(tmp)
            with self.assertRaises(ValueError):
                state.import_credentials("Passwords.csv", "not base64 at all")


class WindowsImportRouteTests(unittest.TestCase):
    """The import route must stay behind the UI cookie, not the extension token."""

    def _serve(self, state):
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def _post(self, port, body, headers):
        request = Request(
            f"http://127.0.0.1:{port}/api/import-csv",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", **headers},
            method="POST",
        )
        with urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def test_the_extension_token_alone_cannot_import(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            state.unlock("WinMaster!2026")
            port = self._serve(state)
            with self.assertRaises(HTTPError) as caught:
                self._post(
                    port,
                    {"name": "Passwords.csv", "data": _payload(APPLE_CSV)},
                    {"X-Parola-Token": state.bridge_token},
                )
            caught.exception.close()
            self.assertEqual(caught.exception.code, 401)
            self.assertEqual(state._entries, [])

    def test_the_ui_cookie_imports_over_http(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            state.unlock("WinMaster!2026")
            port = self._serve(state)
            status, payload = self._post(
                port,
                {"name": "Passwords.csv", "data": _payload(APPLE_CSV)},
                {"Cookie": f"muhur_sid={state.ui_session_token}"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(payload["imported"], 2)
            self.assertEqual(len(payload["entries"]), 2)

    def test_an_export_over_the_size_limit_is_refused_as_too_large(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            state.unlock("WinMaster!2026")
            port = self._serve(state)
            oversized = "x" * (13 * 1024 * 1024)
            with self.assertRaises(HTTPError) as caught:
                self._post(
                    port,
                    {"name": "Passwords.csv", "data": oversized},
                    {"Cookie": f"muhur_sid={state.ui_session_token}"},
                )
            caught.exception.close()
            self.assertEqual(caught.exception.code, 413)


class BridgeHandleTests(unittest.TestCase):
    """The id the bridge hands the extension must name one account for good.

    It used to be the entry's position in the list. The list is rebuilt on
    every change, so after a delete or a sync the same id named a different
    account: reading it returned the wrong password and writing it overwrote
    the wrong account.
    """

    def _vault(self, tmp):
        state = WindowsVaultState(data_dir=Path(tmp))
        state.unlock("WinMaster!2026")
        return state

    def _match(self, state, origin="https://github.com"):
        code, payload = state.bridge_match(origin)
        self.assertEqual(code, 200)
        return payload["matches"]

    def test_handle_is_not_a_positional_index(self):
        with TemporaryDirectory() as tmp:
            state = self._vault(tmp)
            state.upsert_entry("GitHub", "meto", "https://github.com/login", "deneme-parolasi-a")
            handle = self._match(state)[0]["id"]
            self.assertFalse(handle.isdigit(), handle)
            self.assertGreater(len(handle), 16)

    def test_deleted_entry_is_not_readable_through_its_handle(self):
        with TemporaryDirectory() as tmp:
            state = self._vault(tmp)
            a = state.upsert_entry("GitHub", "meto", "https://github.com/login", "deneme-parolasi-a")
            state.upsert_entry("GitHub 2", "meto2", "https://github.com", "deneme-parolasi-b")
            handle = next(m["id"] for m in self._match(state) if m["username"] == "meto")

            state.delete_entry(a.uuid)
            code, payload = state.bridge_credential(handle, "https://github.com")
            self.assertEqual(code, 404)
            # The point of the test: not the neighbour's password.
            self.assertNotIn("password", payload)

    def test_handle_survives_the_list_shifting_under_it(self):
        with TemporaryDirectory() as tmp:
            state = self._vault(tmp)
            first = state.upsert_entry("Banka", "m-1", "https://banka.example.com", "deneme-parolasi-banka")
            state.upsert_entry("GitHub", "meto", "https://github.com/login", "deneme-parolasi-github")
            handle = self._match(state)[0]["id"]

            state.delete_entry(first.uuid)
            code, payload = state.bridge_credential(handle, "https://github.com")
            self.assertEqual(code, 200)
            self.assertEqual(payload["username"], "meto")
            self.assertEqual(payload["password"], "deneme-parolasi-github")

    def test_credential_serves_the_current_password(self):
        with TemporaryDirectory() as tmp:
            state = self._vault(tmp)
            e = state.upsert_entry("GitHub", "meto", "https://github.com/login", "eski")
            handle = self._match(state)[0]["id"]
            state.upsert_entry(
                "GitHub", "meto", "https://github.com/login", "yeni", existing_uuid=e.uuid
            )
            code, payload = state.bridge_credential(handle, "https://github.com")
            self.assertEqual(code, 200)
            self.assertEqual(payload["password"], "yeni")

    def test_locking_invalidates_outstanding_handles(self):
        with TemporaryDirectory() as tmp:
            state = self._vault(tmp)
            state.upsert_entry("GitHub", "meto", "https://github.com/login", "deneme-parolasi-a")
            handle = self._match(state)[0]["id"]

            state.lock()
            state.unlock("WinMaster!2026")
            code, payload = state.bridge_credential(handle, "https://github.com")
            self.assertEqual(code, 404)
            self.assertNotIn("password", payload)

    def test_handle_stops_working_once_it_is_too_old(self):
        with TemporaryDirectory() as tmp:
            state = self._vault(tmp)
            state.upsert_entry("GitHub", "meto", "https://github.com/login", "deneme-parolasi-a")
            handle = self._match(state)[0]["id"]

            born, entry = state._match_handles[handle]
            state._match_handles[handle] = (born - (windows_app.MATCH_HANDLE_TTL + 1), entry)
            code, _ = state.bridge_credential(handle, "https://github.com")
            self.assertEqual(code, 404)

    def test_update_writes_to_the_account_the_extension_was_shown(self):
        """The measured data-loss case: the GitHub password landed on Mail."""
        with TemporaryDirectory() as tmp:
            state = self._vault(tmp)
            banka = state.upsert_entry("Banka", "m-1", "https://banka.example.com", "deneme-parolasi-banka")
            state.upsert_entry("GitHub", "meto", "https://github.com/login", "deneme-parolasi-github")
            state.upsert_entry("Mail", "meto@e.com", "https://mail.example.com", "deneme-parolasi-mail")
            handle = self._match(state)[0]["id"]

            state.delete_entry(banka.uuid)
            code, payload = state.bridge_update(handle, "https://github.com", "meto", "deneme-parolasi-yeni")
            self.assertEqual(code, 200)
            self.assertEqual(payload["title"], "GitHub")

            by_title = {e.title: e.password for e in state._entries}
            self.assertEqual(by_title["GitHub"], "deneme-parolasi-yeni")
            self.assertEqual(by_title["Mail"], "deneme-parolasi-mail")

    def test_update_refuses_a_handle_from_another_origin(self):
        with TemporaryDirectory() as tmp:
            state = self._vault(tmp)
            state.upsert_entry("GitHub", "meto", "https://github.com/login", "deneme-parolasi-github")
            state.upsert_entry("Mail", "meto@e.com", "https://mail.example.com", "deneme-parolasi-mail")
            handle = self._match(state)[0]["id"]

            code, _ = state.bridge_update(handle, "https://mail.example.com", "x", "deneme-parolasi-kacak")
            self.assertEqual(code, 403)
            by_title = {e.title: e.password for e in state._entries}
            self.assertEqual(by_title["Mail"], "deneme-parolasi-mail")
            self.assertEqual(by_title["GitHub"], "deneme-parolasi-github")

    def test_update_refuses_an_index_style_id(self):
        with TemporaryDirectory() as tmp:
            state = self._vault(tmp)
            state.upsert_entry("GitHub", "meto", "https://github.com/login", "deneme-parolasi-github")
            code, payload = state.bridge_update("0", "https://github.com", "meto", "deneme-parolasi-indis")
            self.assertEqual(code, 404)
            # No raw interpreter text reaches the extension.
            self.assertNotIn("index", payload["error"].lower())
            self.assertEqual(state._entries[0].password, "deneme-parolasi-github")

    def test_update_refuses_a_password_with_control_characters(self):
        with TemporaryDirectory() as tmp:
            state = self._vault(tmp)
            state.upsert_entry("GitHub", "meto", "https://github.com/login", "deneme-parolasi-github")
            handle = self._match(state)[0]["id"]
            code, _ = state.bridge_update(
                handle, "https://github.com", "meto", "satir" + chr(10) + "arasi"
            )
            self.assertEqual(code, 400)
            self.assertEqual(state._entries[0].password, "deneme-parolasi-github")


class SingleInstanceTests(unittest.TestCase):
    """Two copies of the app must not serve the same loopback port."""

    def test_server_refuses_a_port_that_is_already_listening(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            first = windows_app.SingleInstanceServer(("127.0.0.1", 0), make_handler(state))
            port = first.server_address[1]
            try:
                with self.assertRaises(OSError):
                    second = windows_app.SingleInstanceServer(
                        ("127.0.0.1", port), make_handler(state)
                    )
                    second.server_close()
            finally:
                first.server_close()

    def test_instance_already_running_sees_a_listener(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            server = windows_app.SingleInstanceServer(("127.0.0.1", 0), make_handler(state))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                self.assertTrue(windows_app.instance_already_running("127.0.0.1", port))
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
            self.assertFalse(windows_app.instance_already_running("127.0.0.1", port))


class EmergencyKitOnWindowsTests(unittest.TestCase):
    """The README promises a printable Emergency Kit. Windows had no route to one."""

    def test_kit_and_backup_are_written_owner_only(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            state.unlock("WinMaster!2026", vault_id="c" * 32)
            state.upsert_entry("GitHub", "meto", "https://github.com/login", "deneme-parolasi-a")

            out = state.write_kit_and_backup()
            kit, backup = Path(out["kit"]), Path(out["backup"])
            self.assertEqual(out["entry_count"], 1)
            self.assertTrue(kit.exists())
            self.assertTrue(owner_only(kit))
            self.assertTrue(backup.exists())
            self.assertTrue(owner_only(backup))

            # the copy is the ciphertext exactly as it sits on disk
            self.assertEqual(backup.read_bytes(), state.env_path.read_bytes())

            text = kit.read_text(encoding="utf-8")
            self.assertIn("c" * 32, text)
            self.assertIn("envelopes.json", text)
            # the sheet must not claim a recovery path Windows does not have
            self.assertIn("Kurtarma kodu", text)
            self.assertNotIn("deneme-parolasi-a", text)
            self.assertNotIn("WinMaster!2026", text)

    def test_a_locked_vault_writes_no_kit(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            state.unlock("WinMaster!2026")
            state.lock()
            with self.assertRaises(ValueError):
                state.write_kit_and_backup()
            self.assertFalse((Path(tmp) / "kit").exists())


class HibpOnWindowsTests(unittest.TestCase):
    """audit_hibp_entries was written and tested but no Windows route reached it."""

    def _state(self, tmp):
        state = WindowsVaultState(data_dir=Path(tmp))
        state.unlock("WinMaster!2026")
        return state

    def test_only_a_five_character_prefix_leaves_the_machine(self):
        from hashlib import sha1

        asked = []
        leaked = "sizan-parola"
        suffix = sha1(leaked.encode("utf-8")).hexdigest().upper()[5:]

        def fetcher(prefix):
            asked.append(prefix)
            return f"{suffix}:4821\r\n0000000000000000000000000000000000:1"

        with TemporaryDirectory() as tmp:
            state = self._state(tmp)
            state.upsert_entry("Eski Forum", "meto", "https://forum.example.com", leaked)
            state.upsert_entry("Ayni Parola", "meto2", "https://ikinci.example.com", leaked)
            state.upsert_entry("Temiz", "meto3", "https://temiz.example.com", "baska-bir-parola")

            report = state.audit_hibp(fetcher=fetcher)

            # two distinct passwords, and the shared one is asked about once
            self.assertEqual(report["checked"], 2)
            self.assertEqual(len(asked), 2)
            for prefix in asked:
                self.assertEqual(len(prefix), 5)
                self.assertNotIn(prefix, leaked)
            self.assertNotIn(leaked, asked)

            titles = sorted(b["title"] for b in report["breached"])
            self.assertEqual(titles, ["Ayni Parola", "Eski Forum"])
            self.assertEqual(report["breached"][0]["count"], 4821)

    def test_nothing_breached_reports_an_empty_list(self):
        with TemporaryDirectory() as tmp:
            state = self._state(tmp)
            state.upsert_entry("Temiz", "meto", "https://temiz.example.com", "hic-sizmamis")
            report = state.audit_hibp(fetcher=lambda prefix: "ABCDEF0123456789:9")
            self.assertEqual(report["breached"], [])
            self.assertEqual(report["checked"], 1)

    def test_a_locked_vault_sends_nothing(self):
        calls = []
        with TemporaryDirectory() as tmp:
            state = self._state(tmp)
            state.upsert_entry("Temiz", "meto", "https://temiz.example.com", "hic-sizmamis")
            state.lock()
            with self.assertRaises(ValueError):
                state.audit_hibp(fetcher=lambda prefix: calls.append(prefix) or "")
            self.assertEqual(calls, [])


class NewRouteAuthTests(unittest.TestCase):
    """Both new routes expose vault facts, so both belong behind the UI cookie."""

    def _serve(self, state):
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def _post(self, port, path, headers):
        request = Request(
            f"http://127.0.0.1:{port}{path}",
            data=b"{}",
            headers={"Content-Type": "application/json", **headers},
            method="POST",
        )
        with urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def test_the_extension_token_alone_reaches_neither_route(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            state.unlock("WinMaster!2026")
            port = self._serve(state)
            for path in ("/api/emergency-kit", "/api/audit-hibp"):
                with self.assertRaises(HTTPError) as caught:
                    self._post(port, path, {"X-Parola-Token": state.bridge_token})
                caught.exception.close()
                self.assertEqual(caught.exception.code, 401, path)
            self.assertFalse((Path(tmp) / "kit").exists())

    def test_the_ui_cookie_writes_the_kit_over_http(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            state.unlock("WinMaster!2026", vault_id="d" * 32)
            state.upsert_entry("GitHub", "meto", "https://github.com/login", "deneme-parolasi-a")
            port = self._serve(state)
            status, payload = self._post(
                port, "/api/emergency-kit", {"Cookie": f"muhur_sid={state.ui_session_token}"}
            )
            self.assertEqual(status, 200)
            self.assertTrue(Path(payload["kit"]).exists())
            self.assertTrue(Path(payload["backup"]).exists())


class PlaintextSyncWarningTests(unittest.TestCase):
    """Envelopes stay sealed over plain HTTP, but the device token does not."""

    def test_which_addresses_count_as_plaintext(self):
        plaintext = [
            "http://sync.example.com",
            "http://sync.example.com:8732",
            "sync.example.com",
            "http://192.168.1.40:8732",
        ]
        safe = [
            "",
            "https://sync.example.com",
            "http://127.0.0.1:8732",
            "http://localhost:8732",
        ]
        for url in plaintext:
            self.assertTrue(windows_app.sync_url_is_plaintext(url), url)
        for url in safe:
            self.assertFalse(windows_app.sync_url_is_plaintext(url), url)

    def test_the_state_route_tells_the_ui(self):
        with TemporaryDirectory() as tmp:
            state = WindowsVaultState(data_dir=Path(tmp))
            state.unlock("WinMaster!2026", server_url="http://sync.example.com", vault_id="e" * 32)
            self.assertTrue(windows_app.sync_url_is_plaintext(state.server_url))
            state.server_url = "https://sync.example.com"
            self.assertFalse(windows_app.sync_url_is_plaintext(state.server_url))


class ConsoleEncodingTests(unittest.TestCase):
    """A Turkish status line must not be able to kill the process."""

    def test_a_cp1252_console_degrades_the_character_not_the_process(self):
        raw = io.BytesIO()
        stream = io.TextIOWrapper(raw, encoding="cp1252")
        with contextlib.redirect_stdout(stream):
            with self.assertRaises(UnicodeEncodeError):
                print("Mühür kısayoluna bas.")
                stream.flush()
            self.assertEqual(
                soften_console_encoding().split()[0], "stdout:replace"
            )
            print("Mühür kısayoluna bas.")
            stream.flush()
        written = raw.getvalue().decode("cp1252")
        # the sentence survives; only the character Windows cannot spell is lost
        self.assertIn("Mühür k", written)
        self.assertIn("sayoluna bas.", written)
        self.assertIn("?", written)

    def test_a_windowed_build_has_no_stdout_and_must_not_raise(self):
        with mock.patch.object(sys, "stdout", None), \
                mock.patch.object(sys, "stderr", None):
            self.assertEqual(soften_console_encoding(), "stdout:yok stderr:yok")


class DamagedVaultTests(unittest.TestCase):
    """A half written vault file must not be mistaken for an empty one.

    Measured before the fix: removing ONE byte from envelopes.json made a
    three account vault open with the message "Kasa acildi" and zero
    entries, and saving one entry then took the file from 1314 bytes to 426
    with every password gone.
    """

    MASTER = "DamagedVaultTest!2026"

    def _populated(self, data_dir: Path) -> bytes:
        state = windows_app.WindowsVaultState(data_dir=data_dir)
        state.unlock(self.MASTER)
        state.upsert_entry("Banka", "ben", "https://banka.example.com",
                           "deneme-parolasi-1", totp_raw="JBSWY3DPEHPK3PXP")
        state.upsert_entry("Mail", "ben", "https://mail.example.com", "deneme-parolasi-2")
        state.lock()
        return state.env_path.read_bytes()

    def test_one_missing_byte_refuses_instead_of_opening_empty(self):
        with TemporaryDirectory() as tmp:
            data = Path(tmp) / "veri"
            raw = self._populated(data)
            (data / "envelopes.json").write_bytes(raw[:-1])
            state = windows_app.WindowsVaultState(data_dir=data)
            with self.assertRaises(ValueError) as caught:
                state.unlock(self.MASTER)
            message = str(caught.exception)
            self.assertIn("envelopes.json", message)
            self.assertIn("yazilmadi", message.replace(chr(305), "i"))

    def test_a_damaged_vault_refuses_the_public_write_path(self):
        """This one passes through the lock check, not the write guard."""
        with TemporaryDirectory() as tmp:
            data = Path(tmp) / "veri"
            raw = self._populated(data)
            damaged = raw[: len(raw) // 2]
            (data / "envelopes.json").write_bytes(damaged)
            state = windows_app.WindowsVaultState(data_dir=data)
            with self.assertRaises(ValueError):
                state.upsert_entry("Yeni", "y", "https://y.example.com", "deneme-parolasi-9")
            self.assertEqual((data / "envelopes.json").read_bytes(), damaged)

    def test_the_write_guard_itself_refuses_a_damaged_file(self):
        """The guard is reached directly, because nothing else reaches it.

        With load_error set, unlock refuses, so the key stays None and
        upsert_entry stops at the lock check: the public path never gets
        as far as the save. Removing this guard broke no test until the
        test called it, which is the only reason it is called here.
        """
        with TemporaryDirectory() as tmp:
            data = Path(tmp) / "veri"
            raw = self._populated(data)
            damaged = raw[:-1]
            (data / "envelopes.json").write_bytes(damaged)
            state = windows_app.WindowsVaultState(data_dir=data)
            with self.assertRaises(ValueError):
                state._save_envelopes()
            self.assertEqual((data / "envelopes.json").read_bytes(), damaged)

    def test_an_absent_file_still_opens_as_a_new_vault(self):
        with TemporaryDirectory() as tmp:
            data = Path(tmp) / "veri"
            state = windows_app.WindowsVaultState(data_dir=data)
            self.assertEqual(state.damage_report(), "")
            result = state.unlock(self.MASTER)
            self.assertTrue(result.get("ok"))
            self.assertEqual(len(state._entries), 0)

    def test_the_encrypted_copy_brings_every_account_back(self):
        with TemporaryDirectory() as tmp:
            data = Path(tmp) / "veri"
            self._populated(data)
            backup = create_encrypted_vault_backup(data / "envelopes.json")
            (data / "envelopes.json").unlink()
            shutil.copyfile(backup, data / "envelopes.json")
            state = windows_app.WindowsVaultState(data_dir=data)
            state.unlock(self.MASTER)
            self.assertEqual(
                sorted((e.title, e.password) for e in state._entries),
                [("Banka", "deneme-parolasi-1"), ("Mail", "deneme-parolasi-2")],
            )
            # and the second factor survives the round trip, not just the password
            handle = state.bridge_match("https://banka.example.com")[1]["matches"][0]["id"]
            _, credential = state.bridge_credential(handle, "https://banka.example.com")
            self.assertEqual(len(str(credential.get("totp"))), 6)

    def test_the_state_route_warns_before_the_password_is_typed(self):
        with TemporaryDirectory() as tmp:
            data = Path(tmp) / "veri"
            raw = self._populated(data)
            (data / "envelopes.json").write_bytes(raw[:-1])
            state = windows_app.WindowsVaultState(data_dir=data)
            server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            request = Request(
                f"http://127.0.0.1:{server.server_address[1]}/api/state",
                headers={"Cookie": f"muhur_sid={state.ui_session_token}"},
            )
            with urlopen(request, timeout=10) as response:
                status = response.status
                payload = json.loads(response.read().decode("utf-8"))
            self.assertEqual(status, 200)
            self.assertIn("envelopes.json", payload["damaged"])
            # and the UI learns this without the master password
            self.assertFalse(payload["unlocked"])


if __name__ == "__main__":
    unittest.main()


class UiHtmlTests(unittest.TestCase):
    def test_favicon_is_a_real_data_uri(self):
        import re
        html = windows_app.UI_HTML
        self.assertNotIn("__FAVICON__", html)
        self.assertRegex(html, r'<link rel="icon" type="image/png" href="data:image/png;base64,[A-Za-z0-9+/=]{500,}">')

    def test_no_inline_handler_nests_double_quotes_from_json(self):
        # onclick="f(${JSON.stringify(x)})" closes the attribute at the first
        # quote JSON.stringify emits, so the button silently does nothing.
        import re
        self.assertIsNone(re.search(r'onclick="[^"]*JSON\.stringify', windows_app.UI_HTML))

    def test_detail_buttons_use_the_delegated_handler(self):
        html = windows_app.UI_HTML
        for act in ("copy", "copy-pw", "toggle-pw", "open-site"):
            self.assertIn(f'data-act="{act}"', html)
            self.assertIn(f"act === '{act}'", html)
