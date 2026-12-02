from base64 import b64encode
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import zipfile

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


if __name__ == "__main__":
    unittest.main()
