import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from urllib.request import Request, urlopen

from windows_app import WindowsVaultState, make_handler
from http.server import ThreadingHTTPServer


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


if __name__ == "__main__":
    unittest.main()
