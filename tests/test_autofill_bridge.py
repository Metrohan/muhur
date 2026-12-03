import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

try:
    from autofill_bridge import (
        BridgeState,
        create_server,
        normalize_https_origin,
        origin_match_kind,
        origins_match,
    )
    from biometric_unlock import VaultPrefs
# ImportError is gi missing altogether, as on Windows. ValueError is gi
# present but a typelib absent: gi.require_version raises it on a Linux
# box without gir1.2-secret-1, and an unhandled one is an error, not a skip.
except (ImportError, ValueError) as error:  # pragma: no cover - needs the GTK stack
    raise unittest.SkipTest(f"autofill_bridge needs the GTK desktop stack: {error}")

from keepass_reader import Entry


class AutofillBridgeTests(unittest.TestCase):
    def test_strict_https_origin_matching(self):
        self.assertEqual(normalize_https_origin("https://GitHub.com/login"), "https://github.com")
        self.assertEqual(normalize_https_origin("https://github.com:443/a"), "https://github.com")
        self.assertEqual(normalize_https_origin("https://github.com:8443/a"), "https://github.com:8443")
        self.assertIsNone(normalize_https_origin("http://github.com/login"))
        self.assertIsNone(normalize_https_origin("javascript:alert(1)"))

        self.assertTrue(origins_match("https://github.com", "https://github.com/login"))
        self.assertFalse(origins_match("https://github.com", "http://github.com/login"))
        self.assertFalse(origins_match("https://github.com", "https://evil-github.com"))
        self.assertFalse(origins_match("https://github.com", "https://sub.github.com"))
        self.assertFalse(origins_match("https://github.com", "https://github.com:8443"))

        self.assertEqual(origin_match_kind("https://github.com", "https://github.com/login"), "exact")
        self.assertEqual(origin_match_kind("https://accounts.google.com", "https://mail.google.com"), "subdomain")
        self.assertEqual(origin_match_kind("https://app.foo.com.tr", "https://login.foo.com.tr"), "subdomain")
        self.assertIsNone(origin_match_kind("https://a.com.tr", "https://b.com.tr"))
        self.assertIsNone(origin_match_kind("https://evil-google.com", "https://google.com"))
        self.assertIsNone(origin_match_kind("https://10.0.0.1", "https://10.0.0.2"))

    def test_http_bridge_auth_cors_unlock_match_credential_and_lock(self):
        with TemporaryDirectory() as directory:
            fake_db = Path(directory) / "demo.kdbx"
            fake_db.write_bytes(b"placeholder")
            fake_entries = [
                Entry("GitHub", "Passwords", "metrohan", "https://github.com/login", "gh-secret-1"),
                Entry("Pieilab", "Work", "meto", "https://mail.pieilab.com", "pm-secret-2"),
            ]
            state = BridgeState(
                token="test-bridge-token-0123456789abcdef",
                prefs_loader=lambda: VaultPrefs(last_kdbx=str(fake_db), biometric_enabled=True),
                secret_lookup=lambda _p: "master-pw",
                fp_check=lambda: (True, "Mock GXFP5130"),
                fp_verify=lambda timeout_sec=20.0: (True, "Doğrulandı"),
                db_reader=lambda _p, _pw, _kf: fake_entries,
                db_snapshot=lambda p: p,
                db_adder=lambda _p, _s, _pw, _kf, e: (fake_entries + [e], _s),
                db_editor=lambda _p, _s, _pw, _kf, orig, upd: (
                    [upd if e.title == orig.title else e for e in fake_entries],
                    _s,
                ),
            )
            server = create_server(state, host="127.0.0.1", port=0)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            def call(method, path, body=None, token=state.token, origin="moz-extension://test-id"):
                headers = {"Content-Type": "application/json"}
                if token is not None:
                    headers["X-Parola-Token"] = token
                if origin is not None:
                    headers["Origin"] = origin
                data = None if body is None else json.dumps(body).encode("utf-8")
                req = Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
                try:
                    with urlopen(req, timeout=3) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except HTTPError as err:
                    code = err.code
                    payload = json.loads(err.read().decode("utf-8"))
                    err.close()
                    return code, payload

            try:
                # 1. Missing/wrong token rejected
                code, _ = call("GET", "/v1/status", token="wrong")
                self.assertEqual(code, 401)

                # 2. Malicious web page Origin rejected even with valid token
                code, _ = call("GET", "/v1/status", origin="https://evil.example")
                self.assertEqual(code, 403)

                # 3. Initially locked
                code, status = call("GET", "/v1/status")
                self.assertEqual(code, 200)
                self.assertTrue(status["locked"])

                code, _ = call("POST", "/v1/match", {"origin": "https://github.com"})
                self.assertEqual(code, 423)

                # 4. Fingerprint unlock succeeds
                code, res = call("POST", "/v1/unlock-fingerprint", {})
                self.assertEqual(code, 200)
                self.assertTrue(res["ok"])
                self.assertFalse(res["locked"])

                # 5. Match returns metadata WITHOUT password
                code, matched = call("POST", "/v1/match", {"origin": "https://github.com"})
                self.assertEqual(code, 200)
                self.assertEqual(len(matched["matches"]), 1)
                self.assertEqual(matched["matches"][0]["title"], "GitHub")
                self.assertNotIn("password", matched["matches"][0])

                # 6. HTTP origin rejected
                code, _ = call("POST", "/v1/match", {"origin": "http://github.com"})
                self.assertEqual(code, 400)

                # 7. Credential requires matching origin
                entry_id = matched["matches"][0]["id"]
                code, _ = call("POST", "/v1/credential", {"id": entry_id, "origin": "https://evil.com"})
                self.assertEqual(code, 403)

                code, cred = call("POST", "/v1/credential", {"id": entry_id, "origin": "https://github.com"})
                self.assertEqual(code, 200)
                self.assertEqual(cred["username"], "metrohan")
                self.assertEqual(cred["password"], "gh-secret-1")

                # 8. Generate password and save new credential
                code, gen = call("GET", "/v1/generate")
                self.assertEqual(code, 200)
                self.assertEqual(len(gen["password"]), 20)

                code, saved = call("POST", "/v1/save", {
                    "origin": "https://example.org",
                    "title": "example.org",
                    "username": "new-user@example.org",
                    "password": gen["password"],
                })
                self.assertEqual(code, 200)
                self.assertTrue(saved["ok"])

                code, matched_new = call("POST", "/v1/match", {"origin": "https://example.org"})
                self.assertEqual(code, 200)
                self.assertEqual(len(matched_new["matches"]), 1)
                self.assertEqual(matched_new["matches"][0]["username"], "new-user@example.org")

                # 8b. Subdomain match + update existing password
                code, sub = call("POST", "/v1/match", {"origin": "https://portal.pieilab.com"})
                self.assertEqual(code, 200)
                self.assertEqual(len(sub["matches"]), 1)
                self.assertEqual(sub["matches"][0]["match_type"], "subdomain")

                code, upd = call("POST", "/v1/update", {
                    "id": sub["matches"][0]["id"],
                    "origin": "https://portal.pieilab.com",
                    "username": "meto",
                    "password": "pm-updated-secret-99",
                })
                self.assertEqual(code, 200)
                self.assertTrue(upd["updated"])

                # 9. Lock clears memory
                code, _ = call("POST", "/v1/lock", {})
                self.assertEqual(code, 200)
                code, _ = call("POST", "/v1/match", {"origin": "https://github.com"})
                self.assertEqual(code, 423)
            finally:
                server.shutdown()
                server.server_close()
