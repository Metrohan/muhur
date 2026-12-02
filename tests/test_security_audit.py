from hashlib import sha1
import unittest

from keepass_reader import Entry
from security_audit import audit_entries, audit_hibp_entries, check_hibp_k_anonymity


class SecurityAuditTests(unittest.TestCase):
    def test_weak_reuse_and_score(self):
        entries = [
            Entry("Weak1", "", "u1", "https://a.example", "123456"),
            Entry("Dup1", "", "u2", "https://b.example", "SharedPass!2026Strong"),
            Entry("Dup2", "", "u3", "https://c.example", "SharedPass!2026Strong"),
            Entry(
                "Strong2FA",
                "",
                "u4",
                "https://d.example",
                "xK9#mP2$vL7@qR4!nT8&",
                notes="TOTP: otpauth://totp/D:u4?secret=JBSWY3DPEHPK3PXP",
            ),
        ]
        rep = audit_entries(entries)
        self.assertEqual(rep.total, 4)
        self.assertEqual(len(rep.weak), 1)
        self.assertEqual(rep.weak[0].entry.title, "Weak1")
        self.assertEqual(len(rep.reused), 1)
        self.assertEqual(len(rep.reused[0].entries), 2)
        self.assertEqual(rep.totp_count, 1)
        self.assertLess(rep.score, 90)

    def test_hibp_k_anonymity_only_sends_5_hex_prefix(self):
        sent_prefixes = []
        pw = "pwned-demo-password"
        full_sha1 = sha1(pw.encode("utf-8")).hexdigest().upper()

        def fake_fetch(prefix: str) -> str:
            sent_prefixes.append(prefix)
            return f"00000000000000000000000000000000000:0\n{full_sha1[5:]}:42\n"

        count = check_hibp_k_anonymity(pw, fetcher=fake_fetch)
        self.assertEqual(count, 42)
        self.assertEqual(sent_prefixes, [full_sha1[:5]])

        hits = audit_hibp_entries(
            [Entry("Hit", "", "u", "", pw), Entry("Clean", "", "u", "", "other-clean")],
            fetcher=fake_fetch,
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][1], 42)


if __name__ == "__main__":
    unittest.main()
