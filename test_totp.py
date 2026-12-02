import unittest

from totp import (
    TotpConfig,
    extract_totp_uri,
    generate_totp,
    merge_totp_into_notes,
    normalize_totp_input,
    parse_totp_uri,
    strip_totp_from_notes,
    totp_for_notes,
)


class TotpTests(unittest.TestCase):
    # RFC 6238 Appendix B test vector (SHA1, secret = "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
    RFC_SECRET_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    def test_rfc6238_sha1_vector(self):
        cfg = TotpConfig(secret=self.RFC_SECRET_B32, digits=8, period=30, algorithm="SHA1")
        # T = 59 -> 94287082
        res = generate_totp(cfg, now=59)
        self.assertEqual(res.code, "94287082")
        self.assertEqual(res.remaining, 1)
        self.assertEqual(res.formatted, "9428 7082")

    def test_parse_apple_passwords_notes_totp(self):
        notes = "İş hesabı\nTOTP: otpauth://totp/GitHub:meto?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
        uri = extract_totp_uri(notes)
        self.assertIsNotNone(uri)
        cfg = parse_totp_uri(uri)
        self.assertEqual(cfg.secret, "JBSWY3DPEHPK3PXP")
        self.assertEqual(cfg.digits, 6)
        self.assertEqual(cfg.period, 30)
        code = totp_for_notes(notes, now=1700000000)
        self.assertIsNotNone(code)
        self.assertEqual(len(code.code), 6)
        self.assertEqual(len(code.formatted), 7)  # "123 456"

    def test_missing_or_invalid_returns_none(self):
        self.assertIsNone(totp_for_notes("Sadece düz not"))
        self.assertIsNone(totp_for_notes("TOTP: otpauth://totp/bad?secret=!!!"))

    def test_raw_base32_normalization_and_notes_roundtrip(self):
        uri = normalize_totp_input("jbsw y3dp ehpk 3pxp", title="GitHub", username="meto")
        self.assertTrue(uri.startswith("otpauth://totp/"))
        self.assertIn("secret=JBSWY3DPEHPK3PXP", uri)

        merged = merge_totp_into_notes("İş hesabı", "JBSWY3DPEHPK3PXP", title="GitHub", username="meto")
        self.assertIn("İş hesabı", merged)
        self.assertIsNotNone(totp_for_notes(merged, now=1700000000))
        self.assertEqual(strip_totp_from_notes(merged), "İş hesabı")


if __name__ == "__main__":
    unittest.main()
