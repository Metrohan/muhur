import unittest

from qr_code import build_pairing_uri, encode_qr, render_qr_png


class QrCodeTests(unittest.TestCase):
    def test_encode_pairing_uri_and_png(self):
        uri = build_pairing_uri(
            "http://100.68.244.159:8732",
            "A" * 43,
            "0" * 32,
            "f" * 64,
        )
        self.assertTrue(uri.startswith("muhur://pair?"))
        matrix = encode_qr(uri)
        size = len(matrix)
        self.assertGreaterEqual(size, 49)  # Version 8+ for ~190 bytes
        self.assertEqual(len(matrix[0]), size)
        # Top-left finder 7x7 outer ring must be dark
        self.assertTrue(all(matrix[0][c] for c in range(7)))
        self.assertTrue(all(matrix[6][c] for c in range(7)))

        png = render_qr_png(uri, scale=4, border=4)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertGreater(len(png), 500)


if __name__ == "__main__":
    unittest.main()
