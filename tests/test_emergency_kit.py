from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from emergency_kit import create_encrypted_kdbx_backup, write_emergency_kit
from platform_compat import owner_only


class EmergencyKitTests(unittest.TestCase):
    def test_write_emergency_kit_and_kdbx_backup(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            kit = write_emergency_kit(
                root / "acil-durum.html",
                vault_name="meto.kdbx",
                vault_path="/home/meto/meto.kdbx",
                server_url="http://100.68.244.159:8732",
                vault_id="a" * 32,
                entry_count=59,
            )
            self.assertTrue(owner_only(kit))
            html_text = kit.read_text(encoding="utf-8")
            self.assertIn("Mühür", html_text)
            self.assertIn("a" * 32, html_text)
            self.assertIn("59", html_text)

            src = root / "demo.kdbx"
            src.write_bytes(b"encrypted-kdbx-bytes")
            bak = create_encrypted_kdbx_backup(src)
            self.assertTrue(bak.exists())
            self.assertTrue(owner_only(bak))
            self.assertEqual(bak.read_bytes(), b"encrypted-kdbx-bytes")


if __name__ == "__main__":
    unittest.main()
