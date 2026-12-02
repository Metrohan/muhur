import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from platform_compat import owner_only
import sodium
import vault


MASTER = b"example master for tests only"
NEXT_MASTER = b"replacement example for tests only"
ENTRY = {
    "title": "Example fixture title",
    "url": "https://example.test",
    "username": "Example fixture username",
    "password": "Example fixture password",
}


class VaultTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.source = self.root / "source.vault"
        self.recovery_key = vault.decode(vault.create(self.source, MASTER))

    def entries(self, source, master=MASTER):
        header, _ = vault.read(source)
        return vault.unlock(header, master)[1]

    def test_roundtrip_and_file_permission(self):
        vault.add(self.source, MASTER, ENTRY)
        self.assertEqual(self.entries(self.source), [ENTRY])
        data = self.source.read_bytes()
        for value in ENTRY.values():
            self.assertNotIn(value.encode(), data)
        self.assertNotIn(MASTER, data)
        self.assertTrue(owner_only(self.source))

    def test_wrong_master_and_tampered_entries(self):
        with self.assertRaises(sodium.AuthenticationError):
            self.entries(self.source, b"incorrect")
        header, _ = vault.read(self.source)
        corrupted = bytearray(vault.decode(header["entries"]))
        corrupted[-1] ^= 1
        header["entries"] = vault.encode(corrupted)
        self.source.write_text(json.dumps(header))
        with self.assertRaises(sodium.AuthenticationError):
            self.entries(self.source)

    def test_inactive_unlock_slot_tampering_is_rejected(self):
        header, _ = vault.read(self.source)
        for inactive, recover in [("recovery", False), ("master", True), ("salt", True)]:
            with self.subTest(inactive=inactive):
                damaged = dict(header)
                corrupted = bytearray(vault.decode(damaged[inactive]))
                corrupted[-1] ^= 1
                damaged[inactive] = vault.encode(corrupted)
                secret = self.recovery_key if recover else MASTER
                with self.assertRaises(sodium.AuthenticationError):
                    vault.unlock(damaged, secret, recovery=recover)

    def test_overly_nested_json_is_rejected(self):
        self.source.write_bytes(b"[" * 2000 + b"]" * 2000)
        with self.assertRaises(ValueError):
            vault.read(self.source)

    def test_backup_and_restore_without_overwrite(self):
        vault.add(self.source, MASTER, ENTRY)
        backup = self.root / "backup.vault"
        restored = self.root / "restored.vault"
        vault.transfer(self.source, backup, MASTER)
        vault.transfer(backup, restored, MASTER)
        self.assertEqual(self.entries(restored), [ENTRY])
        with self.assertRaises(FileExistsError):
            vault.transfer(backup, restored, MASTER)
        self.assertEqual(self.entries(restored), [ENTRY])

    def test_recover_with_fresh_master(self):
        vault.add(self.source, MASTER, ENTRY)
        backup = self.root / "backup.vault"
        restored = self.root / "recovered.vault"
        vault.transfer(self.source, backup, MASTER)
        self.source.unlink()
        vault.recover(backup, restored, self.recovery_key, NEXT_MASTER)
        self.assertEqual(self.entries(restored, NEXT_MASTER), [ENTRY])
        with self.assertRaises(sodium.AuthenticationError):
            self.entries(restored)
        with self.assertRaises(sodium.AuthenticationError):
            vault.recover(backup, self.root / "invalid.vault", b"x" * 32, NEXT_MASTER)
        self.assertFalse((self.root / "invalid.vault").exists())

    def test_failed_atomic_replacement_preserves_old_vault(self):
        before = self.source.read_bytes()
        with patch("vault.os.replace", side_effect=OSError("fixture failure")):
            with self.assertRaises(OSError):
                vault.add(self.source, MASTER, ENTRY)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertFalse(list(self.root.glob(".vault-*")))

    def test_concurrent_adds_preserve_both_entries(self):
        other = {**ENTRY, "title": "Second fixture title"}
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(vault.add, self.source, MASTER, ENTRY)
            second = pool.submit(vault.add, self.source, MASTER, other)
            first.result()
            second.result()
        self.assertCountEqual(self.entries(self.source), [ENTRY, other])

    def test_bad_header_rejected_before_key_derivation(self):
        header, _ = vault.read(self.source)
        header["kdf"] = "unbounded profile"
        self.source.write_text(json.dumps(header))
        with patch("vault.sodium.derive", side_effect=AssertionError("unexpected KDF")):
            with self.assertRaises(ValueError):
                self.entries(self.source)


if __name__ == "__main__":
    unittest.main()
