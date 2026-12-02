from hashlib import sha256
from pathlib import Path
from shutil import which
import subprocess
from tempfile import TemporaryDirectory
import unittest

from keepass_reader import read_database


@unittest.skipUnless(which("keepassxc-cli"), "KeePassXC CLI is required")
class KeePassCompatibilityTests(unittest.TestCase):
    def fixture(self, root, *options, password="fixture-master"):
        db = root / "example.kdbx"
        subprocess.run(["keepassxc-cli", "db-create", "-q", "-t", "100", *options, str(db)],
                       input=(password + "\n") * 2, text=True, capture_output=True, check=True)
        return db

    def test_password_protected_database(self):
        with TemporaryDirectory() as directory:
            db = self.fixture(Path(directory), "-p")
            subprocess.run(["keepassxc-cli", "add", "-q", "-u", "test-user",
                            "--url", "https://example.test", "-p", str(db), "Deneme 🔐"],
                           input="fixture-master\nfixture-entry\n", text=True, capture_output=True, check=True)
            before = sha256(db.read_bytes()).digest()
            [entry] = read_database(db, "fixture-master")
            self.assertEqual((entry.title, entry.username, entry.url, entry.password),
                             ("Deneme 🔐", "test-user", "https://example.test", "fixture-entry"))
            self.assertTrue(entry.group)
            with self.assertRaises(ValueError):
                read_database(db, "wrong")
            self.assertEqual(sha256(db.read_bytes()).digest(), before)

    def test_key_file_only_database(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            key_file = root / "fixture.key"
            db = self.fixture(root, "--set-key-file", str(key_file), password="")
            self.assertEqual(read_database(db, "", key_file), [])
            with self.assertRaises(ValueError):
                read_database(db, "wrong")

    def test_password_and_key_file_database(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            key_file = root / "fixture.key"
            db = self.fixture(root, "-p", "--set-key-file", str(key_file))
            self.assertEqual(read_database(db, "fixture-master", key_file), [])
            with self.assertRaises(ValueError):
                read_database(db, "fixture-master")

    def test_add_to_copy_stays_keepassxc_compatible(self):
        from keepass_reader import Entry, add_to_copy

        with TemporaryDirectory() as directory:
            root = Path(directory)
            original = self.fixture(root, "-p")
            before = original.read_bytes()
            target = root / "copy.kdbx"
            entry = Entry("Yeni örnek", "", "örnek", "https://example.test", "fixture-entry")
            with self.assertRaises(ValueError):
                add_to_copy(original, target, "wrong", None, entry)
            self.assertFalse(target.exists())
            [saved] = add_to_copy(original, target, "fixture-master", None, entry)
            self.assertEqual(saved.password, entry.password)
            self.assertEqual(read_database(target, "fixture-master"), [saved])
            current = target.read_bytes()
            with self.assertRaises(ValueError):
                add_to_copy(original, target, "fixture-master", None, entry)
            self.assertEqual(original.read_bytes(), before)
            self.assertEqual(target.read_bytes(), current)
