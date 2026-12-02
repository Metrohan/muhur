"""Cover the POSIX/Windows differences the vault write path depends on."""

import importlib
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest

from platform_compat import (
    WINDOWS,
    exclusive_lock,
    fsync_dir,
    owner_only,
    publish_new_file,
    restrict_to_owner,
)

_MUHUR = str(Path(__file__).resolve().parent.parent / "muhur")

# Acquires the lock, records that it is inside, waits long enough for the
# parent to attempt the same lock, then records that it is leaving.
_CHILD = """
import sys, time
sys.path.insert(0, sys.argv[1])
from platform_compat import exclusive_lock
lock_path, log_path = sys.argv[2], sys.argv[3]
with exclusive_lock(lock_path):
    with open(log_path, "a", encoding="utf-8") as log:
        print("child-in", file=log)
    time.sleep(1.0)
    with open(log_path, "a", encoding="utf-8") as log:
        print("child-out", file=log)
"""


class StoreWritePrimitiveTests(unittest.TestCase):
    def test_modules_that_used_posix_locking_import_on_this_platform(self):
        """The desktop and import paths must load on Windows, not only on POSIX."""
        for name in ("vault", "kdbx_sync", "import_csv", "keepass_reader", "emergency_kit"):
            with self.subTest(module=name):
                self.assertTrue(importlib.import_module(name))

    def test_restrict_to_owner_is_confirmed_by_the_platform(self):
        with TemporaryDirectory() as tmp:
            secret = Path(tmp) / "kit.html"
            secret.write_text("recovery key", encoding="utf-8")
            self.assertTrue(restrict_to_owner(secret))
            self.assertTrue(owner_only(secret))

            directory = Path(tmp) / "backups"
            directory.mkdir()
            self.assertTrue(restrict_to_owner(directory, directory=True))

    def test_a_world_readable_file_is_reported_as_not_owner_only(self):
        """owner_only must be able to fail, or it proves nothing about the fixed path."""
        with TemporaryDirectory() as tmp:
            loose = Path(tmp) / "loose.txt"
            loose.write_text("not a secret", encoding="utf-8")
            if WINDOWS:
                subprocess.run(
                    ["icacls", str(loose), "/inheritance:e"],
                    capture_output=True, check=False, timeout=30,
                )
            else:
                loose.chmod(0o644)
            self.assertFalse(owner_only(loose))

    def test_exclusive_lock_serializes_two_processes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock_path, log_path = root / "vault.lock", root / "order.log"
            log_path.write_text("", encoding="utf-8")
            child = subprocess.Popen(
                [sys.executable, "-c", _CHILD, _MUHUR, str(lock_path), str(log_path)]
            )
            try:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    if "child-in" in log_path.read_text(encoding="utf-8"):
                        break
                    time.sleep(0.02)
                self.assertIn("child-in", log_path.read_text(encoding="utf-8"))

                with exclusive_lock(lock_path):
                    with log_path.open("a", encoding="utf-8") as log:
                        print("parent-in", file=log)
            finally:
                child.wait(timeout=30)

            order = log_path.read_text(encoding="utf-8").split()
            self.assertEqual(order, ["child-in", "child-out", "parent-in"])

    def test_publish_new_file_refuses_to_overwrite(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            staged, target = root / "staged.bin", root / "vault.bin"
            staged.write_bytes(b"payload")
            publish_new_file(staged, target)
            self.assertEqual(target.read_bytes(), b"payload")
            with self.assertRaises(FileExistsError):
                publish_new_file(staged, target)

    def test_fsync_dir_succeeds_on_every_platform(self):
        with TemporaryDirectory() as tmp:
            fsync_dir(Path(tmp))


if __name__ == "__main__":
    unittest.main()
