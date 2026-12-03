"""Cover the POSIX/Windows differences the vault write path depends on."""

import importlib
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
import unittest.mock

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


@unittest.skipUnless(WINDOWS, "ACL davranışı Windows'a özgü")
class ExplicitAceTests(unittest.TestCase):
    """An explicit entry for another account is the case that got through.

    A file created in a directory with no inheritable entries gets the
    process token's default DACL as EXPLICIT entries, so this is the
    shape the Emergency Kit and the vault backup were measured to have,
    not a contrived one. Everyone (S-1-1-0) stands in for the foreign
    account because it resolves on every Windows machine.
    """

    EVERYONE = chr(42) + "S-1-1-0"

    def _grant_everyone(self, target: Path) -> None:
        result = subprocess.run(
            ["icacls", str(target), "/grant", self.EVERYONE + ":(R)"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        listing = subprocess.run(
            ["icacls", str(target)], capture_output=True, text=True, check=False,
        ).stdout
        # the input is only valid if the grant really landed
        self.assertIn("Everyone", listing)

    def test_a_second_account_with_read_access_is_not_owner_only(self):
        with TemporaryDirectory() as tmp:
            secret = Path(tmp) / "kit.html"
            secret.write_text("x", encoding="utf-8")
            restrict_to_owner(secret)
            self.assertTrue(owner_only(secret))
            self._grant_everyone(secret)
            self.assertFalse(owner_only(secret))

    def test_restricting_removes_an_explicit_entry_it_did_not_write(self):
        with TemporaryDirectory() as tmp:
            secret = Path(tmp) / "yedek.json"
            secret.write_text("x", encoding="utf-8")
            self._grant_everyone(secret)
            self.assertTrue(restrict_to_owner(secret))
            listing = subprocess.run(
                ["icacls", str(secret)],
                capture_output=True, text=True, check=False,
            ).stdout
            self.assertNotIn("Everyone", listing)
            self.assertTrue(owner_only(secret))

    def test_the_report_follows_the_acl_not_the_exit_code(self):
        """A command that exits 0 without changing the ACL must not pass."""
        with TemporaryDirectory() as tmp:
            secret = Path(tmp) / "jeton.txt"
            secret.write_text("x", encoding="utf-8")
            real_run = subprocess.run

            def quiet_run(argv, **kwargs):
                if argv[:1] == ["icacls"] and len(argv) > 2:
                    return real_run(["cmd", "/c", "exit", "0"], **kwargs)
                return real_run(argv, **kwargs)

            with unittest.mock.patch("platform_compat.subprocess.run", quiet_run):
                self.assertFalse(restrict_to_owner(secret))


if __name__ == "__main__":
    unittest.main()
