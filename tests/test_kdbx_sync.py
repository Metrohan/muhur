from pathlib import Path
from shutil import which
import subprocess
from tempfile import TemporaryDirectory
import unittest

from kdbx_sync import (
    ChangeStatus,
    KdbxConflictError,
    detect_change,
    entries_diff,
    safe_add_in_place,
    safe_delete_in_place,
    safe_edit_in_place,
    save_conflict_copy,
    save_edit_conflict_copy,
    snapshot_file,
)
from keepass_reader import Entry, generate_password, read_database


@unittest.skipUnless(which("keepassxc-cli"), "KeePassXC CLI is required")
class KdbxSyncTests(unittest.TestCase):
    def fixture(self, root: Path, password: str = "fixture-master") -> Path:
        db = root / "vault.kdbx"
        subprocess.run(
            ["keepassxc-cli", "db-create", "-q", "-t", "100", "-p", str(db)],
            input=(password + "\n") * 2,
            text=True,
            capture_output=True,
            check=True,
        )
        return db

    def test_detect_change_unchanged_modified_and_missing(self):
        with TemporaryDirectory() as directory:
            db = self.fixture(Path(directory))
            snap = snapshot_file(db)
            self.assertEqual(detect_change(snap).status, ChangeStatus.UNCHANGED)

            # External modification via keepassxc-cli
            subprocess.run(
                ["keepassxc-cli", "add", "-q", "-u", "ext", "-p", str(db), "Dış Kayıt"],
                input="fixture-master\next-pass-1234\n",
                text=True,
                capture_output=True,
                check=True,
            )
            check = detect_change(snap)
            self.assertEqual(check.status, ChangeStatus.MODIFIED)
            self.assertIsNotNone(check.current)
            self.assertNotEqual(check.current.sha256, snap.sha256)

            db.unlink()
            missing = detect_change(snap)
            self.assertEqual(missing.status, ChangeStatus.MISSING)
            self.assertIsNone(missing.current)

    def test_safe_add_in_place_succeeds_when_unchanged(self):
        with TemporaryDirectory() as directory:
            db = self.fixture(Path(directory))
            snap = snapshot_file(db)
            entry = Entry("GitHub", "", "meto", "https://github.com", "strong-pass-123")
            entries, new_snap = safe_add_in_place(db, snap, "fixture-master", None, entry)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].title, "GitHub")
            self.assertEqual(entries[0].password, "strong-pass-123")
            self.assertNotEqual(new_snap.sha256, snap.sha256)
            self.assertEqual(db.stat().st_mode & 0o777, 0o600)
            self.assertEqual(read_database(db, "fixture-master"), entries)

    def test_safe_add_in_place_blocks_on_external_conflict_and_preserves_disk(self):
        with TemporaryDirectory() as directory:
            db = self.fixture(Path(directory))
            stale_snap = snapshot_file(db)

            # Simulate another device syncing a new entry onto disk
            subprocess.run(
                ["keepassxc-cli", "add", "-q", "-u", "remote-u", "-p", str(db), "Uzak Kayıt"],
                input="fixture-master\nremote-pass\n",
                text=True,
                capture_output=True,
                check=True,
            )
            disk_bytes = db.read_bytes()

            local_entry = Entry("Yerel Kayıt", "", "local-u", "https://local.test", "local-pass")
            with self.assertRaises(KdbxConflictError) as ctx:
                safe_add_in_place(db, stale_snap, "fixture-master", None, local_entry)
            self.assertEqual(ctx.exception.check.status, ChangeStatus.MODIFIED)
            # Disk file must remain untouched
            self.assertEqual(db.read_bytes(), disk_bytes)

            # Conflict copy preserves both remote disk state and new local entry
            copy_path, copy_entries, copy_snap = save_conflict_copy(
                db, "fixture-master", None, local_entry
            )
            self.assertTrue(copy_path.exists())
            self.assertIn("-cakisma-", copy_path.name)
            titles = {e.title for e in copy_entries}
            self.assertEqual(titles, {"Uzak Kayıt", "Yerel Kayıt"})
            self.assertEqual(detect_change(copy_snap).status, ChangeStatus.UNCHANGED)
            # Original disk file still intact
            self.assertEqual(db.read_bytes(), disk_bytes)

    def test_entries_diff_tracks_added_removed_changed(self):
        e1 = Entry("A", "Root", "u1", "https://a.test", "p1", "", "uuid-1")
        e2 = Entry("B", "Root", "u2", "https://b.test", "p2", "", "uuid-2")
        e2_mod = Entry("B", "Root", "u2-new", "https://b.test", "p2", "", "uuid-2")
        e3 = Entry("C", "Root", "u3", "https://c.test", "p3", "", "uuid-3")
        diff = entries_diff([e1, e2], [e2_mod, e3])
        self.assertEqual(diff.added, (e3,))
        self.assertEqual(diff.removed, (e1,))
        self.assertEqual(diff.changed, ((e2, e2_mod),))
        self.assertFalse(diff.is_empty)
        self.assertTrue(entries_diff([e1], [e1]).is_empty)

    def test_generate_password_strength(self):
        pw = generate_password(24)
        self.assertEqual(len(pw), 24)
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(c in "!@#$%^&*-_=+?" for c in pw))
        with self.assertRaises(ValueError):
            generate_password(8)

    def test_safe_edit_in_place_root_and_subgroup_and_conflict(self):
        with TemporaryDirectory() as directory:
            db = self.fixture(Path(directory))
            subprocess.run(
                ["keepassxc-cli", "mkdir", "-q", str(db), "Work"],
                input="fixture-master\n", text=True, capture_output=True, check=True,
            )
            subprocess.run(
                ["keepassxc-cli", "add", "-q", "-u", "old-u", "--url", "https://old.test",
                 "-p", str(db), "Work/Portal"],
                input="fixture-master\nold-pass-123\n", text=True, capture_output=True, check=True,
            )
            snap = snapshot_file(db)
            [orig] = read_database(db, "fixture-master")
            self.assertEqual(orig.cli_path, "Work/Portal")

            updated = Entry(
                title="Portal Yeni",
                group=orig.group,
                username="new-u",
                url="https://new.test",
                password="new-pass-456",
                notes="Güncel not",
                uuid=orig.uuid,
                cli_path=orig.cli_path,
            )
            entries, snap2 = safe_edit_in_place(db, snap, "fixture-master", None, orig, updated)
            self.assertEqual(len(entries), 1)
            e = entries[0]
            self.assertEqual((e.title, e.username, e.url, e.password, e.notes, e.cli_path),
                             ("Portal Yeni", "new-u", "https://new.test", "new-pass-456", "Güncel not", "Work/Portal Yeni"))
            self.assertEqual(db.stat().st_mode & 0o777, 0o600)

            # Edit with external conflict must fail and preserve disk
            subprocess.run(
                ["keepassxc-cli", "add", "-q", "-u", "ext", "-p", str(db), "Uzak"],
                input="fixture-master\next-pw\n", text=True, capture_output=True, check=True,
            )
            disk_bytes = db.read_bytes()
            updated2 = Entry(e.title, e.group, "conflict-u", e.url, e.password, "çakışma notu", e.uuid, e.cli_path)
            with self.assertRaises(KdbxConflictError):
                safe_edit_in_place(db, snap2, "fixture-master", None, e, updated2)
            self.assertEqual(db.read_bytes(), disk_bytes)

            copy_path, copy_entries, _ = save_edit_conflict_copy(db, "fixture-master", None, e, updated2)
            self.assertTrue(copy_path.exists())
            by_title = {item.title: item for item in copy_entries}
            self.assertIn("Uzak", by_title)
            self.assertEqual(by_title["Portal Yeni"].username, "conflict-u")
            self.assertEqual(by_title["Portal Yeni"].notes, "çakışma notu")
            self.assertEqual(db.read_bytes(), disk_bytes)

    def test_safe_delete_in_place_and_conflict(self):
        with TemporaryDirectory() as directory:
            db = self.fixture(Path(directory))
            subprocess.run(
                ["keepassxc-cli", "add", "-q", "-u", "u1", "-p", str(db), "Silinecek"],
                input="fixture-master\np1\n", text=True, capture_output=True, check=True,
            )
            subprocess.run(
                ["keepassxc-cli", "add", "-q", "-u", "u2", "-p", str(db), "Kalacak"],
                input="fixture-master\np2\n", text=True, capture_output=True, check=True,
            )
            snap = snapshot_file(db)
            entries = read_database(db, "fixture-master")
            target = next(e for e in entries if e.title == "Silinecek")

            remaining, snap2 = safe_delete_in_place(db, snap, "fixture-master", None, target)
            self.assertEqual([e.title for e in remaining], ["Kalacak"])
            self.assertEqual(db.stat().st_mode & 0o777, 0o600)

            # External modification blocks delete
            subprocess.run(
                ["keepassxc-cli", "add", "-q", "-u", "u3", "-p", str(db), "Uzak"],
                input="fixture-master\np3\n", text=True, capture_output=True, check=True,
            )
            disk_bytes = db.read_bytes()
            with self.assertRaises(KdbxConflictError):
                safe_delete_in_place(db, snap2, "fixture-master", None, remaining[0])
            self.assertEqual(db.read_bytes(), disk_bytes)
