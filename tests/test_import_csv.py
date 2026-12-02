from pathlib import Path
from shutil import which
import subprocess
from tempfile import TemporaryDirectory
import unittest
import zipfile

from import_csv import (
    _dedupe_and_name,
    import_csv_into_kdbx,
    parse_credentials_csv_text,
    parse_credentials_file,
)
from kdbx_sync import snapshot_file
from keepass_reader import Entry, read_database


APPLE_CSV = """\ufeffTitle,URL,Username,Password,Notes,OTPAuth
GitHub (github.com),https://github.com/login,meto,S3cr3t!123,İş hesabı,otpauth://totp/GitHub:meto?secret=JBSWY3DPEHPK3PXP
Banka / Kart,https://banka.example.com,123456,P@ss456,,
Boş Parola,https://empty.example.com,user,,not yok,
"""

CHROME_CSV = """name,url,username,password,note
Example Site,https://example.com,alice,pw123,chromenote
"""


class ImportCsvTests(unittest.TestCase):
    def test_parse_apple_passwords_csv(self):
        fmt, entries, skipped = parse_credentials_csv_text(APPLE_CSV)
        self.assertEqual(fmt, "Apple Passwords")
        self.assertEqual(skipped, 1)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].title, "GitHub (github.com)")
        self.assertIn("TOTP: otpauth://totp/GitHub:meto", entries[0].notes)
        self.assertEqual(entries[1].title, "Banka - Kart")

    def test_parse_chrome_csv(self):
        fmt, entries, skipped = parse_credentials_csv_text(CHROME_CSV)
        self.assertEqual(fmt, "Chrome / Chromium")
        self.assertEqual(skipped, 0)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].username, "alice")

    def test_parse_safari_export_zip(self):
        with TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "Safari Export.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("Safari Export/History.json", "{}")
                zf.writestr("Safari Export/Passwords.csv", APPLE_CSV)
            fmt, entries, skipped = parse_credentials_file(zpath)
            self.assertEqual(fmt, "Apple Passwords")
            self.assertEqual(len(entries), 2)
            self.assertEqual(skipped, 1)

    def test_dedupe_and_title_collision(self):
        existing = [
            Entry(title="GitHub", group="", username="meto", password="pw1", url="https://github.com"),
        ]
        incoming = [
            Entry(title="GitHub", group="", username="meto", password="pw1", url="https://www.github.com/login"),
            Entry(title="GitHub", group="", username="other", password="pw2", url="https://github.com"),
        ]
        to_add, skipped_dups = _dedupe_and_name(incoming, existing)
        self.assertEqual(skipped_dups, 1)
        self.assertEqual(len(to_add), 1)
        self.assertEqual(to_add[0].title, "GitHub (2)")

    @unittest.skipUnless(which("keepassxc-cli"), "KeePassXC CLI is required")
    def test_import_csv_into_real_kdbx(self):
        with TemporaryDirectory() as tmp:
            db = Path(tmp) / "vault.kdbx"
            subprocess.run(
                ["keepassxc-cli", "db-create", "-q", "-t", "100", "-p", str(db)],
                input="MasterPass!1\nMasterPass!1\n",
                text=True,
                capture_output=True,
                check=True,
            )
            snap = snapshot_file(db)
            csv_path = Path(tmp) / "Passwords.csv"
            csv_path.write_text(APPLE_CSV, encoding="utf-8")

            summary = import_csv_into_kdbx(
                db, snap, "MasterPass!1", None, [], csv_path
            )
            self.assertEqual(summary.source_format, "Apple Passwords")
            self.assertEqual(summary.imported, 2)
            self.assertEqual(summary.skipped_invalid, 1)
            self.assertEqual(summary.skipped_duplicates, 0)
            self.assertEqual(len(summary.entries), 2)

            # Re-importing the exact same CSV should skip all as duplicates
            summary2 = import_csv_into_kdbx(
                db, summary.snapshot, "MasterPass!1", None, summary.entries, csv_path
            )
            self.assertEqual(summary2.imported, 0)
            self.assertEqual(summary2.skipped_duplicates, 2)
            reloaded = read_database(db, "MasterPass!1", None)
            self.assertEqual(len(reloaded), 2)


if __name__ == "__main__":
    unittest.main()
