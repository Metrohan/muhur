from contextlib import contextmanager
import os
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
from time import sleep
import unittest

from kdbx_sync import safe_merge_remote_entries, snapshot_file
from keepass_reader import Entry, read_database
from remote_sync import (
    RemoteSyncClient,
    SyncConfig,
    SyncError,
    derive_sync_key,
    entry_payload_bytes,
    entry_record_id,
    entry_revision_id,
)

BINARY = Path(__file__).resolve().parent.parent / "server-rust" / "target" / "x86_64-unknown-linux-musl" / "release" / "parola-sync"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def _running_server(db: Path):
    port = _free_port()
    bind = f"127.0.0.1:{port}"
    url = f"http://{bind}"
    env = dict(os.environ, PAROLA_BIND=bind)
    proc = subprocess.Popen([str(BINARY), "serve", str(db)], env=env)
    try:
        client = RemoteSyncClient(url)
        for _ in range(50):
            if proc.poll() is not None:
                raise RuntimeError("parola-sync failed to start")
            if client.health():
                break
            sleep(0.05)
        else:
            raise RuntimeError("parola-sync did not become ready")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=5)


@unittest.skipUnless(BINARY.exists(), "Compiled parola-sync musl binary required")
class RemoteSyncTests(unittest.TestCase):
    def test_e2ee_push_pair_pull_and_wrong_key(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            db = root / "sync.db"
            first_token = subprocess.check_output([str(BINARY), "bootstrap", str(db)], text=True).strip()

            with _running_server(db) as url:
                cfg1 = SyncConfig(
                    server_url=url,
                    token_file=str(root / "dev1.token"),
                    vault_id="a" * 32,
                )
                cfg1.write_token(first_token)
                cfg1.save(root / "sync1.json")
                loaded = SyncConfig.load(root / "sync1.json")
                self.assertEqual(loaded.read_token(), first_token)
                self.assertEqual((root / "dev1.token").stat().st_mode & 0o777, 0o600)

                client1 = RemoteSyncClient(url, first_token)
                self.assertTrue(client1.health())

                # Push 2 encrypted entries
                key = derive_sync_key("master-secret-123", cfg1.vault_id)
                entries = [
                    Entry("GitHub", "Passwords", "metrohan", "https://github.com", "gh-pw-1", "2FA note", "u1"),
                    Entry("evnode", "Homelab", "admin", "https://evnode.local", "ev-pw-2", "", "u2"),
                ]
                push1 = client1.push_entries(entries, key, cfg1.vault_id, cfg1.pushed_revisions)
                self.assertEqual((push1.pushed, push1.skipped, push1.latest_seq), (2, 0, 2))

                # Second push of identical entries is idempotent (0 pushed, 2 skipped)
                push2 = client1.push_entries(entries, key, cfg1.vault_id, cfg1.pushed_revisions)
                self.assertEqual((push2.pushed, push2.skipped), (0, 2))

                # Plaintext secret must NEVER exist in server SQLite file
                db_raw = db.read_bytes()
                self.assertNotIn(b"gh-pw-1", db_raw)
                self.assertNotIn(b"ev-pw-2", db_raw)
                self.assertNotIn(b"metrohan", db_raw)

                # Pair second device and pull encrypted entries
                code = client1.create_pairing_code()
                self.assertEqual(len(code), 43)
                client2 = RemoteSyncClient(url)
                second_token = client2.join_with_code(code)
                self.assertEqual(len(second_token), 43)

                pulled = client2.pull_entries(key, cfg1.vault_id, after_seq=0)
                self.assertEqual(pulled.total_revisions, 2)
                self.assertEqual(pulled.failed_decrypt, 0)
                self.assertEqual(pulled.latest_seq, 2)
                by_title = {e.title: e for e in pulled.entries.values()}
                self.assertEqual(by_title["GitHub"].password, "gh-pw-1")
                self.assertEqual(by_title["GitHub"].notes, "2FA note")
                self.assertEqual(by_title["evnode"].password, "ev-pw-2")

                # Wrong master password fails decrypt cleanly without crashing
                wrong_key = derive_sync_key("wrong-master", cfg1.vault_id)
                bad = client2.pull_entries(wrong_key, cfg1.vault_id, after_seq=0)
                self.assertEqual(bad.failed_decrypt, 2)
                self.assertEqual(bad.entries, {})

                # Revoking second device cuts off access immediately
                client2.revoke_self()
                with self.assertRaises(SyncError):
                    client2.pull_entries(key, cfg1.vault_id, after_seq=0)

    def test_two_way_remote_merge_import_fast_forward_and_conflict_preserve(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            db = root / "device2.kdbx"
            master = "fixture-master"
            subprocess.run(
                ["keepassxc-cli", "db-create", "-q", "-t", "100", "-p", str(db)],
                input=(master + "\n") * 2, text=True, capture_output=True, check=True,
            )
            snap = snapshot_file(db)
            local = read_database(db, master)

            # 1. Import brand-new remote entry into empty Device 2 KDBX
            remote1 = Entry("GitHub", "Passwords", "metrohan", "https://github.com", "pw-v1", "not-1", "uuid-gh")
            pushed: dict[str, str] = {}
            res1 = safe_merge_remote_entries(
                db, snap, master, None, local, [remote1], pushed,
                entry_record_id, lambda e: entry_revision_id(entry_payload_bytes(e)),
            )
            self.assertEqual((res1.imported, res1.updated, res1.conflicts), (1, 0, 0))
            self.assertEqual(len(res1.entries), 1)
            self.assertEqual(res1.entries[0].password, "pw-v1")

            # Record that Device 2's current entry matches last synced state
            gh_local = res1.entries[0]
            pushed[entry_record_id(gh_local)] = entry_revision_id(entry_payload_bytes(gh_local))

            # 2. Remote updates GitHub password -> clean fast-forward update on Device 2
            remote2 = Entry("GitHub", gh_local.group, "metrohan", "https://github.com", "pw-v2", "not-2", gh_local.uuid)
            res2 = safe_merge_remote_entries(
                db, res1.snapshot, master, None, res1.entries, [remote2], pushed,
                entry_record_id, lambda e: entry_revision_id(entry_payload_bytes(e)),
            )
            self.assertEqual((res2.imported, res2.updated, res2.conflicts), (0, 1, 0))
            self.assertEqual(res2.entries[0].password, "pw-v2")
            self.assertEqual(res2.entries[0].notes, "not-2")

            # 3. True 2-device conflict (local diverged from pushed_revisions) -> both preserved!
            remote3 = Entry("GitHub", gh_local.group, "metrohan", "https://github.com", "pw-remote-3", "uzak", gh_local.uuid)
            res3 = safe_merge_remote_entries(
                db, res2.snapshot, master, None, res2.entries, [remote3], pushed,
                entry_record_id, lambda e: entry_revision_id(entry_payload_bytes(e)),
            )
            self.assertEqual((res3.imported, res3.updated, res3.conflicts), (0, 0, 1))
            by_title = {e.title: e for e in res3.entries}
            self.assertEqual(by_title["GitHub"].password, "pw-v2")
            self.assertEqual(by_title["GitHub (çakışma)"].password, "pw-remote-3")
