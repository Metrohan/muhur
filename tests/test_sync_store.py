from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from record_v1 import open_record, seal
from sync_store import RevisionConflict, SyncStore, Unauthorized


class SyncTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "sync.sqlite"
        self.store = SyncStore(self.path)
        self.first = self.store.bootstrap()

    def test_pair_two_devices_and_transfer_opaque_record(self):
        code = self.store.create_pairing(self.first)
        second = self.store.join(code)
        with self.assertRaises(Unauthorized):
            self.store.join(code)
        vault, record, rev = ("a" * 32, "b" * 32, "c" * 32)
        key = bytes(range(32))
        payload = b"synthetic test password"
        envelope = seal(key, payload, vault, record, rev)
        seq = self.store.append(self.first, record, rev, envelope)
        self.assertEqual(self.store.append(self.first, record, rev, envelope), seq)
        with self.assertRaises(RevisionConflict):
            self.store.append(self.first, record, rev, seal(key, payload, vault, record, rev))
        restarted = SyncStore(self.path)
        [(cursor, stored_record, stored_rev, stored_envelope)] = restarted.pull(second)
        self.assertEqual(open_record(key, stored_envelope, vault, stored_record, stored_rev), payload)
        self.assertEqual(restarted.pull(second, cursor), [])
        self.assertNotIn(payload, self.path.read_bytes())

    def test_pairing_expires_and_revocation_denies_access(self):
        with patch("sync_store.time", return_value=100):
            code = self.store.create_pairing(self.first)
        with patch("sync_store.time", return_value=400):
            with self.assertRaises(Unauthorized):
                self.store.join(code)
        second = self.store.join(self.store.create_pairing(self.first))
        outstanding = self.store.create_pairing(second)
        self.store.revoke_self(second)
        with self.assertRaises(Unauthorized):
            self.store.pull(second)
        with self.assertRaises(Unauthorized):
            self.store.join(outstanding)
        with self.assertRaises(Unauthorized):
            self.store.bootstrap()
