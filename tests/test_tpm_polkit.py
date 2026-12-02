from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import tpm_polkit


class TpmPolkitTests(unittest.TestCase):
    def test_slot_id_is_32_hex(self):
        slot = tpm_polkit.vault_slot_id(Path("/tmp/example.kdbx"))
        self.assertEqual(len(slot), 32)
        self.assertTrue(all(c in "0123456789abcdef" for c in slot))

    def test_seal_unseal_clear_flow_mocked(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs.get("input")))
            if cmd[2] == "unseal":
                return SimpleNamespace(returncode=0, stdout=b"super-secret-master\n")
            return SimpleNamespace(returncode=0, stdout=b"")

        with patch.object(tpm_polkit, "is_tpm_polkit_installed", return_value=True):
            vault = Path("/tmp/demo.kdbx")
            self.assertTrue(tpm_polkit.tpm_store_secret(vault, "super-secret-master", runner=fake_run))
            self.assertEqual(tpm_polkit.tpm_lookup_secret(vault, runner=fake_run), "super-secret-master")
            self.assertTrue(tpm_polkit.tpm_clear_secret(vault, runner=fake_run))

        self.assertEqual([c[0][2] for c in calls], ["seal", "unseal", "clear"])
        self.assertEqual(calls[0][1], b"super-secret-master")

    def test_returns_none_when_not_installed(self):
        with patch.object(tpm_polkit, "is_tpm_polkit_installed", return_value=False):
            self.assertFalse(tpm_polkit.tpm_store_secret(Path("/tmp/demo.kdbx"), "pw"))
            self.assertIsNone(tpm_polkit.tpm_lookup_secret(Path("/tmp/demo.kdbx")))


if __name__ == "__main__":
    unittest.main()
