from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import MagicMock, patch

try:
    import biometric_unlock as bio
# ImportError is gi missing altogether, as on Windows. ValueError is gi
# present but a typelib absent: gi.require_version raises it on a Linux
# box without gir1.2-secret-1, and an unhandled one is an error, not a skip.
except (ImportError, ValueError) as error:  # pragma: no cover - needs the GTK stack
    raise unittest.SkipTest(f"biometric_unlock needs the GTK desktop stack: {error}")


class BiometricUnlockTests(unittest.TestCase):
    def test_prefs_roundtrip_and_permissions(self):
        with TemporaryDirectory() as directory:
            prefs_path = Path(directory) / "prefs.json"
            self.assertEqual(bio.VaultPrefs.load(prefs_path).last_kdbx, "")

            prefs = bio.VaultPrefs(
                last_kdbx="/tmp/demo.kdbx",
                last_key_file="/tmp/demo.key",
                biometric_enabled=True,
                auto_sync_evnode=True,
            )
            prefs.save(prefs_path)
            self.assertEqual(prefs_path.stat().st_mode & 0o777, 0o600)

            loaded = bio.VaultPrefs.load(prefs_path)
            self.assertEqual(loaded, prefs)

    def test_verify_fingerprint_match_and_no_match(self):
        statuses = []
        fake_proc = MagicMock()
        fake_proc.stdout = iter([
            "Using device /net/reactivated/Fprint/Device/0\n",
            "Verify result: verify-retry-scan (not done)\n",
            "Verify result: verify-match (done)\n",
        ])
        fake_proc.poll.return_value = 0
        fake_proc.wait.return_value = 0

        with patch("biometric_unlock.shutil.which", return_value="/usr/bin/fprintd-verify"), \
             patch("biometric_unlock.subprocess.Popen", return_value=fake_proc):
            ok, msg = bio.verify_fingerprint(on_status=statuses.append, use_dbus=False)
            self.assertTrue(ok)
            self.assertEqual(msg, "Parmak izi doğrulandı.")
            self.assertTrue(any("Tekrar dene" in s for s in statuses))

        fake_fail = MagicMock()
        fake_fail.stdout = iter(["Verify result: verify-no-match (done)\n"])
        fake_fail.poll.return_value = 0
        fake_fail.wait.return_value = 1
        with patch("biometric_unlock.shutil.which", return_value="/usr/bin/fprintd-verify"), \
             patch("biometric_unlock.subprocess.Popen", return_value=fake_fail):
            ok, msg = bio.verify_fingerprint(use_dbus=False)
            self.assertFalse(ok)
            self.assertEqual(msg, "Parmak izi eşleşmedi.")

    def test_verify_fingerprint_cancel(self):
        cancel = threading.Event()
        cancel.set()
        fake_proc = MagicMock()
        fake_proc.stdout = iter([])
        fake_proc.poll.return_value = 0
        fake_proc.wait.return_value = -15
        with patch("biometric_unlock.shutil.which", return_value="/usr/bin/fprintd-verify"), \
             patch("biometric_unlock.subprocess.Popen", return_value=fake_proc):
            ok, msg = bio.verify_fingerprint(cancel_event=cancel, use_dbus=False)
            self.assertFalse(ok)
            self.assertIn("iptal", msg)

    def test_secret_keyring_roundtrip_with_synthetic_path(self):
        synthetic = Path("/tmp/parola-kasasi-unit-test-synthetic.kdbx")
        with patch("tpm_polkit.is_tpm_polkit_installed", return_value=False):
            try:
                bio.store_vault_secret(synthetic, "synthetic-master-pw-123")
                found = bio.lookup_vault_secret(synthetic)
                self.assertEqual(found, "synthetic-master-pw-123")
            finally:
                bio.clear_vault_secret(synthetic)
            self.assertIsNone(bio.lookup_vault_secret(synthetic))

    def test_tpm_polkit_lookup_fails_closed_without_keyring_fallback(self):
        synthetic = Path("/tmp/parola-kasasi-tpm-fail-closed.kdbx")
        with patch("tpm_polkit.is_tpm_polkit_installed", return_value=True), \
             patch("tpm_polkit.tpm_lookup_secret", return_value=None) as mock_tpm, \
             patch.object(bio.Secret, "password_lookup_sync", return_value="leaked-keyring-secret") as mock_keyring:
            result = bio.lookup_vault_secret(synthetic)
            self.assertIsNone(result)
            mock_tpm.assert_called_once_with(synthetic)
            mock_keyring.assert_not_called()

    def test_tpm_polkit_store_clears_keyring_and_fails_closed(self):
        synthetic = Path("/tmp/parola-kasasi-tpm-store.kdbx")
        with patch("tpm_polkit.is_tpm_polkit_installed", return_value=True), \
             patch("tpm_polkit.tpm_store_secret", return_value=True), \
             patch.object(bio.Secret, "password_clear_sync") as mock_clear, \
             patch.object(bio.Secret, "password_store_sync") as mock_store:
            bio.store_vault_secret(synthetic, "super-secret")
            mock_clear.assert_called_once()
            mock_store.assert_not_called()

        with patch("tpm_polkit.is_tpm_polkit_installed", return_value=True), \
             patch("tpm_polkit.tpm_store_secret", return_value=False), \
             patch.object(bio.Secret, "password_store_sync") as mock_store:
            with self.assertRaises(RuntimeError):
                bio.store_vault_secret(synthetic, "super-secret")
            mock_store.assert_not_called()

    def test_keyring_lookup_reconnects_after_stale_session(self):
        synthetic = Path("/tmp/parola-kasasi-stale-keyring.kdbx")
        stale_err = bio.GLib.Error("org.freedesktop.DBus.Error.ServiceUnknown")
        with patch("tpm_polkit.is_tpm_polkit_installed", return_value=False), \
             patch.object(bio.Secret.Service, "disconnect") as mock_disconnect, \
             patch.object(
                 bio.Secret,
                 "password_lookup_sync",
                 side_effect=[stale_err, "recovered-secret"],
             ) as mock_lookup:
            result = bio.lookup_vault_secret(synthetic)
            self.assertEqual(result, "recovered-secret")
            mock_disconnect.assert_called_once()
            self.assertEqual(mock_lookup.call_count, 2)

        with patch("tpm_polkit.is_tpm_polkit_installed", return_value=False), \
             patch.object(bio.Secret.Service, "disconnect") as mock_disconnect, \
             patch.object(
                 bio.Secret,
                 "password_lookup_sync",
                 side_effect=[stale_err, "recovered-secret"],
             ) as mock_lookup:
            self.assertTrue(bio.has_vault_secret(synthetic))
            mock_disconnect.assert_called_once()
            self.assertEqual(mock_lookup.call_count, 2)

