import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

try:
    from fast_cache import (
        clear_fast_cache,
        get_or_create_cache_key,
        load_fast_cache,
        lookup_cache_key,
        save_fast_cache,
    )
# ImportError is gi missing altogether, as on Windows. ValueError is gi
# present but a typelib absent: gi.require_version raises it on a Linux
# box without gir1.2-secret-1, and an unhandled one is an error, not a skip.
except (ImportError, ValueError) as error:  # pragma: no cover - needs the GTK stack
    raise unittest.SkipTest(f"fast_cache needs the GTK desktop stack: {error}")

from keepass_reader import Entry


class FastCacheTests(unittest.TestCase):
    def test_roundtrip_sha_binding_tamper_and_permissions(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            vault = root / "demo.kdbx"
            cache_file = root / "fast-cache.enc"
            key = os.urandom(32)
            entries = [
                Entry("GitHub", "Passwords", "metrohan", "https://github.com", "secret-1", "note", "u1", "GitHub"),
                Entry("Work", "Passwords / Work", "meto", "https://work.test", "secret-2", "", "u2", "Work/Work"),
            ]

            save_fast_cache(vault, "sha-aaa", entries, key, cache_file=cache_file)
            self.assertEqual(cache_file.stat().st_mode & 0o777, 0o600)
            # Plaintext must never exist in cache file
            raw = cache_file.read_bytes()
            self.assertNotIn(b"secret-1", raw)
            self.assertNotIn(b"metrohan", raw)

            # Exact match hits cleanly
            loaded = load_fast_cache(vault, "sha-aaa", key, cache_file=cache_file)
            self.assertEqual(loaded, entries)

            # Changed KDBX sha256 -> cache miss (AAD mismatch)
            self.assertIsNone(load_fast_cache(vault, "sha-bbb", key, cache_file=cache_file))

            # Different vault path -> cache miss
            self.assertIsNone(load_fast_cache(root / "other.kdbx", "sha-aaa", key, cache_file=cache_file))

            # Wrong key -> cache miss
            self.assertIsNone(load_fast_cache(vault, "sha-aaa", os.urandom(32), cache_file=cache_file))

            # Tampered ciphertext -> cache miss
            tampered = bytearray(raw)
            tampered[-1] ^= 0xFF
            cache_file.write_bytes(bytes(tampered))
            self.assertIsNone(load_fast_cache(vault, "sha-aaa", key, cache_file=cache_file))

    def test_keyring_cache_key_lifecycle(self):
        synthetic = Path("/tmp/muhur-fast-cache-unit-test.kdbx")
        try:
            key1 = get_or_create_cache_key(synthetic)
            self.assertEqual(len(key1), 32)
            self.assertEqual(lookup_cache_key(synthetic), key1)
        finally:
            clear_fast_cache(synthetic, cache_file=Path("/tmp/muhur-nonexistent-cache.enc"))
        self.assertIsNone(lookup_cache_key(synthetic))
