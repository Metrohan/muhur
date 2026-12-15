"""Verify canonical cross-platform crypto test vectors across Python and Node Web Crypto."""

import json
import subprocess
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import record_v1
import sodium

ROOT = Path(__file__).resolve().parent.parent
VECTORS_PATH = ROOT / "test-vectors" / "muhur-crypto-v1.json"


class CryptoVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

    def test_argon2id_golden_vectors(self):
        for vec in self.vectors["argon2id_vectors"]:
            with self.subTest(vector=vec["name"]):
                self.assertEqual(vec["ops_limit"], sodium.OPS_LIMIT)
                self.assertEqual(vec["mem_limit_bytes"], sodium.MEM_LIMIT)
                self.assertEqual(vec["key_len"], sodium.KEY_BYTES)
                derived = sodium.derive(
                    vec["password_utf8"].encode("utf-8"),
                    bytes.fromhex(vec["salt_hex"]),
                )
                self.assertEqual(derived.hex(), vec["expected_key_hex"])

    def test_record_v1_golden_vectors_python(self):
        for vec in self.vectors["record_v1_vectors"]:
            with self.subTest(vector=vec["name"]):
                key = bytes.fromhex(vec["key_hex"])
                nonce = bytes.fromhex(vec["nonce_hex"])
                plaintext = vec["plaintext_utf8"].encode("utf-8")
                ids = (vec["vault_id"], vec["record_id"], vec["revision_id"])

                aad = record_v1.associated_data(*ids)
                self.assertEqual(aad.decode("ascii"), vec["aad_ascii"])

                # Deterministic encryption check against golden envelope
                reproduced = nonce + AESGCM(key).encrypt(nonce, plaintext, aad)
                self.assertEqual(reproduced.hex(), vec["expected_envelope_hex"])

                # Golden envelope decryption check
                envelope = bytes.fromhex(vec["expected_envelope_hex"])
                self.assertEqual(record_v1.open_record(key, envelope, *ids), plaintext)

                # Negative: tampered tag byte must fail
                tampered = envelope[:-1] + bytes([envelope[-1] ^ 0x01])
                with self.assertRaises(InvalidTag):
                    record_v1.open_record(key, tampered, *ids)

                # Negative: swapping any AAD identity component must fail
                for idx in range(3):
                    bad_ids = list(ids)
                    bad_ids[idx] = "f" * 32 if ids[idx] != "f" * 32 else "e" * 32
                    with self.assertRaises(InvalidTag):
                        record_v1.open_record(key, envelope, *bad_ids)

    def test_record_v1_golden_vectors_node_web_crypto(self):
        script = """
import { readFileSync } from 'node:fs';
import { openRecord } from './record-v1.mjs';

const vectors = JSON.parse(readFileSync(0, 'utf8'));
for (const vec of vectors.record_v1_vectors) {
  const key = Buffer.from(vec.key_hex, 'hex');
  const envelope = Buffer.from(vec.expected_envelope_hex, 'hex');
  const ids = [vec.vault_id, vec.record_id, vec.revision_id];

  const opened = Buffer.from(await openRecord(key, envelope, ...ids)).toString('utf8');
  if (opened !== vec.plaintext_utf8) {
    throw new Error(`Plaintext mismatch for ${vec.name}`);
  }

  // Tampered tag must reject with OperationError
  const tampered = Buffer.from(envelope);
  tampered[tampered.length - 1] ^= 0x01;
  let rejected = false;
  try {
    await openRecord(key, tampered, ...ids);
  } catch (err) {
    if (err.name === 'OperationError') rejected = true;
    else throw err;
  }
  if (!rejected) throw new Error(`Tampered tag accepted for ${vec.name}`);

  // Wrong revision_id must reject with OperationError
  const badIds = [ids[0], ids[1], ids[2] === 'f'.repeat(32) ? 'e'.repeat(32) : 'f'.repeat(32)];
  let aadRejected = false;
  try {
    await openRecord(key, envelope, ...badIds);
  } catch (err) {
    if (err.name === 'OperationError') aadRejected = true;
    else throw err;
  }
  if (!aadRejected) throw new Error(`Wrong AAD accepted for ${vec.name}`);
}
console.log('OK:' + vectors.record_v1_vectors.length);
"""
        result = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            cwd=ROOT / "docs",
            input=VECTORS_PATH.read_text(encoding="utf-8"),
            text=True,
            encoding="utf-8",
            capture_output=True,
            check=True,
        )
        self.assertEqual(
            result.stdout.strip(),
            f"OK:{len(self.vectors['record_v1_vectors'])}",
        )


if __name__ == "__main__":
    unittest.main()
