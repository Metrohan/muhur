import json
import subprocess
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag

from record_v1 import open_record, seal

KEY = bytes(range(32))
IDS = ("a" * 32, "b" * 32, "c" * 32)
PAYLOAD = '{"title":"Deneme 🔐","password":"örnek"}'.encode()


class RecordTests(unittest.TestCase):
    def test_python_and_web_crypto_round_trip(self):
        envelope = seal(KEY, PAYLOAD, *IDS)
        script = """
import { readFileSync } from 'node:fs';
import { seal, openRecord } from './record-v1.mjs';
const { keyHex, envelopeHex, ids } = JSON.parse(readFileSync(0, 'utf8'));
const key = Buffer.from(keyHex, 'hex');
const envelope = Buffer.from(envelopeHex, 'hex');
const payload = await openRecord(key, envelope, ...ids);
const wrong = [...ids.slice(0, 2), 'd'.repeat(32)];
await openRecord(key, envelope, ...wrong).then(
  () => { throw new Error('Wrong revision accepted'); },
  error => { if (error.name !== 'OperationError') throw error; },
);
const resealed = await seal(key, payload, ...ids);
console.log(Buffer.from(resealed).toString('hex'));
"""
        result = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            cwd=Path(__file__).resolve().parent.parent / "docs",
            input=json.dumps({"keyHex": KEY.hex(), "envelopeHex": envelope.hex(), "ids": IDS}),
            text=True, capture_output=True, check=True,
        )
        self.assertEqual(open_record(KEY, bytes.fromhex(result.stdout), *IDS), PAYLOAD)

    def test_tampering_and_record_identity_rejected(self):
        envelope = seal(KEY, PAYLOAD, *IDS)
        with self.assertRaises(InvalidTag):
            open_record(KEY, envelope[:-1] + bytes([envelope[-1] ^ 1]), *IDS)
        for index in range(len(IDS)):
            ids = list(IDS)
            ids[index] = "d" * 32
            with self.assertRaises(InvalidTag):
                open_record(KEY, envelope, *ids)

    def test_invalid_lengths_rejected(self):
        with self.assertRaises(ValueError):
            seal(KEY, b"x" * 65537, *IDS)
        with self.assertRaises(ValueError):
            open_record(KEY, b"short", *IDS)
        with self.assertRaises(ValueError):
            seal(KEY[:-1], PAYLOAD, *IDS)
