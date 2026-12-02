"""Authenticated per-record sync envelope, separate from the local vault file."""

import os
import re

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_PAYLOAD = 64 * 1024
_ID = re.compile(rb"[0-9a-f]{32}")


def associated_data(vault_id: str, record_id: str, revision_id: str) -> bytes:
    ids = [value.encode("ascii") for value in (vault_id, record_id, revision_id)]
    if not all(_ID.fullmatch(value) for value in ids):
        raise ValueError("Invalid record identity")
    return b"parola-kasasi/record/1:" + b":".join(ids)


def seal(key: bytes, payload: bytes, vault_id: str, record_id: str, revision_id: str) -> bytes:
    if len(key) != 32 or len(payload) > MAX_PAYLOAD:
        raise ValueError("Invalid key or payload length")
    aad = associated_data(vault_id, record_id, revision_id)
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, payload, aad)


def open_record(key: bytes, envelope: bytes, vault_id: str, record_id: str, revision_id: str) -> bytes:
    if len(key) != 32 or not 28 <= len(envelope) <= MAX_PAYLOAD + 28:
        raise ValueError("Invalid key or envelope length")
    aad = associated_data(vault_id, record_id, revision_id)
    return AESGCM(key).decrypt(envelope[:12], envelope[12:], aad)
