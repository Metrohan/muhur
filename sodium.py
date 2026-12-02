"""Minimal binding to the installed libsodium C ABI."""

import ctypes as C
from ctypes.util import find_library
from secrets import token_bytes


class AuthenticationError(ValueError):
    pass


library = find_library("sodium")
if library is None:
    raise RuntimeError("libsodium shared library is required")
_lib = C.CDLL(library)
if _lib.sodium_init() < 0:
    raise RuntimeError("Could not initialize libsodium")


def _bind(name, args, result=C.c_int):
    fn = getattr(_lib, name)
    fn.argtypes = args
    fn.restype = result
    return fn


_buffer = C.c_char_p
_size = C.c_ulonglong
_length = C.POINTER(_size)
_argon2id = _bind("crypto_pwhash_alg_argon2id13", [])
_pwhash = _bind("crypto_pwhash", [
    _buffer, _size, _buffer, _size, _buffer, _size, C.c_size_t, C.c_int
])
_encrypt = _bind("crypto_aead_xchacha20poly1305_ietf_encrypt", [
    _buffer, _length, _buffer, _size, _buffer, _size, _buffer, _buffer, _buffer
])
_decrypt = _bind("crypto_aead_xchacha20poly1305_ietf_decrypt", [
    _buffer, _length, _buffer, _buffer, _size, _buffer, _size, _buffer, _buffer
])

KEY_BYTES = 32
NONCE_BYTES = 24
TAG_BYTES = 16
SALT_BYTES = 16
OPS_LIMIT = 3
MEM_LIMIT = 64 * 1024 * 1024


def derive(password: bytes, salt: bytes) -> bytes:
    if len(salt) != SALT_BYTES:
        raise ValueError("Invalid Argon2id salt")
    result = C.create_string_buffer(KEY_BYTES)
    if _pwhash(result, KEY_BYTES, password, len(password), salt,
               OPS_LIMIT, MEM_LIMIT, _argon2id()) != 0:
        raise RuntimeError("Argon2id failed")
    return result.raw


def seal(key: bytes, plaintext: bytes, context: bytes) -> bytes:
    if len(key) != KEY_BYTES:
        raise ValueError("Invalid encryption key length")
    nonce = token_bytes(NONCE_BYTES)
    result = C.create_string_buffer(len(plaintext) + TAG_BYTES)
    size = _size()
    if _encrypt(result, C.byref(size), plaintext, len(plaintext),
                context, len(context), None, nonce, key) != 0:
        raise RuntimeError("Encryption failed")
    return nonce + result.raw[:size.value]


def open_box(key: bytes, box: bytes, context: bytes) -> bytes:
    if len(key) != KEY_BYTES or len(box) < NONCE_BYTES + TAG_BYTES:
        raise ValueError("Invalid encrypted data length")
    nonce, ciphertext = box[:NONCE_BYTES], box[NONCE_BYTES:]
    result = C.create_string_buffer(len(ciphertext) - TAG_BYTES)
    size = _size()
    if _decrypt(result, C.byref(size), None, ciphertext, len(ciphertext),
                context, len(context), nonce, key) != 0:
        raise AuthenticationError("Wrong unlock secret or damaged vault")
    return result.raw[:size.value]
