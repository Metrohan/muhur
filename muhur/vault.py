"""Local-only vault format prototype and terminal interface."""

import argparse
import base64
import fcntl
import getpass
import json
import os
import sys
import tempfile
import warnings
from contextlib import contextmanager
from pathlib import Path
from secrets import token_bytes

import sodium


VERSION = "local-prototype-1"
MAX_FILE_BYTES = 16 * 1024 * 1024
ENTRY_FIELDS = {"title", "url", "username", "password"}
KDF = "libsodium-argon2id13-3-67108864"


def encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decode(data: str) -> bytes:
    if not isinstance(data, str):
        raise ValueError("Invalid binary field")
    return base64.b64decode(data, validate=True)


def serialize(data) -> bytes:
    return json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def context(envelope: dict, role: str) -> bytes:
    fields = [VERSION, envelope["id"], KDF, role]
    if role == "entries":
        fields.extend(envelope[name] for name in ("salt", "master", "recovery"))
    return serialize(fields)


def parse_json(data: bytes):
    try:
        return json.loads(data)
    except RecursionError as error:
        raise ValueError("JSON nesting exceeds the vault format limit") from error


def read(path: Path) -> tuple[dict, bytes]:
    with path.open("rb") as stream:
        raw = stream.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("Vault exceeds the file size limit")
    envelope = parse_json(raw)
    if not isinstance(envelope, dict) or envelope.get("version") != VERSION:
        raise ValueError("Unsupported vault format")
    fields = {"version", "id", "kdf", "salt", "master", "recovery", "entries"}
    if envelope.keys() != fields or envelope["kdf"] != KDF:
        raise ValueError("Invalid vault header")
    if len(decode(envelope["id"])) != 16:
        raise ValueError("Invalid vault identifier")
    if len(decode(envelope["salt"])) != sodium.SALT_BYTES:
        raise ValueError("Invalid vault salt")
    wrapped_size = sodium.NONCE_BYTES + sodium.KEY_BYTES + sodium.TAG_BYTES
    for slot in ("master", "recovery"):
        if len(decode(envelope[slot])) != wrapped_size:
            raise ValueError("Invalid wrapped key length")
    return envelope, raw


def write(path: Path, data: bytes, *, replace: bool) -> None:
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("Vault exceeds the file size limit")
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".vault-", delete=False) as stream:
        staged = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            if replace:
                os.replace(staged, path)
            else:
                os.link(staged, path)
            directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            staged.unlink(missing_ok=True)


@contextmanager
def mutation_lock(path: Path):
    lock_path = path.with_name(path.name + ".lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def create(path: Path, password: bytes) -> str:
    if not password:
        raise ValueError("Master password is required")
    salt = token_bytes(sodium.SALT_BYTES)
    master_key = sodium.derive(password, salt)
    recovery = token_bytes(sodium.KEY_BYTES)
    key = token_bytes(sodium.KEY_BYTES)
    envelope = {"version": VERSION, "id": encode(token_bytes(16)), "kdf": KDF, "salt": encode(salt)}
    envelope["master"] = encode(sodium.seal(master_key, key, context(envelope, "master")))
    envelope["recovery"] = encode(sodium.seal(recovery, key, context(envelope, "recovery")))
    envelope["entries"] = encode(sodium.seal(key, b"[]", context(envelope, "entries")))
    write(path, serialize(envelope), replace=False)
    return encode(recovery)


def unlock(envelope: dict, secret: bytes, *, recovery: bool = False) -> tuple[bytes, list]:
    slot = "recovery" if recovery else "master"
    unwrap = secret if recovery else sodium.derive(secret, decode(envelope["salt"]))
    key = sodium.open_box(unwrap, decode(envelope[slot]), context(envelope, slot))
    entries = parse_json(sodium.open_box(key, decode(envelope["entries"]), context(envelope, "entries")))
    if not isinstance(entries, list):
        raise ValueError("Invalid entry list")
    for entry in entries:
        validate_entry(entry)
    return key, entries


def validate_entry(entry: dict) -> None:
    if not isinstance(entry, dict) or entry.keys() != ENTRY_FIELDS:
        raise ValueError("Invalid entry")
    if any(not isinstance(value, str) for value in entry.values()) or not entry["password"]:
        raise ValueError("Invalid entry value")


def add(path: Path, password: bytes, entry: dict) -> None:
    validate_entry(entry)
    with mutation_lock(path):
        envelope, _ = read(path)
        key, entries = unlock(envelope, password)
        entries.append(entry)
        envelope["entries"] = encode(sodium.seal(key, serialize(entries), context(envelope, "entries")))
        write(path, serialize(envelope), replace=True)


def transfer(source: Path, target: Path, password: bytes) -> None:
    envelope, raw = read(source)
    unlock(envelope, password)
    write(target, raw, replace=False)


def recover(source: Path, target: Path, recovery_key: bytes, new_password: bytes) -> None:
    if not new_password:
        raise ValueError("New master password is required")
    envelope, _ = read(source)
    key, entries = unlock(envelope, recovery_key, recovery=True)
    salt = token_bytes(sodium.SALT_BYTES)
    envelope["salt"] = encode(salt)
    master_key = sodium.derive(new_password, salt)
    envelope["master"] = encode(sodium.seal(master_key, key, context(envelope, "master")))
    envelope["entries"] = encode(sodium.seal(key, serialize(entries), context(envelope, "entries")))
    write(target, serialize(envelope), replace=False)


def prompt(label: str) -> str:
    if not sys.stdin.isatty():
        raise ValueError("Run this command in an interactive terminal")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(label, stream=sys.stderr)
        except getpass.GetPassWarning as error:
            raise ValueError("Terminal cannot hide input") from error


def confirm_password(label: str) -> bytes:
    password = prompt(label).encode("utf-8")
    if password != prompt("Confirm master password: ").encode("utf-8"):
        raise ValueError("Master passwords differ")
    return password


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vault", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    commands.add_parser("add")
    commands.add_parser("list")
    commands.add_parser("backup").add_argument("target", type=Path)
    restore = commands.add_parser("restore")
    restore.add_argument("target", type=Path)
    restore.add_argument("--recovery", action="store_true")
    args = parser.parse_args()
    try:
        path = args.vault.resolve()
        if args.command == "restore" and args.recovery:
            recovery = decode(prompt("Recovery key: ").strip())
            recover(path, args.target, recovery, confirm_password("New master password: "))
            return 0
        if args.command == "init":
            if not sys.stdout.isatty():
                raise ValueError("Display the recovery key in a private interactive terminal")
            master = confirm_password("Master password: ")
            print("Store this recovery key offline:", create(path, master))
            return 0
        master = prompt("Master password: ").encode("utf-8")
        if args.command == "add":
            entry = {
                "title": prompt("Title: "),
                "url": prompt("URL: "),
                "username": prompt("Username: "),
                "password": prompt("Entry password: "),
            }
            add(path, master, entry)
        elif args.command == "list":
            envelope, _ = read(path)
            _, entries = unlock(envelope, master)
            for entry in entries:
                print(serialize({name: entry[name] for name in ("title", "url", "username")}).decode())
        else:
            transfer(path, args.target, master)
        return 0
    except (ValueError, OSError, RuntimeError, EOFError) as error:
        print(f"Vault operation failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
