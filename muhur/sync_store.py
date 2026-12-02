"""Single-vault SQLite store for opaque, immutable revisions."""

from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import re
from secrets import token_urlsafe
import sqlite3
from time import time


class Unauthorized(ValueError):
    pass


class RevisionConflict(ValueError):
    pass


def digest(secret: str) -> bytes:
    return sha256(secret.encode("ascii")).digest()


class SyncStore:
    def __init__(self, path: Path):
        self.path = path
        with self.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS devices (token BLOB PRIMARY KEY, active INTEGER NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS pairing (code BLOB PRIMARY KEY, creator BLOB NOT NULL, expires INTEGER NOT NULL)")
            db.execute("""CREATE TABLE IF NOT EXISTS revisions (
                seq INTEGER PRIMARY KEY, revision TEXT NOT NULL UNIQUE,
                record TEXT NOT NULL, envelope BLOB NOT NULL
            )""")

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path)
        try:
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    @staticmethod
    def require_device(db, token_hash):
        if db.execute("SELECT 1 FROM devices WHERE token=? AND active=1", (token_hash,)).fetchone() is None:
            raise Unauthorized("Device authorization failed")

    def bootstrap(self) -> str:
        """Called by the local operator only."""
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM devices LIMIT 1").fetchone():
                raise Unauthorized("Vault already bootstrapped")
            return self._create_device(db)

    @staticmethod
    def _create_device(db) -> str:
        token = token_urlsafe(32)
        db.execute("INSERT INTO devices VALUES (?, 1)", (digest(token),))
        return token

    def create_pairing(self, token: str) -> str:
        creator = digest(token)
        code = token_urlsafe(32)
        now = int(time())
        with self.transaction() as db:
            self.require_device(db, creator)
            db.execute("DELETE FROM pairing WHERE expires<=? OR creator=?", (now, creator))
            db.execute("INSERT INTO pairing VALUES (?, ?, ?)", (digest(code), creator, now + 300))
        return code

    def join(self, code: str) -> str:
        with self.transaction() as db:
            code_hash = digest(code)
            row = db.execute("SELECT creator FROM pairing WHERE code=? AND expires>?",
                             (code_hash, int(time()))).fetchone()
            if row is None:
                raise Unauthorized("Invalid or expired pairing code")
            self.require_device(db, row[0])
            db.execute("DELETE FROM pairing WHERE code=?", (code_hash,))
            return self._create_device(db)

    def revoke_self(self, token: str) -> None:
        token_hash = digest(token)
        with self.transaction() as db:
            self.require_device(db, token_hash)
            db.execute("UPDATE devices SET active=0 WHERE token=?", (token_hash,))
            db.execute("DELETE FROM pairing WHERE creator=?", (token_hash,))

    def append(self, token: str, record: str, revision: str, envelope: bytes) -> int:
        if any(re.fullmatch(r"[0-9a-f]{32}", value) is None for value in (record, revision)):
            raise ValueError("Invalid record or revision ID")
        if not 28 <= len(envelope) <= 65564:
            raise ValueError("Invalid envelope length")
        with self.transaction() as db:
            self.require_device(db, digest(token))
            row = db.execute("SELECT seq, record, envelope FROM revisions WHERE revision=?", (revision,)).fetchone()
            if row is not None:
                if row[1:] != (record, envelope):
                    raise RevisionConflict("Revision already has different content")
                return row[0]
            cursor = db.execute("INSERT INTO revisions (revision, record, envelope) VALUES (?, ?, ?)",
                                (revision, record, envelope))
            return cursor.lastrowid

    def pull(self, token: str, after: int = 0) -> list[tuple[int, str, str, bytes]]:
        if not 0 <= after <= 2**63 - 1:
            raise ValueError("Invalid cursor")
        with self.transaction() as db:
            self.require_device(db, digest(token))
            return db.execute(
                "SELECT seq, record, revision, envelope FROM revisions WHERE seq>? ORDER BY seq LIMIT 100",
                (after,),
            ).fetchall()
