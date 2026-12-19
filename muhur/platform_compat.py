"""Cross-platform primitives for durable, owner-only vault writes.

POSIX and Windows disagree on the three things every vault write depends on:

* **Locking** - POSIX has ``fcntl.flock``, Windows has ``msvcrt.locking``.
  Importing ``fcntl`` at module level makes a module unimportable on Windows,
  so the platform choice is made once here instead of in every caller.
* **Directory fsync** - POSIX flushes the directory entry so a rename survives
  a crash. Windows has no directory handle to flush and ``os.replace`` is
  already atomic there, so the call is a documented no-op.
* **Owner-only permissions** - ``chmod`` carries the permission on POSIX. On
  Windows it only flips the read-only bit, so a recovery kit or device token
  written with ``0o600`` stays readable by every account on the machine. The
  inherited ACL is replaced with a single grant to the current user's SID.
* **Console encoding** - a Windows console speaks the machine's code page,
  so printing Turkish text raises instead of printing. The streams are
  softened once at startup rather than at every call site.
"""

from __future__ import annotations

import csv
from functools import lru_cache
from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import sys

WINDOWS = sys.platform == "win32"

if WINDOWS:
    import msvcrt
else:
    import fcntl

# Windows locks a byte range rather than a whole file. The range may sit past
# end of file, so one byte at offset zero is enough to make the lock exclusive.
_LOCK_REGION = 1

FILE_MODE = 0o600
DIRECTORY_MODE = 0o700


@lru_cache(maxsize=1)
def _current_user_account() -> str | None:
    """Return the account name as icacls prints it, or None.

    icacls reports principals by name, not SID, so a DACL cannot be read
    back against the SID alone.
    """
    try:
        result = subprocess.run(
            ["whoami"],
            capture_output=True, text=True, errors="replace", timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode:
        return None
    name = result.stdout.strip()
    return name or None


@lru_cache(maxsize=1)
def _current_user_sid() -> str | None:
    """Return the current user's SID, or None when it cannot be determined.

    The SID is used instead of a domain-qualified account name because it is unambiguous on
    domain-joined machines and needs no escaping on an icacls command line.
    """
    try:
        result = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True, text=True, errors="replace", timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode:
        return None
    for row in csv.reader(result.stdout.splitlines()):
        if len(row) >= 2 and row[1].startswith("S-1-"):
            return row[1]
    return None


# The Windows analogues of root: 0o600 does not keep root out on POSIX
# either, so a faithful translation keeps these and excludes everyone else.
ROOT_EQUIVALENTS = (
    "nt authority\\system",
    "builtin\\administrators",
    "s-1-5-18",
    "s-1-5-32-544",
)


def _ace_principals(path: Path) -> list[str] | None:
    """Every principal in path's DACL, or None when icacls could not read it."""
    try:
        result = subprocess.run(
            ["icacls", str(path)],
            capture_output=True, text=True, errors="replace", timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode:
        return None
    principals = []
    for line in result.stdout.splitlines():
        if ":(" not in line:
            continue
        entry = line.replace(str(path), chr(32)).strip()
        principal = entry.rsplit(":(", 1)[0].strip()
        if principal:
            principals.append(principal)
    return principals


def _is_mine_or_root(principal: str, sid: str | None, account: str | None) -> bool:
    """True when this principal is the current user or an OS root equivalent."""
    name = principal.lstrip(chr(42)).strip().lower()
    if name in ROOT_EQUIVALENTS:
        return True
    if sid is not None and name == sid.lower():
        return True
    return account is not None and name == account.lower()


def restrict_to_owner(path: Path | str, *, directory: bool = False) -> bool:
    """Make path reachable only by its owner. True when the platform confirmed it.

    A False return means the permission was not applied and the caller is
    writing a secret to a path other accounts on the machine can still read.
    """
    target = Path(path)
    try:
        target.chmod(DIRECTORY_MODE if directory else FILE_MODE)
    except OSError:
        if not WINDOWS:
            return False
    if not WINDOWS:
        return True
    sid = _current_user_sid()
    if sid is None:
        return False
    # Three icacls facts, each measured on Windows 11:
    #   * /inheritance:r removes only INHERITED entries.
    #   * /grant:r replaces only the entry of the SID it names.
    #   * /remove:g answers 'Successfully processed 0 files' for an
    #     unresolvable SID and changes nothing.
    # So an explicit entry for another account survived all three, and
    # this function still returned True. /reset drops the file's own DACL
    # and lets it inherit again, which turns those explicit entries into
    # inherited ones that /inheritance:r can then remove.
    restrict = ["icacls", str(target), "/inheritance:r", "/grant:r", f"*{sid}:(F)"]
    for argv in (restrict, ["icacls", str(target), "/reset"], restrict):
        try:
            result = subprocess.run(
                argv, capture_output=True, text=True, errors="replace", timeout=30, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        if result.returncode:
            return False
        # Report what the DACL says, not what the commands returned.
        if owner_only(target):
            return True
    return False


def owner_only(path: Path | str) -> bool:
    """Report whether path is restricted to its owner, per platform rules.

    On Windows this means no principal but the current user and the OS
    root equivalents appears in the DACL. Asking only whether an entry
    was inherited, as this did before, passed a file that another
    account could write: being explicit is not the same as being mine.
    """
    target = Path(path)
    if not WINDOWS:
        return target.stat().st_mode & 0o777 in (FILE_MODE, DIRECTORY_MODE)
    sid = _current_user_sid()
    principals = _ace_principals(target)
    if not principals or sid is None:
        return False
    account = _current_user_account()
    return all(_is_mine_or_root(p, sid, account) for p in principals)


def fsync_dir(directory: Path | str) -> None:
    """Flush a directory entry so a completed rename survives a crash.

    No-op on Windows, which exposes no directory handle to flush.
    """
    if WINDOWS:
        return
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def soften_console_encoding() -> str:
    """Keep a Turkish status line from killing the process on a cp1252 console.

    Windows picks the console code page from the machine's locale, so a
    plain ``print`` of "açmak için" raises UnicodeEncodeError on a cp1252
    console and the traceback replaces the message. The installer's
    autostart entry and a PyInstaller build both run that path, and a
    windowed build has no stdout at all. Degrading the character beats
    losing the process, so unencodable characters become "?".

    Returns what happened, so a caller can assert on it.
    """
    changed = []
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is None:
            changed.append(name + ":yok")
            continue
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            changed.append(name + ":degistirilemez")
            continue
        try:
            reconfigure(errors="replace")
            changed.append(name + ":replace")
        except (OSError, ValueError):
            changed.append(name + ":hata")
    return " ".join(changed)


@contextmanager
def exclusive_lock(lock_path: Path | str):
    """Hold an exclusive lock on a sidecar lock file for the duration of the block.

    On POSIX the wait is unbounded. On Windows ``msvcrt`` retries for about ten
    seconds and then raises OSError, so a caller that must not fail under
    contention should treat OSError as "another Muhur process holds the vault".
    """
    target = Path(lock_path)
    flags = os.O_CREAT | os.O_RDWR
    if not WINDOWS:
        flags |= os.O_NOFOLLOW
    fd = os.open(target, flags, FILE_MODE)
    try:
        restrict_to_owner(target)
        if WINDOWS:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, _LOCK_REGION)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield fd
        finally:
            if WINDOWS:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, _LOCK_REGION)
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def publish_new_file(staged: Path, target: Path) -> None:
    """Publish a staged file under target, refusing to overwrite an existing one.

    ``os.link`` gives create-or-fail semantics on POSIX and on NTFS. Some
    Windows filesystems (FAT32, exFAT, SMB shares) reject hard links, so the
    fallback opens the target with O_EXCL and copies, which fails the same way
    when the target exists.
    """
    try:
        os.link(staged, target)
        return
    except FileExistsError:
        raise
    except OSError:
        pass
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with open(fd, "wb", closefd=False) as destination:
            destination.write(Path(staged).read_bytes())
            destination.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
