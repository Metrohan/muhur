"""Change detection, diffing, and conflict-safe writes for KeePassXC (.kdbx) files."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from keepass_reader import Entry, add_to_copy, read_database


class ChangeStatus(str, Enum):
    UNCHANGED = "unchanged"
    MODIFIED = "modified"
    MISSING = "missing"


@dataclass(frozen=True)
class KdbxSnapshot:
    path: Path
    sha256: str
    size: int
    mtime_ns: int
    inode: int


@dataclass(frozen=True)
class ChangeCheck:
    status: ChangeStatus
    expected: KdbxSnapshot
    current: KdbxSnapshot | None


class KdbxConflictError(ValueError):
    """Raised when the KDBX file on disk changed or vanished before a write."""

    def __init__(self, message: str, check: ChangeCheck):
        super().__init__(message)
        self.check = check


@dataclass(frozen=True)
class EntryDiff:
    added: tuple[Entry, ...]
    removed: tuple[Entry, ...]
    changed: tuple[tuple[Entry, Entry], ...]

    @property
    def is_empty(self) -> bool:
        return not (self.added or self.removed or self.changed)


@dataclass(frozen=True)
class MergeResult:
    entries: list[Entry]
    snapshot: KdbxSnapshot
    imported: int
    updated: int
    conflicts: int
    deleted: int = 0

    @property
    def changed_count(self) -> int:
        return self.imported + self.updated + self.conflicts + self.deleted


def snapshot_file(path: Path) -> KdbxSnapshot:
    """Capture content digest and stat metadata for a KDBX file."""
    resolved = path.resolve()
    try:
        with resolved.open("rb") as stream:
            stat = os.fstat(stream.fileno())
            digest = sha256()
            while chunk := stream.read(65536):
                digest.update(chunk)
    except OSError as error:
        raise ValueError("KDBX dosyası okunamadı.") from error
    return KdbxSnapshot(
        path=resolved,
        sha256=digest.hexdigest(),
        size=stat.st_size,
        mtime_ns=stat.st_mtime_ns,
        inode=stat.st_ino,
    )


def detect_change(expected: KdbxSnapshot) -> ChangeCheck:
    """Check whether a KDBX file still matches the snapshot captured on open."""
    if not expected.path.exists():
        return ChangeCheck(ChangeStatus.MISSING, expected, None)
    try:
        current = snapshot_file(expected.path)
    except ValueError:
        return ChangeCheck(ChangeStatus.MISSING, expected, None)
    if current.sha256 == expected.sha256:
        return ChangeCheck(ChangeStatus.UNCHANGED, expected, current)
    return ChangeCheck(ChangeStatus.MODIFIED, expected, current)


def _entry_key(entry: Entry, index: int) -> str:
    return entry.uuid if entry.uuid else f"{entry.group}\0{entry.title}\0{index}"


def entries_diff(before: list[Entry], after: list[Entry]) -> EntryDiff:
    """Compare two KDBX entry lists by UUID (fallback: group+title)."""
    before_map = {_entry_key(entry, idx): entry for idx, entry in enumerate(before)}
    after_map = {_entry_key(entry, idx): entry for idx, entry in enumerate(after)}
    added = tuple(entry for key, entry in after_map.items() if key not in before_map)
    removed = tuple(entry for key, entry in before_map.items() if key not in after_map)
    changed = tuple(
        (before_map[key], after_map[key])
        for key in before_map
        if key in after_map and before_map[key] != after_map[key]
    )
    return EntryDiff(added=added, removed=removed, changed=changed)


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _require_cli() -> str:
    executable = shutil.which("keepassxc-cli")
    if executable is None:
        raise ValueError("KeePassXC CLI bulunamadı.")
    return executable


def _validate_auth(password: str, key_file: Path | None) -> None:
    if not password and key_file is None:
        raise ValueError("Ana parola veya anahtar dosyası gerekli.")
    if any(character in password for character in "\r\n\0"):
        raise ValueError("Kasa parolası geçersiz kontrol karakteri içeremez.")


def _validate_entry_fields(title: str, password: str | None = None) -> None:
    if not title.strip() or "/" in title or title.startswith("-"):
        raise ValueError("Kayıt başlığı boş olamaz, / içeremez veya - ile başlayamaz.")
    if password is not None:
        if not password or any(character in password for character in "\r\n\0"):
            raise ValueError("Kayıt parolası boş olamaz ve satır sonu içeremez.")


def _auth_args(password: str, key_file: Path | None) -> list[str]:
    args: list[str] = []
    if key_file:
        args += ["--key-file", str(key_file.resolve())]
    if not password:
        args.append("--no-password")
    return args


def _run_cli(command: list[str], stdin_text: str, error_message: str) -> None:
    try:
        result = subprocess.run(
            command,
            input=stdin_text.encode(),
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError("KeePassXC işlemi tamamlanamadı.") from error
    if result.returncode:
        raise ValueError(error_message)


def _transactional_kdbx_mutate(
    database: Path,
    expected: KdbxSnapshot,
    password: str,
    key_file: Path | None,
    mutate_staged: Callable[[Path], None],
) -> tuple[list[Entry], KdbxSnapshot]:
    """Run a KeePassXC mutation on a staged copy and atomically replace if disk is unchanged."""
    resolved = database.resolve()
    lock_path = resolved.parent / f".{resolved.name}.lock"
    with lock_path.open("a+b") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            check = detect_change(expected)
            if check.status is ChangeStatus.MISSING:
                raise KdbxConflictError(
                    "KDBX dosyası diskte bulunamadı; yazım durduruldu.",
                    check,
                )
            if check.status is ChangeStatus.MODIFIED:
                raise KdbxConflictError(
                    "KDBX dosyası dışarıdan değişmiş; veri kaybını önlemek için yazım durduruldu.",
                    check,
                )

            with TemporaryDirectory(prefix=".parola-", dir=resolved.parent) as directory:
                staged = Path(directory) / "vault.kdbx"
                shutil.copyfile(resolved, staged)
                mutate_staged(staged)

                entries = read_database(staged, password, key_file)
                staged.chmod(0o600)
                with staged.open("rb") as stream:
                    os.fsync(stream.fileno())

                recheck = detect_change(expected)
                if recheck.status is not ChangeStatus.UNCHANGED:
                    raise KdbxConflictError(
                        "İşlem hazırlanırken KDBX dosyası değişti; eski dosya korundu.",
                        recheck,
                    )
                os.replace(staged, resolved)
                _fsync_dir(resolved.parent)
                return entries, snapshot_file(resolved)
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def safe_add_in_place(
    database: Path,
    expected: KdbxSnapshot,
    password: str,
    key_file: Path | None,
    entry: Entry,
) -> tuple[list[Entry], KdbxSnapshot]:
    """Add an entry to a KDBX file atomically, aborting if the file changed on disk."""
    executable = _require_cli()
    _validate_auth(password, key_file)
    _validate_entry_fields(entry.title, entry.password)

    entry_target = entry.cli_path or entry.title

    def mutate(staged: Path) -> None:
        command = [
            executable, "add", "--quiet",
            "--username", entry.username,
            "--url", entry.url,
            "--notes", entry.notes,
            "--password-prompt",
            *_auth_args(password, key_file),
            str(staged),
            entry_target,
        ]
        stdin_text = (password + "\n" if password else "") + entry.password + "\n"
        _run_cli(command, stdin_text, "Kayıt eklenemedi. Kasa bilgilerini ve kayıt başlığını kontrol et.")

    return _transactional_kdbx_mutate(database, expected, password, key_file, mutate)


def _run_edit_on(
    staged: Path,
    password: str,
    key_file: Path | None,
    original: Entry,
    updated: Entry,
) -> None:
    executable = _require_cli()
    target_path = original.cli_path or original.title
    if not target_path:
        raise ValueError("Düzenlenecek kayıt yolu bulunamadı.")

    password_changed = updated.password != original.password
    command = [
        executable, "edit", "--quiet",
        "--title", updated.title,
        "--username", updated.username,
        "--url", updated.url,
        "--notes", updated.notes,
    ]
    if password_changed:
        command.append("--password-prompt")
    command += [
        *_auth_args(password, key_file),
        str(staged),
        target_path,
    ]
    stdin_text = (password + "\n" if password else "") + (updated.password + "\n" if password_changed else "")
    _run_cli(command, stdin_text, "Kayıt güncellenemedi. Kasa parolasını ve kayıt bilgilerini kontrol et.")


def safe_edit_in_place(
    database: Path,
    expected: KdbxSnapshot,
    password: str,
    key_file: Path | None,
    original: Entry,
    updated: Entry,
) -> tuple[list[Entry], KdbxSnapshot]:
    """Edit an existing KDBX entry atomically, aborting if the file changed on disk."""
    _require_cli()
    _validate_auth(password, key_file)
    _validate_entry_fields(updated.title, updated.password)

    return _transactional_kdbx_mutate(
        database,
        expected,
        password,
        key_file,
        lambda staged: _run_edit_on(staged, password, key_file, original, updated),
    )


def safe_delete_in_place(
    database: Path,
    expected: KdbxSnapshot,
    password: str,
    key_file: Path | None,
    entry: Entry,
) -> tuple[list[Entry], KdbxSnapshot]:
    """Delete an existing KDBX entry atomically, aborting if the file changed on disk."""
    executable = _require_cli()
    _validate_auth(password, key_file)
    target_path = entry.cli_path or entry.title
    if not target_path:
        raise ValueError("Silinecek kayıt yolu bulunamadı.")

    def mutate(staged: Path) -> None:
        command = [
            executable, "rm", "--quiet",
            *_auth_args(password, key_file),
            str(staged),
            target_path,
        ]
        stdin_text = password + "\n" if password else ""
        _run_cli(command, stdin_text, "Kayıt silinemedi. Kasa parolasını ve kayıt yolunu kontrol et.")

    return _transactional_kdbx_mutate(database, expected, password, key_file, mutate)


def save_conflict_copy(
    source: Path,
    password: str,
    key_file: Path | None,
    entry: Entry,
) -> tuple[Path, list[Entry], KdbxSnapshot]:
    """Write a non-overwriting conflict copy with the new entry preserved."""
    resolved = source.resolve()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    for suffix in ("", "-2", "-3", "-4", "-5"):
        candidate = resolved.with_name(f"{resolved.stem}-cakisma-{stamp}{suffix}{resolved.suffix}")
        if not candidate.exists():
            entries = add_to_copy(resolved, candidate, password, key_file, entry)
            return candidate, entries, snapshot_file(candidate)
    raise ValueError("Çakışma kopyası için boş dosya adı oluşturulamadı.")


def save_edit_conflict_copy(
    source: Path,
    password: str,
    key_file: Path | None,
    original: Entry,
    updated: Entry,
) -> tuple[Path, list[Entry], KdbxSnapshot]:
    """Write a non-overwriting conflict copy applying the edit to the latest disk file."""
    _require_cli()
    _validate_auth(password, key_file)
    _validate_entry_fields(updated.title, updated.password)
    resolved = source.resolve()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    for suffix in ("", "-2", "-3", "-4", "-5"):
        candidate = resolved.with_name(f"{resolved.stem}-cakisma-{stamp}{suffix}{resolved.suffix}")
        if candidate.exists():
            continue
        with TemporaryDirectory(prefix=".parola-", dir=resolved.parent) as directory:
            staged = Path(directory) / "vault.kdbx"
            shutil.copyfile(resolved, staged)
            _run_edit_on(staged, password, key_file, original, updated)
            entries = read_database(staged, password, key_file)
            staged.chmod(0o600)
            with staged.open("rb") as stream:
                os.fsync(stream.fileno())
            try:
                os.link(staged, candidate)
            except FileExistsError:
                continue
            _fsync_dir(resolved.parent)
            return candidate, entries, snapshot_file(candidate)
    raise ValueError("Çakışma kopyası için boş dosya adı oluşturulamadı.")


def _unique_title(base: str, used_titles: set[str], tag: str = "") -> str:
    clean = base.strip().replace("/", "-")
    if not clean or clean.startswith("-"):
        clean = "Kayıt"
    candidate = f"{clean} ({tag})" if tag else clean
    if candidate.casefold() not in used_titles:
        used_titles.add(candidate.casefold())
        return candidate
    for idx in range(2, 100):
        numbered = f"{clean} ({tag} {idx})" if tag else f"{clean} ({idx})"
        if numbered.casefold() not in used_titles:
            used_titles.add(numbered.casefold())
            return numbered
    raise ValueError("Benzersiz kayıt başlığı üretilemedi.")


def _same_content(a: Entry, b: Entry) -> bool:
    return (
        a.title == b.title
        and a.username == b.username
        and a.url == b.url
        and a.password == b.password
        and a.notes == b.notes
    )


def safe_merge_remote_entries(
    database: Path,
    expected: KdbxSnapshot,
    password: str,
    key_file: Path | None,
    local_entries: list[Entry],
    remote_entries: list[Entry],
    pushed_revisions: dict[str, str],
    record_id_fn: Callable[[Entry], str],
    revision_id_fn: Callable[[Entry], str],
    deleted_record_ids: frozenset[str] | set[str] = frozenset(),
) -> MergeResult:
    """Merge decrypted remote entries into a local KDBX atomically without data loss.

    - New remote entries are imported.
    - Modified remote entries fast-forward if local is unchanged since last push.
    - True two-device conflicts preserve both entries by adding a '(çakışma)' copy.
    """
    executable = _require_cli()
    _validate_auth(password, key_file)

    local_by_rec: dict[str, Entry] = {record_id_fn(e): e for e in local_entries}
    local_by_tuple: dict[tuple[str, str, str], Entry] = {
        (e.title.casefold(), e.username.casefold(), e.url.casefold()): e for e in local_entries
    }
    used_titles: set[str] = {e.title.casefold() for e in local_entries}

    to_add: list[Entry] = []
    to_edit: list[tuple[Entry, Entry]] = []
    to_delete: list[Entry] = [
        e for e in local_entries if record_id_fn(e) in deleted_record_ids
    ]
    deleted_set = {record_id_fn(e) for e in to_delete}
    conflicts = 0

    for remote in remote_entries:
        if not remote.password:
            continue
        rec_id = record_id_fn(remote)
        if rec_id in deleted_set:
            continue
        match = local_by_rec.get(rec_id) or local_by_tuple.get(
            (remote.title.casefold(), remote.username.casefold(), remote.url.casefold())
        )
        if match is None:
            safe_title = _unique_title(remote.title, used_titles)
            to_add.append(Entry(
                title=safe_title,
                group="",
                username=remote.username,
                url=remote.url,
                password=remote.password,
                notes=remote.notes,
            ))
            continue

        if _same_content(match, remote):
            continue

        local_rev = revision_id_fn(match)
        last_pushed = pushed_revisions.get(record_id_fn(match))
        if last_pushed is not None and local_rev == last_pushed:
            # Clean fast-forward: local hasn't diverged since last sync
            new_title = match.title
            if remote.title.casefold() != match.title.casefold():
                new_title = _unique_title(remote.title, used_titles)
            to_edit.append((
                match,
                Entry(
                    title=new_title,
                    group=match.group,
                    username=remote.username,
                    url=remote.url,
                    password=remote.password,
                    notes=remote.notes,
                    uuid=match.uuid,
                    cli_path=match.cli_path,
                ),
            ))
        else:
            # True conflict: preserve both local and remote versions
            conflict_title = _unique_title(remote.title, used_titles, tag="çakışma")
            to_add.append(Entry(
                title=conflict_title,
                group="",
                username=remote.username,
                url=remote.url,
                password=remote.password,
                notes=remote.notes,
            ))
            conflicts += 1

    if not to_add and not to_edit and not to_delete:
        return MergeResult(
            entries=list(local_entries),
            snapshot=expected,
            imported=0,
            updated=0,
            conflicts=0,
            deleted=0,
        )

    def mutate(staged: Path) -> None:
        for orig in to_delete:
            target_path = orig.cli_path or orig.title
            command = [
                executable, "rm", "--quiet",
                *_auth_args(password, key_file),
                str(staged),
                target_path,
            ]
            stdin_text = password + "\n" if password else ""
            _run_cli(command, stdin_text, f"Uzak silme uygulanamadı: {orig.title}")
        for orig, upd in to_edit:
            _run_edit_on(staged, password, key_file, orig, upd)
        for item in to_add:
            command = [
                executable, "add", "--quiet",
                "--username", item.username,
                "--url", item.url,
                "--notes", item.notes,
                "--password-prompt",
                *_auth_args(password, key_file),
                str(staged),
                item.title,
            ]
            stdin_text = (password + "\n" if password else "") + item.password + "\n"
            _run_cli(command, stdin_text, f"Uzak kayıt içe aktarılamadı: {item.title}")

    entries, new_snap = _transactional_kdbx_mutate(database, expected, password, key_file, mutate)
    return MergeResult(
        entries=entries,
        snapshot=new_snap,
        imported=len(to_add) - conflicts,
        updated=len(to_edit),
        conflicts=conflicts,
        deleted=len(to_delete),
    )
