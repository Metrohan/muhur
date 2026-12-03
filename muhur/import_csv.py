"""Import credentials from Apple Passwords, Chrome, Bitwarden, or Firefox CSV/ZIP exports."""

from __future__ import annotations

import csv
from dataclasses import dataclass
import io
from pathlib import Path
from urllib.parse import urlparse
import zipfile

from keepass_reader import Entry

# kdbx_sync is imported lazily inside import_csv_into_kdbx. It needs KeePassXC
# and POSIX-only modules, and keeping it off the module path lets the CSV
# parser below run on Windows, where the desktop app stores its own envelopes.


@dataclass(frozen=True)
class ImportSummary:
    source_format: str
    total_rows: int
    imported: int
    skipped_duplicates: int
    skipped_invalid: int
    entries: list[Entry]
    snapshot: KdbxSnapshot


_HEADER_ALIASES = {
    "title": ("title", "name", "entry", "account", "service"),
    "url": ("url", "login_uri", "website", "web address", "origin", "hostname"),
    "username": ("username", "login_username", "user", "user name", "email", "login"),
    "password": ("password", "login_password", "pass", "passcode"),
    "notes": ("notes", "note", "comments", "comment", "extra"),
    "otp": ("otpauth", "login_totp", "totp", "otp"),
}


def _detect_format(headers: set[str]) -> str:
    if {"title", "url", "username", "password", "otpauth"}.issubset(headers):
        return "Apple Passwords"
    if {"title", "url", "username", "password"}.issubset(headers):
        return "Apple Passwords"
    if {"login_uri", "login_username", "login_password"}.issubset(headers):
        return "Bitwarden"
    if {"name", "url", "username", "password"}.issubset(headers):
        return "Chrome / Chromium"
    if {"url", "username", "password"}.issubset(headers):
        return "Firefox / Tarayıcı"
    return "CSV"


def _first_value(row: dict[str, str], keys: tuple[str, ...]) -> str:
    for key in keys:
        val = row.get(key)
        if val is not None and val.strip():
            return val.strip()
    return ""


def _sanitize_title(raw_title: str, url: str, username: str) -> str:
    candidate = " ".join(
        raw_title.replace("/", " - ").replace("\r", " ").replace("\n", " ").split()
    )
    while candidate.startswith("-"):
        candidate = candidate.lstrip("-").strip()
    if candidate:
        return candidate
    if url:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        host = (parsed.hostname or "").strip().lower()
        if host.startswith("www."):
            host = host[4:]
        if host:
            return host
    if username:
        return username.replace("/", " - ").lstrip("-").strip() or "Kayıt"
    return "Kayıt"


def _normalize_url_key(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        host = (parsed.hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        return host
    except ValueError:
        return raw.lower()


def read_credentials_text(name: str, raw: bytes) -> str:
    """Decode a CSV or Apple Safari ZIP export that is already held in memory.

    Separate from the file reader so a caller handling an upload never has to
    write the plaintext export to disk first.
    """
    if Path(name).suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(io.BytesIO(raw), "r") as archive:
                csv_names = [
                    member
                    for member in archive.namelist()
                    if not member.endswith("/")
                    and not Path(member).name.startswith("._")
                    and member.lower().endswith(".csv")
                ]
                if not csv_names:
                    raise ValueError("ZIP arşivinde CSV dosyası bulunamadı.")
                preferred = sorted(
                    csv_names,
                    key=lambda n: (0 if "password" in Path(n).name.lower() else 1, n.lower()),
                )[0]
                raw = archive.read(preferred)
        except zipfile.BadZipFile as err:
            raise ValueError("ZIP dosyası okunamadı.") from err
    return raw.decode("utf-8-sig", errors="replace")


def _read_csv_text(path: Path) -> str:
    resolved = path.resolve()
    if not resolved.exists():
        raise ValueError("Seçilen dosya bulunamadı.")
    return read_credentials_text(resolved.name, resolved.read_bytes())


def parse_credentials_csv_text(text: str) -> tuple[str, list[Entry], int]:
    """Parse CSV text into Entry objects. Returns (source_format, entries, skipped_invalid)."""
    stream = io.StringIO(text.lstrip("\ufeff"))
    reader = csv.DictReader(stream)
    if not reader.fieldnames:
        raise ValueError("CSV başlık satırı bulunamadı.")

    header_map = {h.strip().lower(): h for h in reader.fieldnames if h and h.strip()}
    headers = set(header_map.keys())
    if not any(k in headers for k in _HEADER_ALIASES["password"]):
        raise ValueError("CSV dosyasında parola sütunu (Password / password) bulunamadı.")

    source_format = _detect_format(headers)
    parsed: list[Entry] = []
    skipped_invalid = 0

    for raw_row in reader:
        row = {
            (k.strip().lower() if k else ""): (v or "")
            for k, v in raw_row.items()
            if k is not None
        }
        password = _first_value(row, _HEADER_ALIASES["password"])
        if not password or any(ch in password for ch in "\r\n\0"):
            skipped_invalid += 1
            continue

        url = _first_value(row, _HEADER_ALIASES["url"])
        username = _first_value(row, _HEADER_ALIASES["username"])
        raw_title = _first_value(row, _HEADER_ALIASES["title"])
        notes = _first_value(row, _HEADER_ALIASES["notes"])
        otp = _first_value(row, _HEADER_ALIASES["otp"])
        if otp:
            notes = f"{notes}\nTOTP: {otp}".strip() if notes else f"TOTP: {otp}"

        title = _sanitize_title(raw_title, url, username)
        parsed.append(
            Entry(
                title=title,
                username=username,
                password=password,
                url=url,
                notes=notes,
                group="",
            )
        )

    return source_format, parsed, skipped_invalid


def parse_credentials_file(path: Path) -> tuple[str, list[Entry], int]:
    """Read and parse a .csv or Safari Export .zip file."""
    return parse_credentials_csv_text(_read_csv_text(path))


def parse_credentials_bytes(name: str, raw: bytes) -> tuple[str, list[Entry], int]:
    """Parse an in-memory CSV or ZIP export. Returns (source_format, entries, skipped_invalid)."""
    return parse_credentials_csv_text(read_credentials_text(name, raw))


def plan_import(
    name: str, raw: bytes, existing: list[Entry]
) -> tuple[str, list[Entry], int, int]:
    """Decide what an export adds to a vault, without touching disk or KeePassXC.

    Returns (source_format, entries_to_add, skipped_duplicates, skipped_invalid).
    Pure, so a front end that keeps its own encrypted record store can reuse the
    same parsing and de-duplication rules as the KDBX import path.
    """
    source_format, parsed, skipped_invalid = parse_credentials_bytes(name, raw)
    to_add, skipped_duplicates = _dedupe_and_name(parsed, existing)
    return source_format, to_add, skipped_duplicates, skipped_invalid


def _dedupe_and_name(
    incoming: list[Entry], existing: list[Entry]
) -> tuple[list[Entry], int]:
    """Filter exact duplicates and ensure unique titles against existing entries."""
    seen_creds: set[tuple[str, str, str]] = set()
    used_titles: set[str] = set()
    for e in existing:
        url_key = _normalize_url_key(e.url) or e.title.strip().lower()
        seen_creds.add((url_key, e.username.strip().lower(), e.password))
        used_titles.add(e.title.strip().lower())

    to_add: list[Entry] = []
    skipped_dups = 0
    for item in incoming:
        url_key = _normalize_url_key(item.url) or item.title.strip().lower()
        cred_key = (url_key, item.username.strip().lower(), item.password)
        if cred_key in seen_creds:
            skipped_dups += 1
            continue
        seen_creds.add(cred_key)

        base_title = item.title
        final_title = base_title
        counter = 2
        while final_title.lower() in used_titles:
            final_title = f"{base_title} ({counter})"
            counter += 1
        used_titles.add(final_title.lower())

        to_add.append(
            Entry(
                title=final_title,
                username=item.username,
                password=item.password,
                url=item.url,
                notes=item.notes,
                group="",
                cli_path=final_title,
            )
        )
    return to_add, skipped_dups


def import_csv_into_kdbx(
    database: Path,
    expected: KdbxSnapshot,
    password: str,
    key_file: Path | None,
    existing_entries: list[Entry],
    import_path: Path,
) -> ImportSummary:
    """Import entries from a CSV or Apple Safari ZIP export atomically into a KDBX vault."""
    from kdbx_sync import (
        _auth_args,
        _require_cli,
        _run_cli,
        _transactional_kdbx_mutate,
        _validate_auth,
        _validate_entry_fields,
    )

    executable = _require_cli()
    _validate_auth(password, key_file)

    source_format, parsed, skipped_invalid = parse_credentials_file(import_path)
    total_rows = len(parsed) + skipped_invalid
    to_add, skipped_dups = _dedupe_and_name(parsed, existing_entries)

    if not to_add:
        return ImportSummary(
            source_format=source_format,
            total_rows=total_rows,
            imported=0,
            skipped_duplicates=skipped_dups,
            skipped_invalid=skipped_invalid,
            entries=list(existing_entries),
            snapshot=expected,
        )

    for entry in to_add:
        _validate_entry_fields(entry.title, entry.password)

    def mutate(staged: Path) -> None:
        auth = _auth_args(password, key_file)
        for entry in to_add:
            command = [
                executable,
                "add",
                "--quiet",
                "--username",
                entry.username,
                "--url",
                entry.url,
                "--notes",
                entry.notes,
                "--password-prompt",
                *auth,
                str(staged),
                entry.cli_path or entry.title,
            ]
            stdin_text = (password + "\n" if password else "") + entry.password + "\n"
            _run_cli(
                command,
                stdin_text,
                f"'{entry.title}' kaydı içe aktarılamadı.",
            )

    new_entries, new_snapshot = _transactional_kdbx_mutate(
        database, expected, password, key_file, mutate
    )
    return ImportSummary(
        source_format=source_format,
        total_rows=total_rows,
        imported=len(to_add),
        skipped_duplicates=skipped_dups,
        skipped_invalid=skipped_invalid,
        entries=new_entries,
        snapshot=new_snapshot,
    )
