"""Read KeePassXC entries through its local CLI. No plaintext export file is created."""

from dataclasses import dataclass
import os
from pathlib import Path
import secrets
import shutil
import string
import subprocess
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

from platform_compat import publish_new_file, restrict_to_owner


@dataclass(frozen=True, repr=False)
class Entry:
    title: str
    group: str
    username: str
    url: str
    password: str
    notes: str = ""
    uuid: str = ""
    cli_path: str = ""


def generate_password(length: int = 20) -> str:
    """Generate a cryptographically secure password with mixed character classes."""
    if length < 12:
        raise ValueError("Parola uzunluğu en az 12 karakter olmalı.")
    pools = (
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        "!@#$%^&*-_=+?",
    )
    all_chars = "".join(pools)
    chars = [secrets.choice(pool) for pool in pools]
    chars += [secrets.choice(all_chars) for _ in range(length - len(pools))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def read_database(database: Path, password: str, key_file: Path | None = None) -> list[Entry]:
    executable = shutil.which("keepassxc-cli")
    if executable is None:
        raise ValueError("KeePassXC CLI bulunamadı.")
    if any(character in password for character in "\r\n"):
        raise ValueError("Kasa parolası satır sonu içeremez.")
    command = [executable, "export", "--quiet", "--format", "xml"]
    if key_file:
        command += ["--key-file", str(key_file.resolve())]
        if not password:
            command += ["--no-password"]
    command += [str(database.resolve())]
    try:
        result = subprocess.run(command, input=(password + "\n").encode(),
                                capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError("KeePassXC işlemi tamamlanamadı.") from error
    if result.returncode:
        raise ValueError("Kasa açılamadı. Parolayı, anahtar dosyasını ve dosya yolunu kontrol et.")
    try:
        document = ElementTree.fromstring(result.stdout)
    except ElementTree.ParseError as error:
        raise ValueError("KeePassXC kasa içeriğini okuyamadı.") from error
    if document.tag != "KeePassFile":
        raise ValueError("KeePassXC beklenen kasa biçimini döndürmedi.")
    recycle = document.findtext("Meta/RecycleBinUUID")
    entries = []
    pending = [(group, "", "", True) for group in reversed(document.findall("Root/Group"))]
    while pending:
        group, parent, cli_parent, is_root = pending.pop()
        if recycle and group.findtext("UUID") == recycle:
            continue
        name = group.findtext("Name") or "Grup"
        path = f"{parent} / {name}" if parent else name
        cli_group = "" if is_root else (f"{cli_parent}/{name}" if cli_parent else name)
        for element in group.findall("Entry"):
            fields = {field.findtext("Key"): field.findtext("Value") or ""
                      for field in element.findall("String")}
            title = fields.get("Title") or "Başlıksız"
            cli_path = f"{cli_group}/{title}" if cli_group else title
            entries.append(Entry(
                title,
                path,
                fields.get("UserName", ""),
                fields.get("URL", ""),
                fields.get("Password", ""),
                fields.get("Notes", ""),
                element.findtext("UUID") or "",
                cli_path,
            ))
        pending.extend(
            (child, path, cli_group, False)
            for child in reversed(group.findall("Group"))
        )
    return entries


def add_to_copy(source: Path, target: Path, password: str, key_file: Path | None,
                entry: Entry) -> list[Entry]:
    """Publish a new KDBX file only after KeePassXC accepts and reads the copy."""

    executable = shutil.which("keepassxc-cli")
    if executable is None:
        raise ValueError("KeePassXC CLI bulunamadı.")
    if not entry.title.strip() or "/" in entry.title or entry.title.startswith("-"):
        raise ValueError("Kayıt başlığı boş olamaz, / içeremez veya - ile başlayamaz.")
    if not entry.password or any(character in password + entry.password for character in "\r\n\0"):
        raise ValueError("Kayıt parolası boş olamaz ve parolalar satır sonu içeremez.")
    if not password and key_file is None:
        raise ValueError("Ana parola veya anahtar dosyası gerekli.")

    with TemporaryDirectory(prefix=".parola-", dir=target.parent) as directory:
        staged = Path(directory) / "vault.kdbx"
        shutil.copyfile(source, staged)
        command = [executable, "add", "--quiet", "--username", entry.username,
                   "--url", entry.url, "--notes", entry.notes, "--password-prompt"]
        if key_file:
            command += ["--key-file", str(key_file.resolve())]
        if not password:
            command.append("--no-password")
        command += [str(staged), entry.title]
        try:
            credentials = (password + "\n" if password else "") + entry.password + "\n"
            result = subprocess.run(command, input=credentials.encode(),
                                    capture_output=True, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise ValueError("KeePassXC işlemi tamamlanamadı.") from error
        if result.returncode:
            raise ValueError("Kayıt eklenemedi. Kasa bilgilerini ve kayıt başlığını kontrol et.")
        entries = read_database(staged, password, key_file)
        restrict_to_owner(staged)
        with staged.open("r+b") as stream:
            os.fsync(stream.fileno())
        try:
            publish_new_file(staged, target)
        except FileExistsError as error:
            raise ValueError("Hedef dosya zaten var. Farklı bir ad seç.") from error
        return entries
