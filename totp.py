"""RFC 6238 TOTP (2FA) generator with otpauth:// URI parsing (zero external deps)."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import re
import struct
import time
from urllib.parse import parse_qs, urlparse


_OTPAUTH_RE = re.compile(r"otpauth://totp/[^\s]+", re.IGNORECASE)
_ALGORITHMS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


@dataclass(frozen=True)
class TotpConfig:
    secret: str
    digits: int = 6
    period: int = 30
    algorithm: str = "SHA1"
    issuer: str = ""


@dataclass(frozen=True)
class TotpCode:
    code: str
    remaining: int
    period: int

    @property
    def formatted(self) -> str:
        if len(self.code) == 6:
            return f"{self.code[:3]} {self.code[3:]}"
        if len(self.code) == 8:
            return f"{self.code[:4]} {self.code[4:]}"
        return self.code


def extract_totp_uri(notes: str) -> str | None:
    """Find the first otpauth://totp/... URI inside an entry's notes."""
    if not notes:
        return None
    match = _OTPAUTH_RE.search(notes)
    return match.group(0).rstrip(".,;)") if match else None


def parse_totp_uri(uri: str) -> TotpConfig:
    """Parse an otpauth://totp/... URI into a TotpConfig."""
    parsed = urlparse(uri.strip())
    if parsed.scheme.lower() != "otpauth" or parsed.netloc.lower() != "totp":
        raise ValueError("Geçersiz otpauth://totp adresi.")
    params = parse_qs(parsed.query)
    secret_list = params.get("secret") or params.get("SECRET")
    if not secret_list or not secret_list[0].strip():
        raise ValueError("TOTP gizli anahtarı (secret) eksik.")
    secret = re.sub(r"[\s-]+", "", secret_list[0]).upper()

    algo = (params.get("algorithm", ["SHA1"])[0] or "SHA1").strip().upper()
    if algo not in _ALGORITHMS:
        raise ValueError(f"Desteklenmeyen TOTP algoritması: {algo}")

    try:
        digits = int(params.get("digits", ["6"])[0])
        period = int(params.get("period", ["30"])[0])
    except ValueError as err:
        raise ValueError("TOTP digits/period sayısal olmalı.") from err
    if digits not in (6, 7, 8) or period <= 0:
        raise ValueError("Geçersiz TOTP digits veya period değeri.")

    issuer = (params.get("issuer", [""])[0] or "").strip()
    return TotpConfig(secret=secret, digits=digits, period=period, algorithm=algo, issuer=issuer)


def _decode_base32(secret: str) -> bytes:
    cleaned = re.sub(r"[\s=-]+", "", secret).upper()
    pad = (-len(cleaned)) % 8
    try:
        return base64.b32decode(cleaned + ("=" * pad), casefold=True)
    except Exception as err:
        raise ValueError("Geçersiz Base32 TOTP anahtarı.") from err


def generate_totp(config: TotpConfig, now: float | None = None) -> TotpCode:
    """Generate the current RFC 6238 TOTP code and remaining seconds."""
    ts = int(time.time() if now is None else now)
    counter = ts // config.period
    remaining = config.period - (ts % config.period)
    key = _decode_base32(config.secret)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, _ALGORITHMS[config.algorithm]).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    code = str(binary % (10 ** config.digits)).zfill(config.digits)
    return TotpCode(code=code, remaining=remaining, period=config.period)


def totp_for_notes(notes: str, now: float | None = None) -> TotpCode | None:
    """Convenience helper: return live TotpCode if notes contain a valid otpauth://totp URI."""
    uri = extract_totp_uri(notes)
    if not uri:
        return None
    try:
        return generate_totp(parse_totp_uri(uri), now=now)
    except ValueError:
        return None


def normalize_totp_input(raw: str, title: str = "", username: str = "") -> str:
    """Accept either an otpauth://totp/... URI or a raw Base32 secret and return a valid URI."""
    text = (raw or "").strip()
    if not text:
        return ""
    if text.lower().startswith("otpauth://totp/"):
        parse_totp_uri(text)  # validate
        return text
    cleaned = re.sub(r"[\s-]+", "", text).upper()
    _decode_base32(cleaned)  # validate Base32
    from urllib.parse import quote
    issuer = (title or "Muhur").strip() or "Muhur"
    acct = (username or issuer).strip()
    label = quote(f"{issuer}:{acct}")
    return f"otpauth://totp/{label}?secret={cleaned}&issuer={quote(issuer)}"


def strip_totp_from_notes(notes: str) -> str:
    """Remove any 'TOTP: otpauth://...' line from notes for clean form editing."""
    if not notes:
        return ""
    lines = []
    for line in notes.splitlines():
        if re.match(r"^\s*(TOTP\s*:\s*)?otpauth://totp/\S+\s*$", line, re.IGNORECASE):
            continue
        lines.append(line)
    return "\n".join(lines).strip()


def merge_totp_into_notes(notes: str, totp_raw: str, title: str = "", username: str = "") -> str:
    """Combine plain notes with an optional 2FA URI or raw Base32 secret."""
    clean_notes = strip_totp_from_notes(notes)
    uri = normalize_totp_input(totp_raw, title=title, username=username)
    if not uri:
        return clean_notes
    return f"{clean_notes}\nTOTP: {uri}".strip() if clean_notes else f"TOTP: {uri}"
