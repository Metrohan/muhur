"""Local password health audit + opt-in k-anonymity HIBP breach check."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha1
import math
from urllib.error import URLError
from urllib.request import Request, urlopen

from keepass_reader import Entry
from tls_context import tls_context
from totp import extract_totp_uri


@dataclass(frozen=True)
class WeakFinding:
    entry: Entry
    reasons: tuple[str, ...]
    entropy_bits: float


@dataclass(frozen=True)
class ReuseGroup:
    entries: tuple[Entry, ...]


@dataclass(frozen=True)
class AuditReport:
    total: int
    weak: tuple[WeakFinding, ...]
    reused: tuple[ReuseGroup, ...]
    totp_count: int
    score: int


def estimate_entropy_bits(password: str) -> float:
    if not password:
        return 0.0
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 32
    if pool <= 1:
        return 0.0
    return round(len(password) * math.log2(pool), 1)


def audit_entries(entries: list[Entry]) -> AuditReport:
    """Analyze vault entries locally for weak passwords, reuse, and 2FA coverage."""
    weak: list[WeakFinding] = []
    by_pw: dict[str, list[Entry]] = defaultdict(list)
    totp_count = 0

    for e in entries:
        if extract_totp_uri(e.notes):
            totp_count += 1
        pw = e.password or ""
        if not pw:
            weak.append(WeakFinding(e, ("Boş parola",), 0.0))
            continue
        by_pw[pw].append(e)

        reasons: list[str] = []
        entropy = estimate_entropy_bits(pw)
        if len(pw) < 12:
            reasons.append(f"Kısa ({len(pw)} karakter)")
        classes = sum([
            any(c.islower() for c in pw),
            any(c.isupper() for c in pw),
            any(c.isdigit() for c in pw),
            any(not c.isalnum() for c in pw),
        ])
        if classes < 2:
            reasons.append("Tek karakter tipi")
        if len(set(pw)) <= max(3, len(pw) // 3):
            reasons.append("Düşük çeşitlilik")
        if entropy < 50.0 and not reasons:
            reasons.append(f"Düşük entropi ({entropy:.0f} bit)")
        if reasons:
            weak.append(WeakFinding(e, tuple(reasons), entropy))

    reused = [
        ReuseGroup(tuple(group))
        for group in by_pw.values()
        if len(group) >= 2
    ]
    reused.sort(key=lambda g: len(g.entries), reverse=True)

    total = len(entries)
    if total == 0:
        score = 100
    else:
        reused_entries = sum(len(g.entries) for g in reused)
        weak_ratio = len(weak) / total
        reuse_ratio = reused_entries / total
        score = max(0, min(100, round(100 - weak_ratio * 55 - reuse_ratio * 45)))

    return AuditReport(
        total=total,
        weak=tuple(weak),
        reused=tuple(reused),
        totp_count=totp_count,
        score=score,
    )


def check_hibp_k_anonymity(password: str, timeout: float = 5.0, fetcher=None) -> int:
    """Return HIBP breach count using k-anonymity (only first 5 SHA-1 hex chars sent)."""
    if not password:
        return 0
    digest = sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    if fetcher is not None:
        body = fetcher(prefix)
    else:
        req = Request(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"User-Agent": "Muhur-Password-Audit/1.0", "Add-Padding": "true"},
        )
        try:
            with urlopen(req, timeout=timeout, context=tls_context()) as resp:
                body = resp.read().decode("ascii", errors="ignore")
        except URLError as err:
            raise ValueError("HIBP servisine ulaşılamadı.") from err

    for line in body.splitlines():
        if ":" not in line:
            continue
        h_suf, count_str = line.split(":", 1)
        if h_suf.strip().upper() == suffix:
            try:
                return int(count_str.strip())
            except ValueError:
                return 0
    return 0


def audit_hibp_entries(entries: list[Entry], fetcher=None) -> list[tuple[Entry, int]]:
    """Run deduplicated k-anonymity HIBP checks across entries. Returns [(Entry, breach_count)]."""
    cache: dict[str, int] = {}
    hits: list[tuple[Entry, int]] = []
    for e in entries:
        pw = e.password or ""
        if not pw:
            continue
        if pw not in cache:
            cache[pw] = check_hibp_k_anonymity(pw, fetcher=fetcher)
        if cache[pw] > 0:
            hits.append((e, cache[pw]))
    hits.sort(key=lambda pair: pair[1], reverse=True)
    return hits
