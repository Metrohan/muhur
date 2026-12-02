"""Pure-Python ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level L, Versions 1-10) + PNG renderer."""

from __future__ import annotations

import io
from urllib.parse import urlencode

# (version): (total_data_codewords, ec_codewords_per_block, num_blocks_g1, data_cw_g1, num_blocks_g2, data_cw_g2)
# ISO/IEC 18004 Table 9 for Error Correction Level L (Versions 1..10, max 271 bytes)
_VERSION_TABLE_L: dict[int, tuple[int, int, int, int, int, int]] = {
    1: (19, 7, 1, 19, 0, 0),
    2: (34, 10, 1, 34, 0, 0),
    3: (55, 15, 1, 55, 0, 0),
    4: (80, 20, 1, 80, 0, 0),
    5: (108, 26, 1, 108, 0, 0),
    6: (136, 18, 2, 68, 0, 0),
    7: (156, 20, 2, 78, 0, 0),
    8: (194, 24, 2, 97, 0, 0),
    9: (232, 30, 2, 116, 0, 0),
    10: (274, 18, 2, 68, 2, 69),
}

_ALIGNMENT_POSITIONS: dict[int, tuple[int, ...]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
}

# Precomputed GF(256) exp/log tables with primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, coeff in enumerate(poly):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, root)
        poly = nxt
    return poly


def _rs_remainder(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_generator(ec_len)
    rem = [0] * ec_len
    for b in data:
        factor = b ^ rem[0]
        rem = rem[1:] + [0]
        if factor:
            for j in range(ec_len):
                rem[j] ^= _gf_mul(gen[j + 1], factor)
    return rem


def _choose_version(data_len: int) -> int:
    for ver in range(1, 11):
        cap_bytes = _VERSION_TABLE_L[ver][0]
        char_count_bits = 8 if ver <= 9 else 16
        needed_bits = 4 + char_count_bits + data_len * 8
        if needed_bits <= cap_bytes * 8:
            return ver
    raise ValueError("QR verisi çok uzun (en fazla 271 bayt).")


def _encode_codewords(payload: bytes, version: int) -> list[int]:
    total_cw, ec_len, n1, d1, n2, d2 = _VERSION_TABLE_L[version]
    bits: list[int] = []

    def push(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push(0b0100, 4)  # Byte mode
    push(len(payload), 8 if version <= 9 else 16)
    for b in payload:
        push(b, 8)

    cap_bits = total_cw * 8
    term = min(4, cap_bits - len(bits))
    push(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw = []
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i : i + 8]:
            byte = (byte << 1) | bit
        data_cw.append(byte)

    pad_bytes = (0xEC, 0x11)
    idx = 0
    while len(data_cw) < total_cw:
        data_cw.append(pad_bytes[idx % 2])
        idx += 1

    # Split into blocks and compute Reed-Solomon EC codewords
    blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0
    for _ in range(n1):
        blk = data_cw[offset : offset + d1]
        offset += d1
        blocks.append(blk)
        ec_blocks.append(_rs_remainder(blk, ec_len))
    for _ in range(n2):
        blk = data_cw[offset : offset + d2]
        offset += d2
        blocks.append(blk)
        ec_blocks.append(_rs_remainder(blk, ec_len))

    # Interleave data codewords, then EC codewords
    out: list[int] = []
    max_d = max(len(b) for b in blocks)
    for i in range(max_d):
        for b in blocks:
            if i < len(b):
                out.append(b[i])
    for i in range(ec_len):
        for eb in ec_blocks:
            out.append(eb[i])
    return out


def _format_bits(mask: int) -> int:
    # ECC Level L = 01
    data = (0b01 << 3) | (mask & 0b111)
    rem = data << 10
    for shift in range(4, -1, -1):
        if rem & (1 << (shift + 10)):
            rem ^= 0x537 << shift
    return ((data << 10) | rem) ^ 0x5412


def _version_bits(version: int) -> int:
    rem = version << 12
    for shift in range(5, -1, -1):
        if rem & (1 << (shift + 12)):
            rem ^= 0x1F25 << shift
    return (version << 12) | rem


def _build_base_matrix(version: int) -> tuple[list[list[bool]], list[list[bool]]]:
    size = 17 + 4 * version
    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            modules[r][c] = val
            is_func[r][c] = True

    # Finder patterns + separators
    for fr, fc in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = fr + dr, fc + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if 0 <= dr <= 6 and 0 <= dc <= 6:
                    dark = (
                        dr in (0, 6)
                        or dc in (0, 6)
                        or (2 <= dr <= 4 and 2 <= dc <= 4)
                    )
                else:
                    dark = False
                set_func(r, c, dark)

    # Timing patterns
    for i in range(8, size - 8):
        dark = (i % 2) == 0
        set_func(6, i, dark)
        set_func(i, 6, dark)

    # Alignment patterns
    centers = _ALIGNMENT_POSITIONS[version]
    for r in centers:
        for c in centers:
            if is_func[r][c]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    set_func(r + dr, c + dc, dark)

    # Dark module
    set_func(4 * version + 9, 8, True)

    # Reserve format info areas
    for i in range(9):
        if i != 6:
            set_func(8, i, False)
            set_func(i, 8, False)
    for i in range(8):
        set_func(8, size - 1 - i, False)
    for i in range(7):
        set_func(size - 1 - i, 8, False)

    # Version info for Version >= 7
    if version >= 7:
        vbits = _version_bits(version)
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            a = size - 11 + (i % 3)
            b = i // 3
            set_func(a, b, bit)
            set_func(b, a, bit)

    return modules, is_func


def _apply_format(modules: list[list[bool]], mask: int) -> None:
    size = len(modules)
    fbits = _format_bits(mask)

    def bit(i: int) -> bool:
        return bool((fbits >> i) & 1)

    # Top-left around finder
    coords_a = [
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    ]
    for i, (r, c) in enumerate(coords_a):
        modules[r][c] = bit(14 - i)

    # Bottom-left & top-right
    for i in range(7):
        modules[size - 1 - i][8] = bit(14 - i)
    for i in range(8):
        modules[8][size - 8 + i] = bit(7 - i)


def _mask_cond(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _penalty(modules: list[list[bool]]) -> int:
    size = len(modules)
    score = 0
    # Rule 1: runs of >=5
    for r in range(size):
        run = 1
        for c in range(1, size):
            if modules[r][c] == modules[r][c - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for c in range(size):
        run = 1
        for r in range(1, size):
            if modules[r][c] == modules[r - 1][c]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    # Rule 2: 2x2 blocks
    for r in range(size - 1):
        for c in range(size - 1):
            v = modules[r][c]
            if v == modules[r][c + 1] == modules[r + 1][c] == modules[r + 1][c + 1]:
                score += 3
    # Rule 4: dark balance
    dark = sum(1 for row in modules for cell in row if cell)
    pct = (dark * 100) // (size * size)
    score += (abs(pct - 50) // 5) * 10
    return score


def encode_qr(text: str) -> list[list[bool]]:
    """Encode UTF-8 text into a boolean QR matrix (True = dark module)."""
    payload = text.encode("utf-8")
    version = _choose_version(len(payload))
    codewords = _encode_codewords(payload, version)
    bitstream: list[bool] = []
    for cw in codewords:
        for shift in range(7, -1, -1):
            bitstream.append(bool((cw >> shift) & 1))

    base, is_func = _build_base_matrix(version)
    size = len(base)

    # Place data bits in upward/downward 2-column zig-zag
    placed = [row[:] for row in base]
    bit_idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    placed[r][c] = bitstream[bit_idx] if bit_idx < len(bitstream) else False
                    bit_idx += 1
        upward = not upward
        col -= 2

    best_matrix = None
    best_score = 10**9
    for mask in range(8):
        cand = [row[:] for row in placed]
        for r in range(size):
            for c in range(size):
                if not is_func[r][c] and _mask_cond(mask, r, c):
                    cand[r][c] = not cand[r][c]
        _apply_format(cand, mask)
        sc = _penalty(cand)
        if sc < best_score:
            best_score = sc
            best_matrix = cand
    assert best_matrix is not None
    return best_matrix


def render_qr_png(text: str, scale: int = 5, border: int = 4) -> bytes:
    """Render QR code for `text` to crisp PNG bytes (white quiet zone, dark obsidian modules)."""
    from PIL import Image

    matrix = encode_qr(text)
    n = len(matrix)
    dim = (n + 2 * border) * scale
    img = Image.new("RGB", (dim, dim), (255, 255, 255))
    px = img.load()
    dark_rgb = (18, 22, 25)
    for r, row in enumerate(matrix):
        for c, dark in enumerate(row):
            if not dark:
                continue
            y0 = (r + border) * scale
            x0 = (c + border) * scale
            for dy in range(scale):
                for dx in range(scale):
                    px[x0 + dx, y0 + dy] = dark_rgb
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def build_pairing_uri(server_url: str, pairing_code: str, vault_id: str, sync_key_hex: str) -> str:
    """Build compact muhur://pair?... URI for 1-scan iPhone pairing."""
    query = urlencode({
        "url": server_url.strip().rstrip("/"),
        "code": pairing_code.strip(),
        "vid": vault_id.strip().lower(),
        "key": sync_key_hex.strip().lower(),
    })
    return f"muhur://pair?{query}"
