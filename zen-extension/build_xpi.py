"""Build a clean, deterministic .xpi package for the Zen/Firefox extension."""

from hashlib import sha256
import json
from pathlib import Path
import zipfile

EXT_DIR = Path(__file__).resolve().parent
DIST_DIR = EXT_DIR.parent / "dist"
FILES = (
    "manifest.json",
    "icon.svg",
    "icons/icon-16.png",
    "icons/icon-32.png",
    "icons/icon-48.png",
    "icons/icon-96.png",
    "icons/icon-128.png",
    "background.js",
    "content.js",
    "popup.html",
    "popup.css",
    "popup.js",
)


def build() -> Path:
    manifest = json.loads((EXT_DIR / "manifest.json").read_text(encoding="utf-8"))
    version = manifest["version"]
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    out_path = DIST_DIR / f"muhur-{version}.xpi"

    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in FILES:
            src = EXT_DIR / rel
            if not src.exists():
                raise FileNotFoundError(f"Missing extension file: {src}")
            info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, src.read_bytes())

    digest = sha256(out_path.read_bytes()).hexdigest()
    print(f"Built: {out_path} ({out_path.stat().st_size} bytes, sha256={digest[:16]}...)")
    return out_path


if __name__ == "__main__":
    build()
