"""Build a Chrome / Brave / Edge Manifest V3 package from the shared Mühür extension source."""

from hashlib import sha256
import json
from pathlib import Path
import shutil
import zipfile

EXT_DIR = Path(__file__).resolve().parent
DIST_DIR = EXT_DIR.parent / "dist"
ASSET_FILES = (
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


def make_chrome_manifest(firefox_manifest: dict) -> dict:
    m = dict(firefox_manifest)
    m.pop("browser_specific_settings", None)
    m["background"] = {"service_worker": "background.js"}
    return m


def build() -> tuple[Path, Path]:
    src_manifest = json.loads((EXT_DIR / "manifest.json").read_text(encoding="utf-8"))
    version = src_manifest["version"]
    chrome_manifest = make_chrome_manifest(src_manifest)
    manifest_bytes = (json.dumps(chrome_manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    unpacked_dir = DIST_DIR / f"muhur-chrome-{version}"
    if unpacked_dir.exists():
        shutil.rmtree(unpacked_dir)
    unpacked_dir.mkdir(parents=True)

    (unpacked_dir / "manifest.json").write_bytes(manifest_bytes)
    for rel in ASSET_FILES:
        src = EXT_DIR / rel
        if not src.exists():
            raise FileNotFoundError(f"Missing extension file: {src}")
        dst = unpacked_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)

    zip_path = DIST_DIR / f"muhur-chrome-{version}.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        info = zipfile.ZipInfo("manifest.json", date_time=(2026, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(info, manifest_bytes)
        for rel in ASSET_FILES:
            info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, (EXT_DIR / rel).read_bytes())

    digest = sha256(zip_path.read_bytes()).hexdigest()
    print(f"Built Chrome unpacked: {unpacked_dir}")
    print(f"Built Chrome zip:      {zip_path} ({zip_path.stat().st_size} bytes, sha256={digest[:16]}...)")
    return unpacked_dir, zip_path


if __name__ == "__main__":
    build()
