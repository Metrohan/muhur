"""Printable Mühür Emergency Kit HTML generator + owner-only timestamped KDBX backup."""

from __future__ import annotations

from datetime import datetime
import html
import os
from pathlib import Path
import shutil

from platform_compat import restrict_to_owner


KDBX_RECOVERY_STEPS = [
    "Herhangi bir bilgisayarda <strong>KeePassXC</strong> veya <strong>Mühür</strong> kur ve "
    "yedekteki <code>.kdbx</code> dosyasını ana parolanla aç.",
    "Yalnız <code>evnode</code> yedeğin varsa "
    "(<code>~/.local/share/parola-sync/backups/sync-*.db</code>), yeni bir Mühür istemcisini "
    "<code>vault_id</code> + ana parolanla bağlayıp tüm kayıtları çözebilirsin.",
    "Kayıp bir cihazın varsa <strong>Mühür → evnode → Bağlı cihazlar → İptal et</strong> ile "
    "erişimini anında kes.",
]

WINDOWS_RECOVERY_STEPS = [
    "Mühür\'ü yeniden kur, kasayı <strong>aynı ana parola</strong> ve "
    "<strong>aynı vault_id</strong> ile aç, sonra yedeklediğin <code>envelopes.json</code> "
    "dosyasını <code>%APPDATA%\\Muhur</code> klasörüne geri koy.",
    "Senkron sunucun varsa dosyayı geri koymana gerek yok: yeni cihazı <code>vault_id</code> "
    "+ ana parola ile bağla, kayıtlar sunucudan iner ve orada çözülür.",
    "Kayıp bir cihazın varsa <strong>Bağlı cihazlar → İptal et</strong> ile erişimini kes.",
    "<strong>Windows kasasının ana paroladan başka anahtarı yoktur.</strong> Kurtarma kodu "
    "yok ve bu dosya <em>KeePassXC ile açılamaz</em>: ana parolayı kaybedersen yedek de "
    "işe yaramaz.",
]


def build_emergency_kit_html(
    vault_name: str,
    vault_path: str,
    server_url: str,
    vault_id: str,
    entry_count: int,
    recovery_steps: list[str] | None = None,
) -> str:
    """Render a clean printable single-page Emergency Kit HTML (NEVER includes master password)."""
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    esc = html.escape
    steps = recovery_steps if recovery_steps is not None else KDBX_RECOVERY_STEPS
    joiner = chr(10) + (' ' * 6)
    steps_html = joiner.join(f"<li>{step}</li>" for step in steps)
    return f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<title>Mühür · Acil Durum Kiti</title>
<style>
  body {{ font-family: system-ui, -apple-system, "Cantarell", sans-serif; color: #111827; max-width: 720px; margin: 32px auto; padding: 0 20px; line-height: 1.5; }}
  .head {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 3px solid #10b981; padding-bottom: 14px; margin-bottom: 24px; }}
  .brand {{ font-size: 26px; font-weight: 800; letter-spacing: -0.02em; }}
  .brand span {{ color: #059669; }}
  .meta {{ font-size: 12px; color: #4b5563; text-align: right; }}
  .card {{ border: 1px solid #d1d5db; border-radius: 12px; padding: 16px 20px; margin-bottom: 18px; }}
  .card h2 {{ margin: 0 0 10px 0; font-size: 14px; text-transform: uppercase; letter-spacing: 0.05em; color: #059669; }}
  .row {{ display: flex; justify-content: space-between; gap: 16px; padding: 6px 0; border-bottom: 1px solid #f3f4f6; font-size: 13px; }}
  .row:last-child {{ border-bottom: 0; }}
  .mono {{ font-family: ui-monospace, monospace; word-break: break-all; }}
  .write-box {{ border: 2px dashed #9ca3af; border-radius: 10px; height: 56px; margin-top: 8px; padding: 8px 12px; color: #6b7280; font-size: 12px; }}
  ol {{ padding-left: 20px; font-size: 13px; margin: 0; }}
  li {{ margin-bottom: 6px; }}
  .warn {{ background: #fef3c7; border: 1px solid #f59e0b; border-radius: 10px; padding: 12px 16px; font-size: 12.5px; color: #78350f; }}
  @media print {{ body {{ margin: 0; }} }}
</style>
</head>
<body>
  <div class="head">
    <div class="brand">Mühür <span>· Acil Durum Kiti</span></div>
    <div class="meta">Oluşturulma: {esc(stamp)}<br>Kayıt sayısı: {entry_count}</div>
  </div>

  <div class="warn">
    <strong>Güvenlik uyarısı:</strong> Bu belgede ana parolan yer almaz. Yazdırdıktan sonra ana parolanı yalnız kalemle aşağıdaki kutuya yaz ve bu kağıdı güvenli bir fiziksel yerde sakla.
  </div>

  <div class="card" style="margin-top: 18px;">
    <h2>Kasa ve Senkronizasyon Bilgileri</h2>
    <div class="row"><span>Kasa dosyası</span><span class="mono">{esc(vault_name)}</span></div>
    <div class="row"><span>Yerel yol</span><span class="mono">{esc(vault_path)}</span></div>
    <div class="row"><span>evnode sunucusu</span><span class="mono">{esc(server_url)}</span></div>
    <div class="row"><span>vault_id</span><span class="mono">{esc(vault_id)}</span></div>
  </div>

  <div class="card">
    <h2>Ana Parola (Elle Yazılacak Alan)</h2>
    <div class="write-box">Ana parolanı yalnız kağıda kalemle yaz (dijital kopyasını saklama)</div>
  </div>

  <div class="card">
    <h2>Kurtarma Adımları</h2>
    <ol>
      {steps_html}
    </ol>
  </div>
</body>
</html>
"""


def write_emergency_kit(target: Path, **kwargs) -> Path:
    """Write the Emergency Kit HTML so only its owner can read it."""
    content = build_emergency_kit_html(**kwargs)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    restrict_to_owner(target)
    return target


def create_encrypted_vault_backup(source: Path, backup_dir: Path | None = None) -> Path:
    """Create a timestamped owner-only copy of an already encrypted vault file.

    The bytes are copied exactly as they sit on disk, so this serves a
    KeePassXC .kdbx and the Windows envelopes.json alike: both are
    ciphertext, and neither opens without the master password.
    """
    resolved = source.resolve()
    if not resolved.exists():
        raise ValueError("Yedeklenecek kasa dosyası bulunamadı.")
    dest_dir = backup_dir or (resolved.parent / "muhur-backups")
    dest_dir.mkdir(parents=True, exist_ok=True)
    restrict_to_owner(dest_dir, directory=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    target = dest_dir / f"{resolved.stem}-yedek-{stamp}{resolved.suffix}"
    tmp = dest_dir / f".{target.name}.tmp"
    shutil.copyfile(resolved, tmp)
    restrict_to_owner(tmp)
    with tmp.open("r+b") as f:
        os.fsync(f.fileno())
    os.replace(tmp, target)
    restrict_to_owner(target)
    return target


def create_encrypted_kdbx_backup(source: Path, backup_dir: Path | None = None) -> Path:
    """Name kept for the KDBX desktop path."""
    return create_encrypted_vault_backup(source, backup_dir)
