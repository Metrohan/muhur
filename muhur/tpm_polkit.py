"""Optional TPM2 + polkit hardware-backed secret store for Mühür (Fedora/Linux).

When installed via `sudo ./polkit/install_tpm_polkit.sh`, the vault master password
is sealed with `systemd-creds --with-key=tpm2` into a root-owned 0600 file under
`/var/lib/muhur/<uid>/` so no unprivileged process running as the user can read it
without passing a live polkit (fingerprint/PAM) check.
"""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import shutil
import subprocess

HELPER_PATH = Path("/usr/local/libexec/muhur-tpm-helper")
POLICY_PATH = Path("/usr/share/polkit-1/actions/dev.metrohan.muhur.policy")
TPM_DEVICE = Path("/dev/tpmrm0")


def vault_slot_id(vault_path: Path) -> str:
    """Deterministic 32-hex slot ID for a resolved KDBX path."""
    return sha256(str(vault_path.resolve()).encode("utf-8")).hexdigest()[:32]


def is_tpm_hardware_present() -> bool:
    return TPM_DEVICE.exists() and shutil.which("systemd-creds") is not None


def is_tpm_polkit_installed() -> bool:
    return (
        is_tpm_hardware_present()
        and HELPER_PATH.exists()
        and POLICY_PATH.exists()
        and shutil.which("pkexec") is not None
    )


def tpm_store_secret(vault_path: Path, secret: str, runner=subprocess.run) -> bool:
    """Seal `secret` into TPM2 via pkexec + muhur-tpm-helper."""
    if not secret or not is_tpm_polkit_installed():
        return False
    slot = vault_slot_id(vault_path)
    res = runner(
        ["pkexec", str(HELPER_PATH), "seal", slot],
        input=secret.encode("utf-8"),
        capture_output=True,
        timeout=30,
        check=False,
    )
    return res.returncode == 0


def tpm_lookup_secret(vault_path: Path, runner=subprocess.run) -> str | None:
    """Unseal secret from TPM2 after live polkit/fingerprint authorization."""
    if not is_tpm_polkit_installed():
        return None
    slot = vault_slot_id(vault_path)
    res = runner(
        ["pkexec", str(HELPER_PATH), "unseal", slot],
        capture_output=True,
        timeout=30,
        check=False,
    )
    if res.returncode != 0:
        return None
    val = res.stdout.decode("utf-8", errors="strict").rstrip("\r\n")
    return val if val else None


def tpm_clear_secret(vault_path: Path, runner=subprocess.run) -> bool:
    if not is_tpm_polkit_installed():
        return False
    slot = vault_slot_id(vault_path)
    res = runner(
        ["pkexec", str(HELPER_PATH), "clear", slot],
        capture_output=True,
        timeout=20,
        check=False,
    )
    return res.returncode == 0
