"""Fedora fingerprint (fprintd) verification, GNOME Keyring secret storage, and vault prefs."""

from collections.abc import Callable
from dataclasses import dataclass
import getpass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading

import gi

gi.require_version("Gio", "2.0")
gi.require_version("Secret", "1")
from gi.repository import Gio, GLib, Secret  # noqa: E402

DEFAULT_CONFIG_DIR = Path.home() / ".config" / "parola-kasasi"
DEFAULT_PREFS_FILE = DEFAULT_CONFIG_DIR / "prefs.json"

SECRET_SCHEMA = Secret.Schema.new(
    "dev.metrohan.ParolaKasasi.VaultSecret",
    Secret.SchemaFlags.NONE,
    {"vault_path": Secret.SchemaAttributeType.STRING},
)


@dataclass
class VaultPrefs:
    last_kdbx: str = ""
    last_key_file: str = ""
    biometric_enabled: bool = False
    auto_sync_evnode: bool = True

    @classmethod
    def load(cls, path: Path = DEFAULT_PREFS_FILE) -> "VaultPrefs":
        if not path.exists():
            return cls()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return cls()
        return cls(
            last_kdbx=str(data.get("last_kdbx") or ""),
            last_key_file=str(data.get("last_key_file") or ""),
            biometric_enabled=bool(data.get("biometric_enabled", False)),
            auto_sync_evnode=bool(data.get("auto_sync_evnode", True)),
        )

    def save(self, path: Path = DEFAULT_PREFS_FILE) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.parent.chmod(0o700)
        payload = json.dumps(
            {
                "last_kdbx": self.last_kdbx,
                "last_key_file": self.last_key_file,
                "biometric_enabled": self.biometric_enabled,
                "auto_sync_evnode": self.auto_sync_evnode,
            },
            indent=2,
        ) + "\n"
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, path)
        finally:
            if tmp.exists():
                tmp.unlink(missing_ok=True)


def uses_tpm_polkit() -> bool:
    """Return True if hardware TPM2 + polkit secret store is installed."""
    try:
        from tpm_polkit import is_tpm_polkit_installed
        return is_tpm_polkit_installed()
    except Exception:
        return False


def _reset_keyring_session() -> None:
    """Drop libsecret's cached D-Bus/SecretService session (e.g. after keyring daemon restart)."""
    try:
        Secret.Service.disconnect()
    except Exception:
        pass


def _keyring_lookup_with_reconnect(resolved: str) -> str | None:
    try:
        return Secret.password_lookup_sync(SECRET_SCHEMA, {"vault_path": resolved}, None)
    except GLib.Error:
        _reset_keyring_session()
        try:
            return Secret.password_lookup_sync(SECRET_SCHEMA, {"vault_path": resolved}, None)
        except GLib.Error as error:
            print(f"[muhur] GNOME Keyring lookup failed after reconnect: {error}", file=sys.stderr)
            return None


def has_vault_secret(vault_path: Path) -> bool:
    """Non-interactive check whether a vault secret is configured (never triggers pkexec)."""
    if uses_tpm_polkit():
        return True
    resolved = str(vault_path.resolve())
    return _keyring_lookup_with_reconnect(resolved) is not None


def store_vault_secret(vault_path: Path, master_password: str) -> None:
    """Store vault master password in TPM2+polkit (if installed) or GNOME Keyring.

    When TPM2+polkit is installed, never silently downgrade to GNOME Keyring, and
    purge any stale Keyring copy once TPM2 sealing succeeds.
    """
    resolved = str(vault_path.resolve())
    if uses_tpm_polkit():
        from tpm_polkit import tpm_store_secret
        if not tpm_store_secret(vault_path, master_password):
            raise RuntimeError("TPM2 + polkit mühürleme iptal edildi veya başarısız.")
        try:
            Secret.password_clear_sync(SECRET_SCHEMA, {"vault_path": resolved}, None)
        except GLib.Error:
            pass
        return
    label = f"Mühür · {vault_path.name}"
    try:
        Secret.password_store_sync(
            SECRET_SCHEMA,
            {"vault_path": resolved},
            Secret.COLLECTION_DEFAULT,
            label,
            master_password,
            None,
        )
    except GLib.Error:
        _reset_keyring_session()
        Secret.password_store_sync(
            SECRET_SCHEMA,
            {"vault_path": resolved},
            Secret.COLLECTION_DEFAULT,
            label,
            master_password,
            None,
        )


def lookup_vault_secret(vault_path: Path) -> str | None:
    """Retrieve vault master password from TPM2+polkit (if installed) or GNOME Keyring.

    When TPM2+polkit is installed, fail closed: never fall back to GNOME Keyring
    if polkit authorization is denied, cancelled, or fails.
    """
    if uses_tpm_polkit():
        try:
            from tpm_polkit import tpm_lookup_secret
            return tpm_lookup_secret(vault_path)
        except Exception:
            return None
    resolved = str(vault_path.resolve())
    return _keyring_lookup_with_reconnect(resolved)


def clear_vault_secret(vault_path: Path) -> None:
    """Remove stored vault master password from TPM2+polkit, GNOME Keyring, and fast cache."""
    try:
        from tpm_polkit import is_tpm_polkit_installed, tpm_clear_secret
        if is_tpm_polkit_installed():
            tpm_clear_secret(vault_path)
    except Exception:
        pass
    resolved = str(vault_path.resolve())
    try:
        Secret.password_clear_sync(SECRET_SCHEMA, {"vault_path": resolved}, None)
    except GLib.Error:
        pass
    try:
        from fast_cache import clear_fast_cache
        clear_fast_cache(vault_path)
    except Exception:
        pass


def is_fingerprint_available(user: str | None = None) -> tuple[bool, str]:
    """Check via fprintd D-Bus whether a sensor exists and has enrolled fingers for user."""
    if not shutil.which("fprintd-verify"):
        return False, "fprintd-verify bulunamadı"
    username = user or getpass.getuser()
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        dev_res = bus.call_sync(
            "net.reactivated.Fprint",
            "/net/reactivated/Fprint/Manager",
            "net.reactivated.Fprint.Manager",
            "GetDefaultDevice",
            None,
            GLib.VariantType("(o)"),
            Gio.DBusCallFlags.NONE,
            2000,
            None,
        )
        device_path = dev_res.unpack()[0]
        fingers_res = bus.call_sync(
            "net.reactivated.Fprint",
            device_path,
            "net.reactivated.Fprint.Device",
            "ListEnrolledFingers",
            GLib.Variant("(s)", (username,)),
            GLib.VariantType("(as)"),
            Gio.DBusCallFlags.NONE,
            2000,
            None,
        )
        fingers = fingers_res.unpack()[0]
        if not fingers:
            return False, "Kayıtlı parmak izi yok"
        name_res = bus.call_sync(
            "net.reactivated.Fprint",
            device_path,
            "org.freedesktop.DBus.Properties",
            "Get",
            GLib.Variant("(ss)", ("net.reactivated.Fprint.Device", "name")),
            GLib.VariantType("(v)"),
            Gio.DBusCallFlags.NONE,
            2000,
            None,
        )
        sensor_name = str(name_res.unpack()[0])
        return True, sensor_name
    except Exception:
        return False, "Parmak izi sensörü erişilebilir değil"


_STATUS_MESSAGES = {
    "verify-retry-scan": "Tekrar dene — parmağını sensöre tam yerleştir.",
    "verify-swipe-too-short": "Çok hızlı çektin — parmağını biraz daha tut.",
    "verify-finger-not-centered": "Parmak ortalanmadı — tekrar dokun.",
    "verify-remove-and-retry": "Parmağını kaldırıp tekrar dokun.",
    "verify-no-match": "Parmak izi eşleşmedi.",
    "verify-match": "Parmak izi doğrulandı.",
}


def _verify_fingerprint_dbus(
    timeout_sec: float = 20.0,
    on_status: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[bool, str] | None:
    """Direct D-Bus fprintd verification (no subprocess fork overhead, instant release)."""
    username = getpass.getuser()
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        dev_res = bus.call_sync(
            "net.reactivated.Fprint",
            "/net/reactivated/Fprint/Manager",
            "net.reactivated.Fprint.Manager",
            "GetDefaultDevice",
            None,
            GLib.VariantType("(o)"),
            Gio.DBusCallFlags.NONE,
            1500,
            None,
        )
        device_path = dev_res.unpack()[0]
    except Exception:
        return None  # Fallback to CLI if D-Bus unavailable

    ctx = GLib.MainContext.new()
    ctx.push_thread_default()
    loop = GLib.MainLoop.new(ctx, False)
    result = {"matched": False, "msg": "Parmak izi doğrulanamadı.", "done": False}
    claimed = False
    sub_id = 0

    def finish(matched: bool, msg: str):
        if not result["done"]:
            result["matched"] = matched
            result["msg"] = msg
            result["done"] = True
            loop.quit()

    def on_signal(_conn, _sender, _path, _iface, _signal, params):
        status_str, done = params.unpack()
        msg = _STATUS_MESSAGES.get(status_str, "Parmak izi doğrulanamadı.")
        if on_status:
            on_status(msg)
        if status_str == "verify-match":
            finish(True, "Parmak izi doğrulandı.")
        elif done:
            finish(False, msg)

    try:
        sub_id = bus.signal_subscribe(
            "net.reactivated.Fprint",
            "net.reactivated.Fprint.Device",
            "VerifyStatus",
            device_path,
            None,
            Gio.DBusSignalFlags.NONE,
            on_signal,
        )
        bus.call_sync(
            "net.reactivated.Fprint",
            device_path,
            "net.reactivated.Fprint.Device",
            "Claim",
            GLib.Variant("(s)", (username,)),
            None,
            Gio.DBusCallFlags.NONE,
            2000,
            None,
        )
        claimed = True
        bus.call_sync(
            "net.reactivated.Fprint",
            device_path,
            "net.reactivated.Fprint.Device",
            "VerifyStart",
            GLib.Variant("(s)", ("any",)),
            None,
            Gio.DBusCallFlags.NONE,
            2000,
            None,
        )
        if on_status:
            on_status("Parmağını sensöre dokundur…")

        timeout_src = GLib.timeout_source_new(int(timeout_sec * 1000))
        timeout_src.set_callback(lambda *_: (finish(False, "Parmak izi zaman aşımına uğradı."), False)[1])
        timeout_src.attach(ctx)

        cancel_src = None
        if cancel_event is not None:
            cancel_src = GLib.timeout_source_new(50)
            def check_cancel(*_):
                if cancel_event.is_set():
                    finish(False, "Parmak izi doğrulaması iptal edildi.")
                    return False
                return not result["done"]
            cancel_src.set_callback(check_cancel)
            cancel_src.attach(ctx)

        loop.run()
        timeout_src.destroy()
        if cancel_src is not None:
            cancel_src.destroy()
    except Exception:
        return None
    finally:
        if sub_id:
            try:
                bus.signal_unsubscribe(sub_id)
            except Exception:
                pass
        if claimed:
            for method in ("VerifyStop", "Release"):
                try:
                    bus.call_sync(
                        "net.reactivated.Fprint",
                        device_path,
                        "net.reactivated.Fprint.Device",
                        method,
                        None,
                        None,
                        Gio.DBusCallFlags.NONE,
                        1000,
                        None,
                    )
                except Exception:
                    pass
        ctx.pop_thread_default()

    return result["matched"], result["msg"]


def verify_fingerprint(
    timeout_sec: float = 20.0,
    on_status: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    use_dbus: bool = True,
) -> tuple[bool, str]:
    """Verify fingerprint via direct D-Bus (fast), falling back to fprintd-verify."""
    if use_dbus:
        dbus_result = _verify_fingerprint_dbus(
            timeout_sec=timeout_sec,
            on_status=on_status,
            cancel_event=cancel_event,
        )
        if dbus_result is not None:
            return dbus_result

    executable = shutil.which("fprintd-verify")
    if not executable:
        return False, "fprintd-verify kurulu değil."

    if on_status:
        on_status("Parmağını sensöre dokundur…")

    proc = subprocess.Popen(
        [executable],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    matched = False
    last_msg = "Parmak izi doğrulanamadı."
    timer = threading.Timer(timeout_sec, proc.terminate)
    timer.start()

    def watch_cancel():
        if cancel_event is None:
            return
        while proc.poll() is None:
            if cancel_event.wait(0.1):
                proc.terminate()
                return

    watcher = None
    if cancel_event is not None:
        watcher = threading.Thread(target=watch_cancel, daemon=True)
        watcher.start()

    try:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.strip()
            for token, msg in _STATUS_MESSAGES.items():
                if token in line:
                    last_msg = msg
                    if on_status:
                        on_status(msg)
                    if token == "verify-match":
                        matched = True
        proc.wait(timeout=2)
    except Exception:
        proc.kill()
    finally:
        timer.cancel()

    if cancel_event and cancel_event.is_set():
        return False, "Parmak izi doğrulaması iptal edildi."
    if matched:
        return True, "Parmak izi doğrulandı."
    return False, last_msg
