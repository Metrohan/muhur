"""Spotlight/Raycast-style global quick search launcher for Mühür (GTK4 + Libadwaita)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

from biometric_unlock import (  # noqa: E402
    VaultPrefs,
    has_vault_secret,
    is_fingerprint_available,
    lookup_vault_secret,
    uses_tpm_polkit,
    verify_fingerprint,
)
from fast_cache import (  # noqa: E402
    get_or_create_cache_key,
    load_fast_cache,
    lookup_cache_key,
    save_fast_cache,
)
from kdbx_sync import snapshot_file  # noqa: E402
from keepass_reader import Entry, read_database  # noqa: E402
from totp import extract_totp_uri, totp_for_notes  # noqa: E402

APP_ID = "dev.metrohan.MuhurQuickSearch"
CLIPBOARD_TTL_SECONDS = 20

CSS = """
window.quick-window {
    background-color: #14171a;
}
.quick-search {
    font-size: 16px;
    padding: 10px 14px;
    border-radius: 12px;
    background-color: #1c2127;
}
.quick-row {
    padding: 8px 12px;
    border-radius: 10px;
    margin: 2px 8px;
}
.quick-row:selected {
    background-color: rgba(16, 185, 129, 0.22);
}
.quick-title {
    font-weight: 700;
    font-size: 14px;
}
.quick-sub {
    font-size: 12px;
    color: rgba(243, 246, 244, 0.62);
}
.quick-totp-pill {
    background-color: rgba(16, 185, 129, 0.18);
    color: #34d399;
    border-radius: 999px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
    font-family: monospace;
}
.quick-footer {
    font-size: 11.5px;
    color: rgba(243, 246, 244, 0.52);
    padding: 8px 14px;
    border-top: 1px solid rgba(255, 255, 255, 0.06);
}
"""


class QuickSearchWindow(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application):
        super().__init__(application=app, title="Mühür · Hızlı Arama")
        self.add_css_class("quick-window")
        self.set_default_size(560, 440)
        self.set_resizable(False)

        self.executor = ThreadPoolExecutor(max_workers=2)
        self.entries: list[Entry] = []
        self.filtered: list[Entry] = []
        self._cancel = threading.Event()
        self._copied_secret: str | None = None

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)

        header = Adw.HeaderBar()
        header.set_show_title(True)
        header.set_title_widget(Adw.WindowTitle(title="Mühür · Hızlı Arama", subtitle="Parmak iziyle doğrulanıyor…"))
        self.header_title = header.get_title_widget()
        root.append(header)

        self.search_entry = Gtk.SearchEntry()
        self.search_entry.add_css_class("quick-search")
        self.search_entry.set_placeholder_text("Site, başlık veya kullanıcı adı ara…")
        self.search_entry.set_margin_start(12)
        self.search_entry.set_margin_end(12)
        self.search_entry.set_margin_top(10)
        self.search_entry.set_margin_bottom(8)
        self.search_entry.set_sensitive(False)
        self.search_entry.connect("changed", lambda *_: self._refresh_list())
        root.append(self.search_entry)

        self.stack = Gtk.Stack()
        self.stack.set_vexpand(True)

        self.status_page = Adw.StatusPage(
            icon_name="auth-fingerprint-symbolic",
            title="Parmağını sensöre dokundur",
            description="Kasa açıldığında anında arama yapabilirsin.",
        )
        self.status_page.add_css_class("compact")
        self.stack.add_named(self.status_page, "status")

        pw_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        pw_box.set_valign(Gtk.Align.CENTER)
        pw_box.set_margin_start(48)
        pw_box.set_margin_end(48)
        pw_lbl = Gtk.Label(label="Ana parolayla kilidi aç")
        pw_lbl.add_css_class("title-3")
        self.pw_entry = Gtk.PasswordEntry()
        self.pw_entry.set_show_peek_icon(True)
        self.pw_entry.props.placeholder_text = "Kasa ana parolası… (Enter)"
        self.pw_entry.connect("activate", self._on_password_unlock)
        self.pw_err = Gtk.Label(label="")
        self.pw_err.add_css_class("caption")
        pw_box.append(pw_lbl)
        pw_box.append(self.pw_entry)
        pw_box.append(self.pw_err)
        self.stack.add_named(pw_box, "password")

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_vexpand(True)
        self.listbox = Gtk.ListBox()
        self.listbox.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.listbox.connect("row-activated", lambda *_: self._copy_selected("password"))
        scroll.set_child(self.listbox)
        self.stack.add_named(scroll, "list")

        root.append(self.stack)

        self.footer = Gtk.Label(
            label="Enter: Parola kopyala  ·  Shift+Enter: Kullanıcı adı  ·  Ctrl+T: 2FA kodu  ·  Esc: Kapat"
        )
        self.footer.add_css_class("quick-footer")
        self.footer.set_xalign(0)
        root.append(self.footer)

        self.set_content(root)

        key_ctrl = Gtk.EventControllerKey()
        key_ctrl.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        key_ctrl.connect("key-pressed", self._on_key_pressed)
        self.add_controller(key_ctrl)

        self.connect("close-request", self._on_close)
        GLib.idle_add(self._start_unlock)

    def _start_unlock(self):
        prefs = VaultPrefs.load()
        if not prefs.last_kdbx or not Path(prefs.last_kdbx).exists():
            self.status_page.set_title("Kasa bulunamadı")
            self.status_page.set_description("Önce Mühür masaüstü uygulamasından bir KDBX kasası aç.")
            return False

        vault_path = Path(prefs.last_kdbx)
        self._vault_path = vault_path
        key_file = Path(prefs.last_key_file) if prefs.last_key_file else None
        if key_file and not key_file.exists():
            key_file = None
        self._key_file = key_file

        fp_ok, _ = is_fingerprint_available()
        if not (prefs.biometric_enabled and fp_ok and has_vault_secret(vault_path)):
            self.header_title.set_subtitle(f"{vault_path.name} · ana parola")
            self.stack.set_visible_child_name("password")
            self.pw_entry.grab_focus()
            return False

        def worker():
            if uses_tpm_polkit():
                secret = lookup_vault_secret(vault_path)
                if secret is None:
                    return False, "TPM2 doğrulaması iptal edildi.", []
            else:
                ok, msg = verify_fingerprint(timeout_sec=20.0, cancel_event=self._cancel)
                if not ok:
                    return False, msg, []
                secret = lookup_vault_secret(vault_path)
                if secret is None:
                    return False, "Keyring'de kasa parolası bulunamadı.", []
            snap = snapshot_file(vault_path)
            cache_key = lookup_cache_key(vault_path)
            entries = load_fast_cache(vault_path, snap.sha256, cache_key) if cache_key else None
            if entries is None:
                entries = read_database(vault_path, secret, key_file)
                try:
                    save_fast_cache(vault_path, snap.sha256, entries, get_or_create_cache_key(vault_path))
                except Exception:
                    pass
            return True, vault_path.name, entries

        fut = self.executor.submit(worker)

        def done(_f):
            def on_ui():
                try:
                    ok, info, entries = fut.result()
                except Exception as err:
                    ok, info, entries = False, str(err), []
                if not ok:
                    self.status_page.set_title("Doğrulanamadı")
                    self.status_page.set_description(info)
                    return False
                self.entries = entries
                self.header_title.set_subtitle(f"{info} · {len(entries)} kayıt")
                self.search_entry.set_sensitive(True)
                self.stack.set_visible_child_name("list")
                self._refresh_list()
                self.search_entry.grab_focus()
                return False

            GLib.idle_add(on_ui)

        fut.add_done_callback(done)
        return False

    def _on_password_unlock(self, _entry):
        pw = self.pw_entry.get_text()
        self.pw_entry.set_text("")
        if not pw:
            return
        self.pw_entry.set_sensitive(False)
        self.pw_err.set_label("Açılıyor…")
        vault_path = self._vault_path
        key_file = self._key_file

        def worker():
            return read_database(vault_path, pw, key_file)

        fut = self.executor.submit(worker)

        def done(_f):
            def on_ui():
                self.pw_entry.set_sensitive(True)
                try:
                    entries = fut.result()
                except Exception as err:
                    self.pw_err.set_label(str(err))
                    self.pw_entry.grab_focus()
                    return False
                self.entries = entries
                self.header_title.set_subtitle(f"{vault_path.name} · {len(entries)} kayıt")
                self.search_entry.set_sensitive(True)
                self.stack.set_visible_child_name("list")
                self._refresh_list()
                self.search_entry.grab_focus()
                return False

            GLib.idle_add(on_ui)

        fut.add_done_callback(done)

    def _refresh_list(self):
        while child := self.listbox.get_first_child():
            self.listbox.remove(child)

        needle = self.search_entry.get_text().casefold().strip()
        if not needle:
            self.filtered = list(self.entries[:30])
        else:
            tokens = needle.split()
            self.filtered = [
                e for e in self.entries
                if all(
                    tok in f"{e.title} {e.username} {e.url} {e.group}".casefold()
                    for tok in tokens
                )
            ][:30]

        for idx, entry in enumerate(self.filtered):
            row = Gtk.ListBoxRow()
            row.entry_index = idx  # type: ignore[attr-defined]
            row.add_css_class("quick-row")

            box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            col.set_hexpand(True)

            t = Gtk.Label(label=entry.title)
            t.set_xalign(0)
            t.set_ellipsize(Pango.EllipsizeMode.END)
            t.add_css_class("quick-title")
            col.append(t)

            sub_text = " · ".join(p for p in (entry.username, entry.url) if p) or entry.group or "—"
            s = Gtk.Label(label=sub_text)
            s.set_xalign(0)
            s.set_ellipsize(Pango.EllipsizeMode.END)
            s.add_css_class("quick-sub")
            col.append(s)
            box.append(col)

            if extract_totp_uri(entry.notes):
                pill = Gtk.Label(label="2FA")
                pill.add_css_class("quick-totp-pill")
                pill.set_valign(Gtk.Align.CENTER)
                box.append(pill)

            row.set_child(box)
            self.listbox.append(row)

        first = self.listbox.get_row_at_index(0)
        if first:
            self.listbox.select_row(first)

    def _selected_entry(self) -> Entry | None:
        row = self.listbox.get_selected_row()
        if row is None:
            return None
        idx = getattr(row, "entry_index", None)
        if idx is None or idx >= len(self.filtered):
            return None
        return self.filtered[idx]

    def _move_selection(self, delta: int):
        if not self.filtered:
            return
        row = self.listbox.get_selected_row()
        idx = getattr(row, "entry_index", 0) if row is not None else 0
        nxt = max(0, min(len(self.filtered) - 1, idx + delta))
        target = self.listbox.get_row_at_index(nxt)
        if target:
            self.listbox.select_row(target)

    def _copy_selected(self, mode: str):
        entry = self._selected_entry()
        if not entry:
            return
        if mode == "username":
            value = entry.username
        elif mode == "totp":
            code = totp_for_notes(entry.notes)
            value = code.code if code else ""
        else:
            value = entry.password

        if not value:
            self.footer.set_label("Seçili kayıtta bu alan boş.")
            return

        clip = Gdk.Display.get_default().get_clipboard()
        clip.set(value)
        self._copied_secret = value

        # Hide immediately so user lands back in their previous app,
        # keep Wayland clipboard alive for 20s, then wipe & exit.
        self.set_visible(False)
        self.entries = []
        self.filtered = []

        def clear_and_quit():
            try:
                Gdk.Display.get_default().get_clipboard().set("")
            except Exception:
                pass
            self._copied_secret = None
            app = self.get_application()
            if app:
                app.quit()
            return False

        GLib.timeout_add_seconds(CLIPBOARD_TTL_SECONDS, clear_and_quit)

    def _on_key_pressed(self, _ctrl, keyval, _keycode, state):
        if keyval == Gdk.KEY_Escape:
            self._cancel.set()
            self.close()
            return True
        if keyval == Gdk.KEY_Down:
            self._move_selection(1)
            return True
        if keyval == Gdk.KEY_Up:
            self._move_selection(-1)
            return True
        if keyval in (Gdk.KEY_Return, Gdk.KEY_KP_Enter):
            if state & Gdk.ModifierType.SHIFT_MASK:
                self._copy_selected("username")
            else:
                self._copy_selected("password")
            return True
        if (state & Gdk.ModifierType.CONTROL_MASK) and keyval in (Gdk.KEY_t, Gdk.KEY_T):
            self._copy_selected("totp")
            return True
        return False

    def _on_close(self, _win):
        self._cancel.set()
        self.entries = []
        self.filtered = []
        self.executor.shutdown(wait=False, cancel_futures=True)
        return False


class QuickSearchApp(Adw.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE)

    def do_activate(self):
        Gtk.Window.set_default_icon_name("muhur")
        Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_DARK)
        provider = Gtk.CssProvider()
        provider.load_from_string(CSS)
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(),
            provider,
            Gtk.STYLE_PROVIDER_PRIORITY_USER,
        )
        win = QuickSearchWindow(self)
        win.present()


def main() -> int:
    return QuickSearchApp().run([])


if __name__ == "__main__":
    raise SystemExit(main())
