"""Native GTK4 + Libadwaita desktop client for KeePassXC (.kdbx) vaults."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import sys
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

from biometric_unlock import (  # noqa: E402
    VaultPrefs,
    clear_vault_secret,
    has_vault_secret,
    is_fingerprint_available,
    lookup_vault_secret,
    store_vault_secret,
    uses_tpm_polkit,
    verify_fingerprint,
)
from fast_cache import (  # noqa: E402
    get_or_create_cache_key,
    load_fast_cache,
    lookup_cache_key,
    save_fast_cache,
)

from emergency_kit import create_encrypted_kdbx_backup, write_emergency_kit  # noqa: E402
from import_csv import import_csv_into_kdbx  # noqa: E402
from qr_code import build_pairing_uri, render_qr_png  # noqa: E402
from security_audit import audit_entries, audit_hibp_entries  # noqa: E402
from totp import extract_totp_uri, merge_totp_into_notes, strip_totp_from_notes, totp_for_notes  # noqa: E402
from kdbx_sync import (  # noqa: E402
    ChangeStatus,
    KdbxConflictError,
    KdbxSnapshot,
    detect_change,
    entries_diff,
    safe_add_in_place,
    safe_delete_in_place,
    safe_edit_in_place,
    safe_merge_remote_entries,
    save_conflict_copy,
    save_edit_conflict_copy,
    snapshot_file,
)
from keepass_reader import (  # noqa: E402
    Entry,
    add_to_copy,
    generate_password,
    read_database,
)
from remote_sync import (  # noqa: E402
    RemoteSyncClient,
    SyncConfig,
    SyncError,
    derive_sync_key,
    entry_payload_bytes,
    entry_record_id,
    entry_revision_id,
)

APP_ID = "dev.metrohan.ParolaKasasi"

CSS = """
:root {
    --accent-bg-color: #10b981;
    --accent-fg-color: #052016;
    --accent-color: #34d399;
}

window {
    background-color: #14171a;
}

.vault-sidebar {
    background-color: #181c20;
}

.vault-detail {
    background-color: #14171a;
}

.vault-avatar {
    border-radius: 12px;
    font-weight: 700;
    font-size: 13px;
    min-width: 36px;
    min-height: 36px;
}

.vault-avatar-lg {
    border-radius: 16px;
    font-weight: 700;
    font-size: 20px;
    min-width: 54px;
    min-height: 54px;
}

.av-0 { background-color: rgba(52, 211, 153, 0.16); color: #6ee7b7; }
.av-1 { background-color: rgba(96, 165, 250, 0.16); color: #93c5fd; }
.av-2 { background-color: rgba(251, 191, 36, 0.16); color: #fcd34d; }
.av-3 { background-color: rgba(192, 132, 252, 0.16); color: #d8b4fe; }
.av-4 { background-color: rgba(248, 113, 113, 0.16); color: #fca5a5; }
.av-5 { background-color: rgba(45, 212, 191, 0.16); color: #5eead4; }

.entry-row {
    padding: 8px 10px;
    border-radius: 10px;
    margin: 2px 8px;
}

list.navigation-sidebar > row:selected {
    background-image: none;
    background-color: rgba(16, 185, 129, 0.16);
    color: #f3f6f4;
}

list.navigation-sidebar > row:selected:hover {
    background-color: rgba(16, 185, 129, 0.22);
}

.entry-title {
    font-weight: 600;
    font-size: 13.5px;
}

.entry-sub {
    font-size: 11.5px;
    opacity: 0.65;
}

.group-pill {
    background-color: rgba(255, 255, 255, 0.07);
    border-radius: 999px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 600;
    opacity: 0.85;
}

button.group-chip {
    background-image: none;
    background-color: rgba(255, 255, 255, 0.06);
    color: rgba(255, 255, 255, 0.78);
    border-radius: 999px;
    padding: 4px 11px;
    min-height: 26px;
    font-size: 11.5px;
    font-weight: 600;
}

button.group-chip:hover {
    background-color: rgba(255, 255, 255, 0.12);
}

button.group-chip.active {
    background-color: rgba(16, 185, 129, 0.22);
    color: #6ee7b7;
}

button.danger-pill {
    background-image: none;
    background-color: #dc2626;
    color: #fef2f2;
    font-weight: 700;
    padding: 10px 22px;
}

button.danger-pill:hover {
    background-color: #ef4444;
}

.sync-pill {
    background-color: rgba(52, 211, 153, 0.14);
    color: #6ee7b7;
    border-radius: 999px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 600;
}

.sync-pill-warn {
    background-color: rgba(251, 191, 36, 0.16);
    color: #fcd34d;
    border-radius: 999px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 600;
}

.conflict-bar {
    background-color: rgba(251, 191, 36, 0.14);
    border-bottom: 1px solid rgba(251, 191, 36, 0.25);
    padding: 10px 18px;
}

.conflict-bar label {
    color: #fde68a;
    font-size: 12.5px;
    font-weight: 500;
}

.mono-secret {
    font-family: monospace;
    font-size: 13px;
}

.detail-hero-title {
    font-size: 22px;
    font-weight: 700;
}

button.emerald-primary {
    background-image: none;
    background-color: #10b981;
    color: #052016;
    font-weight: 700;
    padding: 10px 22px;
}

button.emerald-primary:hover {
    background-color: #34d399;
}

button.emerald-primary:active {
    background-color: #059669;
}

button.emerald-primary:disabled {
    opacity: 0.4;
}

.lock-card {
    background-color: #1b2026;
    border-radius: 20px;
    padding: 36px 40px;
    border: 1px solid rgba(255, 255, 255, 0.06);
}

.fp-accent-icon {
    color: #34d399;
}
"""


def _avatar_meta(title: str) -> tuple[str, str]:
    clean = (title or "?").strip()
    parts = [p for p in clean.split() if p]
    if len(parts) >= 2:
        initials = (parts[0][0] + parts[1][0]).upper()
    elif parts:
        initials = parts[0][:2].upper()
    else:
        initials = "?"
    bucket = int(sha256(clean.lower().encode()).hexdigest()[:2], 16) % 6
    return initials, f"av-{bucket}"


def _open_with_snapshot(path: Path, password: str, key_file: Path | None, use_fast_cache: bool = False):
    snap = snapshot_file(path)
    if use_fast_cache:
        cache_key = lookup_cache_key(path)
        if cache_key is not None:
            cached = load_fast_cache(path, snap.sha256, cache_key)
            if cached is not None:
                return cached, snap
    entries = read_database(path, password, key_file)
    return entries, snap


class VaultWindow(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application):
        super().__init__(application=app, title="Mühür")
        self.set_default_size(1060, 680)
        self.set_size_request(740, 500)

        self.executor = ThreadPoolExecutor(max_workers=2)
        self.entries: list[Entry] = []
        self.filtered_entries: list[Entry] = []
        self.selected_entry: Entry | None = None
        self.active_group: str | None = None
        self.source: Path | None = None
        self.key_file: Path | None = None
        self.snapshot: KdbxSnapshot | None = None
        self.password_visible = False

        self.clipboard_secret: str | None = None
        self.clipboard_timer_id: int | None = None
        self.lock_timer_id: int | None = None
        self.poll_timer_id: int | None = None
        self._busy = False
        self._fp_cancel: threading.Event | None = None
        self.prefs = VaultPrefs.load()
        self._fp_available, self._fp_sensor_name = is_fingerprint_available()

        self.connect("close-request", self._on_close_request)
        self._setup_shortcuts()
        self._build_ui()
        self._refresh_lock_view()

    def _setup_shortcuts(self):
        controller = Gtk.ShortcutController()
        controller.set_scope(Gtk.ShortcutScope.MANAGED)
        shortcuts = [
            ("<Control>f", lambda *_: self._focus_search()),
            ("<Control>l", lambda *_: self.lock_vault() if self.source else None),
            ("<Control>o", lambda *_: self.pick_kdbx_file()),
            ("<Control>n", lambda *_: self.open_add_dialog() if self.source else None),
            ("<Control>e", lambda *_: self.open_edit_dialog() if self.selected_entry else None),
        ]
        for accel, cb in shortcuts:
            trigger = Gtk.ShortcutTrigger.parse_string(accel)
            action = Gtk.CallbackAction.new(lambda _w, _a, fn=cb: (fn(), True)[1])
            controller.add_shortcut(Gtk.Shortcut.new(trigger, action))
        self.add_controller(controller)

    def _build_ui(self):
        self.toast_overlay = Adw.ToastOverlay()
        self.set_content(self.toast_overlay)

        self.root_stack = Gtk.Stack()
        self.root_stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self.root_stack.set_transition_duration(180)
        self.toast_overlay.set_child(self.root_stack)

        self.root_stack.add_named(self._build_lock_view(), "locked")
        self.root_stack.add_named(self._build_workspace_view(), "unlocked")
        self.root_stack.set_visible_child_name("locked")

    def _build_lock_view(self) -> Gtk.Widget:
        toolbar_view = Adw.ToolbarView()
        header = Adw.HeaderBar()
        header.set_show_title(False)
        toolbar_view.add_top_bar(header)

        clamp = Adw.Clamp(maximum_size=460)
        clamp.set_vexpand(True)
        clamp.set_valign(Gtk.Align.CENTER)
        clamp.set_margin_start(24)
        clamp.set_margin_end(24)

        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        card.add_css_class("lock-card")
        card.set_halign(Gtk.Align.FILL)

        self.lock_icon = Gtk.Image.new_from_icon_name("changes-prevent-symbolic")
        self.lock_icon.set_pixel_size(52)
        self.lock_icon.set_opacity(0.95)
        card.append(self.lock_icon)

        self.lock_title = Gtk.Label(label="Mühür")
        self.lock_title.add_css_class("title-1")
        card.append(self.lock_title)

        self.lock_subtitle = Gtk.Label(
            label="Yerel KeePassXC (.kdbx) dosyanı aç.\nParolalar yalnız kilit açıkken bellekte tutulur."
        )
        self.lock_subtitle.set_justify(Gtk.Justification.CENTER)
        self.lock_subtitle.set_wrap(True)
        self.lock_subtitle.add_css_class("dim-label")
        card.append(self.lock_subtitle)

        self.lock_primary_btn = Gtk.Button(label="KDBX kasası aç…")
        self.lock_primary_btn.add_css_class("pill")
        self.lock_primary_btn.add_css_class("suggested-action")
        self.lock_primary_btn.add_css_class("emerald-primary")
        self.lock_primary_btn.set_halign(Gtk.Align.CENTER)
        self.lock_primary_btn.set_margin_top(8)
        self.lock_primary_btn.connect("clicked", lambda *_: self._on_lock_primary_clicked())
        card.append(self.lock_primary_btn)

        sec_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        sec_box.set_halign(Gtk.Align.CENTER)

        self.lock_pw_btn = Gtk.Button(label="Ana parolayla aç")
        self.lock_pw_btn.add_css_class("flat")
        self.lock_pw_btn.set_visible(False)
        self.lock_pw_btn.connect("clicked", lambda *_: self._open_remembered_with_password())
        sec_box.append(self.lock_pw_btn)

        self.lock_other_btn = Gtk.Button(label="Başka kasa seç…")
        self.lock_other_btn.add_css_class("flat")
        self.lock_other_btn.set_visible(False)
        self.lock_other_btn.connect("clicked", lambda *_: (self._cancel_fingerprint(), self.pick_kdbx_file()))
        sec_box.append(self.lock_other_btn)
        card.append(sec_box)

        hint = Gtk.Label(label="Ctrl+O ile aç  ·  20 sn pano temizliği  ·  evnode E2EE senkron")
        hint.add_css_class("caption")
        hint.add_css_class("dim-label")
        hint.set_margin_top(4)
        card.append(hint)

        clamp.set_child(card)
        toolbar_view.set_content(clamp)
        return toolbar_view

    def _remembered_vault_path(self) -> Path | None:
        if not self.prefs.last_kdbx:
            return None
        p = Path(self.prefs.last_kdbx)
        return p if p.exists() else None

    def _can_fingerprint_unlock(self) -> bool:
        vault = self._remembered_vault_path()
        return bool(
            vault
            and self.prefs.biometric_enabled
            and self._fp_available
            and has_vault_secret(vault)
        )

    def _refresh_lock_view(self):
        vault = self._remembered_vault_path()
        if vault and self._can_fingerprint_unlock():
            self.lock_icon.set_from_icon_name("auth-fingerprint-symbolic")
            self.lock_icon.add_css_class("fp-accent-icon")
            self.lock_title.set_label(vault.stem)
            self.lock_subtitle.set_label(
                f"Parmak iziyle hızlı aç\n{self._fp_sensor_name}"
            )
            self.lock_primary_btn.set_label("Parmak iziyle aç")
            self.lock_primary_btn.set_sensitive(True)
            self.lock_pw_btn.set_visible(True)
            self.lock_other_btn.set_visible(True)
        elif vault:
            self.lock_icon.set_from_icon_name("changes-prevent-symbolic")
            self.lock_icon.remove_css_class("fp-accent-icon")
            self.lock_title.set_label(vault.stem)
            self.lock_subtitle.set_label(f"{vault.name} hazır.\nKilidi ana parolanla aç.")
            self.lock_primary_btn.set_label("Kasayı aç")
            self.lock_primary_btn.set_sensitive(True)
            self.lock_pw_btn.set_visible(False)
            self.lock_other_btn.set_visible(True)
        else:
            self.lock_icon.set_from_icon_name("changes-prevent-symbolic")
            self.lock_icon.remove_css_class("fp-accent-icon")
            self.lock_title.set_label("Mühür")
            self.lock_subtitle.set_label(
                "Yerel KeePassXC (.kdbx) dosyanı aç.\nParolalar yalnız kilit açıkken bellekte tutulur."
            )
            self.lock_primary_btn.set_label("KDBX kasası aç…")
            self.lock_primary_btn.set_sensitive(True)
            self.lock_pw_btn.set_visible(False)
            self.lock_other_btn.set_visible(False)

    def _on_lock_primary_clicked(self):
        vault = self._remembered_vault_path()
        if vault and self._can_fingerprint_unlock():
            self._start_fingerprint_unlock(vault)
        elif vault:
            self._open_remembered_with_password()
        else:
            self.pick_kdbx_file()

    def _open_remembered_with_password(self):
        self._cancel_fingerprint()
        vault = self._remembered_vault_path()
        if vault:
            self.open_unlock_dialog(vault)

    def _cancel_fingerprint(self):
        if self._fp_cancel is not None:
            self._fp_cancel.set()
            self._fp_cancel = None

    def _start_fingerprint_unlock(self, vault: Path):
        self._cancel_fingerprint()
        cancel = threading.Event()
        self._fp_cancel = cancel
        self.lock_primary_btn.set_sensitive(False)
        self.lock_primary_btn.set_label("Parmak izi bekleniyor…")

        def on_status(msg: str):
            GLib.idle_add(self.lock_subtitle.set_label, msg)

        def worker():
            if uses_tpm_polkit():
                on_status("TPM2 + polkit kimlik doğrulaması bekleniyor…")
                secret = lookup_vault_secret(vault)
                if secret is None:
                    return False, "TPM2 kimlik doğrulaması iptal edildi veya kasa mühürlü değil.", None
                return True, "Doğrulandı", secret
            ok, msg = verify_fingerprint(timeout_sec=20.0, on_status=on_status, cancel_event=cancel)
            if not ok:
                return False, msg, None
            secret = lookup_vault_secret(vault)
            return True, msg, secret

        fut = self.executor.submit(worker)

        def done(_f):
            def on_ui():
                if self._fp_cancel is cancel:
                    self._fp_cancel = None
                try:
                    ok, msg, secret = fut.result()
                except Exception:
                    ok, msg, secret = False, "Parmak izi doğrulanamadı.", None
                if not ok:
                    self.lock_subtitle.set_label(msg)
                    self.lock_primary_btn.set_label("Parmak iziyle aç")
                    self.lock_primary_btn.set_sensitive(True)
                    return False
                if secret is None:
                    self._show_toast("Kayıtlı kasa parolası bulunamadı; ana parolayla aç.", timeout=5)
                    self._refresh_lock_view()
                    self.open_unlock_dialog(vault)
                    return False
                kf = Path(self.prefs.last_key_file) if self.prefs.last_key_file else None
                if kf and not kf.exists():
                    kf = None
                self._unlock_async(
                    vault, secret, kf, is_reload=False, remember_biometric=None, use_fast_cache=True
                )
                return False

            GLib.idle_add(on_ui)

        fut.add_done_callback(done)

    def _build_workspace_view(self) -> Gtk.Widget:
        self.split_view = Adw.NavigationSplitView()
        self.split_view.set_min_sidebar_width(300)
        self.split_view.set_max_sidebar_width(380)
        self.split_view.set_sidebar_width_fraction(0.34)

        # --- Sidebar ---
        sidebar_toolbar = Adw.ToolbarView()
        sidebar_toolbar.add_css_class("vault-sidebar")

        sidebar_header = Adw.HeaderBar()
        self.sidebar_title = Adw.WindowTitle(title="Mühür", subtitle="")
        sidebar_header.set_title_widget(self.sidebar_title)

        open_btn = Gtk.Button(icon_name="document-open-symbolic", tooltip_text="Başka KDBX aç (Ctrl+O)")
        open_btn.connect("clicked", lambda *_: self.pick_kdbx_file())
        sidebar_header.pack_start(open_btn)

        add_btn = Gtk.Button(icon_name="list-add-symbolic", tooltip_text="Yeni kayıt ekle (Ctrl+N)")
        add_btn.connect("clicked", lambda *_: self.open_add_dialog())
        sidebar_header.pack_end(add_btn)

        sidebar_toolbar.add_top_bar(sidebar_header)

        sidebar_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)

        search_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        search_box.set_margin_start(12)
        search_box.set_margin_end(12)
        search_box.set_margin_top(8)
        search_box.set_margin_bottom(8)

        self.search_entry = Gtk.SearchEntry()
        self.search_entry.set_placeholder_text("Başlık, kullanıcı, site ara… (Ctrl+F)")
        self.search_entry.set_hexpand(True)
        self.search_entry.connect("changed", lambda *_: self._refresh_list())
        search_box.append(self.search_entry)
        sidebar_body.append(search_box)

        self.group_scroll = Gtk.ScrolledWindow()
        self.group_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.NEVER)
        self.group_scroll.set_margin_start(12)
        self.group_scroll.set_margin_end(12)
        self.group_scroll.set_margin_bottom(8)
        self.group_scroll.set_visible(False)
        self.group_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self.group_scroll.set_child(self.group_box)
        sidebar_body.append(self.group_scroll)

        self.list_stack = Gtk.Stack()
        self.list_stack.set_vexpand(True)

        scrolled = Gtk.ScrolledWindow()
        scrolled.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scrolled.set_vexpand(True)

        self.listbox = Gtk.ListBox()
        self.listbox.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.listbox.add_css_class("navigation-sidebar")
        self.listbox.connect("row-selected", self._on_row_selected)
        scrolled.set_child(self.listbox)
        self.list_stack.add_named(scrolled, "list")

        self.list_empty_status = Adw.StatusPage(
            icon_name="edit-find-symbolic",
            title="Kayıt bulunamadı",
            description="Arama filtreni temizle veya yeni kayıt ekle.",
        )
        self.list_empty_status.add_css_class("compact")
        self.list_stack.add_named(self.list_empty_status, "empty")

        sidebar_body.append(self.list_stack)
        sidebar_toolbar.set_content(sidebar_body)

        sidebar_page = Adw.NavigationPage.new(sidebar_toolbar, "Kayıtlar")
        self.split_view.set_sidebar(sidebar_page)

        # --- Content / Detail Pane ---
        content_toolbar = Adw.ToolbarView()
        content_toolbar.add_css_class("vault-detail")

        content_header = Adw.HeaderBar()
        content_header.set_show_title(False)

        self.sync_pill = Gtk.Label(label="Diskle senkron")
        self.sync_pill.add_css_class("sync-pill")
        content_header.pack_start(self.sync_pill)

        remote_btn = Gtk.Button(tooltip_text="evnode şifreli senkronizasyon ve cihaz eşleştirme")
        remote_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        remote_box.append(Gtk.Image.new_from_icon_name("network-server-symbolic"))
        remote_box.append(Gtk.Label(label="evnode"))
        remote_btn.set_child(remote_box)
        remote_btn.connect("clicked", lambda *_: self.open_remote_sync_dialog())
        content_header.pack_start(remote_btn)

        import_btn = Gtk.Button(tooltip_text="Apple Passwords / Chrome / Bitwarden CSV veya ZIP içe aktar")
        import_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        import_box.append(Gtk.Image.new_from_icon_name("document-import-symbolic"))
        import_box.append(Gtk.Label(label="İçe aktar"))
        import_btn.set_child(import_box)
        import_btn.connect("clicked", lambda *_: self.pick_import_csv())
        content_header.pack_start(import_btn)

        audit_btn = Gtk.Button(tooltip_text="Parola sağlık raporu, sızıntı taraması ve Acil Durum Kiti")
        audit_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        audit_box.append(Gtk.Image.new_from_icon_name("security-high-symbolic"))
        audit_box.append(Gtk.Label(label="Güvenlik"))
        audit_btn.set_child(audit_box)
        audit_btn.connect("clicked", lambda *_: self.open_security_audit_dialog())
        content_header.pack_start(audit_btn)

        settings_btn = Gtk.Button(icon_name="emblem-system-symbolic", tooltip_text="Ayarlar (parmak izi, senkron, güvenlik)")
        settings_btn.connect("clicked", lambda *_: self.open_settings_dialog())
        content_header.pack_start(settings_btn)

        lock_btn = Gtk.Button(tooltip_text="Kasayı kilitle (Ctrl+L)")
        lock_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        lock_box.append(Gtk.Image.new_from_icon_name("system-lock-screen-symbolic"))
        lock_box.append(Gtk.Label(label="Kilitle"))
        lock_btn.set_child(lock_box)
        lock_btn.connect("clicked", lambda *_: self.lock_vault())
        content_header.pack_end(lock_btn)

        self.delete_btn = Gtk.Button(icon_name="user-trash-symbolic", tooltip_text="Kaydı sil")
        self.delete_btn.set_sensitive(False)
        self.delete_btn.connect("clicked", lambda *_: self.open_delete_dialog())
        content_header.pack_end(self.delete_btn)

        self.edit_btn = Gtk.Button(icon_name="document-edit-symbolic", tooltip_text="Kaydı düzenle (Ctrl+E)")
        self.edit_btn.set_sensitive(False)
        self.edit_btn.connect("clicked", lambda *_: self.open_edit_dialog())
        content_header.pack_end(self.edit_btn)

        content_toolbar.add_top_bar(content_header)

        self.sync_banner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.sync_banner.add_css_class("conflict-bar")
        self.sync_banner.set_visible(False)
        warn_icon = Gtk.Image.new_from_icon_name("dialog-warning-symbolic")
        warn_icon.set_pixel_size(16)
        self.sync_banner.append(warn_icon)
        self.sync_banner_label = Gtk.Label(
            label="KDBX dosyası dışarıdan değişti. Veri kaybını önlemek için yeniden yükle."
        )
        self.sync_banner_label.set_xalign(0)
        self.sync_banner_label.set_hexpand(True)
        self.sync_banner_label.set_wrap(True)
        self.sync_banner.append(self.sync_banner_label)
        reload_btn = Gtk.Button(label="Yeniden yükle")
        reload_btn.add_css_class("pill")
        reload_btn.connect("clicked", lambda *_: self._reload_current_vault())
        self.sync_banner.append(reload_btn)
        content_toolbar.add_top_bar(self.sync_banner)

        self.detail_stack = Gtk.Stack()
        self.detail_stack.set_vexpand(True)

        no_sel = Adw.StatusPage(
            icon_name="dialog-password-symbolic",
            title="Bir kayıt seç",
            description="Sol listeden bir hesap seçerek kullanıcı adı ve parolayı kopyalayabilirsin.",
        )
        self.detail_stack.add_named(no_sel, "empty")

        self.detail_stack.add_named(self._build_detail_card(), "detail")
        self.detail_stack.set_visible_child_name("empty")

        content_toolbar.set_content(self.detail_stack)

        content_page = Adw.NavigationPage.new(content_toolbar, "Ayrıntı")
        self.split_view.set_content(content_page)
        return self.split_view

    def _build_detail_card(self) -> Gtk.Widget:
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        clamp = Adw.Clamp(maximum_size=620)
        clamp.set_margin_top(28)
        clamp.set_margin_bottom(28)
        clamp.set_margin_start(24)
        clamp.set_margin_end(24)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=22)

        # Hero row: avatar + title + group pill + primary copy button
        hero = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        hero.set_valign(Gtk.Align.CENTER)

        self.detail_avatar = Gtk.Label(label="?")
        self.detail_avatar.add_css_class("vault-avatar-lg")
        self.detail_avatar.set_valign(Gtk.Align.CENTER)
        hero.append(self.detail_avatar)

        title_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        title_col.set_hexpand(True)
        title_col.set_valign(Gtk.Align.CENTER)

        self.detail_title = Gtk.Label(label="")
        self.detail_title.set_xalign(0)
        self.detail_title.set_wrap(True)
        self.detail_title.add_css_class("detail-hero-title")
        title_col.append(self.detail_title)

        self.detail_group = Gtk.Label(label="")
        self.detail_group.set_halign(Gtk.Align.START)
        self.detail_group.add_css_class("group-pill")
        title_col.append(self.detail_group)
        hero.append(title_col)

        self.primary_copy_btn = Gtk.Button()
        self.primary_copy_btn.add_css_class("pill")
        self.primary_copy_btn.add_css_class("suggested-action")
        self.primary_copy_btn.add_css_class("emerald-primary")
        self.primary_copy_btn.set_valign(Gtk.Align.CENTER)
        btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        btn_box.append(Gtk.Image.new_from_icon_name("edit-copy-symbolic"))
        btn_box.append(Gtk.Label(label="Parolayı kopyala"))
        self.primary_copy_btn.set_child(btn_box)
        self.primary_copy_btn.connect("clicked", lambda *_: self._copy_field("password"))
        hero.append(self.primary_copy_btn)

        root.append(hero)

        # Credentials group
        cred_group = Adw.PreferencesGroup(title="Giriş bilgileri")

        self.user_row = Adw.ActionRow(title="Kullanıcı adı", subtitle="—")
        self.user_row.set_subtitle_selectable(True)
        self.copy_user_btn = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="Kullanıcı adını kopyala")
        self.copy_user_btn.add_css_class("flat")
        self.copy_user_btn.set_valign(Gtk.Align.CENTER)
        self.copy_user_btn.connect("clicked", lambda *_: self._copy_field("username"))
        self.user_row.add_suffix(self.copy_user_btn)
        cred_group.add(self.user_row)

        self.pass_row = Adw.ActionRow(title="Parola", subtitle="••••••••••••")
        self.reveal_btn = Gtk.Button(icon_name="view-reveal-symbolic", tooltip_text="Parolayı göster / gizle")
        self.reveal_btn.add_css_class("flat")
        self.reveal_btn.set_valign(Gtk.Align.CENTER)
        self.reveal_btn.connect("clicked", lambda *_: self._toggle_password_visibility())
        self.pass_row.add_suffix(self.reveal_btn)

        self.copy_pass_small_btn = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="Parolayı kopyala")
        self.copy_pass_small_btn.add_css_class("flat")
        self.copy_pass_small_btn.set_valign(Gtk.Align.CENTER)
        self.copy_pass_small_btn.connect("clicked", lambda *_: self._copy_field("password"))
        self.pass_row.add_suffix(self.copy_pass_small_btn)
        cred_group.add(self.pass_row)

        self.totp_row = Adw.ActionRow(title="Doğrulama kodu (2FA)", subtitle="—")
        self.totp_row.add_css_class("mono-secret")
        self.totp_row.set_visible(False)
        self.copy_totp_btn = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="2FA kodunu kopyala")
        self.copy_totp_btn.add_css_class("flat")
        self.copy_totp_btn.set_valign(Gtk.Align.CENTER)
        self.copy_totp_btn.connect("clicked", lambda *_: self._copy_totp())
        self.totp_row.add_suffix(self.copy_totp_btn)
        cred_group.add(self.totp_row)

        self.url_row = Adw.ActionRow(title="Site adresi", subtitle="—")
        self.url_row.set_subtitle_selectable(True)
        self.copy_url_btn = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="Adresi kopyala")
        self.copy_url_btn.add_css_class("flat")
        self.copy_url_btn.set_valign(Gtk.Align.CENTER)
        self.copy_url_btn.connect("clicked", lambda *_: self._copy_field("url"))
        self.url_row.add_suffix(self.copy_url_btn)
        cred_group.add(self.url_row)

        root.append(cred_group)

        # Notes group (hidden when empty)
        self.notes_group = Adw.PreferencesGroup(title="Notlar")
        self.notes_row = Adw.ActionRow(title="", subtitle="")
        self.notes_row.set_subtitle_selectable(True)
        self.notes_row.set_subtitle_lines(8)
        self.notes_group.add(self.notes_row)
        self.notes_group.set_visible(False)
        root.append(self.notes_group)

        # Vault file metadata footer
        self.meta_label = Gtk.Label(label="")
        self.meta_label.set_xalign(0)
        self.meta_label.add_css_class("caption")
        self.meta_label.add_css_class("dim-label")
        root.append(self.meta_label)

        clamp.set_child(root)
        scroll.set_child(clamp)
        return scroll

    # --- File Picking & Unlock ---

    def pick_kdbx_file(self):
        dialog = Gtk.FileDialog(title="KeePassXC kasası seç")
        kdbx_filter = Gtk.FileFilter()
        kdbx_filter.set_name("KeePassXC kasası (*.kdbx)")
        kdbx_filter.add_pattern("*.kdbx")
        filters = Gio.ListStore.new(Gtk.FileFilter)
        filters.append(kdbx_filter)
        dialog.set_filters(filters)
        dialog.open(self, None, self._on_kdbx_picked)

    def _on_kdbx_picked(self, dialog: Gtk.FileDialog, result):
        try:
            gfile = dialog.open_finish(result)
        except GLib.Error:
            return
        if gfile and gfile.get_path():
            self.open_unlock_dialog(Path(gfile.get_path()))

    def pick_import_csv(self):
        if not self.source or not self.snapshot:
            self._show_toast("Önce bir kasa aç.", timeout=4)
            return
        dialog = Gtk.FileDialog(title="Apple Passwords / CSV veya Safari ZIP seç")
        csv_filter = Gtk.FileFilter()
        csv_filter.set_name("Parola dışa aktarımı (*.csv, *.zip)")
        csv_filter.add_pattern("*.csv")
        csv_filter.add_pattern("*.CSV")
        csv_filter.add_pattern("*.zip")
        csv_filter.add_pattern("*.ZIP")
        filters = Gio.ListStore.new(Gtk.FileFilter)
        filters.append(csv_filter)
        dialog.set_filters(filters)
        dialog.open(self, None, self._on_import_csv_picked)

    def _on_import_csv_picked(self, dialog: Gtk.FileDialog, result):
        try:
            gfile = dialog.open_finish(result)
        except GLib.Error:
            return
        if not gfile or not gfile.get_path():
            return
        import_path = Path(gfile.get_path())
        vault = self.source
        snap = self.snapshot
        kf = self.key_file
        existing = list(self.entries)
        if not vault or not snap:
            return
        pw = lookup_vault_secret(vault) or ""
        if not pw and kf is None:
            self._show_toast("CSV içe aktarmak için parmak izi/Keyring kaydı gerekli.", timeout=5)
            return

        self._show_toast(f"{import_path.name} içe aktarılıyor…", timeout=4)

        def worker():
            return import_csv_into_kdbx(vault, snap, pw, kf, existing, import_path)

        fut = self.executor.submit(worker)

        def done(_f):
            def on_ui():
                try:
                    summary = fut.result()
                except KdbxConflictError as err:
                    self._show_toast(str(err), timeout=6)
                    return False
                except ValueError as err:
                    self._show_toast(str(err), timeout=6)
                    return False
                except Exception as err:
                    self._show_toast(f"İçe aktarma hatası: {err}", timeout=6)
                    return False

                if summary.imported > 0:
                    self.entries = summary.entries
                    self.snapshot = summary.snapshot
                    self._refresh_fast_cache()
                    self.sidebar_title.set_subtitle(f"{len(self.entries)} kayıt")
                    self._set_sync_ok()
                    self._refresh_group_chips()
                    self._refresh_list()
                    self._show_toast(
                        f"{summary.source_format}: {summary.imported} kayıt eklendi "
                        f"({summary.skipped_duplicates} mükerrer atlandı). "
                        f"Düz metin dosyayı silmeyi unutma.",
                        timeout=7,
                    )
                    if self.prefs.auto_sync_evnode and pw:
                        self._background_evnode_sync(list(self.entries), pw)
                else:
                    self._show_toast(
                        f"{summary.source_format}: yeni kayıt yok "
                        f"({summary.skipped_duplicates} mükerrer, {summary.skipped_invalid} boş).",
                        timeout=5,
                    )
                return False

            GLib.idle_add(on_ui)

        fut.add_done_callback(done)

    def open_unlock_dialog(self, path: Path, is_reload: bool = False):
        dialog = Adw.Dialog()
        dialog.set_title("Kasayı yeniden yükle" if is_reload else "Kasa kilidini aç")
        dialog.set_content_width(420)

        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        header.set_show_end_title_buttons(True)
        toolbar.add_top_bar(header)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        box.set_margin_top(16)
        box.set_margin_bottom(24)
        box.set_margin_start(20)
        box.set_margin_end(20)

        file_label = Gtk.Label(label=path.name)
        file_label.add_css_class("title-3")
        file_label.set_xalign(0)
        file_label.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
        box.append(file_label)

        path_label = Gtk.Label(label=str(path.parent))
        path_label.add_css_class("caption")
        path_label.add_css_class("dim-label")
        path_label.set_xalign(0)
        path_label.set_ellipsize(Pango.EllipsizeMode.START)
        box.append(path_label)

        group = Adw.PreferencesGroup()
        pw_row = Adw.PasswordEntryRow(title="Ana parola")
        group.add(pw_row)

        selected_key: list[Path | None] = [self.key_file if is_reload else None]
        key_row = Adw.ActionRow(
            title="Anahtar dosyası",
            subtitle=selected_key[0].name if selected_key[0] else "İsteğe bağlı",
        )
        key_btn = Gtk.Button(label="Seç…")
        key_btn.set_valign(Gtk.Align.CENTER)

        def pick_key(*_):
            kf_dialog = Gtk.FileDialog(title="Anahtar dosyası seç")

            def done(d, res):
                try:
                    gf = d.open_finish(res)
                except GLib.Error:
                    return
                if gf and gf.get_path():
                    selected_key[0] = Path(gf.get_path())
                    key_row.set_subtitle(selected_key[0].name)

            kf_dialog.open(self, None, done)

        key_btn.connect("clicked", pick_key)
        key_row.add_suffix(key_btn)
        group.add(key_row)

        bio_row = None
        if self._fp_available and not is_reload:
            bio_row = Adw.SwitchRow(
                title="Parmak iziyle açmayı etkinleştir",
                subtitle="Parola GNOME Keyring'de saklanır, açılışta sensör sorulur.",
            )
            bio_row.set_active(
                self.prefs.biometric_enabled and self.prefs.last_kdbx == str(path.resolve())
            )
            group.add(bio_row)

        box.append(group)

        unlock_btn = Gtk.Button(label="Yeniden yükle" if is_reload else "Kilidi aç")
        unlock_btn.add_css_class("pill")
        unlock_btn.add_css_class("suggested-action")
        unlock_btn.add_css_class("emerald-primary")

        def submit(*_):
            password = pw_row.get_text()
            pw_row.set_text("")
            enable_bio = bio_row.get_active() if bio_row is not None else self.prefs.biometric_enabled
            dialog.close()
            self._unlock_async(
                path, password, selected_key[0], is_reload=is_reload, remember_biometric=enable_bio
            )

        unlock_btn.connect("clicked", submit)
        pw_row.connect("entry-activated", submit)
        box.append(unlock_btn)

        toolbar.set_content(box)
        dialog.set_child(toolbar)
        dialog.present(self)
        pw_row.grab_focus()

    def _unlock_async(
        self,
        path: Path,
        password: str,
        key_file: Path | None,
        is_reload: bool = False,
        remember_biometric: bool | None = None,
        use_fast_cache: bool = False,
    ):
        previous_entries = list(self.entries) if is_reload else []
        self._busy = True
        self._show_toast("Kasa açılıyor…", timeout=2)
        future = self.executor.submit(_open_with_snapshot, path, password, key_file, use_fast_cache)

        def on_done(_fut):
            GLib.idle_add(
                self._finish_unlock,
                future,
                path,
                key_file,
                is_reload,
                previous_entries,
                password,
                remember_biometric,
            )

        future.add_done_callback(on_done)

    def _finish_unlock(
        self,
        future,
        path: Path,
        key_file: Path | None,
        is_reload: bool,
        previous_entries: list[Entry],
        password: str = "",
        remember_biometric: bool | None = None,
    ):
        self._busy = False
        try:
            entries, snap = future.result()
        except (ValueError, OSError) as error:
            msg = str(error) if isinstance(error, ValueError) else "Dosya okunamadı."
            self._show_toast(msg, timeout=5)
            self._refresh_lock_view()
            return False

        self.entries = entries
        self.source = path.resolve()
        self.key_file = key_file
        self.snapshot = snap
        self.active_group = None
        self.password_visible = False

        # Persist remembered vault + optional biometric keyring secret
        self.prefs.last_kdbx = str(self.source)
        self.prefs.last_key_file = str(key_file.resolve()) if key_file else ""
        if remember_biometric is not None:
            self.prefs.biometric_enabled = remember_biometric
            if remember_biometric and password:
                try:
                    store_vault_secret(self.source, password)
                except Exception:
                    self.prefs.biometric_enabled = False
            elif not remember_biometric:
                clear_vault_secret(self.source)
        self.prefs.save()
        self._refresh_fast_cache()

        self.sidebar_title.set_title(path.stem)
        self.sidebar_title.set_subtitle(f"{len(entries)} kayıt")
        self._set_sync_ok()
        self.search_entry.set_text("")
        self._refresh_group_chips()
        self._refresh_list()
        self.root_stack.set_visible_child_name("unlocked")
        self._start_timers()

        if is_reload:
            diff = entries_diff(previous_entries, entries)
            if diff.is_empty:
                self._show_toast("Kasa yeniden yüklendi · içerik aynı")
            else:
                self._show_toast(
                    f"Yeniden yüklendi · +{len(diff.added)} / -{len(diff.removed)} / ~{len(diff.changed)}"
                )
        else:
            self._show_toast(f"{path.name} açıldı ({len(entries)} kayıt)")
            if self.prefs.auto_sync_evnode and password:
                self._background_evnode_sync(list(entries), password)
        return False

    def _refresh_fast_cache(self):
        if not self.prefs.biometric_enabled or not self.source or not self.snapshot:
            return
        try:
            cache_key = get_or_create_cache_key(self.source)
            save_fast_cache(self.source, self.snapshot.sha256, self.entries, cache_key)
            self._notify_bridge_session("unlock")
        except Exception:
            pass

    def _notify_bridge_session(self, action: str):
        """Mirror unlock/lock state to local Zen autofill bridge (127.0.0.1:8733)."""
        token_file = Path.home() / ".config" / "parola-kasasi" / "bridge.token"
        if not token_file.exists():
            return

        def worker():
            try:
                import json as _json
                from urllib.request import Request as _Req, urlopen as _open
                token = token_file.read_text(encoding="utf-8").strip()
                if len(token) < 32:
                    return
                body = _json.dumps({"action": action}).encode("utf-8")
                req = _Req(
                    "http://127.0.0.1:8733/v1/sync-session",
                    data=body,
                    headers={"Content-Type": "application/json", "X-Parola-Token": token},
                    method="POST",
                )
                with _open(req, timeout=1.0):
                    pass
            except Exception:
                pass

        try:
            self.executor.submit(worker)
        except Exception:
            pass

    def _background_evnode_sync(self, entries: list[Entry], master_pw: str):
        cfg = SyncConfig.load()
        if not Path(cfg.token_file).exists():
            return
        source, snap, key_file = self.source, self.snapshot, self.key_file

        def worker():
            token = cfg.read_token()
            client = RemoteSyncClient(cfg.server_url, token, timeout=3.0)
            if not client.health():
                return None
            key = derive_sync_key(master_pw, cfg.vault_id)
            push_res = client.push_entries(entries, key, cfg.vault_id, cfg.pushed_revisions)
            pull_res = client.pull_entries(key, cfg.vault_id, after_seq=0, expected_min_seq=cfg.last_seq)
            merge_res = None
            if source and snap and (pull_res.entries or pull_res.deleted_record_ids):
                merge_res = safe_merge_remote_entries(
                    source,
                    snap,
                    master_pw,
                    key_file,
                    entries,
                    list(pull_res.entries.values()),
                    cfg.pushed_revisions,
                    entry_record_id,
                    lambda e: entry_revision_id(entry_payload_bytes(e)),
                    deleted_record_ids=pull_res.deleted_record_ids,
                )
                for e in merge_res.entries:
                    cfg.pushed_revisions[entry_record_id(e)] = entry_revision_id(entry_payload_bytes(e))
            cfg.last_seq = max(cfg.last_seq, push_res.latest_seq, pull_res.latest_seq)
            cfg.save()
            return push_res, merge_res

        fut = self.executor.submit(worker)

        def done(_f):
            try:
                res = fut.result()
            except Exception:
                return
            if res is None:
                return
            push_res, merge_res = res

            def on_ui():
                if merge_res is not None and merge_res.changed_count > 0 and self.source == source:
                    self.entries = merge_res.entries
                    self.snapshot = merge_res.snapshot
                    self._refresh_fast_cache()
                    self.sidebar_title.set_subtitle(f"{len(self.entries)} kayıt")
                    self._set_sync_ok()
                    self._refresh_group_chips()
                    self._refresh_list()
                    self._show_toast(
                        f"evnode'dan +{merge_res.imported} yeni / ~{merge_res.updated} güncel kayıt alındı",
                        4,
                    )
                elif push_res.pushed > 0:
                    self._show_toast(
                        f"evnode senkronize · +{push_res.pushed} kayıt gönderildi (seq #{cfg.last_seq})",
                        3,
                    )
                return False

            GLib.idle_add(on_ui)

        fut.add_done_callback(done)

    def _reload_current_vault(self):
        if self.source:
            self.open_unlock_dialog(self.source, is_reload=True)

    # --- Remote evnode E2EE Sync & Device Pairing ---

    def open_remote_sync_dialog(self):
        cfg = SyncConfig.load()
        dialog = Adw.Dialog()
        dialog.set_title("evnode Senkronizasyon")
        dialog.set_content_width(480)

        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        toolbar.add_top_bar(header)

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_propagate_natural_height(True)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        box.set_margin_top(16)
        box.set_margin_bottom(24)
        box.set_margin_start(20)
        box.set_margin_end(20)

        # 1. Server status group
        srv_group = Adw.PreferencesGroup(title="Sunucu bağlantısı")
        url_row = Adw.EntryRow(title="Sunucu adresi")
        url_row.set_text(cfg.server_url)
        srv_group.add(url_row)

        health_row = Adw.ActionRow(title="Durum", subtitle="Kontrol ediliyor…")
        check_btn = Gtk.Button(label="Kontrol et")
        check_btn.set_valign(Gtk.Align.CENTER)
        health_row.add_suffix(check_btn)
        srv_group.add(health_row)

        vault_row = Adw.ActionRow(
            title="Kasa kimliği (vault_id)",
            subtitle=f"{cfg.vault_id[:16]}…  ·  Son sıra: #{cfg.last_seq}",
        )
        copy_vid_btn = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="Tam vault_id kopyala")
        copy_vid_btn.add_css_class("flat")
        copy_vid_btn.set_valign(Gtk.Align.CENTER)
        copy_vid_btn.connect("clicked", lambda *_: (
            Gdk.Display.get_default().get_clipboard().set(cfg.vault_id),
            self._show_toast("vault_id kopyalandı", timeout=2),
        ))
        vault_row.add_suffix(copy_vid_btn)
        srv_group.add(vault_row)
        box.append(srv_group)

        def check_health(*_):
            target_url = url_row.get_text().strip().rstrip("/")
            health_row.set_subtitle("Kontrol ediliyor…")

            def worker():
                return RemoteSyncClient(target_url).health()

            fut = self.executor.submit(worker)

            def done(_f):
                ok = False
                try:
                    ok = fut.result()
                except Exception:
                    ok = False
                GLib.idle_add(
                    health_row.set_subtitle,
                    "Bağlı · 204 No Content" if ok else "Ulaşılamadı (NetBird açık mı?)",
                )

            fut.add_done_callback(done)

        check_btn.connect("clicked", check_health)
        check_health()

        # 2. E2EE Sync group
        sync_group = Adw.PreferencesGroup(
            title="Şifreli senkronizasyon (AES-256-GCM)",
            description="Kayıtlar yalnız cihazda şifrelenir; evnode düz metin görmez.",
        )
        pw_row = Adw.PasswordEntryRow(title="Senkron ana parolası")
        sync_group.add(pw_row)
        box.append(sync_group)

        sync_btn = Gtk.Button(label="Şimdi senkronize et (Gönder + Çek)")
        sync_btn.add_css_class("pill")
        sync_btn.add_css_class("suggested-action")
        sync_btn.add_css_class("emerald-primary")

        sync_result_label = Gtk.Label(label="")
        sync_result_label.set_xalign(0)
        sync_result_label.set_wrap(True)
        sync_result_label.add_css_class("caption")
        sync_result_label.add_css_class("dim-label")

        def run_sync(*_):
            master_pw = pw_row.get_text()
            pw_row.set_text("")
            if not master_pw:
                self._show_toast("Senkron için ana parola gir.")
                return
            cfg.server_url = url_row.get_text().strip().rstrip("/")
            sync_btn.set_sensitive(False)
            sync_result_label.set_label("Argon2id anahtarı türetiliyor ve evnode ile senkronize ediliyor…")
            current_entries = list(self.entries)

            def worker():
                token = cfg.read_token()
                client = RemoteSyncClient(cfg.server_url, token)
                key = derive_sync_key(master_pw, cfg.vault_id)
                push_res = client.push_entries(current_entries, key, cfg.vault_id, cfg.pushed_revisions)
                pull_res = client.pull_entries(key, cfg.vault_id, after_seq=0, expected_min_seq=cfg.last_seq)
                merge_res = None
                if self.source and self.snapshot and pull_res.entries:
                    merge_res = safe_merge_remote_entries(
                        self.source,
                        self.snapshot,
                        master_pw,
                        self.key_file,
                        current_entries,
                        list(pull_res.entries.values()),
                        cfg.pushed_revisions,
                        entry_record_id,
                        lambda e: entry_revision_id(entry_payload_bytes(e)),
                    )
                    for e in merge_res.entries:
                        cfg.pushed_revisions[entry_record_id(e)] = entry_revision_id(entry_payload_bytes(e))
                cfg.last_seq = max(cfg.last_seq, push_res.latest_seq, pull_res.latest_seq)
                cfg.save()
                return push_res, pull_res, merge_res

            fut = self.executor.submit(worker)

            def done(_f):
                def on_ui():
                    sync_btn.set_sensitive(True)
                    try:
                        push_res, pull_res, merge_res = fut.result()
                    except (SyncError, KdbxConflictError, ValueError, OSError) as error:
                        msg = str(error)
                        sync_result_label.set_label(msg)
                        self._show_toast(msg, timeout=5)
                        return False
                    if merge_res is not None and merge_res.changed_count > 0:
                        self.entries = merge_res.entries
                        self.snapshot = merge_res.snapshot
                        self.sidebar_title.set_subtitle(f"{len(self.entries)} kayıt")
                        self._set_sync_ok()
                        self._refresh_group_chips()
                        self._refresh_list()
                    summary = (
                        f"Tamam · +{push_res.pushed} gönderildi, {push_res.skipped} güncel, "
                        f"{len(pull_res.entries)} uzak kayıt (seq #{cfg.last_seq})"
                    )
                    if merge_res is not None and merge_res.changed_count > 0:
                        summary += (
                            f" · KDBX: +{merge_res.imported} yeni"
                            f" / ~{merge_res.updated} güncel"
                            + (f" / {merge_res.conflicts} çakışma" if merge_res.conflicts else "")
                        )
                    if pull_res.failed_decrypt:
                        summary += f" · {pull_res.failed_decrypt} kayıt farklı anahtarla şifreli"
                    sync_result_label.set_label(summary)
                    vault_row.set_subtitle(f"{cfg.vault_id[:16]}…  ·  Son sıra: #{cfg.last_seq}")
                    self._show_toast(summary, timeout=5)
                    return False

                GLib.idle_add(on_ui)

            fut.add_done_callback(done)

        sync_btn.connect("clicked", run_sync)
        pw_row.connect("entry-activated", run_sync)
        box.append(sync_btn)
        box.append(sync_result_label)

        # 3. Device pairing group
        pair_group = Adw.PreferencesGroup(title="Cihaz eşleştirme")
        pair_row = Adw.ActionRow(title="Yeni cihaz kodu", subtitle="Tek kullanımlık, 5 dakika geçerli")
        pair_code_holder: list[str] = [""]

        copy_code_btn = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="Eşleştirme kodunu kopyala")
        copy_code_btn.add_css_class("flat")
        copy_code_btn.set_valign(Gtk.Align.CENTER)
        copy_code_btn.set_sensitive(False)
        copy_code_btn.connect("clicked", lambda *_: (
            Gdk.Display.get_default().get_clipboard().set(pair_code_holder[0]),
            self._show_toast("Eşleştirme kodu kopyalandı", timeout=3),
        ))

        gen_pair_btn = Gtk.Button(label="Kod üret")
        gen_pair_btn.set_valign(Gtk.Align.CENTER)

        def make_code(*_):
            cfg.server_url = url_row.get_text().strip().rstrip("/")
            gen_pair_btn.set_sensitive(False)

            def worker():
                token = cfg.read_token()
                return RemoteSyncClient(cfg.server_url, token).create_pairing_code()

            fut = self.executor.submit(worker)

            def done(_f):
                def on_ui():
                    gen_pair_btn.set_sensitive(True)
                    try:
                        code = fut.result()
                    except (SyncError, ValueError) as error:
                        self._show_toast(str(error), timeout=5)
                        return False
                    pair_code_holder[0] = code
                    pair_row.set_subtitle(f"{code[:12]}… (hazır · 5 dk)")
                    copy_code_btn.set_sensitive(True)
                    self._show_toast("Eşleştirme kodu üretildi (5 dk geçerli)")
                    return False

                GLib.idle_add(on_ui)

            fut.add_done_callback(done)

        gen_pair_btn.connect("clicked", make_code)

        qr_btn = Gtk.Button(label="QR göster", tooltip_text="iPhone kamerasıyla tek hamlede eşleştir (5 dk)")
        qr_btn.set_valign(Gtk.Align.CENTER)

        def show_qr(*_):
            cfg.server_url = url_row.get_text().strip().rstrip("/")
            master_pw = pw_row.get_text() or (lookup_vault_secret(self.source) if self.source else "")
            if not master_pw:
                self._show_toast("QR üretmek için üstteki senkron ana parolasını gir.", timeout=4)
                return
            qr_btn.set_sensitive(False)

            def worker():
                token = cfg.read_token()
                code = RemoteSyncClient(cfg.server_url, token).create_pairing_code()
                key_hex = derive_sync_key(master_pw, cfg.vault_id).hex()
                uri = build_pairing_uri(cfg.server_url, code, cfg.vault_id, key_hex)
                return render_qr_png(uri, scale=5, border=4)

            fut = self.executor.submit(worker)

            def done(_f):
                def on_ui():
                    qr_btn.set_sensitive(True)
                    try:
                        png_bytes = fut.result()
                    except (SyncError, ValueError) as error:
                        self._show_toast(str(error), timeout=5)
                        return False
                    qr_dialog = Adw.Dialog()
                    qr_dialog.set_title("iPhone QR Eşleştirme (5 dk)")
                    qr_dialog.set_content_width(360)
                    tb = Adw.ToolbarView()
                    tb.add_top_bar(Adw.HeaderBar())
                    col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
                    col.set_margin_top(16)
                    col.set_margin_bottom(20)
                    col.set_margin_start(20)
                    col.set_margin_end(20)
                    texture = Gdk.Texture.new_from_bytes(GLib.Bytes.new(png_bytes))
                    pic = Gtk.Picture.new_for_paintable(texture)
                    pic.set_size_request(280, 280)
                    pic.set_halign(Gtk.Align.CENTER)
                    col.append(pic)
                    hint = Gtk.Label(
                        label="iPhone'da Mühür → Eşleştir → Masaüstünden QR Kod Tara.\nKod tek kullanımlıktır ve 5 dk sonra geçersiz olur."
                    )
                    hint.set_wrap(True)
                    hint.set_justify(Gtk.Justification.CENTER)
                    hint.add_css_class("caption")
                    hint.add_css_class("dim-label")
                    col.append(hint)
                    tb.set_content(col)
                    qr_dialog.set_child(tb)
                    qr_dialog.present(self)
                    return False

                GLib.idle_add(on_ui)

            fut.add_done_callback(done)

        qr_btn.connect("clicked", show_qr)
        pair_row.add_suffix(copy_code_btn)
        pair_row.add_suffix(qr_btn)
        pair_row.add_suffix(gen_pair_btn)
        pair_group.add(pair_row)

        join_row = Adw.EntryRow(title="Eşleştirme koduyla katıl")
        join_btn = Gtk.Button(label="Katıl")
        join_btn.set_valign(Gtk.Align.CENTER)

        def join_device(*_):
            code = join_row.get_text().strip()
            join_row.set_text("")
            if not code:
                return
            cfg.server_url = url_row.get_text().strip().rstrip("/")
            join_btn.set_sensitive(False)

            def worker():
                token = RemoteSyncClient(cfg.server_url).join_with_code(code)
                cfg.write_token(token)
                cfg.save()

            fut = self.executor.submit(worker)

            def done(_f):
                def on_ui():
                    join_btn.set_sensitive(True)
                    try:
                        fut.result()
                    except (SyncError, ValueError, OSError) as error:
                        self._show_toast(str(error), timeout=5)
                        return False
                    self._show_toast("Cihaz eşleştirildi ve belirteç kaydedildi (0600)")
                    return False

                GLib.idle_add(on_ui)

            fut.add_done_callback(done)

        join_btn.connect("clicked", join_device)
        join_row.connect("entry-activated", join_device)
        join_row.add_suffix(join_btn)
        pair_group.add(join_row)
        box.append(pair_group)

        # 4. Connected devices list + remote revoke
        devices_group = Adw.PreferencesGroup(
            title="Bağlı cihazlar",
            description="Kayıp veya eski bir cihazı tek tıkla iptal edebilirsin.",
        )
        devices_rows: list[Gtk.Widget] = []

        def refresh_devices(*_):
            cfg.server_url = url_row.get_text().strip().rstrip("/")

            def worker():
                token = cfg.read_token()
                return RemoteSyncClient(cfg.server_url, token, timeout=5.0).list_devices()

            fut = self.executor.submit(worker)

            def done(_f):
                def on_ui():
                    for r in devices_rows:
                        devices_group.remove(r)
                    devices_rows.clear()
                    try:
                        devices = fut.result()
                    except Exception:
                        r = Adw.ActionRow(title="Cihaz listesi alınamadı", subtitle="Sunucu sürümünü veya bağlantıyı kontrol et.")
                        devices_group.add(r)
                        devices_rows.append(r)
                        return False
                    if not devices:
                        r = Adw.ActionRow(title="Kayıtlı cihaz yok")
                        devices_group.add(r)
                        devices_rows.append(r)
                        return False
                    from datetime import datetime
                    for dev in devices:
                        dev_id = str(dev.get("id") or "")
                        name = str(dev.get("name") or "") or f"Cihaz {dev_id[:8]}"
                        active = bool(dev.get("active"))
                        is_cur = bool(dev.get("is_current"))
                        seen_ts = int(dev.get("last_seen_at") or 0)
                        seen_str = datetime.fromtimestamp(seen_ts).strftime("%Y-%m-%d %H:%M") if seen_ts else "—"
                        label = f"{name} (bu cihaz)" if is_cur else name
                        sub = f"ID: {dev_id[:8]} · {'Aktif' if active else 'İptal edildi'} · Son görülme: {seen_str}"
                        row = Adw.ActionRow(title=label, subtitle=sub)
                        if active and not is_cur:
                            rev_btn = Gtk.Button(label="İptal et")
                            rev_btn.add_css_class("destructive-action")
                            rev_btn.set_valign(Gtk.Align.CENTER)

                            def do_revoke(_b, target_id=dev_id, target_name=name):
                                _b.set_sensitive(False)

                                def r_work():
                                    RemoteSyncClient(cfg.server_url, cfg.read_token(), timeout=5.0).revoke_device(target_id)

                                rf = self.executor.submit(r_work)

                                def r_done(_rf):
                                    def r_ui():
                                        try:
                                            rf.result()
                                            self._show_toast(f"“{target_name}” iptal edildi", timeout=4)
                                            refresh_devices()
                                        except Exception as err:
                                            _b.set_sensitive(True)
                                            self._show_toast(str(err), timeout=5)
                                        return False
                                    GLib.idle_add(r_ui)

                                rf.add_done_callback(r_done)

                            rev_btn.connect("clicked", do_revoke)
                            row.add_suffix(rev_btn)
                        devices_group.add(row)
                        devices_rows.append(row)
                    return False

                GLib.idle_add(on_ui)

            fut.add_done_callback(done)

        box.append(devices_group)
        refresh_devices()

        scroll.set_child(box)
        toolbar.set_content(scroll)
        dialog.set_child(toolbar)
        dialog.present(self)

    # --- Add Entry (In-Place Conflict-Safe + Copy Fallback) ---

    def open_add_dialog(self):
        if not self.source or not self.snapshot:
            return
        dialog = Adw.Dialog()
        dialog.set_title("Yeni kayıt ekle")
        dialog.set_content_width(460)

        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        toolbar.add_top_bar(header)

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_propagate_natural_height(True)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        box.set_margin_top(16)
        box.set_margin_bottom(24)
        box.set_margin_start(20)
        box.set_margin_end(20)

        entry_group = Adw.PreferencesGroup(title="Kayıt bilgileri")

        kind_model = Gtk.StringList.new([
            "Giriş / Site",
            "Kredi Kartı",
            "SSH / API Anahtarı",
            "Güvenli Not",
        ])
        kind_row = Adw.ComboRow(title="Kayıt türü", model=kind_model)
        title_row = Adw.EntryRow(title="Başlık")
        user_row = Adw.EntryRow(title="Kullanıcı adı")
        url_row = Adw.EntryRow(title="Site adresi (https://…)")
        pw_row = Adw.PasswordEntryRow(title="Kayıt parolası")
        totp_input_row = Adw.EntryRow(title="2FA gizli anahtar veya otpauth:// (isteğe bağlı)")
        notes_row = Adw.EntryRow(title="Notlar (isteğe bağlı)")

        def on_kind_changed(*_):
            idx = kind_row.get_selected()
            if idx == 1:  # Kredi Kartı
                title_row.set_title("Kart adı (ör. İş Bankası Visa)")
                user_row.set_title("Kart numarası")
                url_row.set_title("Son kullanma (AA/YY) · Kart sahibi")
                pw_row.set_title("CVV / PIN")
                notes_row.set_title("Ek notlar / IBAN")
            elif idx == 2:  # SSH / API Anahtarı
                title_row.set_title("Anahtar / Servis adı (ör. OpenAI API)")
                user_row.set_title("Hesap / Sunucu / Key ID")
                url_row.set_title("Endpoint veya Host")
                pw_row.set_title("Gizli anahtar / Token")
                notes_row.set_title("Yetkiler / Bitiş tarihi")
            elif idx == 3:  # Güvenli Not
                title_row.set_title("Not başlığı")
                user_row.set_title("Kategori / Etiket")
                url_row.set_title("İlgili bağlantı (isteğe bağlı)")
                pw_row.set_title("Gizli içerik / Kurtarma kodu")
                notes_row.set_title("Açıklama")
            else:
                title_row.set_title("Başlık")
                user_row.set_title("Kullanıcı adı")
                url_row.set_title("Site adresi (https://…)")
                pw_row.set_title("Kayıt parolası")
                notes_row.set_title("Notlar (isteğe bağlı)")

        kind_row.connect("notify::selected", on_kind_changed)

        gen_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Güçlü parola üret (20 karakter)")
        gen_btn.add_css_class("flat")
        gen_btn.set_valign(Gtk.Align.CENTER)
        gen_btn.connect("clicked", lambda *_: pw_row.set_text(generate_password(20)))
        pw_row.add_suffix(gen_btn)

        for r in (kind_row, title_row, user_row, url_row, pw_row, totp_input_row, notes_row):
            entry_group.add(r)
        box.append(entry_group)

        auth_group = Adw.PreferencesGroup(
            title="Onay ve kayıt hedefi",
            description="Çakışma koruması: diskteki dosya dışarıdan değiştiyse üzerine yazılmaz.",
        )
        master_row = Adw.PasswordEntryRow(title="Kasa ana parolası")
        auth_group.add(master_row)

        copy_only_row = Adw.SwitchRow(
            title="Ayrı kopyaya kaydet",
            subtitle="Açık olursa mevcut .kdbx dosyasına dokunulmaz, yeni dosya seçilir.",
        )
        auth_group.add(copy_only_row)
        box.append(auth_group)

        save_btn = Gtk.Button(label="Kaydet")
        save_btn.add_css_class("pill")
        save_btn.add_css_class("suggested-action")
        save_btn.add_css_class("emerald-primary")

        def submit(*_):
            title_val = title_row.get_text().strip()
            user_val = user_row.get_text().strip()
            try:
                merged_notes = merge_totp_into_notes(
                    notes_row.get_text().strip(),
                    totp_input_row.get_text().strip(),
                    title=title_val,
                    username=user_val,
                )
            except ValueError as err:
                self._show_toast(str(err), timeout=5)
                return
            entry = Entry(
                title=title_val,
                group="",
                username=user_val,
                url=url_row.get_text().strip(),
                password=pw_row.get_text(),
                notes=merged_notes,
            )
            master_pw = master_row.get_text()
            as_copy = copy_only_row.get_active()
            pw_row.set_text("")
            master_row.set_text("")
            if not entry.title or not entry.password:
                self._show_toast("Başlık ve kayıt parolası boş olamaz.")
                return
            dialog.close()
            if as_copy:
                self._pick_copy_target_and_save(entry, master_pw)
            else:
                self._save_in_place_async(entry, master_pw)

        save_btn.connect("clicked", submit)
        master_row.connect("entry-activated", submit)
        box.append(save_btn)

        scroll.set_child(box)
        toolbar.set_content(scroll)
        dialog.set_child(toolbar)
        dialog.present(self)
        title_row.grab_focus()

    def _save_in_place_async(self, entry: Entry, master_pw: str):
        source, snap, key_file = self.source, self.snapshot, self.key_file
        if not source or not snap:
            return
        self._show_toast("Kayıt doğrulanıyor ve yazılıyor…", timeout=2)
        future = self.executor.submit(safe_add_in_place, source, snap, master_pw, key_file, entry)

        def on_done(_fut):
            GLib.idle_add(self._finish_save_in_place, future, source, key_file, entry, master_pw)

        future.add_done_callback(on_done)

    def _finish_save_in_place(self, future, source: Path, key_file: Path | None, entry: Entry, master_pw: str):
        try:
            entries, new_snap = future.result()
        except KdbxConflictError as conflict:
            self._set_sync_warn(conflict.check.status)
            self._show_conflict_dialog(source, key_file, entry, master_pw, str(conflict))
            return False
        except (ValueError, OSError) as error:
            self._show_toast(str(error) if isinstance(error, ValueError) else "Kayıt yazılamadı.", timeout=5)
            return False

        self.entries = entries
        self.snapshot = new_snap
        self.sidebar_title.set_subtitle(f"{len(entries)} kayıt")
        self._set_sync_ok()
        self._refresh_fast_cache()
        self._refresh_group_chips()
        self._refresh_list(select_title=entry.title)
        self._show_toast(f"“{entry.title}” güvenli biçimde kaydedildi")
        self._extend_lock_timer()
        return False

    def _show_conflict_dialog(self, source: Path, key_file: Path | None, entry: Entry, master_pw: str, detail: str):
        alert = Adw.AlertDialog(
            heading="Senkronizasyon çakışması tespit edildi",
            body=f"{detail}\n\nYeni kaydını kaybetmemek için ayrı bir çakışma kopyasına kaydedebilirsin.",
        )
        alert.add_response("cancel", "Vazgeç")
        alert.add_response("conflict_copy", "Çakışma kopyası kaydet")
        alert.set_response_appearance("conflict_copy", Adw.ResponseAppearance.SUGGESTED)
        alert.set_default_response("conflict_copy")

        def on_choice(d, res):
            choice = d.choose_finish(res)
            if choice == "conflict_copy":
                fut = self.executor.submit(save_conflict_copy, source, master_pw, key_file, entry)
                fut.add_done_callback(lambda _f: GLib.idle_add(self._finish_conflict_copy, fut))

        alert.choose(self, None, on_choice)

    def _finish_conflict_copy(self, future):
        try:
            copy_path, entries, snap = future.result()
        except (ValueError, OSError) as error:
            self._show_toast(str(error) if isinstance(error, ValueError) else "Çakışma kopyası yazılamadı.", timeout=5)
            return False

        self.source = copy_path
        self.entries = entries
        self.snapshot = snap
        self.sidebar_title.set_title(copy_path.stem)
        self.sidebar_title.set_subtitle(f"{len(entries)} kayıt")
        self._set_sync_ok()
        self._refresh_group_chips()
        self._refresh_list()
        self._show_toast(f"Çakışma kopyası oluşturuldu: {copy_path.name}", timeout=5)
        return False

    def _pick_copy_target_and_save(self, entry: Entry, master_pw: str):
        if not self.source:
            return
        dialog = Gtk.FileDialog(title="Yeni KDBX kopyası kaydet")
        dialog.set_initial_name(f"{self.source.stem}-kopya.kdbx")

        def done(d, res):
            try:
                gfile = d.save_finish(res)
            except GLib.Error:
                return
            if not gfile or not gfile.get_path():
                return
            target = Path(gfile.get_path())
            if target.exists():
                self._show_toast("Mevcut dosyanın üzerine yazılamaz. Yeni bir ad seç.", timeout=5)
                return
            source, key_file = self.source, self.key_file
            fut = self.executor.submit(add_to_copy, source, target, master_pw, key_file, entry)
            fut.add_done_callback(lambda _f: GLib.idle_add(self._finish_copy_save, fut, target, key_file, entry.title))

        dialog.save(self, None, done)

    def _finish_copy_save(self, future, target: Path, key_file: Path | None, title: str):
        try:
            entries = future.result()
            snap = snapshot_file(target)
        except (ValueError, OSError) as error:
            self._show_toast(str(error) if isinstance(error, ValueError) else "Kopya kaydedilemedi.", timeout=5)
            return False

        self.source = target.resolve()
        self.key_file = key_file
        self.entries = entries
        self.snapshot = snap
        self.sidebar_title.set_title(target.stem)
        self.sidebar_title.set_subtitle(f"{len(entries)} kayıt")
        self._set_sync_ok()
        self._refresh_group_chips()
        self._refresh_list(select_title=title)
        self._show_toast(f"Kopya kaydedildi: {target.name}")
        return False

    # --- Edit & Delete Entry (Conflict-Safe) ---

    def open_edit_dialog(self):
        entry = self.selected_entry
        if not entry or not self.source or not self.snapshot:
            return
        dialog = Adw.Dialog()
        dialog.set_title("Kaydı düzenle")
        dialog.set_content_width(460)

        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        toolbar.add_top_bar(header)

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_propagate_natural_height(True)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        box.set_margin_top(16)
        box.set_margin_bottom(24)
        box.set_margin_start(20)
        box.set_margin_end(20)

        entry_group = Adw.PreferencesGroup(title="Kayıt bilgileri")
        title_row = Adw.EntryRow(title="Başlık")
        title_row.set_text(entry.title)
        user_row = Adw.EntryRow(title="Kullanıcı adı")
        user_row.set_text(entry.username)
        url_row = Adw.EntryRow(title="Site adresi")
        url_row.set_text(entry.url)
        pw_row = Adw.PasswordEntryRow(title="Kayıt parolası")
        pw_row.set_text(entry.password)
        totp_input_row = Adw.EntryRow(title="2FA gizli anahtar veya otpauth:// (isteğe bağlı)")
        existing_totp = extract_totp_uri(entry.notes)
        if existing_totp:
            totp_input_row.set_text(existing_totp)
        notes_row = Adw.EntryRow(title="Notlar")
        notes_row.set_text(strip_totp_from_notes(entry.notes))

        gen_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Yeni güçlü parola üret")
        gen_btn.add_css_class("flat")
        gen_btn.set_valign(Gtk.Align.CENTER)
        gen_btn.connect("clicked", lambda *_: pw_row.set_text(generate_password(20)))
        pw_row.add_suffix(gen_btn)

        for r in (title_row, user_row, url_row, pw_row, totp_input_row, notes_row):
            entry_group.add(r)
        box.append(entry_group)

        auth_group = Adw.PreferencesGroup(
            title="Onay",
            description="Çakışma koruması: diskteki dosya dışarıdan değiştiyse üzerine yazılmaz.",
        )
        master_row = Adw.PasswordEntryRow(title="Kasa ana parolası")
        auth_group.add(master_row)
        box.append(auth_group)

        save_btn = Gtk.Button(label="Değişiklikleri kaydet")
        save_btn.add_css_class("pill")
        save_btn.add_css_class("suggested-action")
        save_btn.add_css_class("emerald-primary")

        def submit(*_):
            title_val = title_row.get_text().strip()
            user_val = user_row.get_text().strip()
            try:
                merged_notes = merge_totp_into_notes(
                    notes_row.get_text().strip(),
                    totp_input_row.get_text().strip(),
                    title=title_val,
                    username=user_val,
                )
            except ValueError as err:
                self._show_toast(str(err), timeout=5)
                return
            updated = Entry(
                title=title_val,
                group=entry.group,
                username=user_val,
                url=url_row.get_text().strip(),
                password=pw_row.get_text(),
                notes=merged_notes,
                uuid=entry.uuid,
                cli_path=entry.cli_path,
            )
            master_pw = master_row.get_text()
            pw_row.set_text("")
            master_row.set_text("")
            if not updated.title or not updated.password:
                self._show_toast("Başlık ve kayıt parolası boş olamaz.")
                return
            dialog.close()
            self._save_edit_async(entry, updated, master_pw)

        save_btn.connect("clicked", submit)
        master_row.connect("entry-activated", submit)
        box.append(save_btn)

        scroll.set_child(box)
        toolbar.set_content(scroll)
        dialog.set_child(toolbar)
        dialog.present(self)
        title_row.grab_focus()

    def _save_edit_async(self, original: Entry, updated: Entry, master_pw: str):
        source, snap, key_file = self.source, self.snapshot, self.key_file
        if not source or not snap:
            return
        self._show_toast("Kayıt güncelleniyor…", timeout=2)
        future = self.executor.submit(safe_edit_in_place, source, snap, master_pw, key_file, original, updated)
        future.add_done_callback(
            lambda _f: GLib.idle_add(self._finish_edit, future, source, key_file, original, updated, master_pw)
        )

    def _finish_edit(self, future, source: Path, key_file: Path | None, original: Entry, updated: Entry, master_pw: str):
        try:
            entries, new_snap = future.result()
        except KdbxConflictError as conflict:
            self._set_sync_warn(conflict.check.status)
            self._show_edit_conflict_dialog(source, key_file, original, updated, master_pw, str(conflict))
            return False
        except (ValueError, OSError) as error:
            self._show_toast(str(error) if isinstance(error, ValueError) else "Kayıt güncellenemedi.", timeout=5)
            return False

        self.entries = entries
        self.snapshot = new_snap
        self.sidebar_title.set_subtitle(f"{len(entries)} kayıt")
        self._set_sync_ok()
        self._refresh_fast_cache()
        self._refresh_group_chips()
        self._refresh_list(select_title=updated.title)
        self._show_toast(f"“{updated.title}” güncellendi")
        self._extend_lock_timer()
        return False

    def _show_edit_conflict_dialog(
        self, source: Path, key_file: Path | None, original: Entry, updated: Entry, master_pw: str, detail: str
    ):
        alert = Adw.AlertDialog(
            heading="Düzenleme sırasında çakışma tespit edildi",
            body=f"{detail}\n\nDüzenlemeni kaybetmemek için ayrı bir çakışma kopyasına kaydedebilirsin.",
        )
        alert.add_response("cancel", "Vazgeç")
        alert.add_response("conflict_copy", "Çakışma kopyası kaydet")
        alert.set_response_appearance("conflict_copy", Adw.ResponseAppearance.SUGGESTED)
        alert.set_default_response("conflict_copy")

        def on_choice(d, res):
            if d.choose_finish(res) == "conflict_copy":
                fut = self.executor.submit(save_edit_conflict_copy, source, master_pw, key_file, original, updated)
                fut.add_done_callback(lambda _f: GLib.idle_add(self._finish_conflict_copy, fut))

        alert.choose(self, None, on_choice)

    def open_delete_dialog(self):
        entry = self.selected_entry
        if not entry or not self.source or not self.snapshot:
            return
        dialog = Adw.Dialog()
        dialog.set_title("Kaydı sil")
        dialog.set_content_width(420)

        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        toolbar.add_top_bar(header)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        box.set_margin_top(16)
        box.set_margin_bottom(24)
        box.set_margin_start(20)
        box.set_margin_end(20)

        warn = Gtk.Label(
            label=f"“{entry.title}” kaydı kasadan silinecek.\nDiskteki dosya dışarıdan değiştiyse silme durdurulur."
        )
        warn.set_xalign(0)
        warn.set_wrap(True)
        box.append(warn)

        auth_group = Adw.PreferencesGroup()
        master_row = Adw.PasswordEntryRow(title="Kasa ana parolası")
        auth_group.add(master_row)
        box.append(auth_group)

        del_btn = Gtk.Button(label="Kaydı sil")
        del_btn.add_css_class("pill")
        del_btn.add_css_class("destructive-action")
        del_btn.add_css_class("danger-pill")

        def submit(*_):
            master_pw = master_row.get_text()
            master_row.set_text("")
            dialog.close()
            self._delete_async(entry, master_pw)

        del_btn.connect("clicked", submit)
        master_row.connect("entry-activated", submit)
        box.append(del_btn)

        toolbar.set_content(box)
        dialog.set_child(toolbar)
        dialog.present(self)
        master_row.grab_focus()

    def _delete_async(self, entry: Entry, master_pw: str):
        source, snap, key_file = self.source, self.snapshot, self.key_file
        if not source or not snap:
            return
        self._show_toast("Kayıt siliniyor…", timeout=2)
        future = self.executor.submit(safe_delete_in_place, source, snap, master_pw, key_file, entry)
        future.add_done_callback(lambda _f: GLib.idle_add(self._finish_delete, future, entry, master_pw))

    def _finish_delete(self, future, entry: Entry, master_pw: str):
        try:
            entries, new_snap = future.result()
        except KdbxConflictError as conflict:
            self._set_sync_warn(conflict.check.status)
            self._show_toast(str(conflict), timeout=5)
            return False
        except (ValueError, OSError) as error:
            self._show_toast(str(error) if isinstance(error, ValueError) else "Kayıt silinemedi.", timeout=5)
            return False

        self.entries = entries
        self.snapshot = new_snap
        self.sidebar_title.set_subtitle(f"{len(entries)} kayıt")
        self._set_sync_ok()
        self._refresh_fast_cache()
        self._refresh_group_chips()
        self._refresh_list()
        self._show_toast(f"“{entry.title}” silindi")
        self._extend_lock_timer()
        if self.prefs.auto_sync_evnode and master_pw:
            self._push_tombstone_bg(entry, master_pw)
        return False

    def _push_tombstone_bg(self, entry: Entry, master_pw: str):
        cfg = SyncConfig.load()
        if not Path(cfg.token_file).exists():
            return

        def worker():
            try:
                client = RemoteSyncClient(cfg.server_url, cfg.read_token(), timeout=5.0)
                if not client.health():
                    return
                key = derive_sync_key(master_pw, cfg.vault_id)
                seq = client.push_tombstone(entry, key, cfg.vault_id, cfg.pushed_revisions)
                cfg.last_seq = max(cfg.last_seq, seq)
                cfg.save()
            except Exception:
                pass

        self.executor.submit(worker)

    # --- List, Group Filter & Detail Rendering ---

    def _refresh_group_chips(self):
        while child := self.group_box.get_first_child():
            self.group_box.remove(child)

        groups = sorted({e.group for e in self.entries if e.group})
        if self.active_group and self.active_group not in groups:
            self.active_group = None

        if len(groups) <= 1:
            self.group_scroll.set_visible(False)
            return

        def make_chip(label: str, group_val: str | None):
            btn = Gtk.Button(label=label)
            btn.add_css_class("group-chip")
            if self.active_group == group_val:
                btn.add_css_class("active")

            def on_click(*_):
                self.active_group = group_val
                self._refresh_group_chips()
                self._refresh_list()

            btn.connect("clicked", on_click)
            return btn

        self.group_box.append(make_chip(f"Tümü ({len(self.entries)})", None))
        for g in groups:
            short = g.split(" / ")[-1]
            count = sum(1 for e in self.entries if e.group == g)
            self.group_box.append(make_chip(f"{short} ({count})", g))
        self.group_scroll.set_visible(True)

    def _refresh_list(self, select_title: str | None = None):
        while child := self.listbox.get_first_child():
            self.listbox.remove(child)

        needle = self.search_entry.get_text().casefold().strip()
        self.filtered_entries = [
            e for e in self.entries
            if (self.active_group is None or e.group == self.active_group)
            and (
                not needle
                or any(needle in v.casefold() for v in (e.title, e.group, e.username, e.url, e.notes))
            )
        ]

        if not self.filtered_entries:
            self.list_stack.set_visible_child_name("empty")
            self.selected_entry = None
            self.edit_btn.set_sensitive(False)
            self.delete_btn.set_sensitive(False)
            self.detail_stack.set_visible_child_name("empty")
            return

        self.list_stack.set_visible_child_name("list")
        target_row = None
        for idx, entry in enumerate(self.filtered_entries):
            row = self._make_entry_row(entry, idx)
            self.listbox.append(row)
            if select_title and entry.title == select_title:
                target_row = row

        first_row = target_row or self.listbox.get_row_at_index(0)
        if first_row:
            self.listbox.select_row(first_row)

    def _make_entry_row(self, entry: Entry, index: int) -> Gtk.ListBoxRow:
        row = Gtk.ListBoxRow()
        row.entry_index = index  # type: ignore[attr-defined]
        row.add_css_class("entry-row")

        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        initials, color_cls = _avatar_meta(entry.title)
        avatar = Gtk.Label(label=initials)
        avatar.add_css_class("vault-avatar")
        avatar.add_css_class(color_cls)
        avatar.set_valign(Gtk.Align.CENTER)
        box.append(avatar)

        text_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        text_col.set_hexpand(True)
        text_col.set_valign(Gtk.Align.CENTER)

        title = Gtk.Label(label=entry.title)
        title.set_xalign(0)
        title.set_ellipsize(Pango.EllipsizeMode.END)
        title.add_css_class("entry-title")
        text_col.append(title)

        sub_text = entry.username or entry.url or entry.group or "—"
        sub = Gtk.Label(label=sub_text)
        sub.set_xalign(0)
        sub.set_ellipsize(Pango.EllipsizeMode.END)
        sub.add_css_class("entry-sub")
        text_col.append(sub)

        box.append(text_col)
        if extract_totp_uri(entry.notes):
            badge = Gtk.Label(label="2FA")
            badge.add_css_class("sync-pill")
            badge.set_valign(Gtk.Align.CENTER)
            box.append(badge)
        row.set_child(box)
        return row

    def _on_row_selected(self, _listbox, row):
        if row is None:
            self.selected_entry = None
            self.edit_btn.set_sensitive(False)
            self.delete_btn.set_sensitive(False)
            self.detail_stack.set_visible_child_name("empty")
            return
        idx = getattr(row, "entry_index", None)
        if idx is None or idx >= len(self.filtered_entries):
            return
        self.selected_entry = self.filtered_entries[idx]
        self.edit_btn.set_sensitive(True)
        self.delete_btn.set_sensitive(True)
        self.password_visible = False
        self._render_detail()
        self._extend_lock_timer()

    def _render_detail(self):
        entry = self.selected_entry
        if not entry:
            self.detail_stack.set_visible_child_name("empty")
            return

        initials, color_cls = _avatar_meta(entry.title)
        self.detail_avatar.set_label(initials)
        for i in range(6):
            self.detail_avatar.remove_css_class(f"av-{i}")
        self.detail_avatar.add_css_class(color_cls)

        self.detail_title.set_label(entry.title)
        self.detail_group.set_label(entry.group or "Genel")

        self.user_row.set_subtitle(entry.username or "—")
        self.copy_user_btn.set_sensitive(bool(entry.username))

        self._update_password_row()
        self._update_totp_row()
        self.primary_copy_btn.set_sensitive(bool(entry.password))
        self.copy_pass_small_btn.set_sensitive(bool(entry.password))

        self.url_row.set_subtitle(entry.url or "—")
        self.copy_url_btn.set_sensitive(bool(entry.url))

        if entry.notes.strip():
            self.notes_row.set_title("Kayıt notu")
            self.notes_row.set_subtitle(entry.notes.strip())
            self.notes_group.set_visible(True)
        else:
            self.notes_group.set_visible(False)

        if self.snapshot:
            self.meta_label.set_label(
                f"Dosya: {self.snapshot.path.name}  ·  SHA-256: {self.snapshot.sha256[:12]}…"
            )

        self.detail_stack.set_visible_child_name("detail")

    def _update_totp_row(self):
        entry = self.selected_entry
        if not entry:
            self.totp_row.set_visible(False)
            return
        code = totp_for_notes(entry.notes)
        if code is None:
            self.totp_row.set_visible(False)
            return
        self.totp_row.set_subtitle(f"{code.formatted}  ·  {code.remaining} sn")
        self.totp_row.set_visible(True)
        if not getattr(self, "_totp_timer_id", None):
            self._totp_timer_id = GLib.timeout_add_seconds(1, self._tick_totp)

    def _tick_totp(self) -> bool:
        if not self.selected_entry or not self.totp_row.get_visible():
            self._totp_timer_id = None
            return False
        code = totp_for_notes(self.selected_entry.notes)
        if code is None:
            self.totp_row.set_visible(False)
            self._totp_timer_id = None
            return False
        self.totp_row.set_subtitle(f"{code.formatted}  ·  {code.remaining} sn")
        return True

    def _copy_totp(self):
        if not self.selected_entry:
            return
        code = totp_for_notes(self.selected_entry.notes)
        if not code:
            return
        Gdk.Display.get_default().get_clipboard().set(code.code)
        self._show_toast(f"2FA kodu kopyalandı ({code.remaining} sn geçerli)", timeout=3)
        self._extend_lock_timer()

    def _update_password_row(self):
        entry = self.selected_entry
        if not entry or not entry.password:
            self.pass_row.set_subtitle("—")
            self.reveal_btn.set_sensitive(False)
            return
        self.reveal_btn.set_sensitive(True)
        if self.password_visible:
            self.pass_row.set_subtitle(entry.password)
            self.reveal_btn.set_icon_name("view-conceal-symbolic")
        else:
            self.pass_row.set_subtitle("•" * min(max(len(entry.password), 10), 20))
            self.reveal_btn.set_icon_name("view-reveal-symbolic")

    def _toggle_password_visibility(self):
        self.password_visible = not self.password_visible
        self._update_password_row()
        self._extend_lock_timer()

    # --- Clipboard & Timers & Sync Polling ---

    def _copy_field(self, attr: str):
        entry = self.selected_entry
        if not entry:
            return
        value = getattr(entry, attr, "")
        if not value:
            return
        clipboard = Gdk.Display.get_default().get_clipboard()
        clipboard.set(value)

        if self.clipboard_timer_id is not None:
            GLib.source_remove(self.clipboard_timer_id)
            self.clipboard_timer_id = None

        if attr == "password":
            self.clipboard_secret = value
            self.clipboard_timer_id = GLib.timeout_add_seconds(20, self._clear_clipboard_if_mine)
            self._show_toast("Parola kopyalandı · 20 sn sonra temizlenecek", timeout=3)
        elif attr == "username":
            self.clipboard_secret = None
            self._show_toast("Kullanıcı adı kopyalandı", timeout=2)
        else:
            self.clipboard_secret = None
            self._show_toast("Site adresi kopyalandı", timeout=2)
        self._extend_lock_timer()

    def _clear_clipboard_if_mine(self):
        self.clipboard_timer_id = None
        secret = self.clipboard_secret
        self.clipboard_secret = None
        if secret is None:
            return False
        clipboard = Gdk.Display.get_default().get_clipboard()

        def on_read(cb, res):
            try:
                current = cb.read_text_finish(res)
            except GLib.Error:
                return
            if current == secret:
                cb.set_content(None)

        clipboard.read_text_async(None, on_read)
        return False

    def _start_timers(self):
        self._extend_lock_timer()
        if self.poll_timer_id is not None:
            GLib.source_remove(self.poll_timer_id)
        self.poll_timer_id = GLib.timeout_add_seconds(3, self._poll_disk_change)

    def _extend_lock_timer(self):
        if self.lock_timer_id is not None:
            GLib.source_remove(self.lock_timer_id)
            self.lock_timer_id = None
        if self.source is not None:
            self.lock_timer_id = GLib.timeout_add_seconds(300, self._auto_lock)

    def _auto_lock(self):
        self.lock_timer_id = None
        self.lock_vault()
        self._show_toast("Hareketsizlik nedeniyle kasa kilitlendi")
        return False

    def _poll_disk_change(self):
        if not self.snapshot or self._busy:
            return bool(self.source)
        check = detect_change(self.snapshot)
        if check.status is ChangeStatus.UNCHANGED:
            self._set_sync_ok()
        else:
            self._set_sync_warn(check.status)
        return True

    def _set_sync_ok(self):
        self.sync_banner.set_visible(False)
        self.sync_pill.set_label("Diskle senkron")
        self.sync_pill.remove_css_class("sync-pill-warn")
        self.sync_pill.add_css_class("sync-pill")

    def _set_sync_warn(self, status: ChangeStatus):
        if status is ChangeStatus.MISSING:
            self.sync_banner_label.set_label("KDBX dosyası diskte bulunamadı. Taşınmış veya silinmiş olabilir.")
            self.sync_pill.set_label("Dosya kayıp")
        else:
            self.sync_banner_label.set_label("KDBX dosyası dışarıdan değişti. Veri kaybını önlemek için yeniden yükle.")
            self.sync_pill.set_label("Dış değişiklik")
        self.sync_pill.remove_css_class("sync-pill")
        self.sync_pill.add_css_class("sync-pill-warn")
        self.sync_banner.set_visible(True)

    def _focus_search(self):
        if self.source:
            self.search_entry.grab_focus()

    def _show_toast(self, message: str, timeout: int = 3):
        toast = Adw.Toast(title=message)
        toast.set_timeout(timeout)
        self.toast_overlay.add_toast(toast)

    def open_settings_dialog(self):
        dialog = Adw.Dialog()
        dialog.set_title("Ayarlar")
        dialog.set_content_width(460)

        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(Adw.HeaderBar())

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        box.set_margin_top(16)
        box.set_margin_bottom(24)
        box.set_margin_start(20)
        box.set_margin_end(20)

        bio_group = Adw.PreferencesGroup(
            title="Kimlik Doğrulama",
            description="Parmak izi sensörü olmayan bilgisayarlarda ana parolayla sorunsuz çalışır.",
        )

        sensor_desc = (
            f"Sensör: {self._fp_sensor_name}"
            if self._fp_available
            else "Bu cihazda parmak izi sensörü algılanmadı (ana parola modu)"
        )
        bio_switch = Adw.SwitchRow(
            title="Parmak iziyle kilit açma",
            subtitle=sensor_desc,
        )
        bio_switch.set_active(bool(self.prefs.biometric_enabled and self._fp_available))
        bio_switch.set_sensitive(self._fp_available)

        def on_bio_toggled(row, _param):
            enabled = row.get_active()
            self.prefs.biometric_enabled = enabled
            if not enabled and self.source:
                clear_vault_secret(self.source)
                self._show_toast("Parmak izi kapatıldı; bir sonraki açılışta ana parola sorulacak.", timeout=4)
            elif enabled:
                self._show_toast("Parmak izi açıldı; bir sonraki ana parola girişinde kaydedilecek.", timeout=4)
            self.prefs.save()

        bio_switch.connect("notify::active", on_bio_toggled)
        bio_group.add(bio_switch)

        tpm_status = "Aktif (TPM2 + polkit)" if uses_tpm_polkit() else "GNOME Keyring (isteğe bağlı TPM2 kurulabilir)"
        tpm_row = Adw.ActionRow(title="Anahtar saklama katmanı", subtitle=tpm_status)
        bio_group.add(tpm_row)
        box.append(bio_group)

        sync_group = Adw.PreferencesGroup(title="Senkronizasyon")
        auto_sync_switch = Adw.SwitchRow(
            title="Açılışta otomatik senkronize et",
            subtitle="Kasa açıldığında uzak sunucuyla (evnode / Cloudflare) arka planda eşitler.",
        )
        auto_sync_switch.set_active(bool(self.prefs.auto_sync_evnode))

        def on_sync_toggled(row, _param):
            self.prefs.auto_sync_evnode = row.get_active()
            self.prefs.save()

        auto_sync_switch.connect("notify::active", on_sync_toggled)
        sync_group.add(auto_sync_switch)
        box.append(sync_group)

        toolbar.set_content(box)
        dialog.set_child(toolbar)
        dialog.present(self)

    def open_security_audit_dialog(self):
        if not self.source:
            self._show_toast("Önce bir kasa aç.", timeout=4)
            return
        report = audit_entries(self.entries)
        dialog = Adw.Dialog()
        dialog.set_title("Güvenlik Raporu ve Yedek")
        dialog.set_content_width(500)

        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(Adw.HeaderBar())

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_propagate_natural_height(True)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        box.set_margin_top(16)
        box.set_margin_bottom(24)
        box.set_margin_start(20)
        box.set_margin_end(20)

        # 1. Summary score
        sum_group = Adw.PreferencesGroup(title="Kasa sağlık özeti")
        score_row = Adw.ActionRow(
            title=f"Güvenlik puanı: {report.score} / 100",
            subtitle=(
                f"{report.total} kayıt · {len(report.weak)} zayıf · "
                f"{len(report.reused)} tekrarlanan grup · {report.totp_count} adet 2FA"
            ),
        )
        sum_group.add(score_row)
        box.append(sum_group)

        def jump_to(title: str):
            dialog.close()
            self.active_group = None
            self.search_entry.set_text("")
            self._refresh_list(select_title=title)

        # 2. Weak passwords
        if report.weak:
            weak_group = Adw.PreferencesGroup(title=f"Zayıf parolalar ({len(report.weak)})")
            for finding in report.weak[:15]:
                row = Adw.ActionRow(
                    title=finding.entry.title,
                    subtitle=" · ".join(finding.reasons),
                )
                go = Gtk.Button(label="Aç")
                go.set_valign(Gtk.Align.CENTER)
                go.connect("clicked", lambda *_, t=finding.entry.title: jump_to(t))
                row.add_suffix(go)
                weak_group.add(row)
            box.append(weak_group)

        # 3. Reused passwords
        if report.reused:
            reuse_group = Adw.PreferencesGroup(title=f"Tekrar kullanılan parolalar ({len(report.reused)} grup)")
            for grp in report.reused[:10]:
                names = ", ".join(e.title for e in grp.entries[:4])
                if len(grp.entries) > 4:
                    names += f" +{len(grp.entries) - 4}"
                row = Adw.ActionRow(
                    title=f"{len(grp.entries)} kayıt aynı parolayı paylaşıyor",
                    subtitle=names,
                )
                go = Gtk.Button(label="İlkini aç")
                go.set_valign(Gtk.Align.CENTER)
                go.connect("clicked", lambda *_, t=grp.entries[0].title: jump_to(t))
                row.add_suffix(go)
                reuse_group.add(row)
            box.append(reuse_group)

        # 4. Opt-in HIBP k-anonymity breach check
        hibp_group = Adw.PreferencesGroup(
            title="Sızıntı taraması (HIBP k-anonymity)",
            description="Parolanın SHA-1 özetinin yalnız ilk 5 karakteri gönderilir; parolan asla dışarı çıkmaz.",
        )
        hibp_row = Adw.ActionRow(title="Have I Been Pwned kontrolü", subtitle="İsteğe bağlı çevrimiçi tarama")
        hibp_btn = Gtk.Button(label="Tara")
        hibp_btn.set_valign(Gtk.Align.CENTER)
        hibp_result_rows: list[Gtk.Widget] = []

        def run_hibp(*_):
            hibp_btn.set_sensitive(False)
            hibp_row.set_subtitle("Taranıyor…")
            entries_copy = list(self.entries)
            fut = self.executor.submit(audit_hibp_entries, entries_copy)

            def done(_f):
                def on_ui():
                    hibp_btn.set_sensitive(True)
                    for r in hibp_result_rows:
                        hibp_group.remove(r)
                    hibp_result_rows.clear()
                    try:
                        hits = fut.result()
                    except Exception as err:
                        hibp_row.set_subtitle(str(err))
                        return False
                    if not hits:
                        hibp_row.set_subtitle("Temiz · Bilinen sızıntılarda eşleşme bulunamadı.")
                        return False
                    hibp_row.set_subtitle(f"Uyarı: {len(hits)} kayıt bilinen veri sızıntılarında görünüyor!")
                    for entry, count in hits[:12]:
                        r = Adw.ActionRow(title=entry.title, subtitle=f"Sızıntı sayısı: {count:,}")
                        go = Gtk.Button(label="Aç")
                        go.set_valign(Gtk.Align.CENTER)
                        go.connect("clicked", lambda *_, t=entry.title: jump_to(t))
                        r.add_suffix(go)
                        hibp_group.add(r)
                        hibp_result_rows.append(r)
                    return False

                GLib.idle_add(on_ui)

            fut.add_done_callback(done)

        hibp_btn.connect("clicked", run_hibp)
        hibp_row.add_suffix(hibp_btn)
        hibp_group.add(hibp_row)
        box.append(hibp_group)

        # 5. Emergency Kit & Encrypted Backup
        bak_group = Adw.PreferencesGroup(title="Acil Durum Kiti ve Yedek")
        kit_row = Adw.ActionRow(
            title="Acil Durum Kiti (HTML / Yazdırılabilir)",
            subtitle="Ana parolanı içermez; yazdırıp kağıda elle yazman için kurtarma kartı üretir.",
        )
        kit_btn = Gtk.Button(label="Oluştur")
        kit_btn.set_valign(Gtk.Align.CENTER)

        def make_kit(*_):
            cfg = SyncConfig.load()
            target = Path.home() / "Documents" / "Muhur-Acil-Durum-Kiti.html"
            try:
                out = write_emergency_kit(
                    target,
                    vault_name=self.source.name if self.source else "kasa.kdbx",
                    vault_path=str(self.source) if self.source else "",
                    server_url=cfg.server_url,
                    vault_id=cfg.vault_id,
                    entry_count=len(self.entries),
                )
                self._show_toast(f"Acil Durum Kiti kaydedildi (0600): {out.name}", timeout=5)
            except Exception as err:
                self._show_toast(str(err), timeout=5)

        kit_btn.connect("clicked", make_kit)
        kit_row.add_suffix(kit_btn)
        bak_group.add(kit_row)

        kdbx_bak_row = Adw.ActionRow(
            title="Şifreli .kdbx yedeği al",
            subtitle="Kasanın tarihli 0600 kopyasını muhur-backups/ klasörüne yazar.",
        )
        kdbx_bak_btn = Gtk.Button(label="Yedekle")
        kdbx_bak_btn.set_valign(Gtk.Align.CENTER)

        def make_backup(*_):
            if not self.source:
                return
            try:
                bak = create_encrypted_kdbx_backup(self.source)
                self._show_toast(f"Şifreli yedek oluşturuldu: {bak.name}", timeout=5)
            except Exception as err:
                self._show_toast(str(err), timeout=5)

        kdbx_bak_btn.connect("clicked", make_backup)
        kdbx_bak_row.add_suffix(kdbx_bak_btn)
        bak_group.add(kdbx_bak_row)
        box.append(bak_group)

        scroll.set_child(box)
        toolbar.set_content(scroll)
        dialog.set_child(toolbar)
        dialog.present(self)

    def lock_vault(self):
        self._cancel_fingerprint()
        self._notify_bridge_session("lock")
        if self.lock_timer_id is not None:
            GLib.source_remove(self.lock_timer_id)
            self.lock_timer_id = None
        if self.poll_timer_id is not None:
            GLib.source_remove(self.poll_timer_id)
            self.poll_timer_id = None
        self._clear_clipboard_if_mine()
        self.entries = []
        self.filtered_entries = []
        self.selected_entry = None
        self.active_group = None
        self.source = None
        self.key_file = None
        self.snapshot = None
        self.password_visible = False
        self.edit_btn.set_sensitive(False)
        self.delete_btn.set_sensitive(False)
        self.group_scroll.set_visible(False)
        self.sync_banner.set_visible(False)
        self.search_entry.set_text("")
        while child := self.listbox.get_first_child():
            self.listbox.remove(child)
        self.detail_stack.set_visible_child_name("empty")
        self._refresh_lock_view()
        self.root_stack.set_visible_child_name("locked")

    def _on_close_request(self, _win):
        self.lock_vault()
        self.executor.shutdown(wait=False, cancel_futures=True)
        return False


class ParolaKasasiApp(Adw.Application):
    def __init__(self, initial_kdbx: Path | None = None):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE)
        self.initial_kdbx = initial_kdbx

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
        win = self.props.active_window
        if not win:
            win = VaultWindow(self)
        win.present()
        if self.initial_kdbx and self.initial_kdbx.exists():
            GLib.idle_add(win.open_unlock_dialog, self.initial_kdbx)
        elif win._can_fingerprint_unlock():
            vault = win._remembered_vault_path()
            if vault:
                GLib.idle_add(win._start_fingerprint_unlock, vault)


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    initial = None
    if len(args) == 2 and args[0] == "--kdbx":
        initial = Path(args[1])
    app = ParolaKasasiApp(initial_kdbx=initial)
    return app.run([])


if __name__ == "__main__":
    raise SystemExit(main())
