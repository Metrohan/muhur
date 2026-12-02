# Handoff · Mühür (Kişisel Parola Kasası)

## ŞU AN

- Hedef: macOS/iOS Password Manager hissiyle çalışan, laptopta GXFP5130 parmak izi ve iPhone'da Face ID ile açılan, evnode üzerinden E2EE senkronize kişisel parola kasası (**Mühür**).
- Durum: end_to_end_fedora_zen_evnode_iphone_live_verified
- Next exact action: Yeni `Muhur-sideload.ipa` paketini (Logo #2 + Yeni Kayıt + Apple Passwords CSV içe aktarma) iPhone'a SideStore ile kur ve `Ayarlar → Uygulamalar → Safari → Dışa Aktar → Parolalar` CSV'sini doğrudan iPhone'dan veya masaüstünden Mühür'e aktar.
- Repo: `git@github.com:Metrohan/muhur.git` (`main`), yerelde `~/Desktop/Projects/parola-kasasi`.
- **Son eklenenler (2026-12-02):**
  - **Logo #2 (Sekizgen Biyometrik Mühür):** `assets/muhur-icon-1024.png`, GNOME hicolor (`~/.local/share/icons/hicolor/*/apps/muhur.png` + `parola-kasasi.desktop`), Zen eklentisi (`zen-extension/icons/icon-{16,32,48,96,128}.png`, v0.2.2 `.xpi`) ve iOS (`Assets.xcassets/AppIcon.appiconset/AppIcon.png`).
  - **Apple Passwords / CSV İçe Aktarma:** Masaüstü (`import_csv.py` + `desktop.py` üst çubuk "İçe aktar" — `.csv` ve Safari `.zip` bellek içi okuma, mükerrer atlama, atomik KDBX yazımı) + iPhone (`ios-app/Shared/CSVImporter.swift` + `ParolaKasasiApp.swift` `.fileImporter` ile doğrudan `evnode` E2EE aktarımı).
- **Canlı doğrulanan uçtan uca yığın (2026-12-02):**
  - **Fedora masaüstü (`desktop.py`):** GTK4 + Libadwaita, tam KDBX CRUD + çakışma koruması, grup filtre çipleri, `GXFP5130` parmak izi + GNOME Keyring, iki yönlü `evnode` E2EE senkronizasyonu, GNOME başlatıcı (`Mühür`).
  - **Zen tarayıcı (`zen-extension/` v0.2.1):** Mozilla AMO unlisted imzalı `.xpi` kalıcı kurulu, `parola-autofill-bridge.service` `active` (`127.0.0.1:8733`), form içi zümrüt anahtar göstergesi, parmak iziyle doldurma, yeni kayıt kaydetme kartı, parola üretici.
  - **evnode (`100.68.244.159:8732`):** statik `musl` Rust `parola-sync`, `systemd --user` (`Linger=yes`, ~512 KiB RSS, `MemoryMax=32M`), `wt0` TCP 8732 kalıcı `nftables` + NetBird politikası.
  - **iPhone (`ios-app/` → `Muhur-sideload.ipa`):** GitHub Actions `macos-15` run `46871850264` ile derlendi, fiziksel iPhone'a sideload edildi, NetBird üzerinden `evnode` ile eşleşti, `CryptoKit` AES-256-GCM (`record_v1`) ile şifreler canlı çözüldü ve Face ID kilidine bağlandı.
