# Handoff · Mühür (Kişisel Parola Kasası)

## ŞU AN

- Hedef: macOS/iOS Password Manager hissiyle çalışan, laptopta GXFP5130 parmak izi ve iPhone'da Face ID ile açılan, evnode üzerinden E2EE senkronize kişisel parola kasası (**Mühür**).
- Durum: end_to_end_fedora_zen_evnode_iphone_live_verified
- Next exact action: Değişiklikleri `Metrohan/muhur` `main` dalına push'layıp yeni `Muhur-sideload.ipa` (TOTP 2FA + iPhone düzenleme/silme + QR tarayıcı) derlemesini indir; istersen `sudo ./polkit/install_tpm_polkit.sh` ile TPM2+polkit sertleştirmesini etkinleştir ve Zen v0.3.0 `.xpi`'yi imzalayıp güncelle.
- Repo: `git@github.com:Metrohan/muhur.git` (`main`), yerelde `~/Desktop/Projects/parola-kasasi`.
- **Son eklenenler (2026-12-02 — tamamlanan 8 hedef):**
  - **TOTP (2FA):** `totp.py` (`test_totp.py` 3/3) + `desktop.py` canlı 1 sn geri sayımlı 2FA satırı + `ios-app/Shared/TOTPGenerator.swift` & `ParolaKasasiApp.swift` (`TimelineView`).
  - **evnode günlük şifreli yedekleme:** `server-rust/deploy/parola-sync-backup.{sh,service,timer}` `evnode`'a kuruldu, `parola-sync-backup.timer` `active` (14 gün döngüsel), canlı ilk yedek `sync-20261202-130449.db` (`0600`, 49.152 bayt) doğrulandı.
  - **Zen v0.3.0:** `autofill_bridge.py` (`origin_match_kind` alt alan adı eşleşmesi + `POST /v1/update`), `zen-extension/` v0.3.0 (`dist/muhur-0.3.0.xpi`) "Parolayı güncelle?" önerisi, `parola-autofill-bridge.service` yeniden başlatıldı (`active`).
  - **iPhone düzenleme + silme senkronizasyonu (tombstone):** `remote_sync.py` (`push_tombstone` + `deleted_record_ids`), `kdbx_sync.py` (`safe_merge_remote_entries` uzak silme), `RecordV1.swift`, `VaultCache.swift`, `ParolaKasasiApp.swift` (`EditEntryView` + silme onayı).
  - **Global hızlı arama (Spotlight):** `quick_search.py` + GNOME kısayolu `<Super><Alt>p` (`gsettings` ile kaydedildi).
  - **QR kod ile cihaz eşleştirme:** `qr_code.py` (`test_qr_code.py`) + `desktop.py` ("QR göster" 5 dk tek kullanımlık QR) + `ios-app/ParolaKasasiApp/QRScannerView.swift` (`AVFoundation` tarayıcı + `NSCameraUsageDescription`).
  - **evnode cihaz yönetimi ve uzaktan iptal:** `server-rust/src/main.rs` (`GET /v1/devices`, `POST /v1/devices/revoke`, `last_seen_at`, geriye uyumlu SQLite şema geçişi), statik `musl` derlenip `evnode`'a deploy edildi (`active`), `desktop.py` "Bağlı cihazlar" bölümü eklendi.
  - **Laptop TPM2 + polkit sertleştirmesi:** `tpm_polkit.py` (`test_tpm_polkit.py` 3/3) + `polkit/{dev.metrohan.muhur.policy,muhur-tpm-helper,install_tpm_polkit.sh}` + `biometric_unlock.py` otomatik algılama.
- **Canlı doğrulanan uçtan uca yığın (2026-12-02):**
  - **Fedora masaüstü (`desktop.py`):** GTK4 + Libadwaita, tam KDBX CRUD + çakışma koruması, grup filtre çipleri, `GXFP5130` parmak izi + GNOME Keyring, iki yönlü `evnode` E2EE senkronizasyonu, GNOME başlatıcı (`Mühür`).
  - **Zen tarayıcı (`zen-extension/` v0.2.1):** Mozilla AMO unlisted imzalı `.xpi` kalıcı kurulu, `parola-autofill-bridge.service` `active` (`127.0.0.1:8733`), form içi zümrüt anahtar göstergesi, parmak iziyle doldurma, yeni kayıt kaydetme kartı, parola üretici.
  - **evnode (`100.68.244.159:8732`):** statik `musl` Rust `parola-sync`, `systemd --user` (`Linger=yes`, ~512 KiB RSS, `MemoryMax=32M`), `wt0` TCP 8732 kalıcı `nftables` + NetBird politikası.
  - **iPhone (`ios-app/` → `Muhur-sideload.ipa`):** GitHub Actions `macos-15` run `46871850264` ile derlendi, fiziksel iPhone'a sideload edildi, NetBird üzerinden `evnode` ile eşleşti, `CryptoKit` AES-256-GCM (`record_v1`) ile şifreler canlı çözüldü ve Face ID kilidine bağlandı.
