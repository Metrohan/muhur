# Doğrulama

- `flatpak list --app --columns=application` Zen Flatpak kimliğini gösterdi.
- `rpm -q fprintd libfprint` iki paketin de kurulu olduğunu gösterdi.
- `ls /dev/gxfp` aygıtı bu ortamda bulmadı. Sistem D-Bus erişimi kısıtlıydı.
- Native Messaging, biyometri, Windows ve iPhone cihaz testleri yapılmadı.
- ACPI `GXFP5130:00` kaydı ve platform bağlantısı bulundu. `/proc/modules` içinde gxfp yüklü, `/proc/misc` içinde gxfp kayıtlı. Bu bulgular çalışan parmak doğrulaması veya anahtar erişimi kanıtı değil.
- `flatpak info --show-permissions app.zen_browser.zen` okundu. Yerel yardımcı bağlantısı gerçek Zen oturumunda denenmedi.
- Bağımsız doğrulamada libsodium Argon2id çıktısı aynı girdilerle libargon2 (t=3, m=65536 KiB, p=1) çıktısıyla eşleşti.
- Etkileşimli PTY denemesi ilk sürümde kasa oluşturma, ekleme, yedekleme, orijinal deneme dosyası silindikten sonra yeni ana parolayla kurtarma ve listeleme akışını tamamladı.
- Son kaynakta `python3 -B -m unittest -v` 9/9. Bozulmuş kayıt, etkin olmayan anahtar paketi ve KDF salt, derin JSON, yanlış parola, eşzamanlı yazım ve kesintili atomik değiştirme kapsandı.
- Kayıt biçimi v1 için üç yeni test geçti. Python → Node Web Crypto → Python, değiştirilmiş zarf ve kimlikler, boyut sınırları.
- Node testi tarayıcıdaki Web Crypto API'sini kullanıyor. Zen ve iOS uygulama testleri açık.
- Python SQLite testleri 2/2. İki cihaz eşleşmesi, kodun tek kullanımlı ve süreli oluşu, iptal sonrası erişim reddi, aynı revizyonun tekrar gönderimi, farklı içeriğin reddi ve yeniden başlatma sonrası şifreli aktarım doğrulandı. HTTP ve Docker henüz sınanmadı.

## Rust sunucu

- Fedora x86_64, rustc 1.100.1, release derlemesi başarılı.
- Localhost HTTP testi geçti. İki eşzamanlı istemci, tek kullanımlı eşleştirme, tekrar gönderim, revizyon çakışması, iptal ve 16 adet 64 KiB kayıtla eşzamanlı çekme sınandı.
- Sunucu: boşta 5616 KiB RSS, tepe 9620 KiB RSS. Binary 3529336 bayt, deneme SQLite dosyası 1089536 bayt. Veri tabanı /tmp tmpfs üzerinde. Fiziksel disk yazımı ve evnode kaynak tüketimi ölçülmedi.
- Önceki Python paketinde 14/14 test geçti.
- Güncel release derlemesinde localhost smoke ve canlı SQLite yedek geri yükleme geçti. Yedek 0600, aynı hedefe ikinci yazım reddedildi, geçici dosya temizlendi. Servis hem asıl dosya hem ayrı yedek üzerinden yeniden başlatıldı. 17 revizyon okunabildi, ilk kayıt istemci anahtarıyla açıldı ve iptal edilmiş cihaz iki veritabanında da reddedildi.

## KeePassXC masaüstü

- KeePassXC CLI ile oluşturulan deneme KDBX dosyalarıyla parola, anahtar dosyası ve ikisinin birlikte çalıştığı doğrulandı. Yanlış parola reddedildi. Parola korumalı dosya okuma öncesi ve sonrası aynı SHA-256 özetine sahipti.
- Fedora grafik oturumunda Tk arayüzü açıldı. Deneme verisiyle arama, seçim, kopyalama ve kilitleme sınandı. Otomatik sürelerin tamamı beklenmedi.
- KDBX yazma ve cihazlar arası KDBX senkronizasyonu, Windows grafiği ve iOS doğrulanmadı.
- Oil UI ile yeniden düzenlenen Tk arayüzü Fedora'da deneme verisiyle açıldı. Arama, kayıt seçimi, kopyalama ve kilitleme senaryosu geçti. Kapalı kasa ve açık çalışma alanı uygulama penceresinden görüntülendi.
- KeePassXC CLI ile ayrı KDBX kopyasına kayıt ekleme doğrulandı. Yanlış parola çıktı üretmedi, kaynak ve mevcut hedefin içeriği korundu, yeni dosya KeePassXC ile yeniden açıldı. Yerinde yazma uygulanmadı.

## GTK4 + Libadwaita masaüstü ve KDBX çakışma koruması (2026-12-01)

- `python3 -B -m unittest -v`: 23/23 geçti (`test_kdbx_sync.py` dahil 5 yeni test: `detect_change` değişmemiş/değişmiş/kayıp, `safe_add_in_place` atomik yazım ve `0600` izni, dış değişiklikte `KdbxConflictError` ile disk dosyasını koruma, `save_conflict_copy` ile her iki tarafı koruyan çakışma kopyası, `entries_diff` ve `generate_password`).
- GTK 4.22.5 + Libadwaita 1.9.4 arayüzü (`desktop.py`) Fedora GNOME Wayland oturumunda deneme KDBX ile çalıştırıldı; 7/7 GUI smoke kontrolü (kilitli başlangıç, 3 kayıtlı kasa açma, anlık arama filtresi, parola göster/gizle, pano kopyalama, dış değişiklik tespiti ve uyarı şeridi, kilitleme/bellek temizliği) geçti.
- Kilitli ekran, açık bölünmüş çalışma alanı ve dış değişiklik uyarı şeridi `Gtk.WidgetPaintable` ile PNG olarak yakalanıp görsel olarak doğrulandı (`/tmp/parola-shots/`). Özel GNOME teması üzerinde düğme rengi, kenar çubuğu seçim rengi ve uyarı şeridi yüksekliği düzeltildi.
- Mevcut kaydı düzenleme/silme, uzak sunucuyla KDBX/kayıt senkronizasyonu, Windows/iOS ve biyometrik açma henüz doğrulanmadı.

## Çakışma korumalı düzenleme, silme ve grup filtresi (2026-12-01)

- `python3 -B -m unittest -v`: 25/25 geçti (`test_safe_edit_in_place_root_and_subgroup_and_conflict`, `test_safe_delete_in_place_and_conflict` dahil; alt grup `Work/Portal` düzenleme, başlık/kullanıcı/site/parola/not güncelleme, dış değişiklikte `KdbxConflictError` ile disk dosyasını koruma, `save_edit_conflict_copy` ve çakışma korumalı silme doğrulandı).
- GTK4 GUI smoke testi (5/5): çok gruplu KDBX (`Passwords`, `Homelab`, `İş`) ile grup çipleri görünürlüğü, grup filtresi, arayüz üzerinden asenkron düzenleme (`evnode` → `evnode Pro`) ve silme geçti.
- `/tmp/parola-shots/unlocked_v2.png` ekran görüntüsüyle grup filtre çipleri, not kartı ve üst çubuktaki düzenle/sil düğmeleri görsel olarak doğrulandı.
- Uzak sunucuyla senkronizasyon istemcisi, Zen eklentisi, Windows/iOS ve biyometrik açma henüz doğrulanmadı.

## evnode kurulumu (2026-12-01)

- `server-rust/src/main.rs`: `PAROLA_BIND` ortam değişkeni eklendi (varsayılan `127.0.0.1:8732`).
- `podman` içinde `rust:alpine` ile statik `x86_64-unknown-linux-musl` (`+crt-static`) derlemesi tamamlandı (3.587.864 bayt, stripped). Yerel `smoke.py`: HTTP smoke PASS (boşta 3280 KiB, tepe 7092 KiB RSS), yeniden başlatma ve canlı SQLite snapshot geri yükleme PASS.
- `evnode` (`100.68.244.159`): `/home/metonode/.local/bin/parola-sync`, `0700` `/home/metonode/.local/share/parola-sync/`, `~/.config/systemd/user/parola-sync.service` (`MemoryMax=32M`, `PAROLA_BIND=100.68.244.159:8732`) kuruldu.
- `evnode` içinde doğrulandı: `parola-sync.service` `active` (512 KiB RSS, tepe 2 MiB), `http://100.68.244.159:8732/health` → `204`, canlı `parola-sync backup` → `0600` (28.672 bayt).
- NetBird politikası (`homelab-clients` → `homelab-servers` TCP 8732), `Linger=yes` ve `inet evnode input` canlı kuralı sonrası Fedora'dan doğrulandı: `GET http://100.68.244.159:8732/health` → `204 No Content`, yetkisiz `POST /v1/pull` → `401`.
- Bootstrap: ilk cihaz belirteci sohbete yazılmadan Fedora'da `~/.config/parola-kasasi/evnode.token` (`0600`) içine kaydedildi; kimlikli `POST /v1/pull` → `200 []` doğrulandı.
- Kalıcılık: `~/evnode-nft-parola-8732.sh` ile `/etc/nftables.conf` yedeklenip `wt0` TCP 8732 kuralı eklendi ve `nft -c -f` geçti (canlı tablolar bozulmadı; reboot sonrası açılış testi yapılmadı).

## Masaüstü ↔ evnode E2EE senkron istemcisi (2026-12-01)

- `python3 -B -m unittest -v`: 26/26 geçti (`test_remote_sync.py`: yerel statik Rust `parola-sync` üzerinde Argon2id + AES-256-GCM şifreli gönderim, idempotent atlama, sunucu SQLite dosyasında düz metin olmadığı doğrulaması, 2. cihaz eşleştirme, çekme/deşifre, yanlış parola reddi ve cihaz iptali).
- `desktop.py` `evnode Senkronizasyon` penceresi gerçek canlı `evnode` (`http://100.68.244.159:8732`) ile açılıp görsel olarak doğrulandı (`/tmp/parola-shots/evnode_sync_dialog.png`: `Bağlı · 204 No Content`). Canlı `evnode` veritabanına test kaydı yazılmadı.

## Fedora parmak izi açılışı ve hatırlanan kasa (2026-12-01)

- `fprintd` D-Bus canlı algılama: `(True, 'Goodix GXFP5130 eSPI Fingerprint Sensor')`, `/dev/gxfp` canlı, `right-index-finger` kayıtlı.
- `python3 -B -m unittest -v`: 30/30 geçti (`test_biometric_unlock.py`: `VaultPrefs` `0600` yazma/okuma, gerçek GNOME Keyring `Secret 1` yazma/okuma/silme, `fprintd-verify` eşleşme/eşleşmeme/iptal).
- `/tmp/parola-shots/fingerprint_lock.png` ekran görüntüsüyle parmak izi kilit kartı görsel olarak doğrulandı.
- Fiziksel parmak okutarak canlı kasa açma testi Metehan'ın gerçek oturumunda yapılacak.

## Zen tarayıcı eklentisi ve yerel autofill köprüsü (2026-12-01)

- `python3 -B -m unittest -v`: 32/32 geçti (`test_autofill_bridge.py`: tam HTTPS origin eşlemesi, HTTP/farklı port/alt alan adı/benzer alan adı reddi, `X-Parola-Token` 401, kötü amaçlı web `Origin` 403, kilitli durumda 423, parmak izi açılışı, `/v1/match` parolasız metadata, `/v1/credential` origin doğrulaması, `/v1/lock` bellek temizliği).
- `node --check zen-extension/popup.js` ve `zen-extension/manifest.json` JSON doğrulaması geçti.
- Gerçek Zen Flatpak oturumunda geçici eklenti yükleme ve canlı sitede form doldurma testi henüz yapılmadı.
- 2026-12-02 canlı: Metehan Zen'de gerçek `GXFP5130` parmak iziyle doldurmanın çalıştığını doğruladı. Sürtünme azaltma eklendi: popup açılışında otomatik parmak izi + tek eşleşmede tıklamasız doldurma (`node --check zen-extension/popup.js` OK), `desktop.py` açılışta otomatik parmak izi, `parola-autofill-bridge.service` (`enabled`) ve `parola-kasasi.desktop`.
- 2026-12-02 v0.2.0: `autofill_bridge.py` `/v1/save` (parmak izi onaylı + `safe_add_in_place`) ve `/v1/generate` eklendi; `test_autofill_bridge.py` geçti. `zen-extension/background.js`, `content.js` (kapalı Shadow DOM form içi popover + sağ üst kaydet kartı) ve popup parola üretici `node --check` + `manifest.json` doğrulamasından geçti. Canlı tarayıcıda form içi doldurma/kaydetme testi Metehan'ın reload sonrası denemesiyle doğrulanacak.
- 2026-12-02 iki yönlü senkron: `kdbx_sync.py:safe_merge_remote_entries` eklendi ve `desktop.py`'nin hem manuel hem arka plan `evnode` senkronuna bağlandı. `python3 -B -m unittest -v` 33/33 geçti (`test_two_way_remote_merge_import_fast_forward_and_conflict_preserve`: yeni kayıt içe aktarma, temiz fast-forward güncelleme ve gerçek 2-cihaz çakışmasında `(çakışma)` kopyasıyla her iki sürümü koruma). `parola-autofill-bridge.service` `active` (`127.0.0.1:8733`), `evnode` `/health` `204`.
- 2026-12-02 Zen imzalama ve iOS iskeleti: Mozilla AMO unlisted imzalı `.xpi` Zen'e kalıcı kuruldu. `ios-app/` SwiftUI + `ASCredentialProviderViewController` + CryptoKit `RecordV1.swift` iskeleti yazıldı (Linux'ta oluşturulduğu için macOS/Xcode derlemesi ve fiziksel iPhone Face ID/AutoFill testi henüz yapılmadı).
- 2026-12-02 Mühür canlı uçtan uca doğrulama: `Metrohan/muhur` GitHub reposuna push'landı (`4e263b0`), GitHub Actions `macos-15` run `46871850264` ile `Muhur-sideload.ipa` derlendi (`NSAllowsArbitraryLoads` + `NSFaceIDUsageDescription` doğrulandı). Fiziksel iPhone'a sideload edilip NetBird üzerinden `evnode` ile eşleştirildi; `record_v1` AES-256-GCM kayıtları Apple `CryptoKit` ile canlı çözüldü ("şifreler geldi!"). Not: Ücretsiz Apple ID sideload sürümü olduğundan Safari sistem AutoFill uzantısı bu derlemede kapalı.
- 2026-12-02 P0 hızlandırma (`fast_cache.py` + doğrudan D-Bus `fprintd`): ölçümde AES-256-GCM önbellek çözümü 0,13 ms (KDBX `keepassxc-cli export` yerine). `fast_cache.py` (path + SHA-256 AAD bağlı, `0600`, Keyring anahtarlı) ve `biometric_unlock.py` doğrudan `Gio.DBusConnection` `Claim`/`VerifyStart("any")`/`VerifyStatus`/`VerifyStop`/`Release` akışı eklendi; `desktop.py` ve `autofill_bridge.py`'ye bağlandı. `python3 -B -m unittest -v`: **35/35 geçti**, `parola-autofill-bridge.service` yeniden başlatılıp `active` doğrulandı. Canlı parmak dokunuşuyla hissedilen hız artışı Metehan'ın oturumunda denenecek.

## Apple Passwords CSV/ZIP aktarıcı + Mühür Logo #2 (2026-12-02)

- `test_import_csv.py` (5 test): Apple Passwords BOM'lu CSV (`Title,URL,Username,Password,Notes,OTPAuth`), Chrome CSV, Apple Safari Export `.zip` bellek içi okuma, mükerrer filtreleme + başlık çakışması (`(2)`), gerçek `keepassxc-cli` KDBX içine atomik toplu ekleme ve ikinci içe aktarmada 0 mükerrer ekleme doğrulandı.
- `zen-extension/build_xpi.py`: v0.2.2 (`dist/muhur-0.2.2.xpi`, 58.194 bayt) yeni sekizgen biyometrik Mühür PNG ikonlarıyla derlendi.
- iOS `Assets.xcassets/AppIcon.appiconset/AppIcon.png` (1024×1024 RGB) + `CSVImporter.swift` + `ParolaKasasiApp.swift` `.fileImporter` eklendi; GitHub Actions `macos-15` derlemesiyle doğrulanacak.

## 5'li paket: TOTP 2FA, evnode günlük yedek, Zen v0.3, Tombstone, Global Hızlı Arama (2026-12-02)

- `test_totp.py`: 3/3 geçti (RFC 6238 SHA1 vektörü, Apple Passwords `TOTP: otpauth://...` not ayrıştırma, geçersiz URI reddi).
- `evnode`: `parola-sync-backup.timer` `active`, canlı `parola-sync-backup.service` çalıştırması `~/.local/share/parola-sync/backups/sync-20261202-130449.db` (`0600`, 49.152 bayt) üretti.
- `test_autofill_bridge.py`: alt alan adı eşleşmesi (`.com.tr` dahil, sahte domain ve IP reddi) + `POST /v1/update` doğrulandı; `dist/muhur-0.3.0.xpi` (58.530 bayt) derlendi; `parola-autofill-bridge.service` `active`.
- `quick_search.py` + `desktop.py`: `py_compile` geçti; GNOME kısayolu `<Super><Alt>p` `gsettings` ile kaydedildi.
- iOS (`TOTPGenerator.swift`, `RecordV1.swift`, `VaultCache.swift`, `ParolaKasasiApp.swift`): push sonrası GitHub Actions `macos-15` derlemesiyle doğrulanacak.
