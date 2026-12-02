# Mühür · Yol Haritası (Future Plan)

Mevcut durum (2026-12-02): Fedora GTK4 + `GXFP5130` parmak izi, imzalı Zen eklentisi, `evnode` statik Rust E2EE sunucu ve fiziksel iPhone Face ID uygulaması uçtan uca canlı çalışıyor.

## P0 · Hız ve Günlük Sürtünmesizlik

1. **Parmak izi açılışını anlık hale getirme (<200 ms hedefi)**
   - **Asıl darboğazı ölç:** Açılış süresini iki parçaya ayırıp ölç: (a) `fprintd` sensör/eşleşme süresi, (b) eşleşme sonrası `keepassxc-cli export` KDF süresi (genelde 0,5–2 sn).
   - **Hızlı şifreli yerel önbellek:** iPhone'daki gibi şifreli `record_v1` önbelleğini masaüstünde/köprüde de kullan; 32 bayt anahtar Keyring'de hazır olduğundan parmak izi eşleşince Argon2id beklemeden **<5 ms** içinde açılır (KDBX yalnız yazma/dışa aktarma anında güncellenir).
   - **Doğrudan D-Bus `fprintd` istemcisi:** `fprintd-verify` subprocess açmak yerine `Gio.DBusProxy` ile `Claim`/`VerifyStart` çağır; ayrıca `desktop.py` ve `autofill_bridge.py` oturum kilidini paylaşsın (masaüstünde açtıysan Zen'de tekrar bekleme).
   - **Sürücü tarafı (`gxfp5130-linux`):** Soğuk sensör uyanış süresi ölçülüp gereksiz gecikmeler incelenir.

2. **Zen eklentisi günlük iyileştirmeleri**
   - Var olan bir hesap için şifre değiştirildiğinde **"Parolayı güncelle?"** öneri kartı.
   - `v0.2.1` (Mühür adı + Enter düzeltmeleri) imzalı `.xpi` güncellemesi.
   - Çoklu alt alan adı / eşanlamlı domain desteği (ör. `accounts.google.com` ↔ `mail.google.com`).

## P1 · Tam Çift Yönlü iPhone ve Mobil Deneyim

3. **iPhone'dan kayıt ekleme/düzenleme + `evnode`'a yazma (`POST /v1/append`)**
   - Şu an iPhone yalnız okuma/çekme yapıyor; telefondan yeni hesap açıp şifreli olarak `evnode`'a itme ve Fedora'ya otomatik inmesi.
4. **QR kod ile tek hamlede cihaz eşleştirme**
   - 43 karakter eşleştirme kodu + `vault_id` + 64-hex anahtarı elle kopyalamak yerine masaüstünde 5 dakikalık QR üretip iPhone kamerasıyla tarama.
5. **iOS sistem AutoFill (`variant: full-autofill`)**
   - Apple Developer hesabı edinildiğinde Safari ve tüm iOS uygulamalarında sistem içi Face ID AutoFill (`ios-app/project.yml` zaten hazır).

## P2 · Güçlü Parola Yöneticisi Özellikleri

6. **TOTP (2FA 6 haneli kodlar)**
   - KDBX `otpauth://` alanlarından masaüstü ve iPhone'da canlı geri sayımlı 6 haneli kod + tek tık kopyalama.
7. **Global hızlı arama (Spotlight / Raycast tarzı)**
   - GNOME kısayoluyla (ör. `Super+Alt+P`) herhangi bir uygulamanın (terminal, SSH, masaüstü app) üstünde açılan mini arama + kopyalama penceresi.
8. **Silme senkronizasyonu (tombstone)**
   - Bir cihazda silinen kaydın diğer cihazlarda geri gelmemesi için `record_v1` gövdesinde `deleted: true` + `updated_at` alanı.

## P3 · Güvenlik Sertleştirme ve Dayanıklılık (Gerçek Parolalar Öncesi)

9. **evnode otomatik şifreli yedekleme**
   - `evnode` tek HDD; günlük `systemd --user` timer ile `parola-sync backup` alıp ikinci konuma (restic / harici / bulut) şifreli yedeklemek.
10. **Uzaktan cihaz yönetimi ve iptal**
    - `server-rust` tarafında cihazlara ad + son görülme zamanı ekleyip kayıp bir cihazı (ör. iPhone) Fedora'dan tek tıkla iptal edebilme.
11. **Laptop parmak izi donanım sınırı (`polkit` + TPM2)**
    - GNOME Keyring yerine ayrıcalıklı `polkit` + `systemd-creds`/TPM2 yardımcısıyla, aynı kullanıcıdaki başka bir sürecin parmak izi olmadan anahtarı okumasını engelleme.
12. **Windows istemcisi (gerektiğinde)**
    - `PLAN.md` kapsamındaki Windows Zen + Windows Hello desteği.
