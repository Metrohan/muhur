# Güvenlik Modeli (Security)

Mühür, **sıfır bilgi (zero-knowledge)** ilkesiyle tasarlanmıştır:

- **Yerel kasa:** Standart KeePassXC `.kdbx` formatında saklanır; tüm yazımlar `flock` + geçici kopya + geri okuma doğrulaması + `0600` + `fsync` + atomik `os.replace` ile çakışma korumalıdır.
- **Uçtan uca şifreli senkronizasyon (`record_v1`):**
  - Ana paroladan Argon2id (`libsodium`) ile 32 baytlık senkron anahtarı türetilir.
  - Her kayıt cihazda **AES-256-GCM** ile şifrelenir; `vault_id`, `record_id` ve `revision_id` AAD (Associated Authenticated Data) olarak bağlanır.
  - Senkron sunucusu (`server-rust` veya `server-cloudflare`) yalnızca şifreli zarfları ve 43 karakterlik cihaz belirtecinin SHA-256 özetini saklar; düz metin parola, kullanıcı adı veya site adresi görmez.
- **Biyometri ve donanım kilidi:**
  - **Linux:** İsteğe bağlı `fprintd` parmak izi + GNOME Keyring veya sertleştirilmiş `TPM2 + polkit` (`polkit/install_tpm_polkit.sh`).
  - **iOS:** Keychain `.biometryCurrentSet` (Face ID) + `.completeFileProtection` şifreli önbellek.
- **Tarayıcı köprüsü:** Yalnız `127.0.0.1:8733` (loopback) dinler, 256-bit `X-Parola-Token` (`0600`) ve sıkı `moz-extension://` / `chrome-extension://` `Origin` doğrulaması uygular; yalnız `https://` sitelerde doldurma yapar.
- **Sızıntı taraması (HIBP):** İsteğe bağlıdır; *k-anonymity* ile SHA-1 özetinin yalnızca ilk 5 karakteri gönderilir.

Güvenlik açığı bildirimi için lütfen GitHub Security Advisories veya doğrudan repo sahibiyle özel kanaldan iletişime geçin.
