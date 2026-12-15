# Güvenlik Modeli (Security)

> **Denetim durumu:** Mühür henüz bağımsız bir üçüncü taraf güvenlik denetiminden geçmemiştir. Kritik parolalar için ayrı bir yedek tutmadan tek başına kullanmaman önerilir. Ayrıntılı tehdit modeli, kapsam dışı senaryolar ve bilinen sınırlar için [`THREAT_MODEL.md`](THREAT_MODEL.md) dosyasına bak.

Mühür, **sıfır bilgi (zero-knowledge)** ilkesiyle tasarlanmıştır:

- **Yerel kasa (Linux masaüstü):** Standart KeePassXC `.kdbx` formatında saklanır; tüm yazımlar dosya kilidi + geçici kopya + geri okuma doğrulaması + sahibine kısıtlı izin + `fsync` + atomik `os.replace` ile çakışma korumalıdır.
- **Yerel kasa (Windows masaüstü):** Windows uygulaması `.kdbx` kullanmaz; kayıtları `%APPDATA%\Muhur\envelopes.json` içinde **tek tek `record_v1` zarfı** olarak (AES-256-GCM) tutar. Zarf anahtarı ana paroladan Argon2id ile türetilir ve senkron anahtarıyla aynıdır. ⚠ Bunun iki sonucu var: kasayı KeePassXC ile açamazsın ve **ana paroladan başka anahtar yoktur** (kurtarma kodu yok; `vault.py` prototipindeki kurtarma anahtarı bu yolda kullanılmaz). **Acil Durum Kiti** düğmesi bu yüzden iki şey üretir: yazdırılabilir kit ve `envelopes.json`'un sahibe kısıtlı şifreli bir kopyası. Kopya tek başına açılmaz; ana parola + aynı `vault_id` ile kasayı geri getirir, onlar olmadan hiçbir şey getirmez.
- **İzinler:** POSIX'te `0600`/`0700` chmod ile verilir. Windows'ta `chmod` yalnızca salt-okunur bitini değiştirdiği için gizli dosyaların ACL'si devralmadan arındırılıp yalnız o kullanıcının SID'ine açılır (`platform_compat.restrict_to_owner`).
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
