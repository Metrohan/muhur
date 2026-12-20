<p align="center">
  <img src="assets/muhur-icon-rounded-256.png" width="104" alt="Mühür Logo" />
</p>

<h1 align="center">Mühür · Türkçe Kurulum Rehberi</h1>

<p align="center">
  <strong>Windows + iPhone + Chrome/Edge</strong> için sıfır sunucu masraflı, uçtan uca şifreli kişisel parola ve 2FA yöneticisi.<br/>
  <a href="README.md">🇬🇧 English README</a>
</p>

> [!WARNING]
> **Güvenlik Denetimi Durumu:** Mühür henüz **bağımsız bir üçüncü taraf güvenlik denetiminden geçmemiştir**. Bağımsız denetim, imzalı sürümler ve platformlar arası kriptografik test vektörleri tamamlanana kadar kritik/telafisi zor parolalar için tek başına birincil kasa olarak kullanmaman, mutlaka ayrı bir yedek tutman önerilir. Kapsam ve bilinen sınırlar için [`THREAT_MODEL.md`](THREAT_MODEL.md) dosyasına bak.

---

## Windows’ta yerel kasa

1. [Muhur-Setup.exe](https://github.com/Metrohan/muhur/releases/latest/download/Muhur-Setup.exe) dosyasını indirip kur.
2. Bir deneme kasası için ana parola gir ve **Kilidi Aç** düğmesine bas. Yerel kullanım için sunucu ayarlarını boş bırak.
3. **+ Yeni Kayıt** ile bir örnek kayıt ekle. Kasayı kilitleyip yeniden aç ve kaydın geldiğini kontrol et.
4. **Acil Durum Kiti** ile şifreli yedek al, ardından [geri yüklemeyi](docs/FIRST-VAULT.md#windows-backup-and-restore) ayrı bir deneme ortamında doğrula.

![İki örnek kaydın göründüğü Mühür Windows kasası](docs/windows-local-vault.png)

[Kurucuyu doğrulama adımları](docs/FIRST-VAULT.md#verify-the-windows-installer) · [Güvenlik modeli](SECURITY.md) · [Fedora parmak izi denemesi](docs/FIRST-VAULT.md#fedora-gnome-fingerprint-demo)

## İsteğe bağlı senkronizasyon (Windows + iPhone)

### 1. Kişisel HTTPS senkron sunucunu aç
Workers ve D1 kurulumu için bir Cloudflare hesabı gerekir. Şifreleme istemci tarafında yapılır.

```bash
git clone https://github.com/Metrohan/muhur.git
cd muhur/server-cloudflare
npx wrangler login
npx wrangler d1 create muhur-sync-db
```
1. Çıktıdaki `database_id` değerini `wrangler.toml` içine yapıştır.
2. Veritabanı tablolarını kur ve yayınla:
   ```bash
   npx wrangler d1 execute muhur-sync-db --remote --file=schema.sql
   npx wrangler deploy
   ```
3. İlk cihaz belirtecini üret (tek seferlik, sonra otomatik kilitlenir):
   ```bash
   curl -s -X POST https://muhur-sync.<alt-alanin>.workers.dev/v1/bootstrap
   ```
   Ekrana gelen 43 karakterlik `token` değerini kopyala.

---

### 2. Windows'a Mühür'ü Kur
1. [Son sürümden `Muhur-Setup.exe`](https://github.com/Metrohan/muhur/releases/latest/download/Muhur-Setup.exe) dosyasını indir ve çift tıkla (yönetici izni veya Python kurulumu gerekmez).
2. Kurulum bitince **Mühür** açılır.
3. **"Sunucu & Cihaz Ayarları"** bölümünü aç:
   - **Sunucu Adresi:** `https://muhur-sync.<alt-alanin>.workers.dev`
   - **Cihaz Belirteci:** 1. adımda aldığın 43 karakterlik token
4. Kendine güçlü bir **Ana Parola** belirleyip **Kilidi Aç**'a bas.

---

### 3. iPhone'a Kur ve Tek Hamlede Eşleştir
1. iPhone'da **SideStore** (veya AltStore) uygulamasını aç → **Sources (+)** → şu adresi ekle:
   ```text
   https://raw.githubusercontent.com/Metrohan/muhur/main/altstore-source.json
   ```
2. **Mühür** uygulamasını tek dokunuşla kur (yeni sürümler otomatik gelir).
3. Windows'taki Mühür'de üstten **iPhone QR** düğmesine bas.
4. iPhone'da **Mühür → Eşleştir → Masaüstünden QR Kod Tara** deyip kamerayla okut — tüm şifrelerin Face ID kilidiyle iPhone'a iner!

**iPhone Şifreler (Apple Passwords) aktarmak için:**
- iPhone'da **Ayarlar → Uygulamalar → Safari → Dışa Aktar → Parolalar** ile Dosyalar'a kaydet (`.zip` gelirse dokunup aç → `Passwords.csv`).
- Mühür'de üst çubuktaki **CSV / Apple Şifreler** düğmesine bas ve `Passwords.csv` (ya da `.zip`) dosyasını seç. Dosya diske açılmadan bellekte okunur; yinelenen kayıtlar atlanır ve `OTPAuth` sütunu varsa 2FA da taşınır. Aktarım bitince düz metin CSV'yi Dosyalar'dan silmeyi unutma.

---

### 3.5 Acil Durum Kiti ve Sızıntı Taraması (1 dk, bir kere)
1. Mühür penceresinde üstten **Acil Durum Kiti**'ne bas. İki dosya üretilir: yazdırılabilir kit ve `envelopes.json`'un şifreli bir kopyası, ikisi de yalnız senin hesabına okunabilir. Kiti yazdır, ana parolanı **yalnız kalemle** yaz ve kağıdı güvenli bir yere koy.
2. **Güvenlik** → **Sızıntı Taraması (HIBP)** ile parolalarının bilinen sızıntılarda olup olmadığını öğrenebilirsin. Parolalar gönderilmez: her parolanın SHA-1 özetinin yalnız **ilk 5 karakteri** gider (k-anonymity).

> ⚠ Windows kasasının ana paroladan başka anahtarı yoktur. Kurtarma kodu yok ve dosya KeePassXC ile açılamaz: ana parolayı kaybedersen şifreli kopya da işe yaramaz.

### 4. Chrome / Edge / Brave Otomatik Doldurma Eklentisi
1. [`muhur-chrome-0.3.6.zip`](https://github.com/Metrohan/muhur/releases/latest/download/muhur-chrome-0.3.6.zip) dosyasını indirip bir klasöre çıkar.
2. Tarayıcıda `chrome://extensions` (Edge'de `edge://extensions`) adresine git → **Geliştirici modu**'nu aç → **Paketlenmemiş öğe yükle** → çıkardığın klasörü seç.
3. Windows'taki Mühür penceresinde üstten **Eklenti Belirteci**'ne tıkla (panoya kopyalanır) ve eklenti ikonuna basıp belirteci yapıştır.

Artık tüm sitelerde form içi zümrüt anahtar simgesiyle tek tık doldurma, 2FA kodunun otomatik panoya kopyalanması ve yeni şifre kaydetme/güncelleme çalışır.

---

## Linux Kullanıcıları İçin
Linux'ta yerel GTK4 + Libadwaita uygulaması (`python3 -B desktop.py`), `fprintd` parmak izi, isteğe bağlı TPM2 + `polkit` (`sudo ./polkit/install_tpm_polkit.sh`) ve `Super+Alt+P` global hızlı arama (`python3 -B quick_search.py`) desteklenir. Ayrıntılar için [README.md](README.md) ve [SECURITY.md](SECURITY.md) dosyalarına bakabilirsin.
