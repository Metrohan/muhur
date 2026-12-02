# Mühür

<p align="center">
  <img src="assets/muhur-icon-rounded-256.png" width="112" alt="Mühür Logo" />
</p>

**Mühür**, KeePassXC (`.kdbx`) uyumlu, uçtan uca şifreli (**AES-256-GCM + Argon2id**), parmak izi / Face ID destekli, tamamen **self-hosted** açık kaynak kişisel parola yöneticisidir.

- **Linux Masaüstü (GTK4 + Libadwaita):** Yerel koyu zümrüt arayüz, çakışma korumalı KDBX CRUD, `fprintd` parmak izi (isteğe bağlı **TPM2 + polkit** donanım sertleştirmesi), `0,13 ms` şifreli yerel önbellek, **Ayarlar** penceresi (parmak izi sensörü olmayan bilgisayarlarda tam ana parola modu).
- **Tarayıcı Otomatik Doldurma (Zen / Firefox + Chrome / Brave / Edge):** Form içi kapalı Shadow DOM zümrüt anahtar simgesi, otomatik **2FA (TOTP)** pano kopyalama, **"Parolayı güncelle?"** önerisi, güvenli `eTLD+1` alt alan adı eşleşmesi ve güçlü parola üretici.
- **iOS Uygulaması (SwiftUI):** Face ID kilidi, canlı geri sayımlı **TOTP 2FA** kodları + **2FA QR tarayıcı**, masaüstü **QR kodla tek hamlede eşleştirme**, Apple Passwords CSV aktarımı, kayıt ekleme/düzenleme/silme (`tombstone`).
- **Global Hızlı Arama (`Super + Alt + P`):** Spotlight / Raycast tarzı anlık arama + 20 sn sonra otomatik temizlenen Wayland panosu.
- **Güvenlik Raporu (Watchtower) & Acil Durum Kiti:** Zayıf/tekrarlanan parola analizi, isteğe bağlı HIBP *k-anonymity* sızıntı taraması, yazdırılabilir Acil Durum Kiti HTML ve tek tık `0600` `.kdbx` yedeği.
- **Sıfır Bilgi (Zero-Knowledge) Self-Host Sync:** İki seçenek — **ücretsiz kişisel Cloudflare Workers + D1** (sunucu/VPN gerektirmez) veya **statik Rust / Docker** (`3,5 MB`, `<2 MB` RAM).

---

## Hızlı Kurulum

### 1. Linux Masaüstü (Fedora / GNOME)
```bash
git clone https://github.com/Metrohan/muhur.git
cd muhur
python3 -B desktop.py
```
- **Global hızlı arama:** `python3 -B quick_search.py` (GNOME kısayolu önerisi: `Super+Alt+P`).
- **İsteğe bağlı TPM2 + `polkit` sertleştirmesi:**
  ```bash
  sudo ./polkit/install_tpm_polkit.sh
  ```

### 2. Tarayıcı Eklentisi (Zen / Firefox & Chrome / Brave / Edge)
1. Yerel loopback köprüsünü başlat (`127.0.0.1:8733`):
   ```bash
   python3 -B autofill_bridge.py
   ```
2. Eklenti paketlerini derle:
   ```bash
   python3 -B zen-extension/build_xpi.py     # Zen / Firefox -> dist/muhur-*.xpi
   python3 -B zen-extension/build_chrome.py  # Chrome / Brave / Edge -> dist/muhur-chrome-*/
   ```
3. Chrome/Brave/Edge'de `chrome://extensions` → **Geliştirici modu** → **Paketlenmemiş öğe yükle** → `dist/muhur-chrome-*` klasörünü seç; eklenti ayarlarına `~/.config/parola-kasasi/bridge.token` belirtecini yapıştır.

### 3. Senkronizasyon Sunucusu (Kendi Self-Host'un)
- **Sunucun veya VPN'in yoksa (Ücretsiz HTTPS — 2 dk):** [server-cloudflare/README.md](server-cloudflare/README.md) adımlarıyla kendi ücretsiz Cloudflare hesabına kur.
- **Kendi VPS / Homelab'ın varsa (Docker):**
  ```bash
  cd server-rust
  docker compose up -d
  ```

### 4. iPhone Kurulumu (SideStore / AltStore)
SideStore uygulamasına aşağıdaki kaynak URL'sini ekleyerek tek dokunuşla kurup otomatik güncelleme alabilirsin:
```
https://raw.githubusercontent.com/Metrohan/muhur/main/altstore-source.json
```
*(Alternatif olarak [Releases](https://github.com/Metrohan/muhur/releases) sayfasından `Muhur-sideload.ipa` indirilebilir.)*

---

## Testler & Güvenlik

```bash
python3 -B -m unittest discover -s tests -v
```
Güvenlik mimarisi ve şifreleme detayları için [SECURITY.md](SECURITY.md) dosyasına bakabilirsin. Lisans: [MIT](LICENSE).
