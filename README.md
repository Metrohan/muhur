# Parola kasası

Fedora üzerinde Python 3 ve sistemdeki libsodium ile çalışan yerel prototip. Bu aşamada yalnızca deneme hesapları kullan. Prototip tek şifreli dosyadır. Cihaz senkronizasyonu için kullanılacak kayıt biçimi ve istemciler arası uyumluluk sonraki aşamada geliştirilir.

Özel bir deneme klasöründe, etkileşimli terminalde:

```bash
python3 /home/meto/Desktop/Projects/parola-kasasi/vault.py demo.vault init
python3 /home/meto/Desktop/Projects/parola-kasasi/vault.py demo.vault add
python3 /home/meto/Desktop/Projects/parola-kasasi/vault.py demo.vault list
python3 /home/meto/Desktop/Projects/parola-kasasi/vault.py demo.vault backup demo.backup
python3 /home/meto/Desktop/Projects/parola-kasasi/vault.py demo.backup restore restored.vault --recovery
```

İlk komut kurtarma anahtarını terminalde bir kez gösterir. Deneme sırasında bu değeri özel tut. Son komut kurtarma anahtarını ve geri yüklenen kasa için yeni ana parolayı ister. `list` kayıt başlığını, adresi ve kullanıcı adını gösterir.

Proje dizininde testleri çalıştırmak için `python3 -B -m unittest -v`. Uygulama sırası `PLAN.md` dosyasında, son doğrulama `tasks/vault-prototype/TESTS.md` dosyasında.

Prototip profili libsodium Argon2id13, 3 geçiş, 64 MiB ve tek şerit kullanır. Anahtar paketleri ve kayıt gövdesi için XChaCha20-Poly1305 kullanılır. Yerel JSON kapsülü deneme biçimidir.

[Senkronizasyon kayıt biçimi](RECORD-V1.md) için testler Python `cryptography` paketi ve Node Web Crypto kullanır. Proje dizininde `python3 -B -m unittest -v` ile çalıştırılır.

## KeePassXC masaüstü arayüzü (GTK4 + Libadwaita)

PyGObject (GTK 4 + Libadwaita 1) ve PATH üzerinde `keepassxc-cli` gerekir. Proje dizininde `python3 -B desktop.py` (veya `python3 -B desktop.py --kdbx /yol/kasa.kdbx`) ile aç.

- KDBX dosyasını seçip ana parola (ve varsa anahtar dosyası) ile açabilirsin. Kayıtlar başlık, grup, kullanıcı adı, site adresi ve notlara göre anlık aranır (`Ctrl+F`); birden fazla grup varsa kenar çubuğunda grup filtre çipleri görünür.
- Parola kopyalandıktan 20 saniye sonra pano değeri değişmediyse otomatik temizlenir; 5 dakika hareketsizlikte kasa kilitlenir (`Ctrl+L`).
- Açık kasa her 3 saniyede bir SHA-256 özetiyle diskle karşılaştırılır (`kdbx_sync.py`). Dosya dışarıdan değiştiyse üst uyarı şeridi açılır ve yeniden yükleme önerilir.
- **Yeni kayıt ekle (`Ctrl+N`)**, **Kaydı düzenle (`Ctrl+E`)** ve **Kaydı sil** işlemleri `flock` + geçici dosya doğrulaması + atomik `os.replace` ile çakışma korumalı çalışır. Diskteki dosya dışarıdan değiştiyse üzerine yazılmaz; ekleme ve düzenlemede ayrı çakışma kopyası (`*-cakisma-*.kdbx`) önerilir.
- **evnode senkronizasyon:** Üst çubuktaki `evnode` düğmesi `remote_sync.py` üzerinden Argon2id + AES-256-GCM (`record_v1`) ile uçtan uca şifreli gönder/çek ve 5 dakikalık tek kullanımlık cihaz eşleştirme kodu üretme/katılma sunar. Yapılandırma `~/.config/parola-kasasi/sync.json`, belirteç `~/.config/parola-kasasi/evnode.token` (`0600`) dosyasındadır.
- **Parmak iziyle hızlı açılış (`biometric_unlock.py`):** Son açılan `.kdbx` yolu `~/.config/parola-kasasi/prefs.json` (`0600`) içinde hatırlanır. Kilit açma penceresinde **Parmak iziyle açmayı etkinleştir** açıldığında parola GNOME Keyring'de saklanır ve sonraki açılışlarda doğrudan `fprintd` (`GXFP5130`) ile açılır; kasa açılınca arka planda `evnode` senkronizasyonu çalışır.

## Zen tarayıcı eklentisi ve otomatik doldurma

1. Yerel köprüyü başlat: `python3 -B autofill_bridge.py` (`127.0.0.1:8733` dinler, `~/.config/parola-kasasi/bridge.token` dosyasını `0600` ile üretir).
2. Zen tarayıcıda `about:debugging#/runtime/this-firefox` → **Geçici Eklenti Yükle…** → `zen-extension/manifest.json` dosyasını seç.
3. Eklenti simgesine tıkla (veya `Ctrl+Shift+L`), `bridge.token` değerini bir kez yapıştır.
4. HTTPS giriş sayfasında `Ctrl+Shift+L` → **Parmak iziyle aç** → eşleşen hesaba tıkla. Yalnız HTTPS, tam origin ve üst çerçevede (`allFrames: false`) doldurma yapılır.
