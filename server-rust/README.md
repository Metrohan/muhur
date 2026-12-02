# Rust senkronizasyon prototipi

Tek süreçte bir SQLite bağlantısı ve tek iş parçacıklı Tokio yürütücüsü kullanır. HTTP varsayılan olarak `127.0.0.1:8732` üzerinde dinler; farklı bir arayüze bağlamak için `PAROLA_BIND` ortam değişkenini (ör. `PAROLA_BIND=100.68.244.159:8732`) ver. Veri tabanı için özel erişimli bir dizin kullan. `bootstrap` çıktısı cihaz belirtecidir.

```sh
cargo build --release --locked
PYTHONPATH=.. python3 -B smoke.py target/release/parola-sync
```

Deneme iki cihazı eşleştirir, Python'da üretilen şifreli kaydı HTTP ile aktarır, aynı ve çakışan revizyonları sınar ve erişim iptalini kontrol eder. Ağ dışına kurulum için TLS, isteklere sınır, cihaz yönetimi ve yedek geri yükleme operasyonu ayrıca tamamlanır.

SQLite yazıları `BEGIN IMMEDIATE` ile sıralanır. Gövde sınırı 96 KiB, çekme sayfası en çok 16 zarftır. Argon2id ve kayıt şifreleme istemcide çalışır.

[SQLite işlem API'si](https://docs.rs/rusqlite/latest/rusqlite/struct.Connection.html#method.transaction_with_behavior)

Fedora x86_64 ölçümü 5616 KiB boşta RSS ve 9620 KiB tepe RSS verdi. Tepe ölçümü, iki istemcinin 16 adet 64 KiB şifreli kaydı çektiği kısa localhost testini kapsar. Derlenmiş binary 3529336 bayt. SQLite test dosyası tmpfs üzerinde olduğundan fiziksel disk performansı ve evnode sonucu açık.

## Yedekleme ve geri yükleme

Servis çalışırken `parola-sync backup DATABASE TARGET` ile ayrı SQLite kopyası oluştur. Hedef özel erişimli bir dizinde ve henüz mevcut olmayan bir dosya olmalı. Çıktı 0600 izinli ve tamamlandıktan sonra hedef adıyla yayımlanır. Yedek gerçek kayıtların şifreli zarflarını ve cihaz erişim durumunu içerir. Kasayı açan istemci anahtarlarını ayrıca sakla.

Geri yüklemeyi önce ayrı bir dosya ve durmuş yerel test servisiyle doğrula. Yedeği korumak için servis çalışma dosyası olarak bir kopyasını kullan. Eski yedeğe dönüşte sonraki değişiklikler ve cihaz iptalleri kaybolabilir.
