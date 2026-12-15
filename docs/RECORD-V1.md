# Şifreli kayıt biçimi v1

Python ve tarayıcı istemcileri aynı bayt biçimini kullanır. Kayıt anahtarı 32 bayttır. Anahtar, yerel CLI kasasının anahtarından ayrı tutulur. Anahtar sağlama ve ana parola paketleme bu dilimde tanımlanmadı.

| Alan | Biçim |
| --- | --- |
| Kasa, kayıt ve revizyon kimlikleri | Her biri 32 küçük onaltılık ASCII karakter |
| Doğrulanan açık veri | ASCII olarak `parola-kasasi/record/1:<kasa>:<kayıt>:<revizyon>` |
| Şifreli zarf | 12 bayt rastgele nonce, ardından AES-256-GCM şifreli veri ve 16 bayt doğrulama etiketi |
| İçerik | En fazla 65.536 bayt. Metin içerikleri UTF-8 kodlanır |

Her şifrelemede yeni nonce oluşturulur. Ağ tekrarlarında aynı hazırlanmış zarf gönderilir. Uygulama katmanındaki ebeveyn revizyonu ve silme gibi alanlar tanımlandığında doğrulanmış içeriğin içinde taşınır. Dışarıdaki kimlikler deşifre sırasında doğrulanır.

Birlikte çalışma testi Python'da yazılan örnek kaydı Node Web Crypto ile açar, orada yeniden şifreler ve Python'da tekrar açar. Deterministik altın test vektörleri [`test-vectors/muhur-crypto-v1.json`](../test-vectors/muhur-crypto-v1.json) içinde yer alır ve `tests/test_crypto_vectors.py` ile hem Python hem Node Web Crypto tarafında doğrulanır. Yerel CLI dosyası kendi kapsül biçimini kullanır. iOS (Swift/CryptoKit) üzerinde aynı vektörlerin otomatik CI koşusu açık.
