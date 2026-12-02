# Mühür · iOS + Face ID + Sistem AutoFill

> **Doğrulama durumu:** Bu klasör Fedora Linux ortamında oluşturuldu; **macOS / Xcode üzerinde henüz derlenmedi ve fiziksel iPhone'da test edilmedi.**

## Mimari

- **Kripto uyumu (`Shared/RecordV1.swift`):** Apple `CryptoKit` `AES.GCM.SealedBox(combined:)` (`12B nonce || ciphertext || 16B tag`, AAD `parola-kasasi/record/1:<vault_id>:<record_id>:<revision_id>`) — Python `record_v1.py` ve `evnode` sunucusuyla bayt bayt uyumlu.
- **Face ID koruması (`Shared/KeychainStore.swift`):** 32 baytlık kasa senkron anahtarı paylaşımlı Keychain grubunda `SecAccessControlCreateWithFlags(..., kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet)` ile saklanır. Face ID kaydı değişirse anahtar erişimi otomatik kesilir.
- **Çevrimdışı AutoFill (`CredentialProvider/`):** AutoFill uzantısı Argon2id çalıştırmaz (iOS uzantı bellek sınırı ~30–50 MB). Paylaşımlı App Group (`group.dev.metrohan.parolakasasi`) içindeki yalnız şifreli zarfları (`encrypted-cache.json`) Face ID ile açılan 32 baytlık anahtarla bellekte çözer.
- **Sunucu bağlantısı (`Shared/EvnodeSyncClient.swift`):** iPhone'da NetBird açıkken doğrudan `http://100.68.244.159:8732` ile konuşur; geri sarma (`lastSeq`) koruması içerir.

## Mac / Xcode kurulum sırası

1. macOS üzerinde Xcode (15.4+) ve XcodeGen (`brew install xcodegen`) kur.
2. `ios-app/` içinde projeyi üret:
   ```bash
   cd ios-app && xcodegen generate && open ParolaKasasi.xcodeproj
   ```
3. Xcode'da her iki target (`ParolaKasasi` ve `CredentialProviderExtension`) için kendi Apple Developer Team'ini seç; Bundle ID ve App Group (`group.dev.metrohan.parolakasasi`) eşleşmesini doğrula.
4. Fiziksel iPhone'a yükle.
5. iPhone'da **Ayarlar → Genel → Otomatik Doldur ve Parolalar** altından **Parola Kasası**'nı etkinleştir.
6. Eşleştirme:
   - Fedora masaüstünde `evnode` penceresinden 5 dakikalık **43 karakter eşleştirme kodu** üret ve `vault_id`'yi al.
   - Fedora'da kendi terminalinde (ekranı kimse görmeden) 64-hex senkron anahtarını üret:
     ```bash
     python3 -c "import getpass; from remote_sync import SyncConfig, derive_sync_key; c=SyncConfig.load(); print(derive_sync_key(getpass.getpass(), c.vault_id).hex())"
     ```
   - iPhone'da **evnode ile eşleştir** ekranına gir → Face ID kilidi etkinleşir ve tüm kayıtlar iner.
