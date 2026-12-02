# Handoff · Yerel kasa prototipi

## ŞU AN

- Hedef: macOS/iOS Password Manager hissiyle çalışan, laptopta GXFP5130 parmak izi ve iPhone'da Face ID ile açılan, evnode üzerinden E2EE senkronize kişisel parola kasası.
- Durum: two_way_evnode_kdbx_sync_verified
- Next exact action: Halka 3 (iPhone Face ID + `ASCredentialProviderViewController` SwiftUI projesi — `ios-app/` iskeleti ve CryptoKit `record_v1` uyumluluğu) veya `parola-kasasi` için bağımsız git reposu başlatmak.
- Kod: ~/Desktop/Projects/parola-kasasi.
- İki yönlü evnode ↔ KDBX senkronizasyonu (`kdbx_sync.py:safe_merge_remote_entries`, `desktop.py`):
  - `evnode`'dan çekilen yeni kayıtlar yerel `.kdbx` dosyasına atomik ve çakışma korumalı içe aktarılır; yerel değişmemişse temiz fast-forward güncelleme, iki cihaz da aynı kaydı değiştirdiyse `(çakışma)` kopyası ile veri kaybısız koruma uygulanır.
  - Hem `evnode Senkronizasyon` penceresi hem açılıştaki arka plan senkronizasyonu iki yönlü çalışır.
- Yerel köprü ve Zen eklentisi: `parola-autofill-bridge.service` `active` (`127.0.0.1:8733`), Zen eklentisi v0.2.0 (form içi zümrüt anahtar göstergesi, parmak iziyle doldurma, kaydet kartı, parola üretici).
- evnode (`100.68.244.159:8732`): `parola-sync.service` canlı (`204`, `Linger=yes`, ~512 KiB RSS), `wt0` TCP 8732 kalıcı.
- Windows Hello ve iOS AutoFill (macOS/Xcode bağımlı) gerçek cihaz testi açık.
