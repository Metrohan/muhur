# Handoff · Yerel kasa prototipi

## ŞU AN

- Hedef: macOS/iOS Password Manager hissiyle çalışan, laptopta GXFP5130 parmak izi ve iPhone'da Face ID ile açılan, evnode üzerinden E2EE senkronize kişisel parola kasası.
- Durum: ios_autofill_scaffold_ready_for_xcode_build
- Next exact action: `ios-app/` klasörünü macOS + Xcode ortamında `xcodegen generate` ile derleyip fiziksel iPhone'da Face ID + Safari AutoFill doğrulamak; ayrıca `parola-kasasi` son değişikliklerini (`icon.svg`, `build_xpi.py`, `sign_xpi.sh`, Enter düzeltmeleri, `ios-app/`) commit'leyip istenirse private GitHub reposuna push'lamak.
- Kod: ~/Desktop/Projects/parola-kasasi (bağımsız git repo `main`, ilk commit `cfc60cb`).
- iOS (`ios-app/`): XcodeGen `project.yml`, `Shared/` (`RecordV1.swift` CryptoKit AES-256-GCM, `KeychainStore.swift` Face ID `.biometryCurrentSet`, `VaultCache.swift` App Group şifreli önbellek, `EvnodeSyncClient.swift`), `ParolaKasasiApp/` (SwiftUI + 20 sn yerel pano), `CredentialProvider/` (`ASCredentialProviderViewController`). **Not:** macOS/Xcode derlemesi ve fiziksel iPhone testi henüz yapılmadı.
- Zen eklentisi (v0.2.0): Mozilla AMO unlisted imzalı `.xpi` Zen'e kalıcı kuruldu; `parola-autofill-bridge.service` `active` (`127.0.0.1:8733`).
- Masaüstü (`desktop.py`): GTK4 + Libadwaita, tam KDBX CRUD + çakışma koruması, grup çipleri, `GXFP5130` parmak izi + GNOME Keyring, iki yönlü `evnode` E2EE senkronizasyon.
- evnode (`100.68.244.159:8732`): `parola-sync.service` canlı (`204`, `Linger=yes`, ~512 KiB RSS), `wt0` TCP 8732 kalıcı.
