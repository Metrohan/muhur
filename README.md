<p align="center">
  <img src="assets/muhur-icon-rounded-256.png" width="112" alt="Mühür Password Manager Logo" />
</p>

<h1 align="center">Mühür</h1>

<p align="center">
  <strong>Open-source, zero-knowledge, self-hosted password manager &amp; TOTP 2FA authenticator</strong><br/>
  for <strong>Windows</strong>, <strong>Linux (GTK4 + Fingerprint / TPM2)</strong>, <strong>iOS (Face ID)</strong>, and <strong>Chrome / Edge / Brave / Zen / Firefox</strong>.
</p>

<p align="center">
  <a href="https://github.com/Metrohan/muhur/releases/latest"><img src="https://img.shields.io/github/v/release/Metrohan/muhur?color=10b981&label=Release" alt="Latest Release"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg" alt="MIT License"/></a>
  <img src="https://img.shields.io/badge/Crypto-AES--256--GCM%20%2B%20Argon2id-059669" alt="AES-256-GCM + Argon2id"/>
  <img src="https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux%20%7C%20iOS-1f2937" alt="Platforms"/>
</p>

<p align="center">
  🇹🇷 <strong><a href="README.tr.md">Türkçe Kurulum Rehberi (Windows + iPhone + Cloudflare)</a></strong>
</p>

> [!WARNING]
> **Security Audit Status:** Mühür has **not** undergone an independent third-party security audit yet. Until an independent audit, signed releases, and full cross-platform test vectors are in place, avoid using Mühür as the sole store for critical or irreplaceable passwords without an independent backup. See [`THREAT_MODEL.md`](THREAT_MODEL.md) for scope and known limitations.

---

## Windows quick start

1. Download [Muhur-Setup.exe](https://github.com/Metrohan/muhur/releases/latest/download/Muhur-Setup.exe) from GitHub Releases and install it.
2. Open Mühür, enter a master password for a new test vault, and choose **Kilidi Aç**. Leave the server settings empty for local use.
3. Choose **+ Yeni Kayıt** to create a sample login. Lock the vault, reopen it, and check that the record is there.
4. Use **Acil Durum Kiti** to make an encrypted backup and follow the [restore walkthrough](docs/FIRST-VAULT.md#windows-backup-and-restore).

![Mühür Windows local vault with two fictional entries](docs/windows-local-vault.png)

Read the [security model](SECURITY.md) and [download verification steps](docs/FIRST-VAULT.md#verify-the-windows-installer). For Fedora, [try a separate KeePass vault with fingerprint unlock](docs/FIRST-VAULT.md#fedora-gnome-fingerprint-demo).

## Why Mühür?

Most password managers force a trade-off between proprietary cloud lock-in and clunky local-only tools. **Mühür** (*Turkish for "wax seal"*) gives you a native Apple Passwords / 1Password-grade experience while keeping **100% of your vault encrypted client-side**:

- **Zero-Knowledge E2EE Sync (`record_v1`):** Every credential is encrypted on-device with **AES-256-GCM** (AAD-bound to `vault_id`, `record_id`, and `revision_id`) using a 32-byte key derived via **Argon2id**. Your sync server only ever stores opaque ciphertext.
- **No Server? No Problem (Free HTTPS Self-Host):** Deploy your own private sync relay to **Cloudflare Workers + D1** in 2 minutes for **$0/month** (real HTTPS, works over 4G/5G, no VPN required) — or self-host the **3.5 MB static Rust + SQLite** binary via Docker (`<2 MB` idle RAM).
- **True Cross-Platform:**
  - **Windows:** One-click Inno Setup installer (`Muhur-Setup.exe`, no admin rights, no Python required, built-in update checker).
  - **Linux (Fedora / GNOME):** Native **GTK4 + Libadwaita** dark-emerald app, KeePassXC (`.kdbx`) conflict-safe CRUD, `fprintd` fingerprint unlock (`0.13 ms` encrypted fast-cache), optional **TPM2 + polkit** hardware sealing, and **Spotlight-style global quick search** (`Super+Alt+P`).
  - **iOS (iPhone):** Native **SwiftUI** app with **Face ID** Keychain protection, live **TOTP 2FA** codes + **2FA QR camera scanner**, 1-scan **QR pairing**, Apple Passwords CSV import, and SideStore/AltStore auto-updates.
  - **Browser Autofill (Chrome / Edge / Brave / Zen / Firefox):** Closed Shadow DOM inline key badge, automatic **2FA TOTP clipboard copy** on fill, **"Update password?"** detection, safe `eTLD+1` subdomain matching, and CSPRNG password generator.
- **Security Built In:** Local Password Health Audit (weak & reused passwords), opt-in **HIBP k-anonymity** breach check, printable **Emergency Kit** with an encrypted copy of the vault, and tombstone deletion sync across devices. All of it on Linux and Windows.

---

## Downloads (Latest Release)

| Platform | Package | Install |
| --- | --- | --- |
| **Windows 10 / 11** | [`Muhur-Setup.exe`](https://github.com/Metrohan/muhur/releases/latest/download/Muhur-Setup.exe) | Double-click installer (no admin required) |
| **iPhone (iOS 17+)** | [`Muhur-sideload.ipa`](https://github.com/Metrohan/muhur/releases/latest/download/Muhur-sideload.ipa) | Add SideStore source: `https://raw.githubusercontent.com/Metrohan/muhur/main/altstore-source.json` |
| **Chrome / Edge / Brave** | [`muhur-chrome-0.3.2.zip`](https://github.com/Metrohan/muhur/releases/latest/download/muhur-chrome-0.3.2.zip) | Unzip → `chrome://extensions` → Developer Mode → Load Unpacked |
| **Zen / Firefox** | [`muhur-0.3.2.xpi`](https://github.com/Metrohan/muhur/releases/latest/download/muhur-0.3.2.xpi) | Install `.xpi` or sign via `zen-extension/sign_xpi.sh` |
| **Linux Desktop** | Source (`python3 -B desktop.py`) | GTK4 + Libadwaita + KeePassXC CLI |

---

## Optional sync: Windows + iPhone

1. **Deploy your private Cloudflare Workers sync relay:**
   See [`server-cloudflare/README.md`](server-cloudflare/README.md) (`npx wrangler d1 create` → `npx wrangler deploy` → one-time `POST /v1/bootstrap` to get your 43-char device token).
2. **Connect your Windows vault:**
   In Mühür, expand **Server & Device Settings**, enter your `https://...workers.dev` URL + device token, and unlock with your master password.
3. **Install Mühür on iPhone via SideStore / AltStore:**
   Add source URL `https://raw.githubusercontent.com/Metrohan/muhur/main/altstore-source.json` and install **Mühür**.
   Click **iPhone QR** on Windows and scan it in iPhone **Mühür → Pair → Scan QR** — done!
4. **Add Chrome / Edge Autofill:**
   Unzip `muhur-chrome-0.3.2.zip` → load unpacked in `chrome://extensions` → click **Eklenti Belirteci** in Mühür Windows and paste the bridge token into the extension popup.

---

## Quick Start: Self-Hosted Rust + Docker (VPS / Homelab)

```bash
cd server-rust
docker compose up -d
# Bootstrap your first device token (one-time):
docker compose exec muhur-sync /parola-sync bootstrap /data/sync.db
```

---

## Quick Start: Linux (Fedora / GNOME)

```bash
git clone https://github.com/Metrohan/muhur.git
cd muhur
python3 -B desktop.py            # Main GTK4 + Libadwaita app
python3 -B quick_search.py       # Spotlight-style global quick search (bind to Super+Alt+P)
python3 -B autofill_bridge.py    # Local 127.0.0.1:8733 browser extension bridge
```

Optional hardware-backed **TPM2 + polkit** biometric sealing:
```bash
sudo ./polkit/install_tpm_polkit.sh
```

---

## Repository Structure

```text
muhur/
├── muhur/               # Core Python modules (desktop GTK4, Windows app, crypto, TOTP, QR, audit)
├── tests/               # 97 unit tests (python3 -B -m unittest discover -s tests -v)
├── ios-app/             # Native SwiftUI iPhone app (Face ID, CryptoKit, TOTP, QR scanner)
├── zen-extension/       # Shared MV3 browser extension (Zen/Firefox + Chrome/Edge/Brave)
├── server-cloudflare/   # Free serverless HTTPS sync relay (Cloudflare Workers + D1)
├── server-rust/         # Static musl Rust + SQLite sync server + Docker + systemd backup
├── windows/             # Inno Setup installer script (Muhur-Setup.exe)
├── polkit/              # Linux TPM2 + polkit hardware secret helper
├── docs/                # Architecture specs (RECORD-V1, SYNC, PLAN, ROADMAP)
└── assets/              # App icons
```

---

## Security & License

- Read the formal threat model, audit status, and known limitations in [`THREAT_MODEL.md`](THREAT_MODEL.md), the Turkish security overview in [`SECURITY.md`](SECURITY.md), and the envelope specification in [`docs/RECORD-V1.md`](docs/RECORD-V1.md).
- Run the full test suite:
  ```bash
  python3 -B -m unittest discover -s tests -v
  ```
- Licensed under the [MIT License](LICENSE).
