# Mühür Threat Model

> **Audit Status:** Mühür has **not** undergone an independent third-party security or cryptographic audit. Do not rely on Mühür as the sole store for irreplaceable or high-impact credentials (banking, root infrastructure, primary email recovery) without maintaining an independent encrypted backup.

This document defines what Mühür is designed to protect against, what is explicitly out of scope, and the residual risks of the current implementation. For the byte-level envelope format, see [`docs/RECORD-V1.md`](docs/RECORD-V1.md). For a quick Turkish overview, see [`SECURITY.md`](SECURITY.md).

---

## 1. Protected Assets

| Asset | Storage / Transit Form | Protection Mechanism |
| --- | --- | --- |
| Vault entries (passwords, usernames, URLs, notes, TOTP secrets) | Encrypted on disk and in sync transit (`record_v1`) | AES-256-GCM per record, AAD bound to `vault_id`, `record_id`, `revision_id` |
| Master password & derived 32-byte sync key | Derived in memory on unlock; optionally sealed on device | Argon2id (`libsodium`); optional Linux `fprintd` / Keyring / `TPM2 + polkit` or iOS Keychain `.biometryCurrentSet` |
| Sync device token (43-char bearer) | Local owner-only config (`0600` / Windows owner SID ACL); SHA-256 hash stored server-side | HTTPS in transit; hashed at rest on server |
| Browser bridge token (`X-Parola-Token`) | Local file (`0600` / owner ACL) | 256-bit random token, loopback `127.0.0.1:8733`, strict extension `Origin` check |

---

## 2. Trust Boundaries

1. **Client device (trusted while unlocked):** All encryption, decryption, key derivation, TOTP generation, and password health checks occur locally on the user's device.
2. **Sync server (`server-rust` / `server-cloudflare`, untrusted for confidentiality):** Stores only opaque `record_v1` ciphertexts, record/revision IDs, timestamps, and SHA-256 hashes of device tokens. Cannot read plaintext credentials.
3. **Browser extension ↔ local bridge (`127.0.0.1:8733`):** Local loopback boundary gated by `X-Parola-Token` and `chrome-extension://` / `moz-extension://` origin validation; autofill is restricted to `https://` pages and `eTLD+1` matching.
4. **Optional external lookup (HIBP):** Opt-in only; sends only the first 5 hex characters of the SHA-1 hash (*k-anonymity*).

---

## 3. Threats In Scope (What Mühür Mitigates)

- **Compromised sync server or database leak:** An attacker who dumps the D1/SQLite database or compromises the Cloudflare Worker / Rust server obtains only AES-256-GCM ciphertexts and hashed device tokens. Plaintext credentials remain protected by the master password (Argon2id + AES-256-GCM).
- **Ciphertext tampering or record-swapping by a malicious server:** Each `record_v1` envelope binds `vault_id`, `record_id`, and `revision_id` into AES-GCM AAD (`parola-kasasi/record/1:<vault>:<record>:<revision>`), so moving or modifying a ciphertext across records/revisions fails authentication.
- **Passive network eavesdropping (MITM on sync):** Sync runs over HTTPS (Cloudflare Workers or TLS-terminated reverse proxy for Rust server), and payloads are already end-to-end encrypted.
- **Unauthorized local multi-user file reads (same machine, different OS user):** Secret files use `0600`/`0700` on POSIX and owner-SID-only ACLs (`platform_compat.restrict_to_owner`) on Windows.
- **Cross-site web page access to local autofill bridge:** Mitigated by `127.0.0.1` binding, `X-Parola-Token`, extension-only `Origin` validation, closed Shadow DOM UI, and `https://` + `eTLD+1` matching.
- **Local vault corruption during concurrent writes (Linux `.kdbx`):** Mitigated via file lock + temp file + read-back verification + `fsync` + atomic `os.replace`.

---

## 4. Explicit Non-Goals (Out of Scope)

Mühür **cannot** protect against:

- **Compromised client OS or malicious local process running as the same user:** A keylogger, rootkit, debugger, or malware running under the user's account can capture the master password on entry, read unlocked secrets from memory, or read the local bridge token.
- **Compromised browser or malicious browser extension:** Once credentials are autofilled into a page or copied to the clipboard, the browser and any privileged extension can read them.
- **Weak or reused master password:** Offline brute-force resistance depends on master password entropy in addition to Argon2id.
- **Sync metadata confidentiality:** The sync server can observe vault/record/revision IDs, ciphertext lengths, sync timestamps, device token usage frequency, and client IP addresses.
- **Availability / deletion attacks by a compromised sync server:** A malicious server can drop updates, serve stale snapshots (rollback), or refuse sync. Clients must rely on local copies and Emergency Kit backups for availability.
- **Physical coercion or unlocked device theft.**
- **Hardware/microarchitectural side-channel attacks.**

---

## 5. Known Residual Risks & Current Limitations

1. **No independent security audit:** Cryptography integration, sync state machine, and platform key-sealing paths have only been reviewed by the author and automated tests.
2. **Unsigned releases / installers:** Release binaries (`Muhur-Setup.exe`, `.ipa`, extension archives) are not yet code-signed/notarized with a verified release-signing pipeline. Users must verify release provenance carefully.
3. **Cross-platform cryptographic test vectors & conflict stress testing:** Canonical deterministic Argon2id + `record_v1` AES-256-GCM test vectors live in [`test-vectors/muhur-crypto-v1.json`](test-vectors/muhur-crypto-v1.json) and are verified across Python and Node Web Crypto (`tests/test_crypto_vectors.py`). Automated Swift/CryptoKit CI verification against the same vectors and formal sync-conflict / data-loss fuzzing are still in progress.
4. **Windows single-key recovery boundary:** On Windows, `%APPDATA%\Muhur\envelopes.json` is encrypted solely with the master-password-derived key (no recovery key, not `.kdbx`). Losing the master password permanently locks both the vault and its Emergency Kit backup copy.
5. **Clipboard exposure on TOTP autofill:** Copying 2FA codes to the system clipboard exposes them briefly to clipboard managers or other local apps.

---

## 6. Vulnerability Reporting

Please report suspected security issues privately via **GitHub Security Advisories** on `Metrohan/muhur` rather than opening a public issue.
