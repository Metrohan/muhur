# Try Mühür with a test vault

Use fictional logins for this walkthrough. Start with [the Windows local setup](../README.md#windows-quick-start) or the Fedora steps below.

## Verify the Windows installer

Download the installer from [the official GitHub release](https://github.com/Metrohan/muhur/releases/latest). On Windows, get its SHA-256 hash in PowerShell:

```powershell
Get-FileHash .\Muhur-Setup.exe -Algorithm SHA256
```

Compare it with the SHA-256 digest GitHub lists for that exact asset. If you use GitHub CLI, this command prints the digest for the latest release:

```powershell
gh api repos/Metrohan/muhur/releases/latest --jq '.assets[] | select(.name == "Muhur-Setup.exe") | .digest'
```

`v0.3.2` Windows installer SHA-256: `0ca9311dad9eb307a7fc839c0f0cb818006ffdfad8fef4b94a6d028536eb21f7`.

The digest verifies the downloaded bytes against GitHub's release metadata. See [the security model](../SECURITY.md) for the vault format and reporting instructions.

## Windows backup and restore

1. With the test vault unlocked, select **Acil Durum Kiti**. Keep the encrypted backup and note the vault ID shown in the kit. The HTML kit does not contain the master password.
2. On a separate Windows account or a disposable VM, install Mühür and close it before copying files. Put a copy of the encrypted backup in `%APPDATA%\Muhur\envelopes.json`.
3. Open Mühür. Expand **Sunucu & Cihaz Ayarları**, enter the original `vault_id`, leave the sync server and token empty, and unlock using the original master password.
4. Verify the sample entry is present. Preserve the original encrypted backup separately from the disposable test copy.

A Windows backup contains encrypted Mühür records. The original master password and the same vault ID are required.

## Fedora GNOME fingerprint demo

1. Create a separate test `.kdbx` in KeePassXC and add a fictional login. Read the [Linux setup](../README.md#quick-start-linux-fedora--gnome) for GTK4, Libadwaita and KeePassXC CLI requirements.
2. Confirm the session has an enrolled fingerprint and that `fprintd-verify` succeeds. The [GXFP5130 compatibility and enrollment demo](https://github.com/Metrohan/gxfp5130-linux#supported-hardware) covers Goodix GXFP5130 on supported MateBooks.
3. Start Mühür, open the test `.kdbx`, and enter its master password once. Turn on fingerprint unlock when the option is available in the unlock dialog or settings.
4. Lock the test vault and choose the fingerprint unlock option. Verify that the same fictional entry appears. Use this sequence for a recording that contains no real credentials.
