#!/usr/bin/env bash
set -euo pipefail

# One-time privileged installation for Mühür TPM2 + polkit hardening.
# Run with: sudo ./polkit/install_tpm_polkit.sh

if [[ "${EUID}" -ne 0 ]]; then
    echo "Lütfen sudo ile çalıştır: sudo $0" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

install -d -m 755 /usr/local/libexec
install -m 755 -o root -g root "${SCRIPT_DIR}/muhur-tpm-helper" /usr/local/libexec/muhur-tpm-helper
install -m 644 -o root -g root "${SCRIPT_DIR}/dev.metrohan.muhur.policy" /usr/share/polkit-1/actions/dev.metrohan.muhur.policy
install -d -m 700 -o root -g root /var/lib/muhur

echo "Kuruldu: /usr/local/libexec/muhur-tpm-helper + polkit policy."
echo "Artık Mühür parmak izi açılışında TPM2 + polkit katmanını otomatik algılayacak."
