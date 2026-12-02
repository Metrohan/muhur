#!/usr/bin/env bash
set -euo pipefail

# Signs zen-extension as an UNLISTED (private) Mozilla .xpi without publishing to AMO.
# Credentials are stored locally in ~/.config/parola-kasasi/amo.env (0600).

ENV_DIR="${HOME}/.config/parola-kasasi"
ENV_FILE="${ENV_DIR}/amo.env"

if [[ -f "$ENV_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$ENV_FILE"
fi

if [[ -z "${AMO_JWT_ISSUER:-}" || -z "${AMO_JWT_SECRET:-}" ]]; then
    echo "Mozilla AMO API anahtarları bulunamadı."
    echo "Alınacak adres: https://addons.mozilla.org/en-US/developers/addon/api/key/"
    echo
    read -r -p "JWT issuer: " AMO_JWT_ISSUER
    read -r -s -p "JWT secret (gizli): " AMO_JWT_SECRET
    echo
    if [[ -z "$AMO_JWT_ISSUER" || -z "$AMO_JWT_SECRET" ]]; then
        echo "Hata: issuer veya secret boş olamaz." >&2
        exit 1
    fi
    mkdir -p "$ENV_DIR"
    chmod 700 "$ENV_DIR"
    umask 077
    printf 'AMO_JWT_ISSUER=%q\nAMO_JWT_SECRET=%q\n' "$AMO_JWT_ISSUER" "$AMO_JWT_SECRET" > "$ENV_FILE"
    echo "Anahtarlar 0600 izniyle kaydedildi: $ENV_FILE"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist/signed"
mkdir -p "$OUT_DIR"

npx --yes web-ext sign \
    --source-dir="$SCRIPT_DIR" \
    --artifacts-dir="$OUT_DIR" \
    --channel=unlisted \
    --api-key="$AMO_JWT_ISSUER" \
    --api-secret="$AMO_JWT_SECRET" \
    --ignore-files="build_xpi.py" "sign_xpi.sh"

echo "İmzalı .xpi hazır: $OUT_DIR"
ls -lh "$OUT_DIR"/*.xpi
