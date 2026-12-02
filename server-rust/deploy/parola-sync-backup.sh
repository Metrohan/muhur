#!/usr/bin/env bash
set -euo pipefail

BIN="${HOME}/.local/bin/parola-sync"
DATA_DIR="${HOME}/.local/share/parola-sync"
BACKUP_DIR="${DATA_DIR}/backups"
DB="${DATA_DIR}/sync.db"

umask 077
mkdir -p "${BACKUP_DIR}"
chmod 700 "${BACKUP_DIR}"

STAMP="$(date -u +%Y%m%d-%H%M%S)"
TARGET="${BACKUP_DIR}/sync-${STAMP}.db"

"${BIN}" backup "${DB}" "${TARGET}"
chmod 600 "${TARGET}"

# Keep the 14 newest snapshots
mapfile -t OLD < <(ls -1t "${BACKUP_DIR}"/sync-*.db 2>/dev/null | tail -n +15)
if (( ${#OLD[@]} > 0 )); then
    rm -f -- "${OLD[@]}"
fi
