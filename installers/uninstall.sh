#!/usr/bin/env bash
set -euo pipefail

# Dara Clean Zero-Trace Uninstaller
PREFIX="${HOME}/.local"
PURGE_CONFIG=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --purge) PURGE_CONFIG=1; shift ;;
    -h|--help)
      echo "Usage: uninstall.sh [--prefix DIR] [--purge]"
      exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

echo "==> Removing Dara binary and shared assets from ${PREFIX}..."
rm -f "${PREFIX}/bin/dara"
rm -rf "${PREFIX}/share/dara"

for rc in "${HOME}/.zshrc" "${HOME}/.bashrc" "${HOME}/.config/fish/config.fish"; do
  if [[ -f "${rc}" ]] && grep -Fq "# dara-managed" "${rc}"; then
    tmp="${rc}.dara.tmp"
    grep -Fv "# dara-managed" "${rc}" > "${tmp}" || true
    mv "${tmp}" "${rc}"
    echo "==> Removed dara-managed hook from ${rc}"
  fi
done

if [[ "${PURGE_CONFIG}" -eq 1 ]]; then
  rm -rf "${HOME}/.config/dara" "${HOME}/.local/share/dara" "${HOME}/.cache/dara"
  echo "==> Purged ~/.config/dara, data, and cache directories."
else
  echo "==> Kept user config & backups in ~/.config/dara (pass --purge to remove)."
fi

echo "Dara uninstalled cleanly."
