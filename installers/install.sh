#!/usr/bin/env bash
set -euo pipefail

# Dara Verified Installer (Supports both remote `curl | bash` and local repo builds)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/pouyapanahandeh/dara/main/installers/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/pouyapanahandeh/dara/main/installers/install.sh | bash -s -- --shell zsh
#   ./installers/install.sh [--prefix DIR] [--shell none|zsh|bash|fish] [--non-interactive] [--version latest|vX.Y.Z]

REPO="pouyapanahandeh/dara"
PREFIX="${HOME}/.local"
SHELL_ADAPTER="none"
NON_INTERACTIVE=0
VERSION="${DARA_VERSION:-latest}"
BACKUP_DIR="${HOME}/.config/dara/backups/$(date +%Y%m%d-%H%M%S)"
TMP_WORK=""

cleanup() {
  [[ -n "${TMP_WORK}" && -d "${TMP_WORK}" ]] && rm -rf "${TMP_WORK}"
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --shell) SHELL_ADAPTER="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    -h|--help)
      echo "Usage: install.sh [--prefix DIR] [--shell none|zsh|bash|fish] [--version latest|vX.Y.Z] [--non-interactive]"
      exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

sha256_of() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    echo "ERROR: Neither shasum nor sha256sum found." >&2
    exit 1
  fi
}

detect_target() {
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "${arch}" in
    x86_64|amd64) arch="x86_64" ;;
    arm64|aarch64) arch="arm64" ;;
  esac
  echo "${os}-${arch}"
}

# Detect if running from inside a local Dara repository checkout
LOCAL_ROOT=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [[ -f "${SCRIPT_DIR}/../Makefile" && -f "${SCRIPT_DIR}/../src/main.cpp" ]]; then
    LOCAL_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
  fi
fi

mkdir -p "${PREFIX}/bin" "${PREFIX}/share/dara"
INSTALLED_FROM_RELEASE=0

# 1. Remote mode: try verified prebuilt GitHub Release binary first
if [[ -z "${LOCAL_ROOT}" ]] && command -v curl >/dev/null 2>&1; then
  TARGET="$(detect_target)"
  TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/dara-install.XXXXXX")"
  if [[ "${VERSION}" == "latest" ]]; then
    REL_BASE="https://github.com/${REPO}/releases/latest/download"
  else
    REL_BASE="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
  TARBALL="dara-${TARGET}.tar.gz"

  echo "==> Checking for verified release archive (${TARBALL})..."
  if curl -fsSL "${REL_BASE}/checksums.sha256" -o "${TMP_WORK}/checksums.sha256" 2>/dev/null \
     && curl -fsSL "${REL_BASE}/${TARBALL}" -o "${TMP_WORK}/${TARBALL}" 2>/dev/null; then
    EXPECTED="$(grep " ${TARBALL}\$" "${TMP_WORK}/checksums.sha256" | awk '{print $1}' | head -n 1 || true)"
    ACTUAL="$(sha256_of "${TMP_WORK}/${TARBALL}")"
    if [[ -n "${EXPECTED}" && "${EXPECTED}" == "${ACTUAL}" ]]; then
      echo "==> Release SHA-256 verified (${ACTUAL:0:16}...)."
      tar -xzf "${TMP_WORK}/${TARBALL}" -C "${TMP_WORK}"
      cp "${TMP_WORK}/dara" "${PREFIX}/bin/dara"
      chmod 0755 "${PREFIX}/bin/dara"
      rm -rf "${PREFIX}/share/dara/builtins"
      cp -R "${TMP_WORK}/builtins" "${PREFIX}/share/dara/builtins"
      INSTALLED_FROM_RELEASE=1
    else
      echo "WARN: Release checksum mismatch or missing entry; falling back to verified source build." >&2
    fi
  fi
fi

# 2. Local checkout or fallback source build (zero external dependencies: C++20 + system sqlite3)
if [[ "${INSTALLED_FROM_RELEASE}" -eq 0 ]]; then
  BUILD_ROOT="${LOCAL_ROOT}"
  if [[ -z "${BUILD_ROOT}" ]]; then
    [[ -z "${TMP_WORK}" ]] && TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/dara-install.XXXXXX")"
    echo "==> Cloning https://github.com/${REPO}.git..."
    git clone --depth 1 "https://github.com/${REPO}.git" "${TMP_WORK}/repo"
    BUILD_ROOT="${TMP_WORK}/repo"
  fi

  echo "==> Building Dara native binary from source..."
  make -C "${BUILD_ROOT}" all

  BIN_SRC="${BUILD_ROOT}/build/dara"
  CHECKSUM="$(sha256_of "${BIN_SRC}")"
  echo "==> Binary SHA-256: ${CHECKSUM}"

  cp "${BIN_SRC}" "${PREFIX}/bin/dara"
  chmod 0755 "${PREFIX}/bin/dara"
  rm -rf "${PREFIX}/share/dara/builtins"
  cp -R "${BUILD_ROOT}/builtins" "${PREFIX}/share/dara/builtins"

  INSTALLED_SUM="$(sha256_of "${PREFIX}/bin/dara")"
  if [[ "${CHECKSUM}" != "${INSTALLED_SUM}" ]]; then
    echo "ERROR: Checksum verification failed after copy!" >&2
    exit 1
  fi
  echo "==> Binary checksum verified."
fi

# Initialize default config and SHA-256 module lockfile
"${PREFIX}/bin/dara" config init
"${PREFIX}/bin/dara" module lock

hook_shell() {
  local sh_name="$1"
  local rc_file=""
  local hook_line=""
  case "${sh_name}" in
    zsh)
      rc_file="${HOME}/.zshrc"
      hook_line="eval \"\$(${PREFIX}/bin/dara init zsh)\" # dara-managed"
      ;;
    bash)
      rc_file="${HOME}/.bashrc"
      hook_line="eval \"\$(${PREFIX}/bin/dara init bash)\" # dara-managed"
      ;;
    fish)
      rc_file="${HOME}/.config/fish/config.fish"
      hook_line="${PREFIX}/bin/dara init fish | source # dara-managed"
      ;;
    none) return 0 ;;
    *) echo "Unsupported shell adapter: ${sh_name}" >&2; return 1 ;;
  esac

  mkdir -p "$(dirname "${rc_file}")" "${BACKUP_DIR}"
  if [[ -f "${rc_file}" ]]; then
    cp "${rc_file}" "${BACKUP_DIR}/$(basename "${rc_file}").bak"
    echo "==> Backed up ${rc_file} -> ${BACKUP_DIR}/"
  fi
  if ! grep -Fq "# dara-managed" "${rc_file}" 2>/dev/null; then
    printf '\n%s\n' "${hook_line}" >> "${rc_file}"
    echo "==> Added optional ${sh_name} adapter hook to ${rc_file}"
  else
    echo "==> ${rc_file} already contains a dara-managed hook."
  fi
}

if [[ "${SHELL_ADAPTER}" != "none" ]]; then
  hook_shell "${SHELL_ADAPTER}"
elif [[ "${NON_INTERACTIVE}" -eq 0 && -t 0 ]]; then
  echo ""
  echo "Dara Native Shell is installed at ${PREFIX}/bin/dara."
  echo "Run \`dara\` anytime to launch the primary Native Shell."
  echo "Optionally, also add a drop-in adapter hook to Zsh/Bash/Fish? [none/zsh/bash/fish] (default: none):"
  read -r choice || choice="none"
  [[ -n "${choice}" && "${choice}" != "none" ]] && hook_shell "${choice}"
fi

echo ""
echo "Dara installed successfully!"
echo "  Primary Native Shell:  ${PREFIX}/bin/dara"
echo "  Optional Zsh Adapter:  eval \"\$(${PREFIX}/bin/dara init zsh)\""
echo "  Health Check:          ${PREFIX}/bin/dara doctor"

if [[ ":${PATH}:" != *":${PREFIX}/bin:"* ]]; then
  echo ""
  echo "NOTE: ${PREFIX}/bin is not in your PATH yet. Add this line to your shell profile:"
  echo "  export PATH=\"${PREFIX}/bin:\$PATH\""
fi
