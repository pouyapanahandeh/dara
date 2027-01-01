#!/usr/bin/env bash
set -euo pipefail

# Dara Verified Installer (Supports both remote `curl | bash` and local repo builds)
# Hardened for DARA-07 (fail-closed SHA-256 verification), DARA-08 (0700/0600 backups),
# DARA-22 (never silently overwrite an existing dara.lock), and DARA-27 (main() wrapper +
# pinned release tag builds on macOS + optional SLSA attestation check).

main() {
  local REPO="pouyapanahandeh/dara"
  local PREFIX="${HOME}/.local"
  local SHELL_ADAPTER="none"
  local NON_INTERACTIVE=0
  local VERSION="${DARA_VERSION:-latest}"
  local BACKUP_DIR="${HOME}/.config/dara/backups/$(date +%Y%m%d-%H%M%S)"
  TMP_WORK=""

  cleanup() {
    local ec=$?
    [[ -n "${TMP_WORK:-}" && -d "${TMP_WORK}" ]] && rm -rf "${TMP_WORK}" || true
    return ${ec}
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

  # DARA-07: Strictly validate version identifier to prevent URL path injection (Bash 3.2+ safe regex var)
  local VER_RE='^(latest|v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?)$'
  if [[ ! "${VERSION}" =~ ${VER_RE} ]]; then
    echo "ERROR: Invalid --version '${VERSION}'. Expected 'latest' or 'vX.Y.Z'." >&2
    exit 2
  fi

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

  # DARA-27: Resolve 'latest' to an immutable published release tag so source builds never track unpinned main
  resolve_latest_tag() {
    local effective_url tag
    effective_url="$(curl -fsSL -o /dev/null -w "%{url_effective}" "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
    tag="${effective_url##*/}"
    local TAG_RE='^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?$'
    if [[ "${tag}" =~ ${TAG_RE} ]]; then
      echo "${tag}"
      return 0
    fi
    return 1
  }

  local LOCAL_ROOT=""
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    local SCRIPT_DIR
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if [[ -f "${SCRIPT_DIR}/../Makefile" && -f "${SCRIPT_DIR}/../src/main.cpp" ]]; then
      LOCAL_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
    fi
  fi

  mkdir -p "${PREFIX}/bin" "${PREFIX}/share/dara"
  local INSTALLED_FROM_RELEASE=0

  # 1. Remote mode: try verified prebuilt GitHub Release binary first
  if [[ -z "${LOCAL_ROOT}" ]] && command -v curl >/dev/null 2>&1; then
    local TARGET REL_BASE TARBALL SUM_HTTP TAR_HTTP EXPECTED ACTUAL
    TARGET="$(detect_target)"
    TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/dara-install.XXXXXX")"
    chmod 0700 "${TMP_WORK}"
    if [[ "${VERSION}" == "latest" ]]; then
      REL_BASE="https://github.com/${REPO}/releases/latest/download"
    else
      REL_BASE="https://github.com/${REPO}/releases/download/${VERSION}"
    fi
    TARBALL="dara-${TARGET}.tar.gz"

    echo "==> Checking for verified release archive (${TARBALL})..."
    SUM_HTTP="$(curl -sSL -w "%{http_code}" "${REL_BASE}/checksums.sha256" -o "${TMP_WORK}/checksums.sha256" 2>/dev/null || echo "000")"
    TAR_HTTP="$(curl -sSL -w "%{http_code}" "${REL_BASE}/${TARBALL}" -o "${TMP_WORK}/${TARBALL}" 2>/dev/null || echo "000")"

    if [[ "${TAR_HTTP}" == "200" ]]; then
      # DARA-07: Fail CLOSED if release archive exists but checksum file is missing or SHA-256 mismatches
      if [[ "${SUM_HTTP}" != "200" ]]; then
        echo "ERROR: Release archive found without checksums.sha256 (HTTP ${SUM_HTTP}). Aborting for safety." >&2
        exit 1
      fi
      EXPECTED="$(grep -E " ${TARBALL}\$" "${TMP_WORK}/checksums.sha256" | awk '{print $1}' | head -n 1 || true)"
      ACTUAL="$(sha256_of "${TMP_WORK}/${TARBALL}")"
      if [[ -z "${EXPECTED}" || "${EXPECTED}" != "${ACTUAL}" ]]; then
        echo "ERROR: SHA-256 checksum verification FAILED for ${TARBALL}!" >&2
        echo "       Expected: ${EXPECTED:-<missing>}" >&2
        echo "       Actual:   ${ACTUAL}" >&2
        echo "       Aborting installation (refusing unverified fallback)." >&2
        exit 1
      fi
      echo "==> Release SHA-256 verified (${ACTUAL:0:16}...)."

      # DARA-27: Verify SLSA build provenance automatically when authenticated `gh` is available
      if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
        echo "==> Verifying SLSA build provenance via gh attestation..."
        if ! gh attestation verify "${TMP_WORK}/${TARBALL}" --repo "${REPO}" >/dev/null 2>&1; then
          echo "ERROR: SLSA attestation verification FAILED for ${TARBALL}! Aborting." >&2
          exit 1
        fi
        echo "==> SLSA build provenance verified."
      fi

      tar -xzf "${TMP_WORK}/${TARBALL}" -C "${TMP_WORK}"
      cp "${TMP_WORK}/dara" "${PREFIX}/bin/dara"
      chmod 0755 "${PREFIX}/bin/dara"
      rm -rf "${PREFIX}/share/dara/builtins"
      cp -R "${TMP_WORK}/builtins" "${PREFIX}/share/dara/builtins"
      INSTALLED_FROM_RELEASE=1
    elif [[ "${TAR_HTTP}" == "404" ]]; then
      echo "==> No prebuilt release archive published for ${TARGET} (${VERSION}); building from pinned release tag..."
    else
      echo "ERROR: Unexpected HTTP status ${TAR_HTTP} while fetching release archive. Aborting." >&2
      exit 1
    fi
  fi

  # 2. Local checkout or 404 pinned-tag source build
  if [[ "${INSTALLED_FROM_RELEASE}" -eq 0 ]]; then
    local BUILD_ROOT="${LOCAL_ROOT}"
    if [[ -z "${BUILD_ROOT}" ]]; then
      [[ -z "${TMP_WORK}" ]] && TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/dara-install.XXXXXX")"
      chmod 0700 "${TMP_WORK}"
      local CLONE_TAG="${VERSION}"
      if [[ "${CLONE_TAG}" == "latest" ]]; then
        CLONE_TAG="$(resolve_latest_tag || true)"
        if [[ -z "${CLONE_TAG}" ]]; then
          echo "ERROR: Unable to resolve latest published release tag (refusing to build unpinned main). Pass --version vX.Y.Z." >&2
          exit 1
        fi
      fi
      echo "==> Cloning https://github.com/${REPO}.git at pinned tag ${CLONE_TAG}..."
      git clone --depth 1 --branch "${CLONE_TAG}" "https://github.com/${REPO}.git" "${TMP_WORK}/repo"
      BUILD_ROOT="${TMP_WORK}/repo"
    fi

    echo "==> Building Dara native binary from source..."
    make -C "${BUILD_ROOT}" all

    local BIN_SRC="${BUILD_ROOT}/build/dara"
    local CHECKSUM INSTALLED_SUM
    CHECKSUM="$(sha256_of "${BIN_SRC}")"
    echo "==> Binary SHA-256: ${CHECKSUM}"

    cp "${BIN_SRC}" "${PREFIX}/bin/dara"
    chmod 0755 "${PREFIX}/bin/dara"
    rm -rf "${PREFIX}/share/dara/builtins"
    cp -R "${BUILD_ROOT}/builtins" "${PREFIX}/share/dara/builtins"

    INSTALLED_SUM="$(sha256_of "${PREFIX}/bin/dara")"
    if [[ "${CHECKSUM}" != "${INSTALLED_SUM}" ]]; then
      echo "ERROR: Post-copy integrity verification failed!" >&2
      exit 1
    fi
    echo "==> Binary integrity verified."
  fi

  # Initialize default config (0600 enforced by Dara).
  # DARA-22: Only initialize dara.lock on first install; never silently overwrite an existing lockfile on upgrade.
  "${PREFIX}/bin/dara" config init
  local LOCK_PATH
  LOCK_PATH="$(dirname "$("${PREFIX}/bin/dara" config path)")/dara.lock"
  if [[ ! -f "${LOCK_PATH}" ]]; then
    "${PREFIX}/bin/dara" module lock
  else
    echo "==> Preserving existing module lockfile at ${LOCK_PATH} (run \`dara module audit\` to verify)."
  fi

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

    # DARA-08: Restrict backup directory & backup file permissions to owner-only (0700 / 0600)
    (umask 0077 && mkdir -p "$(dirname "${rc_file}")" "${BACKUP_DIR}")
    chmod 0700 "${BACKUP_DIR}"
    if [[ -f "${rc_file}" ]]; then
      local bak_file="${BACKUP_DIR}/$(basename "${rc_file}").bak"
      (umask 0077 && cp "${rc_file}" "${bak_file}")
      chmod 0600 "${bak_file}"
      echo "==> Backed up ${rc_file} -> ${bak_file} (0600)"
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
    local choice="none"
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
}

main "$@"
