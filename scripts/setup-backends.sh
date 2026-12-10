#!/usr/bin/env bash
set -euo pipefail

PROFILE="core"
FORCE=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

REX_HOME="${THZ_REX_HOME:-$HOME/.thz-rex}"
TOOLS_DIR="${REX_HOME}/tools"
mkdir -p "${TOOLS_DIR}"

install_gh_tar_or_zip() {
  local name="$1" repo="$2" pattern="$3"
  local dest="${TOOLS_DIR}/${name}"
  if [[ -d "${dest}" && "${FORCE}" -eq 0 ]]; then
    echo "[THZ-REX AIO] '${name}' already exists at ${dest}."
    return 0
  fi
  local url
  url="$(curl -fsSL "https://api.github.com/repos/${repo}/releases/latest" \
    | grep -Eo '"browser_download_url": *"[^"]+"' \
    | cut -d'"' -f4 \
    | grep -E "${pattern}" \
    | head -n 1 || true)"
  if [[ -z "${url}" ]]; then
    echo "[THZ-REX AIO] Warning: no matching asset for ${name} in ${repo}."
    return 0
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[DRY-RUN] Would download ${name}: ${url} -> ${dest}"
    return 0
  fi
  echo "[THZ-REX AIO] Downloading ${name} from ${url}..."
  local tmp="/tmp/thz_rex_${name}_pkg"
  local tmp_dir="/tmp/thz_rex_${name}_dir"
  rm -rf "${tmp}" "${tmp_dir}"
  mkdir -p "${tmp_dir}"
  curl -fL "${url}" -o "${tmp}"
  if [[ "${url}" == *.zip ]]; then
    unzip -q "${tmp}" -d "${tmp_dir}"
  else
    tar -xf "${tmp}" -C "${tmp_dir}"
  fi
  rm -rf "${dest}"
  mv "${tmp_dir}" "${dest}"
  rm -f "${tmp}"
  echo "[THZ-REX AIO] Installed '${name}' -> ${dest}"
}

install_gh_tar_or_zip "jadx" "skylot/jadx" "jadx-[0-9.]+\\.zip$"
install_gh_tar_or_zip "wasm-tools" "bytecodealliance/wasm-tools" "x86_64-linux\\.tar\\.gz$"
install_gh_tar_or_zip "rizin" "rizinorg/rizin" "rizin-.*linux-x86_64.*\\.(tar\\.xz|zip)$"

if [[ "${PROFILE}" == "full" ]]; then
  install_gh_tar_or_zip "ghidra" "NationalSecurityAgency/ghidra" "ghidra_.*_PUBLIC_.*\\.zip$"
fi

echo "[THZ-REX AIO] Backend provisioning finished in ${TOOLS_DIR}."
