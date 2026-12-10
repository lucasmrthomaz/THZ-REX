#!/usr/bin/env bash
set -euo pipefail

SETUP_BACKENDS=0
BACKEND_PROFILE="core"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --setup-backends) SETUP_BACKENDS=1; shift ;;
    --profile) BACKEND_PROFILE="$2"; shift 2 ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLUGIN_SRC="${REPO_ROOT}/plugin"
PLUGIN_DEST="${HOME}/.gemini/config/plugins/thz-rex"

echo "[THZ-REX] Building Pure Rust release binary..."
(cd "${REPO_ROOT}" && cargo build --release)

mkdir -p "${PLUGIN_DEST}/bin"
rm -rf "${PLUGIN_DEST}/.venv"

for item in plugin.json mcp_config.json hooks.json assets rules skills agents; do
  rm -rf "${PLUGIN_DEST:?}/${item}"
  cp -R "${PLUGIN_SRC}/${item}" "${PLUGIN_DEST}/${item}"
done

cp "${REPO_ROOT}/target/release/thz-rex" "${PLUGIN_DEST}/bin/thz-rex"
chmod +x "${PLUGIN_DEST}/bin/thz-rex"

if [[ "${SETUP_BACKENDS}" -eq 1 ]]; then
  bash "${REPO_ROOT}/scripts/setup-backends.sh" --profile "${BACKEND_PROFILE}"
fi

echo "[THZ-REX] Running doctor check..."
"${PLUGIN_DEST}/bin/thz-rex" doctor
echo "[THZ-REX] Installation complete!"
