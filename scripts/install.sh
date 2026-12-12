#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLUGIN_SRC="${REPO_ROOT}/plugin"
PLUGIN_DEST="${HOME}/.gemini/config/plugins/thz-rex"

echo "[THZ-REX] Installing plugin bundle to ${PLUGIN_DEST} ..."
mkdir -p "${PLUGIN_DEST}"

for item in plugin.json mcp_config.json hooks.json assets bin rules skills agents; do
  rm -rf "${PLUGIN_DEST:?}/${item}"
  cp -R "${PLUGIN_SRC}/${item}" "${PLUGIN_DEST}/${item}"
done

VENV_DIR="${PLUGIN_DEST}/.venv"
if [ ! -x "${VENV_DIR}/bin/python" ]; then
  echo "[THZ-REX] Creating portable virtual environment..."
  python3 -m venv "${VENV_DIR}"
fi

echo "[THZ-REX] Installing thz-rex package into plugin .venv..."
"${VENV_DIR}/bin/python" -m pip install --quiet --upgrade pip
"${VENV_DIR}/bin/python" -m pip install --quiet "${REPO_ROOT}"

echo "[THZ-REX] Running doctor check..."
"${VENV_DIR}/bin/python" -m thz_rex.cli doctor
echo "[THZ-REX] Installation complete!"
