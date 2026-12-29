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
RELEASE_BIN="${REPO_ROOT}/target/release/thz-rex"
DEST_BIN="${HOME}/.gemini/config/plugins/thz-rex/bin/thz-rex"

echo "[THZ-REX] Building Pure Rust release binary..."
(cd "${REPO_ROOT}" && cargo build --release)

echo "[THZ-REX] Installing embedded plugin bundle via thz-rex init..."
"${RELEASE_BIN}" init

if [[ "${SETUP_BACKENDS}" -eq 1 ]]; then
  bash "${REPO_ROOT}/scripts/setup-backends.sh" --profile "${BACKEND_PROFILE}"
fi

echo "[THZ-REX] Running doctor --e2e check..."
"${DEST_BIN}" doctor --e2e
echo "[THZ-REX] Installation complete!"
