#!/usr/bin/env bash
# Baut ./cobwebllm (Linux/macOS). Version und Commit kommen aus VERSION bzw. git.
set -euo pipefail
cd "$(dirname "$0")"

VERSION="$(tr -d '[:space:]' < VERSION)"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
LDFLAGS="-X cobwebllm/internal/buildinfo.Version=${VERSION} -X cobwebllm/internal/buildinfo.Commit=${COMMIT}"

if [[ "${1:-}" == "--plugin" ]]; then
  echo "[CobwebLLM] Kompiliere mit llama.cpp-Plugin (-tags llamacpp_plugin) ..."
  go build -tags llamacpp_plugin -ldflags "$LDFLAGS" -o cobwebllm .
else
  go build -ldflags "$LDFLAGS" -o cobwebllm .
fi
chmod +x ./cobwebllm
echo "[OK] ./cobwebllm ${VERSION} (${COMMIT}) erstellt — starten mit ./start.sh"
