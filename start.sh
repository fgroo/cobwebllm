#!/usr/bin/env bash
# Startet ./cobwebllm (baut bei Bedarf zuerst). Alle Argumente gehen an das Programm.
set -euo pipefail
cd "$(dirname "$0")"

if [[ ! -x ./cobwebllm ]]; then
  ./build.sh
fi
exec ./cobwebllm "$@"
