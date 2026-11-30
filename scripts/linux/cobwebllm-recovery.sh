#!/usr/bin/env bash
# CobwebLLM — Notfall-Wiederherstellung (Linux). Das Gegenstück zu CobwebLLM-Recovery.bat und
# reset_proxy.bat: beendet CobwebLLM und die von ihm gekoppelten Harness-Instanzen und stellt den
# ungefilterten Normalbetrieb wieder her.
#
#   cobwebllm-recovery     alles: CobwebLLM beenden, gekoppelte Instanzen beenden und ungefiltert neu starten
#   cobwebllm-reset-proxy  nur CobwebLLM beenden und den System-Proxy zurücksetzen
set -euo pipefail

APP_DIR="${COBWEBLLM_PREFIX:-$HOME/.local}/lib/cobwebllm"
MODE="-recover"
if [[ "$(basename "$0")" == "cobwebllm-reset-proxy" || "${1:-}" == "--proxy-only" ]]; then
	MODE="-reset-proxy"
fi

if [[ ! -x "$APP_DIR/cobwebllm" ]]; then
	echo "CobwebLLM ist nicht installiert ($APP_DIR/cobwebllm fehlt)."
	read -r -p "[Enter] zum Schließen …" _ || true
	exit 1
fi

ARGS=("$MODE")
[[ -n "${COBWEBLLM_UI:-}" ]] && ARGS+=("-ui" "$COBWEBLLM_UI")
[[ -n "${COBWEBLLM_PROXY:-}" ]] && ARGS+=("-proxy" "$COBWEBLLM_PROXY")
status=0
"$APP_DIR/cobwebllm" "${ARGS[@]}" || status=$?
echo
if [[ "$MODE" == "-recover" ]]; then
	echo "Zum erneuten Filtern: CobwebLLM starten und die Harness koppeln (Radar: „Neu starten & koppeln“)."
fi
echo "Offene Harness-Fenster und Terminals einmal schließen, damit keine alte Proxy-Umgebung mehr wirkt."
read -r -p "[Enter] zum Schließen …" _ || true
exit "$status"
