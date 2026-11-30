#!/usr/bin/env bash
# CobwebLLM-Watchdog ohne systemd — wie cobweb_watchdog.bat unter Windows:
# läuft die Instanz nicht, wird sie gestartet; nach dem Ende wird sie neu gestartet.
set -u
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UI_ADDR="${COBWEBLLM_UI:-127.0.0.1:8898}"
PROXY_ADDR="${COBWEBLLM_PROXY:-127.0.0.1:8899}"
SIDECAR_PORT="${COBWEBLLM_SIDECAR_PORT:-9001}"
echo $$ > "$APP_DIR/watchdog.pid"
echo "[Watchdog] CobwebLLM-Watchdog aktiv (UI $UI_ADDR, Log: $APP_DIR/watchdog.log)"
while true; do
	if curl -s -o /dev/null --max-time 2 "http://$UI_ADDR/api/status"; then
		sleep 10
		continue
	fi
	echo "[Watchdog] $(date '+%F %T') Starte CobwebLLM (ipc-worker, Fail-Open, 15s) …"
	"$APP_DIR/cobwebllm" -ui "$UI_ADDR" -proxy "$PROXY_ADDR" -no-browser -backend ipc_worker -worker http://127.0.0.1:${SIDECAR_PORT}/classify -timeout 15
	code=$?
	echo "[Watchdog] $(date '+%F %T') CobwebLLM beendet (Exit-Code $code) — Neustart in 3 s. Stoppen: kill \$(cat $APP_DIR/watchdog.pid)"
	sleep 3
done
