#!/usr/bin/env bash
# Menü-Eintrag "CobwebLLM": startet den Hintergrund-Dienst (Watchdog), falls er nicht läuft,
# und öffnet die UI der laufenden Instanz — so wie der Doppelklick auf das Tray-Icon unter Windows.
set -u
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UI_ADDR="${COBWEBLLM_UI:-127.0.0.1:8898}"
PROXY_ADDR="${COBWEBLLM_PROXY:-127.0.0.1:8899}"

up() { curl -s -o /dev/null --max-time 1 "http://$UI_ADDR/api/status"; }

if ! up; then
	if [[ "${COBWEBLLM_NO_SYSTEMD:-0}" != 1 ]] && systemctl --user show-environment >/dev/null 2>&1 && [[ -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/cobwebllm.service" ]]; then
		systemctl --user start cobwebllm.service
	elif [[ -x "$APP_DIR/cobwebllm-watchdog.sh" ]]; then
		nohup "$APP_DIR/cobwebllm-watchdog.sh" >>"$APP_DIR/watchdog.log" 2>&1 &
	fi
	for _ in $(seq 1 40); do
		up && break
		sleep 0.25
	done
fi
EXTRA=()
[[ "${COBWEBLLM_NO_BROWSER:-0}" == 1 ]] && EXTRA+=(-no-browser)   # für Tests
exec "$APP_DIR/cobwebllm" -ui "$UI_ADDR" -proxy "$PROXY_ADDR" "${EXTRA[@]}"
