#!/usr/bin/env bash
# Rendert die systemd-User-Unit aus der Vorlage. Als eigener Aufruf, damit der Test ihn ohne
# systemd prüfen kann: ein Fehler hier würde sonst auf jeder systemd-Maschine den Installer
# abbrechen, ohne dass eine Suite es merkt.
#   render-unit.sh <Vorlage> <App-Verzeichnis> <UI-Adresse> <Proxy-Adresse> <Sidecar-Port>
set -euo pipefail
[[ $# -eq 5 ]] || { echo "usage: render-unit.sh <template> <app-dir> <ui-addr> <proxy-addr> <sidecar-port>" >&2; exit 2; }
template=$1 app_dir=$2 ui=$3 proxy=$4 port=$5
worker="-backend ipc_worker -worker http://127.0.0.1:${port}/classify -timeout 15"
sed -e "s|^ExecStart=.*|ExecStart=${app_dir}/cobwebllm -ui ${ui} -proxy ${proxy} -no-browser ${worker}|" \
	-e "s|^Environment=COBWEBLLM_SIDECAR_PORT=.*|Environment=COBWEBLLM_SIDECAR_PORT=${port}|" \
	"$template"
