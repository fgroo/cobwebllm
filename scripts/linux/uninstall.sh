#!/usr/bin/env bash
# CobwebLLM für den aktuellen Benutzer entfernen (Gegenstück zu uninstall_startmenu.ps1).
set -euo pipefail

PREFIX="${COBWEBLLM_PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"
APP_DIR="$PREFIX/lib/cobwebllm"
CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
UNIT="$CONFIG_HOME/systemd/user/cobwebllm.service"

echo "[1/3] Stoppe CobwebLLM …"
# Nur diese Installation: der systemd-User-Dienst nur, wenn es ihn wirklich gibt (ein Test mit
# eigenem PREFIX und COBWEBLLM_NO_SYSTEMD=1 darf den echten Dienst nie anfassen).
if [[ "${COBWEBLLM_NO_SYSTEMD:-0}" != 1 ]] && command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
	systemctl --user disable --now cobwebllm.service >/dev/null 2>&1 || true
fi
rm -f -- "$UNIT"
# Nur Prozesse, deren Programm oder Skript in dieser Installation liegt — nicht alles, dessen
# Befehlszeile den Pfad nur erwähnt (ein Editor, der die Datei offen hat).
for pid in $(pgrep -x cobwebllm 2>/dev/null); do
	exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null) || exe=
	exe=${exe% (deleted)} # eine Instanz, deren Programm ein Update ersetzt hat, gehört trotzdem dazu
	[[ "$exe" == "$(readlink -f "$APP_DIR/cobwebllm")" ]] && kill "$pid" 2>/dev/null || true
done
# Nur der Watchdog DIESER Installation — nie ein Editor, der das Skript offen hat.
if [[ -x "$APP_DIR/watchdog-pids.sh" ]]; then
	for pid in $("$APP_DIR/watchdog-pids.sh" "$APP_DIR/cobwebllm-watchdog.sh"); do
		kill "$pid" 2>/dev/null || true
	done
fi
sleep 0.5

echo "[2/3] Entferne Dateien …"
rm -f -- "$BIN_DIR/cobwebllm" "$BIN_DIR/cobwebllm-recovery" "$BIN_DIR/cobwebllm-reset-proxy" "$DATA_HOME/applications/cobwebllm.desktop" \
	"$CONFIG_HOME/autostart/cobwebllm-watchdog.desktop" "$DATA_HOME/icons/hicolor/scalable/apps/cobwebllm.svg"
rm -rf -- "$APP_DIR"
[[ "${COBWEBLLM_NO_SYSTEMD:-0}" != 1 ]] && command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1 && systemctl --user daemon-reload 2>/dev/null || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$DATA_HOME/applications" >/dev/null 2>&1 || true

echo "[3/3] Einstellungen bleiben erhalten: $CONFIG_HOME/CobwebLLM (CA, Profile, Audit-Log)."
echo "       Löschen mit: rm -rf \"$CONFIG_HOME/CobwebLLM\""
echo "[OK] CobwebLLM entfernt."
