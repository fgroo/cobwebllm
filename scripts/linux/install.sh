#!/usr/bin/env bash
# ==============================================================================
# CobwebLLM für den aktuellen Benutzer installieren (Linux) — das Gegenstück zu
# CobwebLLM-Start.bat + Watchdog + Startmenü unter Windows.
#
#   scripts/linux/install.sh              installieren und starten
#   scripts/linux/install.sh --autostart  zusätzlich automatisch beim Login starten
#   scripts/linux/uninstall.sh            wieder entfernen
#
# Installiert nach ~/.local (COBWEBLLM_PREFIX zum Ändern):
#   bin/cobwebllm                 Startprogramm (öffnet die UI; startet den Dienst nicht neu)
#   bin/cobwebllm-recovery        Notfall: alles ungefiltert zurück in den Normalbetrieb
#   bin/cobwebllm-reset-proxy     Notfall: nur den System-Proxy zurücksetzen
#   lib/cobwebllm/                Binary, hooks/, sdk/, sidecar/, docs/ (wie der Windows-Ordner)
#   ~/.config/systemd/user/       Dienst mit Watchdog (Restart=always) — oder ohne systemd:
#                                 lib/cobwebllm/cobwebllm-watchdog.sh + Autostart-Eintrag
#   ~/.local/share/applications/  Menü-Eintrag "CobwebLLM"
# ==============================================================================
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PREFIX="${COBWEBLLM_PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"
APP_DIR="$PREFIX/lib/cobwebllm"
CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
UNIT_DIR="$CONFIG_HOME/systemd/user"
AUTOSTART_DIR="$CONFIG_HOME/autostart"
UI_ADDR="${COBWEBLLM_UI:-127.0.0.1:8898}"
PROXY_ADDR="${COBWEBLLM_PROXY:-127.0.0.1:8899}"
SIDECAR_PORT="${COBWEBLLM_SIDECAR_PORT:-9001}"
AUTOSTART=0
[[ "${1:-}" == "--autostart" ]] && AUTOSTART=1

has_systemd() {
	[[ "${COBWEBLLM_NO_SYSTEMD:-0}" != "1" ]] || return 1
	command -v systemctl >/dev/null 2>&1 || return 1
	systemctl --user show-environment >/dev/null 2>&1
}

echo "[1/4] Baue CobwebLLM …"
(cd "$SRC" && ./build.sh >/dev/null)
VERSION="$(tr -d '[:space:]' < "$SRC/VERSION")"

echo "[2/4] Kopiere Programmdateien nach $APP_DIR …"
mkdir -p "$BIN_DIR" "$APP_DIR" "$DATA_HOME/applications" "$DATA_HOME/icons/hicolor/scalable/apps"
install -m 755 "$SRC/cobwebllm" "$APP_DIR/cobwebllm"
for d in hooks sdk scripts docs infer-worker; do
	[[ -d "$SRC/$d" ]] || continue
	rm -rf -- "$APP_DIR/$d"
	cp -r "$SRC/$d" "$APP_DIR/"
done
cp "$SRC/README.md" "$SRC/VERSION" "$APP_DIR/"
install -m 755 "$SRC/scripts/linux/cobwebllm-ui.sh" "$APP_DIR/cobwebllm-ui.sh"
# Notfall-Werkzeuge wie unter Windows (CobwebLLM-Recovery.bat, reset_proxy.bat): ein Skript, zwei Namen.
# Findet den Watchdog dieser Installation — der Deinstaller braucht es auf jedem System.
install -m 755 "$SRC/scripts/linux/watchdog-pids.sh" "$APP_DIR/watchdog-pids.sh"
install -m 755 "$SRC/scripts/linux/cobwebllm-recovery.sh" "$BIN_DIR/cobwebllm-recovery"
ln -sfn "$BIN_DIR/cobwebllm-recovery" "$BIN_DIR/cobwebllm-reset-proxy"
install -m 644 "$SRC/icon.svg" "$DATA_HOME/icons/hicolor/scalable/apps/cobwebllm.svg"
ln -sfn "$APP_DIR/cobwebllm" "$BIN_DIR/cobwebllm"

echo "[3/4] Menü-Eintrag …"
cat > "$DATA_HOME/applications/cobwebllm.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=CobwebLLM
Comment=Lokaler KI-Traffic-Filter & Re-Hydration-Proxy
Exec=$APP_DIR/cobwebllm-ui.sh
Icon=cobwebllm
Terminal=false
Categories=Network;
Keywords=Privacy;Proxy;LLM;PII;Filter;KI;
StartupNotify=false
EOF
if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database "$DATA_HOME/applications" >/dev/null 2>&1 || true; fi

echo "[4/4] Hintergrund-Dienst (Watchdog) …"
if has_systemd; then
	mkdir -p "$UNIT_DIR"
	"$SRC/scripts/linux/render-unit.sh" "$SRC/scripts/linux/cobwebllm.service" "$APP_DIR" "$UI_ADDR" "$PROXY_ADDR" "$SIDECAR_PORT" > "$UNIT_DIR/cobwebllm.service"
	systemctl --user daemon-reload
	if [[ $AUTOSTART == 1 ]]; then
		systemctl --user enable --now cobwebllm.service >/dev/null
	else
		systemctl --user disable cobwebllm.service >/dev/null 2>&1 || true
		systemctl --user restart cobwebllm.service
	fi
	rm -f -- "$AUTOSTART_DIR/cobwebllm-watchdog.desktop" 2>/dev/null || true
	echo "      systemd-User-Dienst 'cobwebllm.service' läuft (Restart=always)."
	[[ $AUTOSTART == 1 ]] && echo "      Autostart beim Login: aktiv" || echo "      Autostart beim Login: aus (— später: systemctl --user enable cobwebllm.service)"
else
	install -m 755 "$SRC/scripts/linux/cobwebllm-watchdog.sh" "$APP_DIR/cobwebllm-watchdog.sh"
	# Ein Watchdog genügt: bei einer Neuinstallation läuft der alte meist noch.
	if [[ -z "$("$APP_DIR/watchdog-pids.sh" "$APP_DIR/cobwebllm-watchdog.sh")" ]]; then
		nohup "$APP_DIR/cobwebllm-watchdog.sh" >>"$APP_DIR/watchdog.log" 2>&1 &
		disown || true
	fi
	if [[ $AUTOSTART == 1 ]]; then
		mkdir -p "$AUTOSTART_DIR"
		cat > "$AUTOSTART_DIR/cobwebllm-watchdog.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=CobwebLLM (Watchdog)
Exec=$APP_DIR/cobwebllm-watchdog.sh
Icon=cobwebllm
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
	fi
	echo "      Watchdog-Skript läuft im Hintergrund (kein systemd für den Benutzer verfügbar)."
fi

echo
echo "[OK] CobwebLLM $VERSION installiert."
echo "     UI:     http://$UI_ADDR   (Menü: 'CobwebLLM' — startet den Dienst nötigenfalls und öffnet die UI)"
echo "     Log:    journalctl --user -u cobwebllm.service -f   (ohne systemd: $APP_DIR/watchdog.log)"
echo "     Entfernen: scripts/linux/uninstall.sh"
