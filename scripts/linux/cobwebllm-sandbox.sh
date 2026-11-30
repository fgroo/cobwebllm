#!/usr/bin/env bash
# ==============================================================================
# CobwebLLM — Anti-Bypass Linux Network-Namespace Sandbox
# ==============================================================================
# Für sehr mächtige Custom-Agents mit vollem Shell-Zugriff: der Agent läuft in einem isolierten
# Network-Namespace (sf_agent) OHNE Default-Route ins Internet. Der einzige erreichbare Ausgang
# ist der CobwebLLM-Proxy am Host-Ende des veth-Paars (10.200.99.1:8899). Selbst wenn der Agent
# `unset HTTPS_PROXY` ausführt, kann er CobwebLLM über das Netz nicht umgehen.
#
# Nutzung:
#   sudo ./cobwebllm-sandbox.sh setup        # Namespace, veth, Firewall-Regeln (einmalig)
#   ./cobwebllm -proxy 0.0.0.0:8899          # CobwebLLM am Host starten
#   sudo ./cobwebllm-sandbox.sh run <user> "<befehl>"
#   sudo ./cobwebllm-sandbox.sh teardown
#
# Grenzen (bewusst):
#  * Nur das Netzwerk ist isoliert: gleicher User, gleiches $HOME, Host-PID-/Mount-Namespace.
#    Ein Agent mit Shell kann sich einen User-Service, Autostart-Eintrag oder Crontab einrichten
#    und beim nächsten Login vollen Netzwerkzugriff bekommen — oder den Proxy-Prozess beenden.
#    Für solche Agents zusätzlich `systemd-run --user -p PrivateNetwork=yes -p ProtectHome=yes`
#    oder `bwrap --unshare-all` verwenden (prüfen, ob das lokale systemd user units diese
#    Direktiven erlaubt).
#  * Verbindungen aus dem Namespace kann CobwebLLM keinem Prozess zuordnen (anderes netns);
#    sie erscheinen als unbekannter Harness.
#  * DNS ist im Namespace bewusst nicht vorhanden; proxy-bewusste Clients brauchen es nicht.
# ==============================================================================
set -euo pipefail

NS="sf_agent"
VETH_HOST="veth-sf-h"
VETH_NS="veth-sf-a"
HOST_IP="10.200.99.1"
AGENT_IP="10.200.99.2"
PROXY_PORT="8899"
HOST_TABLE="sf_host_guard"

cmd="${1:-help}"

case "$cmd" in
  setup)
    if pgrep -f "ip netns exec $NS" >/dev/null 2>&1; then
      echo "[CobwebLLM Sandbox] In '$NS' läuft noch ein Agent — setup würde ihm das Netz entziehen." >&2
      exit 1
    fi
    echo "[CobwebLLM Sandbox] Erstelle isolierten Network-Namespace '$NS'..."
    ip netns del "$NS" 2>/dev/null || true
    ip link del "$VETH_HOST" 2>/dev/null || true
    nft delete table inet "$HOST_TABLE" 2>/dev/null || true

    ip netns add "$NS"
    ip link add "$VETH_HOST" type veth peer name "$VETH_NS"
    ip link set "$VETH_NS" netns "$NS"

    ip addr add "${HOST_IP}/24" dev "$VETH_HOST"
    ip link set "$VETH_HOST" up

    ip netns exec "$NS" ip link set lo up
    ip netns exec "$NS" ip addr add "${AGENT_IP}/24" dev "$VETH_NS"
    ip netns exec "$NS" ip link set "$VETH_NS" up
    # KEINE Default-Route und KEIN IP-Forwarding. IPv6 aus: die inet-Tabelle mit policy drop
    # würde sonst NDP/ICMPv6 ersticken und der veth bliebe tentative.
    ip netns exec "$NS" sysctl -q -w net.ipv6.conf.all.disable_ipv6=1

    if ! command -v nft >/dev/null 2>&1; then
      echo "[WARNUNG] nftables fehlt: CobwebLLM dann NICHT auf 0.0.0.0 binden (der Proxy wäre im\n         LAN erreichbar), sondern auf ${HOST_IP}:${PROXY_PORT} — lokale, nicht isolierte\n         Harnesses erreichen ihn in dem Fall nicht." >&2
    fi

    # Host: der Proxy lauscht auf 0.0.0.0:8899, darf aber nur von lo und dem veth erreicht werden.
    if command -v nft >/dev/null 2>&1; then
      nft -f - <<EOF
table inet $HOST_TABLE {
  chain input {
    type filter hook input priority 0; policy accept;
    tcp dport $PROXY_PORT iifname != { "lo", "$VETH_HOST" } drop
  }
}
EOF
      echo "[OK] Host-Firewall: Port $PROXY_PORT nur von lo und $VETH_HOST erreichbar."
    fi

    # Namespace: policy drop; erlaubt sind lo, der Proxy am Host-Ende und Antworten. Alles andere
    # wird sofort abgewiesen, statt an Resolver-Timeouts zu sterben.
    if ip netns exec "$NS" nft -f - <<EOF
table inet sf_guard {
  chain output {
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
    ct state invalid drop
    ip daddr $HOST_IP tcp dport $PROXY_PORT accept
    ct state established,related accept
    reject with icmpx port-unreachable
  }
}
EOF
    then
      echo "[OK] nftables Anti-Bypass-Policy im Namespace aktiv (nur ${HOST_IP}:${PROXY_PORT} erlaubt)."
    else
      echo "[WARNUNG] nftables im Namespace nicht verfügbar — Isolation nur über die fehlende Default-Route."
    fi
    echo "[OK] CobwebLLM jetzt starten: ./cobwebllm -proxy 0.0.0.0:${PROXY_PORT}"
    ;;

  run)
    RUN_USER="${2:-${SUDO_USER:-$USER}}"
    if [[ $# -lt 3 ]]; then
      echo "Nutzung: sudo $0 run <user> <befehl...>" >&2
      exit 1
    fi
    shift 2
    USER_HOME="$(getent passwd "$RUN_USER" | cut -d: -f6)"
    if [[ -z "$USER_HOME" ]]; then
      echo "Unbekannter User: $RUN_USER" >&2
      exit 1
    fi
    CA_FILE="${XDG_CONFIG_HOME:-$USER_HOME/.config}/CobwebLLM/cobwebllm-ca.crt"
    echo "[CobwebLLM Sandbox] Starte '$RUN_USER' im Namespace '$NS' ..."
    # env übergibt die Variablen; so hängt nichts an sudoers-SETENV-Rechten.
    exec ip netns exec "$NS" sudo -u "$RUN_USER" -- env \
      HTTP_PROXY="http://${HOST_IP}:${PROXY_PORT}" \
      HTTPS_PROXY="http://${HOST_IP}:${PROXY_PORT}" \
      ALL_PROXY="http://${HOST_IP}:${PROXY_PORT}" \
      NODE_USE_ENV_PROXY=1 \
      NODE_EXTRA_CA_CERTS="$CA_FILE" \
      SSL_CERT_FILE="$CA_FILE" \
      REQUESTS_CA_BUNDLE="$CA_FILE" \
      CURL_CA_BUNDLE="$CA_FILE" \
      "$@"
    ;;

  teardown)
    echo "[CobwebLLM Sandbox] Entferne Namespace '$NS' ..."
    ip netns del "$NS" 2>/dev/null || true
    ip link del "$VETH_HOST" 2>/dev/null || true
    nft delete table inet "$HOST_TABLE" 2>/dev/null || true
    echo "[OK] Namespace, veth und Host-Firewall-Regel entfernt."
    ;;

  *)
    echo "Nutzung: sudo $0 {setup|run <user> <befehl...>|teardown}"
    ;;
esac
