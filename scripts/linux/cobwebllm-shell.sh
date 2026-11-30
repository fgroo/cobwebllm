#!/usr/bin/env bash
# CobwebLLM shell helpers. Einbinden in ~/.bashrc oder ~/.zshrc:
#   source /pfad/zu/cobwebllm/scripts/linux/cobwebllm-shell.sh
#
#   sf       <befehl-oder-alias> [argumente...]   leitet den Befehl über den lokalen Proxy
#                                               (HTTPS_PROXY + CA-Zertifikat).
#   sf-hook  <befehl-oder-alias> [argumente...]   ohne Proxy und ohne CA: Node-/Python-Runtime-Hooks
#                                               über den Unix-Socket (zertifikatsfrei).
#
# Aliase werden nur von interaktiven Shells aufgelöst (in Bash-Skripten ggf.
# `shopt -s expand_aliases`). Shell-Funktionen funktionieren immer. Die Argumente werden nie
# erneut zerlegt oder expandert: `sf git commit -m "x; rm -rf build"` bleibt ein einziges Argument.
#
# NO_PROXY: Go (net/http) und curl >= 7.86 verstehen die CIDR-Bereiche; Python `requests` tut es
# NICHT und schickt LAN-Hosts dann durch den Proxy (funktioniert weiter, nur eben mit MITM).

COBWEBLLM_PROXY_URL="${COBWEBLLM_PROXY_URL:-http://127.0.0.1:8899}"
COBWEBLLM_IPC_URL="${COBWEBLLM_IPC_URL:-http://127.0.0.1:8898}"
COBWEBLLM_CA_CERT="${COBWEBLLM_CA_CERT:-${XDG_CONFIG_HOME:-$HOME/.config}/CobwebLLM/cobwebllm-ca.crt}"
COBWEBLLM_SOCK="${COBWEBLLM_SOCK:-${XDG_RUNTIME_DIR:-/tmp}/cobwebllm-$(id -u).sock}"
COBWEBLLM_HOOKS_DIR="${COBWEBLLM_HOOKS_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/../.." && pwd)/hooks}"

# Löst $1 über den Alias der interaktiven Shell auf und füllt das Array cmd. Arguments bleiben argv.
_sf_resolve() {
  cmd=("$1")
  local a value
  if a=$(alias -- "$1" 2>/dev/null); then
    value="${a#*=}"
    eval "value=$value"        # `alias` gibt den Wert als Ganzes gequotet aus
    read -r -a cmd <<< "$value"
  fi
}

sf() {
  if [[ $# -eq 0 ]]; then
    echo "Nutzung: sf <befehl-oder-alias> [argumente...]" >&2
    return 1
  fi
  local harness="$1"
  _sf_resolve "$1"
  shift
  (
    export HTTP_PROXY="$COBWEBLLM_PROXY_URL" HTTPS_PROXY="$COBWEBLLM_PROXY_URL"
    export http_proxy="$COBWEBLLM_PROXY_URL" https_proxy="$COBWEBLLM_PROXY_URL"
    export NO_PROXY="127.0.0.1,localhost,::1,192.168.0.0/16,10.0.0.0/8,.local"
    export no_proxy="$NO_PROXY"
    export NODE_USE_ENV_PROXY=1
    export NODE_EXTRA_CA_CERTS="$COBWEBLLM_CA_CERT" SSL_CERT_FILE="$COBWEBLLM_CA_CERT"
    export REQUESTS_CA_BUNDLE="$COBWEBLLM_CA_CERT" CURL_CA_BUNDLE="$COBWEBLLM_CA_CERT"
    export COBWEBLLM_IPC_SOCK="$COBWEBLLM_SOCK" COBWEBLLM_IPC_URL="$COBWEBLLM_IPC_URL"
    export COBWEBLLM_HARNESS_NAME="$harness"
    "${cmd[@]}" "$@"
  )
}

sf-hook() {
  if [[ $# -eq 0 ]]; then
    echo "Nutzung: sf-hook <node-oder-python-befehl> [argumente...]" >&2
    return 1
  fi
  local harness="$1"
  _sf_resolve "$1"
  shift
  (
    export NODE_OPTIONS="${NODE_OPTIONS:+$NODE_OPTIONS }--require $COBWEBLLM_HOOKS_DIR/node-preload.cjs"
    export PYTHONPATH="$COBWEBLLM_HOOKS_DIR/python_hook${PYTHONPATH:+:$PYTHONPATH}"
    export COBWEBLLM_IPC_SOCK="$COBWEBLLM_SOCK" COBWEBLLM_IPC_URL="$COBWEBLLM_IPC_URL"
    export COBWEBLLM_HARNESS_NAME="$harness"
    "${cmd[@]}" "$@"
  )
}
