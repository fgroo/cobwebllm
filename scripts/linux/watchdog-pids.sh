#!/usr/bin/env bash
# Gibt die PIDs der Watchdog-Prozesse EINER Installation aus — und nur die. Der Watchdog läuft als
# "<Shell> <Skript>": sein Programm ist eine Shell und das Skript steht als zweites Element in der
# Befehlszeile. Ein Editor ("vim <Skript>") hat dieselbe Befehlszeile bis auf das Programm — und
# wird nie getroffen. Prozesse, die waehrend des Suchens verschwinden, sind keiner.
#   watchdog-pids.sh <Pfad zum cobwebllm-watchdog.sh dieser Installation>
set -u
[[ $# -eq 1 ]] || { echo "usage: watchdog-pids.sh <watchdog-script>" >&2; exit 2; }
script=$(readlink -f -- "$1" 2>/dev/null || printf '%s' "$1")
me=$$
for pid in $(pgrep -f 'cobwebllm-watchdog[.]sh$' 2>/dev/null); do
	[[ "$pid" == "$me" ]] && continue
	line=$(cat "/proc/$pid/cmdline" 2>/dev/null | tr '\0' '\n') || true
	program=$(printf '%s\n' "$line" | sed -n '1p')
	second=$(printf '%s\n' "$line" | sed -n '2p')
	[[ -n "$second" ]] || continue
	case "${program##*/}" in sh|bash|dash) ;; *) continue ;; esac
	resolved=$(readlink -f -- "$second" 2>/dev/null || printf '%s' "$second")
	[[ "$resolved" == "$script" ]] && printf '%s\n' "$pid"
done
exit 0
