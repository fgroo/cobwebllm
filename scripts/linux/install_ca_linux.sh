#!/usr/bin/env bash
set -euo pipefail

CA_SRC="${1:-$HOME/.config/CobwebLLM/cobwebllm-ca.crt}"
if [[ ! -f "$CA_SRC" ]]; then
  echo "[FEHLER] CA-Zertifikat nicht gefunden unter: $CA_SRC"
  echo "Bitte starte ./cobwebllm mindestens einmal, damit die lokale CA erzeugt wird."
  exit 1
fi

echo "[CobwebLLM] Installiere lokale Root-CA im Linux-Systemstore: $CA_SRC"
if command -v update-ca-certificates >/dev/null 2>&1; then
  # Debian / Ubuntu / Kali / Mint
  sudo cp "$CA_SRC" /usr/local/share/ca-certificates/cobwebllm-ca.crt
  sudo update-ca-certificates
  echo "[OK] Debian/Ubuntu CA-Store aktualisiert."
elif command -v update-ca-trust >/dev/null 2>&1; then
  # Fedora / RHEL / Rocky / Alma
  sudo cp "$CA_SRC" /etc/pki/ca-trust/source/anchors/cobwebllm-ca.crt
  sudo update-ca-trust extract
  echo "[OK] Fedora/RHEL CA-Trust aktualisiert."
elif command -v trust >/dev/null 2>&1; then
  # Arch / Manjaro / EndeavourOS
  sudo trust anchor --store "$CA_SRC"
  echo "[OK] Arch/p11-kit Trust-Store aktualisiert."
else
  echo "[HINWEIS] Unbekannte Distro. Nutze stattdessen source ~/.config/CobwebLLM/ca.env"
  exit 1
fi
