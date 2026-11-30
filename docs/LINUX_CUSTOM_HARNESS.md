# CobwebLLM — Linux & Custom-Harness Handbuch

Die Linux-Version bringt **vier perfekt abgestufte Anbindungs-Layer** für deine verschiedenen Harnesses — vom zertifikatsfreien Unix-Domain-Socket bis zur ausbruchssicheren `netns`/`nftables`-Sandbox für sehr mächtige autonome Agents.

---

## Layer 1 (Empfohlen für dein eigenes Custom-Harness): Direct-IPC über Unix-Domain-Socket
**Kein Proxy · Kein CA-Zertifikat · < 0,2 ms Overhead · `0600` Benutzer-Rechte**

Beim Start legt CobwebLLM automatisch einen Unix-Domain-Socket an:
`$XDG_RUNTIME_DIR/cobwebllm-$UID.sock` (z. B. `/run/user/1000/cobwebllm-1000.sock`).

Fertige, abhängigkeitsfreie Clients liegen in `sdk/`:
* **Python:** `sdk/python/cobwebllm_client.py`
* **Node.js:** `sdk/node/cobwebllm-client.mjs`
* **Go:** `sdk/go/cobwebllm_client.go`

```python
from sdk.python.cobwebllm_client import CobwebLLMClient

sf = CobwebLLMClient(harness_name="mein-custom-agent")
res = sf.filter_request("https://api.openai.com/v1/chat/completions", payload)
# -> res["body"] unverändert an dein LLM senden (API-Key verlässt deinen Prozess nie!)
# -> Antwort/Tool-Call lokal rehydrieren mit sf.rehydrate_text(...) / sf.inspect_tool(...)
# -> sf.complete_turn(res["turn_id"], filtered_output)
```

---

## Layer 2 (Ohne Proxy & ohne CA für fremde Python/Node-Harnesses): Runtime-Hooks
Fängt `httpx` (OpenAI/Anthropic/Gemini/LiteLLM SDKs), `requests` und Node `fetch()` **vor der TLS-Verschlüsselung** ab:

```bash
source scripts/linux/cobwebllm-shell.sh
sf-hook aider
sf-hook claude
```

---

## Layer 3 (Für jedes beliebige CLI-/GUI-Harness & Shell-Aliase): `sf <befehl>`
Löst auch deine eigenen Bash-/Zsh-Aliase und Shell-Funktionen auf (`sf deepseek`), injiziert `HTTPS_PROXY`, `NODE_USE_ENV_PROXY=1` und `NODE_EXTRA_CA_CERTS`/`SSL_CERT_FILE`:

```bash
# Einmalig (optional für Go/Rust/System-Binaries):
./scripts/linux/install_ca_linux.sh

# Danach im Terminal:
source scripts/linux/cobwebllm-shell.sh
sf deepseek
sf opencode
```

---

## Layer 4 (Ausbruchssicher für sehr mächtige Agents mit vollem Shell-Zugriff): `netns` + `nftables` Sandbox
Ein autonomer Coding-Agent mit Shell-Zugriff könnte im normalen Betrieb `unset HTTPS_PROXY` ausführen.
`scripts/linux/cobwebllm-sandbox.sh` sperrt den Agenten in einen isolierten Linux Network-Namespace (`sf_agent`) ohne Default-Route ins Internet — der einzige offene Ausgang ist `10.200.99.1:8899`:

```bash
sudo ./scripts/linux/cobwebllm-sandbox.sh setup
./cobwebllm -proxy 0.0.0.0:8899   # die beim Setup angelegte Host-Firewall lässt Port 8899 nur von lo und dem veth herein
sudo ./scripts/linux/cobwebllm-sandbox.sh run "$USER" /pfad/zu/deinem-agenten
```

---

## Dauerbetrieb via `systemd --user` (analog Windows-Taskplaner)
Damit Harness-Neustarts CobwebLLM niemals mitbeenden:
```bash
mkdir -p ~/.config/systemd/user
cp scripts/linux/cobwebllm.service ~/.config/systemd/user/
# Pfad in ExecStart anpassen, dann:
systemctl --user daemon-reload
systemctl --user enable --now cobwebllm.service
# Dauerbetrieb schon vor dem Login (einmalig, Admin): sudo loginctl enable-linger "$USER"
```

---

## Installation, Dienst, System-Proxy und ML-Sidecar (Desktop-Integration)

**Installieren (Gegenstück zu `CobwebLLM-Start.bat`):**
```bash
scripts/linux/install.sh              # baut, installiert nach ~/.local, startet den Dienst (Watchdog)
scripts/linux/install.sh --autostart  # zusätzlich beim Login starten
scripts/linux/uninstall.sh            # entfernt alles außer ~/.config/CobwebLLM (CA, Profile, Audit-Log)
```
Mit systemd läuft CobwebLLM als User-Dienst (`systemctl --user status cobwebllm`, Log: `journalctl --user -u cobwebllm -f`);
ohne systemd übernimmt `~/.local/lib/cobwebllm/cobwebllm-watchdog.sh` den Neustart. Der Menü-Eintrag
„CobwebLLM“ (oder `cobwebllm` im Terminal) hängt sich an die laufende Instanz und öffnet die UI.

**System-Proxy-Schalter in der UI:** Er schaltet die Proxy-Einstellung des Desktops — GNOME
(`gsettings org.gnome.system.proxy`) oder KDE Plasma (`kioslaverc`) — nicht die Shell-Umgebung.
Die vorherige Einstellung wird gesichert (`~/.config/CobwebLLM/proxy_state.lock`), beim Ausschalten
exakt wiederhergestellt und nach einem Absturz beim nächsten Start repariert. Loopback und das
Lokale Netz (`localhost, 127.0.0.0/8, ::1, 10/8, 172.16/12, 192.168/16, .local`) umgehen den Proxy.
Ohne GNOME/KDE bleibt der Schalter bei der Umgebungs-Datei (`/api/status` → `system_proxy_mode`).

**ML-Erkennung:** CobwebLLM akzeptiert beliebige externe Erkennungs-Worker per `ipc_worker`-Backend
(`-worker http://127.0.0.1:9001/classify`). Ohne Worker läuft der eingebaute Pre-Scan.
