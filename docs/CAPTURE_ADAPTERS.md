# CobwebLLM v3 — Transport-agnostische Capture-Adapter

Der CobwebLLM-Core (`internal/core/pipeline.go`) ist komplett unabhängig vom HTTP-Proxy.
Du kannst pro Harness den saubersten Layer wählen:

1. **Direct-IPC (`http://127.0.0.1:8898/ipc/v1/*`) — ohne Proxy & ohne CA:**
   Ideal für eigene Custom-Harnesses (z. B. unter Linux): 20 Zeilen Middleware senden den JSON-Request an `/ipc/v1/filter_request`, rehydrieren Chunks über `/ipc/v1/rehydrate_text`, prüfen Tool-Calls über `/ipc/v1/inspect_tool` und schließen den Turn über `/ipc/v1/complete_turn` ab.
2. **Runtime-Hook (`hooks/node-preload.cjs` & `hooks/python_hook/sitecustomize.py`) — ohne Proxy & ohne CA:**
   Im Reiter **Einrichtung** oben auf **Runtime-Hook (ohne CA)** umschalten oder per CLI `cobwebllm.exe hook <befehl>` starten. Fängt `fetch` / `requests` vor TLS ab. *(Hinweis: Kommerzielle Electron-Apps können `NODE_OPTIONS` per Fuse sperren — für solche Apps bleibt der Env-Proxy der Standard.)*
3. **Isolierter Env-Proxy (`127.0.0.1:8899`) — ohne globalen System-Proxy-Lockout:**
   Setzt `HTTP_PROXY`/`HTTPS_PROXY`, `NODE_USE_ENV_PROXY=1`, `NODE_EXTRA_CA_CERTS` und eine konfigurierbare **`LAN NO_PROXY`**-Liste (Default `192.168.0.0/16,10.0.0.0/8,*.local`), damit lokale Geräte und Dienste im Heimnetz nie gestört werden.
