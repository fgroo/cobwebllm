# CobwebLLM v3 — Compile-Time Plugins & Inference-Anbindung (llama.cpp / Rust)

Du musst `llama.cpp` weder neu schreiben noch den CobwebLLM-Core anfassen.
CobwebLLM v3 bietet **drei gleichwertige Integrationswege** — alle erben automatisch Go Pre-Scan, 3-Stufen-RAM-Cache + Coalescing, HMAC-TokenVault, Bracket-Hold-SSE, Art.-14-Tool-Gate und EU-AI-Act-Audit.

---

## Weg 1 (Dein Wunsch): Drop-In Compile-Time Plugin (`plugins/`)

Funktioniert genau wie Go `database/sql`-Treiber oder Caddy-Module:

1. Lege eine beliebige `.go`-Datei in den Ordner **`plugins/`** (z. B. `plugins/mein_llamacpp.go`).
2. Binde darin einfach ein bestehendes Go-Binding für `llama.cpp` ein (z. B. **`github.com/hybridgroup/yzma`** ohne CGO über `llama.dll`/`libllama.so`, `go-llama.cpp`, oder eine eigene Rust-`cdylib` per FFI).
3. Registriere dein Plugin in `func init()` über **`infer.RegisterPlugin(...)`**:

```go
package plugins

import (
    "cobwebllm/internal/infer"
)

func init() {
    infer.RegisterPlugin(infer.PluginInfo{
        ID:                  "mein_llamacpp",
        Name:                "Mein llama.cpp Plugin",
        Description:         "Direkt einkompiliertes GGUF-Binding",
        SupportsLongContext: true,
        Factory: func(cfg infer.Config) (infer.Engine, error) {
            return newMeinPlugin(cfg)
        },
    })
}
```

4. Kompiliere ganz normal mit **`go build -o cobwebllm.exe .`** (oder mit Build-Tag wie im mitgelieferten Template `plugins/llamacpp_plugin_example.go`: **`go build -tags llamacpp_plugin -o cobwebllm.exe .`**).
5. **Fertig:** `main.go` importiert bereits `_ "cobwebllm/plugins"`. Dein Plugin erscheint automatisch:
   * in der UI unter **`{ } Dev` → Inference / Plugin (`★ Plugin: ...`)**
   * in der CLI über **`cobwebllm.exe -backend mein_llamacpp -llama-model C:\Models\mein.gguf`**
   * Implementiert dein Plugin zusätzlich `Close() error` (`infer.Closer`), gibt CobwebLLM VRAM/native Handles beim Beenden oder Backend-Wechsel sauber frei.

---

## Weg 2: Bestehendes `llama-server.exe` Binary (ohne Neukompilieren)

Falls du ein fertiges `llama.cpp`-Release (`llama-server.exe`) bereits auf dem Rechner hast:
* Entweder `infer-worker/llama-cpp/start_llama_worker.bat` starten oder direkt in `{ } Dev` unter **llama.cpp / GGUF** die Pfade zu `llama-server.exe` + `.gguf` angeben und auf **Server starten** klicken.
* CobwebLLM nutzt nativ `/completion` mit **Prefix-KV-Cache** (`cache_prompt: true` + 4 Session-Slots) und **GBNF-Grammar** (`filter_spans.gbnf` / `inspect_tool.gbnf`), sodass Antworten strikt valides, extrem kurzes JSON liefern.

---

## Weg 3: Externer Worker (`ipc_worker`)

* **Rust-Probe (Stufe B — Decoder-Backbone + Single-Forward-Pass Attention/Hidden-State-Head):**
  Fertiges Cargo-Projekt liegt in **`infer-worker/rust-probe/`** (`POST /v1/filter_spans` & `POST /v1/inspect_tool`).
* **Beliebiger externer Erkennungs-Worker:**
  `-backend ipc_worker -worker http://127.0.0.1:9001/classify` starten, v3 nutzt automatisch `/classify_batch` oder fällt auf `/classify` zurück.
