package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"cobwebllm/internal/audit"
	"cobwebllm/internal/cache"
	"cobwebllm/internal/capture/proxy"
	"cobwebllm/internal/core"
	"cobwebllm/internal/desktop"
	"cobwebllm/internal/events"
	"cobwebllm/internal/infer"
	"cobwebllm/internal/platform"
	"cobwebllm/internal/profiles"
	"cobwebllm/internal/server"

	// Auto-registers all drop-in compile-time inference plugins placed in plugins/
	_ "cobwebllm/plugins"
)

func main() {
	uiAddr := flag.String("ui", "127.0.0.1:8898", "Adresse für CobwebLLM UI & Direct-IPC")
	proxyAddr := flag.String("proxy", "127.0.0.1:8899", "Adresse des lokalen HTTPS/HTTP Proxy-Adapters")
	backend := flag.String("backend", "", "Inference-Backend oder Plugin-ID: pre_scan | llama_cpp | ipc_worker | <plugin-id>")
	workerURL := flag.String("worker", "", "Worker-URL (z.B. http://127.0.0.1:8081 für llama-server oder http://127.0.0.1:9001/classify)")
	llamaBin := flag.String("llama-bin", "", "Optional: Pfad zu llama-server.exe für automatischen Start")
	llamaModel := flag.String("llama-model", "", "Optional: Pfad zur .gguf Modell-Datei für llama.cpp / Embedded-Plugin")
	llamaNGL := flag.Int("llama-ngl", 99, "GPU-Layer für llama.cpp (0 = reine CPU)")
	timeoutSec := flag.Int("timeout", 15, "Timeout für Inference-Worker in Sekunden")
	noBrowser := flag.Bool("no-browser", false, "UI-Fenster beim Start nicht automatisch öffnen")
	recover := flag.Bool("recover", false, "Notfall-Wiederherstellung (Linux): CobwebLLM und gekoppelte Harnesses beenden, Proxy zurücksetzen, Harnesses ungefiltert neu starten")
	resetProxy := flag.Bool("reset-proxy", false, "Notfall-Proxy-Reset (Linux): CobwebLLM beenden und den System-Proxy zurücksetzen")
	sockPath := flag.String("sock", platform.DefaultLocalIPCPath(), "Pfad des Unix-Domain-Sockets für zertifikatsfreies Direct-IPC (leer = aus; unter Windows nicht verfügbar)")
	flag.Parse()

	if *recover || *resetProxy {
		os.Exit(runRecovery(*resetProxy, *proxyAddr, *uiAddr))
	}

	// Prevent multiple colliding CobwebLLM sessions on Windows!
	okSingle, releaseMutex := platform.AcquireSingleInstance()
	if !okSingle {
		log.Println("[CobwebLLM v3.2] Es läuft bereits eine CobwebLLM-Instanz — öffne bestehende UI.")
		if !*noBrowser {
			platform.OpenUIWindow("http://" + *uiAddr)
		}
		return
	}
	defer releaseMutex()

	cfgDir, err := os.UserConfigDir()
	if err != nil {
		cfgDir = "."
	}
	dataDir := filepath.Join(cfgDir, "CobwebLLM")
	migrateLegacyDataDir(filepath.Join(cfgDir, "SuperFilter"), dataDir) //lint:allow-legacy-name
	hooksDir := resolveHooksDir()

	// Windows-GUI-Builds haben keine Konsole (Logdatei); Linux loggt nach stderr (journald).
	if sink := platform.LogSink(dataDir); sink != nil {
		log.SetOutput(sink)
		if closer, ok := sink.(io.Closer); ok {
			defer closer.Close()
		}
	}

	// ML-Sidecar unsichtbar mitverwalten (CREATE_NO_WINDOW, kein CMD-Fenster).
	// Skippt den Spawn, wenn 9001 schon gesund antwortet (z.B. von start_services_detached.bat gestartet).
	// Ohne sidecar/-Verzeichnis neben der EXE (bzw. im Arbeitsverzeichnis) wird nichts gestartet.
	sidecarDir := resolveSidecarDir()
	sidecarCmd := ""
	if sidecarDir != "" {
		sidecarCmd = sidecarInterpreter(sidecarDir)
	}
	// Eigener Port ueber COBWEBLLM_SIDECAR_PORT moeglich (Default 9001); der Watcher unten und
	// /api/status berichten darueber.
	sidecarPort := os.Getenv("COBWEBLLM_SIDECAR_PORT")
	if sidecarPort == "" {
		sidecarPort = "9001"
	}
	sidecarHealthURL := "http://127.0.0.1:" + sidecarPort + "/health"
	sidecar := desktop.NewSidecar(desktop.SidecarConfig{
		Command:   sidecarCmd,
		Args:      []string{"pii_sidecar.py"},
		WorkDir:   sidecarDir,
		Env:       map[string]string{"COBWEBLLM_THRESHOLD": "0.6", "COBWEBLLM_PORT": sidecarPort},
		HealthURL: sidecarHealthURL,
		LogDir:    dataDir,
	})

	if serr := sidecar.Start(); serr != nil {
		log.Printf("[CobwebLLM] Sidecar nicht gestartet (Fail-Open laeuft weiter): %v", serr)
	}
	defer sidecar.Stop()

	// ML-Sidecar ohne Neustart nachreichen: Wenn das Modell erst spaeter verfuegbar wird — der
	// Datentraeger mit dem Modell wird z. B. erst nach dem Boot eingehaengt — holt der Watcher es
	// nach, sobald es da ist. Start() ist dafuer idempotent (gesund = nichts tun, beim Laden =
	// nichts tun, tot = neu spawnen, mit Rueckstau bis 60 s, damit ein fehlender Datentraeger
	// nicht in Dauerschleife spawn't).
	go func() {
		delay := 10 * time.Second
		healthy := false
		failures := 0
		for {
			time.Sleep(delay)
			if sidecar.Healthy() {
				if !healthy {
					log.Printf("[CobwebLLM] ML-Sidecar erreichbar (%s) — ML-Erkennung ist aktiv, ganz ohne Neustart.", sidecarHealthURL)
				}
				healthy, failures, delay = true, 0, 10*time.Second
				continue
			}
			healthy = false
			if sidecar.Running() {
				delay = 10 * time.Second // laedt noch; nichts tun ausser warten
				continue
			}
			failures++
			if err := sidecar.Start(); err != nil {
				log.Printf("[CobwebLLM] Sidecar startet nicht (%v)", err)
			}
			if d := 10 * time.Second << min(failures, 3); d <= 60*time.Second {
				delay = d
			} else {
				delay = 60 * time.Second
			}
		}
	}()

	pm := platform.NewSystemProxyManager(dataDir, *proxyAddr, *uiAddr)
	if changed, restoreErr := pm.RecoverFromCrashChecked(); changed && restoreErr != nil {
		log.Printf("[CobwebLLM v3] Der System-Proxy aus einer vorherigen Sitzung konnte NICHT zurückgestellt werden: %v", restoreErr)
		log.Printf("[CobwebLLM v3] Die Sicherung bleibt erhalten. Nach dem Notfall: cobwebllm-reset-proxy, dann den System-Proxy neu einschalten.")
	} else if changed {
		log.Println("[CobwebLLM v3] Der System-Proxy aus einer vorherigen Sitzung wurde automatisch zurückgesetzt.")
	}

	ca, err := proxy.LoadOrCreateCA(dataDir)
	if err != nil {
		log.Fatalf("Fehler beim Initialisieren der lokalen CA: %v", err)
	}

	auditLogger, err := audit.NewLogger(dataDir)
	if err != nil {
		log.Fatalf("Fehler beim Initialisieren des Audit-Logs: %v", err)
	}

	profStore, err := profiles.NewStore(dataDir)
	if err != nil {
		log.Fatalf("Fehler beim Initialisieren der App-Profile: %v", err)
	}

	selectedBackend := infer.BackendMode(*backend)
	if selectedBackend == "" {
		if *llamaBin != "" && *llamaModel != "" {
			selectedBackend = infer.BackendLlamaCpp
		} else if *workerURL != "" {
			selectedBackend = infer.BackendIPCWorker
		} else if compiled := infer.ListPlugins(); len(compiled) > 0 && *llamaModel != "" {
			// If a compile-time plugin (like llamacpp_embedded) was built in and a GGUF path was provided, use it directly!
			selectedBackend = infer.BackendMode(compiled[0].ID)
		} else {
			selectedBackend = infer.BackendPreScan
		}
	}

	engine := infer.NewHybridEngine(infer.Config{
		Backend:             selectedBackend,
		EndpointURL:         *workerURL,
		LlamaBinPath:        *llamaBin,
		LlamaModelPath:      *llamaModel,
		LlamaGPULayers:      *llamaNGL,
		TimeoutSec:          *timeoutSec,
		FailMode:            infer.FailOpen,
		SupportsLongContext: selectedBackend == infer.BackendLlamaCpp || infer.HasPlugin(string(selectedBackend)),
		EnablePreScan:       true,
		ToolGateEnabled:     false, // Standard: reiner PII-Filter (aktivierbar über Button "Agent-Firewall")
		ToolRiskThreshold:   0.70,
	})

	if selectedBackend == infer.BackendLlamaCpp && *llamaBin != "" && *llamaModel != "" {
		if url, lerr := engine.Llama.StartManaged(*llamaBin, *llamaModel, *llamaNGL, 8081); lerr != nil {
			log.Printf("[CobwebLLM v3] Warnung: llama-server konnte nicht gestartet werden: %v", lerr)
		} else {
			cfg := engine.GetConfig()
			cfg.Backend = infer.BackendLlamaCpp
			cfg.EndpointURL = url
			engine.Configure(cfg)
			log.Printf("[CobwebLLM v3] Verwalteter llama.cpp Worker aktiv unter %s", url)
		}
	}

	// Persistierte Infer-Konfiguration überlagern: die Datei entscheidet Toggles und Schwellen,
	// die CLI-Flags bleiben für Backend, Worker, Modell und Timeout maßgebend.
	cfgStore := infer.NewConfigStore(dataDir)
	applied, _ := cfgStore.Load(engine.GetConfig())
	engine.Configure(applied)
	log.Printf("[CobwebLLM] Infer-Konfiguration aktiv (Agent-Firewall: %v, Fail-Mode: %s)", applied.ToolGateEnabled, applied.FailMode)

	cacheMgr := cache.NewManager(3072)
	vaults := cache.NewVaultStore(dataDir)
	bus := events.NewBus()
	pipeline := core.NewPipeline(cacheMgr, engine, vaults, auditLogger, bus)

	proxyAdapter := proxy.NewAdapter(*proxyAddr, ca, pipeline, profStore, bus, pm, *uiAddr)
	go func() {
		log.Printf("[CobwebLLM v3] Proxy-Adapter aktiv auf http://%s", *proxyAddr)
		if err := proxyAdapter.Start(); err != nil {
			log.Fatalf("Proxy-Fehler: %v", err)
		}
	}()

	shutdownCh := make(chan struct{}, 1)
	triggerShutdown := func() {
		select {
		case shutdownCh <- struct{}{}:
		default:
		}
	}

	uiSrv := server.NewServer(*uiAddr, *sockPath, hooksDir, cfgStore, pipeline, proxyAdapter, profStore, bus, triggerShutdown)
	uiSrv.MLStatus = sidecar.Status

	// Zertifikatsfreies Direct-IPC über einen 0600-Unix-Socket (Linux/macOS). Dessen Aufrufer
	// senden "Host: unix" bzw. "Host: localhost" und durchlaufen daher nicht den Same-Origin-Guard.
	closeLocalIPC := func() {}
	if *sockPath != "" {
		ipcMux := http.NewServeMux()
		uiSrv.IPCAdapter.Register(ipcMux)
		if closer, serr := platform.ServeLocalIPC(ipcMux, *sockPath); serr != nil {
			log.Printf("[CobwebLLM] Local-IPC-Socket %s nicht erstellt: %v", *sockPath, serr)
		} else {
			closeLocalIPC = closer
			log.Printf("[CobwebLLM] Direct-IPC Socket aktiv: %s", *sockPath)
		}
	}
	go func() {
		log.Printf("[CobwebLLM v3] UI & Direct-IPC erreichbar unter http://%s", *uiAddr)
		if err := uiSrv.Start(); err != nil {
			log.Fatalf("UI-Server-Fehler: %v", err)
		}
	}()

	// Natives Windows-System-Tray (reines Go, Win32 Shell_NotifyIcon):
	// Links/Doppelklick = UI, Rechtsklick = Menue (Filter pausieren, Agent-Firewall, Notfall-Reset, Beenden).
	trayCtrl := desktop.New(desktop.Callbacks{
		OnOpenUI: func() {
			platform.OpenUIWindow("http://" + *uiAddr)
		},
		OnToggleBypass: func(bypass bool) {
			if bypass {
				pm.Disable()
				proxyAdapter.StopWPS()
			}
			pipeline.SetBypass(bypass)
		},
		IsBypassed: func() bool {
			return pipeline.IsBypassed()
		},
		OnToggleFW: func(enabled bool) {
			cfg := engine.GetConfig()
			cfg.ToolGateEnabled = enabled
			engine.Configure(cfg)
			bus.Publish("firewall_status", map[string]interface{}{"enabled": enabled})
		},
		IsFirewallOn: func() bool {
			return engine.GetConfig().ToolGateEnabled
		},
		OnResetProxy: func() {
			pm.ForceReset()
		},
		OnExit: triggerShutdown,
	})
	trayCtrl.Start()
	defer trayCtrl.Stop()
	// Web-UI-Bypass (p-Button) faerbt das Tray-Icon sofort mit.
	uiSrv.SetOnBypassChange(func(bool) { trayCtrl.Update() })

	args := flag.Args()
	if len(args) >= 2 && (strings.EqualFold(args[0], "run") || strings.EqualFold(args[0], "hook")) {
		cmdStr := strings.Join(args[1:], " ")
		mode := "env_proxy"
		if strings.EqualFold(args[0], "hook") {
			mode = "runtime_hook"
		}
		pinfo, lerr := platform.LaunchHarness(platform.LaunchOptions{
			Command: cmdStr, Kind: "cli", CaptureMode: mode,
			ProxyURL: "http://" + *proxyAddr, IPCBaseURL: "http://" + *uiAddr,
			CACertPath: ca.CertPath, HooksDir: hooksDir,
		})
		if lerr != nil {
			log.Printf("[CobwebLLM v3] Konnte Befehl nicht starten: %v", lerr)
		} else {
			proxyAdapter.AuthorizeProcess(pinfo.Name, pinfo.Path)
			log.Printf("[CobwebLLM v3] Harness gestartet (%s): %s (PID %d)", mode, pinfo.Name, pinfo.PID)
		}
	}

	if !*noBrowser {
		go func() {
			time.Sleep(350 * time.Millisecond)
			platform.OpenUIWindow("http://" + *uiAddr)
		}()
	}

	compiledList := infer.ListPlugins()
	fmt.Println("============================================================")
	fmt.Println("  CobwebLLM v3 (Go Core + Plugin Architecture) läuft!")
	fmt.Printf("  UI & IPC:  http://%s\n", *uiAddr)
	fmt.Printf("  Proxy:     http://%s (isoliert, kein Lockout)\n", *proxyAddr)
	fmt.Printf("  Inference: %s\n", engine.Name())
	fmt.Printf("  Plugins:   %d einkompiliert\n", len(compiledList))
	fmt.Printf("  Audit-Log: %s\n", auditLogger.FilePath())
	fmt.Println("  Beenden über UI-Button '⏻' oder Strg+C")
	fmt.Println("============================================================")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sigCh:
	case <-shutdownCh:
	}

	log.Println("[CobwebLLM v3] Beende sauber… räume Proxy, Plugins, Worker, Cache & RAM-Vault auf.")
	closeLocalIPC()
	engine.Close()
	pm.Disable()
	cacheMgr.Clear()
	vaults.ClearAll()
}

func resolveHooksDir() string {
	if exe, serr := realExecutablePath(); serr == nil {
		if cand := filepath.Join(filepath.Dir(exe), "hooks"); isDir(cand) {
			return cand
		}
	}
	if wd, err := os.Getwd(); err == nil {
		if cand := filepath.Join(wd, "hooks"); isDir(cand) {
			return cand
		}
	}
	return ""
}

// resolveSidecarDir findet das sidecar/-Verzeichnis (zuerst neben der EXE, dann im Arbeitsverzeichnis).
// Leer -> der Supervisor startet nichts (Sidecar wird extern verwaltet).
func resolveSidecarDir() string {
	if exe, serr := realExecutablePath(); serr == nil {
		if cand := filepath.Join(filepath.Dir(exe), "sidecar"); isDir(cand) {
			return cand
		}
	}
	if wd, err := os.Getwd(); err == nil {
		if cand := filepath.Join(wd, "sidecar"); isDir(cand) {
			return cand
		}
	}
	return ""
}

// realExecutablePath resolves links: an installed ~/.local/bin/cobwebllm points into the program
// directory that holds hooks/ and sidecar/.
func realExecutablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if real, rerr := filepath.EvalSymlinks(exe); rerr == nil {
		return real, nil
	}
	return exe, nil
}

func isDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

// sidecarInterpreter prefers the sidecar's own virtual environment, then any Python.
func sidecarInterpreter(sidecarDir string) string {
	for _, rel := range []string{filepath.Join(".venv", "bin", "python"), filepath.Join(".venv", "Scripts", "python.exe"), filepath.Join("venv", "bin", "python")} {
		if p := filepath.Join(sidecarDir, rel); func() bool { st, err := os.Stat(p); return err == nil && !st.IsDir() }() {
			return p
		}
	}
	return platform.ResolvePython()
}

// migrateLegacyDataDir moves the data directory from before the rename (CA, vault salt,
// settings, audit log) to its current name, once. An existing current directory wins and nothing
// is ever deleted; the certificate keeps working under its new file names.
func migrateLegacyDataDir(legacy, current string) {
	if st, err := os.Stat(current); err == nil && st.IsDir() {
		return
	}
	if st, err := os.Stat(legacy); err != nil || !st.IsDir() {
		return
	}
	if err := os.Rename(legacy, current); err != nil {
		log.Printf("[CobwebLLM] Altes Datenverzeichnis %s konnte nicht nach %s verschoben werden: %v", legacy, current, err)
		return
	}
	for _, pair := range [][2]string{
		{"superfilter-ca.crt", "cobwebllm-ca.crt"}, //lint:allow-legacy-name
		{"superfilter-ca.key", "cobwebllm-ca.key"}, //lint:allow-legacy-name
		{"superfilter.log", "cobwebllm.log"},       //lint:allow-legacy-name
	} {
		_ = os.Rename(filepath.Join(current, pair[0]), filepath.Join(current, pair[1]))
	}
	log.Printf("[CobwebLLM] Datenverzeichnis von %s nach %s verschoben.", legacy, current)
}

// runRecovery is the Linux counterpart of CobwebLLM-Recovery.bat: it reports what it did, step by
// step, and leaves the program.
func runRecovery(onlyProxy bool, proxyAddr, uiAddr string) int {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		cfgDir = "."
	}
	opts := platform.RecoveryOptions{
		DataDir:         filepath.Join(cfgDir, "CobwebLLM"),
		ProxyAddr:       proxyAddr,
		UIBypassAddress: uiAddr,
		OnlyProxy:       onlyProxy,
		NoSystemd:       os.Getenv("COBWEBLLM_NO_SYSTEMD") == "1",
	}
	if !platform.RecoverSupported() {
		fmt.Println("Die Notfall-Wiederherstellung gibt es hier nicht: CobwebLLM-Recovery.bat bzw. reset_proxy.bat verwenden.")
		return 2 // on this platform the reference's own tools do the job
	}
	steps := platform.RecoverNormalOperation(opts)
	failed := false
	for i, s := range steps {
		mark := "OK  "
		if s.Failed {
			mark, failed = "FEHLER", true
		}
		fmt.Printf("[%d/%d] %s %s: %s\n", i+1, len(steps), mark, s.Title, s.Detail)
	}
	if failed {
		fmt.Println("\nEs gab Fehler — die Ausgabe oben nennt sie.")
		return 1
	}
	if !onlyProxy {
		fmt.Println("\nFERTIG. Alles läuft wieder ungefiltert.")
		fmt.Println("Zum erneuten Filtern: CobwebLLM starten und die Harness koppeln (Radar: \"Neu starten & koppeln\").")
	}
	fmt.Println("Offene Harness-Fenster und Terminals einmal schließen, damit keine alte Proxy-Umgebung mehr wirkt.")
	return 0
}
