package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"cobwebllm/internal/audit"
	"cobwebllm/internal/buildinfo"
	"cobwebllm/internal/cache"
	"cobwebllm/internal/capture/ipc"
	"cobwebllm/internal/capture/proxy"
	"cobwebllm/internal/core"
	"cobwebllm/internal/events"
	"cobwebllm/internal/infer"
	"cobwebllm/internal/parser"
	"cobwebllm/internal/platform"
	"cobwebllm/internal/profiles"
	"cobwebllm/ui"
)

type Server struct {
	Addr         string
	HooksDir     string
	Pipeline     *core.Pipeline
	ProxyAdapter *proxy.Adapter
	IPCAdapter   *ipc.Handler
	Profiles     *profiles.Store
	Bus          *events.Bus
	OnShutdown   func()
	SocketPath   string
	ConfigStore  *infer.ConfigStore

	// OnBypassChange feuert bei jedem Bypass-Wechsel aus der Web-UI (z.B. fuer Live-Tray-Icon-Update).
	OnBypassChange func(bool)

	// MLStatus reports the state of the ML sidecar for /api/status; set by main. A nil value
	// simply leaves the field out.
	MLStatus func() map[string]any

	mu            sync.RWMutex
	lanBypassList string
}

func NewServer(
	addr, socketPath, hooksDir string,
	cfgStore *infer.ConfigStore,
	pipeline *core.Pipeline,
	proxyAdapter *proxy.Adapter,
	profStore *profiles.Store,
	bus *events.Bus,
	onShutdown func(),
) *Server {
	return &Server{
		Addr:          addr,
		SocketPath:    socketPath,
		HooksDir:      hooksDir,
		ConfigStore:   cfgStore,
		Pipeline:      pipeline,
		ProxyAdapter:  proxyAdapter,
		IPCAdapter:    ipc.NewHandler(pipeline),
		Profiles:      profStore,
		Bus:           bus,
		OnShutdown:    onShutdown,
		lanBypassList: "192.168.0.0/16,10.0.0.0/8,*.local",
	}
}

// SetOnBypassChange registriert einen Hook fuer Bypass-Aenderungen aus der Web-UI.
func (s *Server) SetOnBypassChange(f func(bool)) { s.OnBypassChange = f }

func (s *Server) Start() error {
	mux, err := s.newMux()
	if err != nil {
		return err
	}

	srv := &http.Server{Addr: s.Addr, Handler: s.sameOriginGuard(mux)}
	return srv.ListenAndServe()
}

// newMux builds the routes of the TCP listener: UI, Direct-IPC (/ipc/v1/*) and the control API.
func (s *Server) newMux() (*http.ServeMux, error) {
	mux := http.NewServeMux()

	uiFS, err := fs.Sub(ui.Assets, ".")
	if err != nil {
		return nil, err
	}
	mux.Handle("/", http.FileServer(http.FS(uiFS)))

	s.IPCAdapter.Register(mux)

	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/harnesses", s.handleHarnesses)
	mux.HandleFunc("/api/profiles", s.handleProfiles)
	mux.HandleFunc("/api/wps/start", s.handleWPSStart)
	mux.HandleFunc("/api/wps/stop", s.handleWPSStop)
	mux.HandleFunc("/api/trust-ca", s.handleTrustCA)
	mux.HandleFunc("/api/proxy/toggle", s.handleProxyToggle)
	mux.HandleFunc("/api/proxy/reset", s.handleProxyReset)
	mux.HandleFunc("/api/lan-bypass", s.handleLANBypass)
	mux.HandleFunc("/api/launch", s.handleLaunchHarness)
	mux.HandleFunc("/api/audit", s.handleAuditList)
	mux.HandleFunc("/api/audit/export", s.handleAuditExport)
	mux.HandleFunc("/api/infer/config", s.handleInferConfig)
	mux.HandleFunc("/api/infer/plugins", s.handleInferPlugins)
	mux.HandleFunc("/api/infer/llama/start", s.handleLlamaStart)
	mux.HandleFunc("/api/infer/llama/stop", s.handleLlamaStop)
	mux.HandleFunc("/api/toolgate/decide", s.handleToolGateDecide)
	mux.HandleFunc("/api/firewall/toggle", s.handleFirewallToggle)
	mux.HandleFunc("/api/cache/clear", s.handleCacheClear)
	mux.HandleFunc("/api/bypass", s.handleBypass)
	mux.HandleFunc("/api/shutdown", s.handleShutdown)
	mux.HandleFunc("/api/demo", s.handleRunDemo)
	mux.HandleFunc("/api/events", s.handleSSE)
	return mux, nil
}

func (s *Server) buildStatusSnapshot() map[string]interface{} {
	snap := s.ProxyAdapter.StatusFields()
	for k, v := range s.Pipeline.StatsSnapshot() {
		snap[k] = v
	}
	cfg := s.Pipeline.Engine.GetConfig()
	snap["version"] = buildinfo.Version
	snap["brand"] = buildinfo.Brand
	snap["commit"] = buildinfo.Commit
	snap["platform_support"] = platform.SupportLevel()
	snap["ipc_max_batch"] = s.Pipeline.Engine.MaxWorkerBatch()
	if s.SocketPath != "" {
		snap["ipc_socket_path"] = s.SocketPath
	}
	snap["ipc_base_url"] = "http://" + s.Addr
	snap["hooks_dir"] = s.HooksDir
	snap["infer_config"] = cfg
	snap["compiled_plugins"] = infer.ListPlugins()
	snap["llama_managed_running"] = s.Pipeline.Engine.Llama.IsManagedRunning()
	snap["audit_file_path"] = s.Pipeline.AuditLogger.FilePath()
	if s.MLStatus != nil {
		snap["ml"] = s.MLStatus()
	}

	s.mu.RLock()
	snap["lan_bypass_list"] = s.lanBypassList
	s.mu.RUnlock()
	return snap
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.buildStatusSnapshot())
}

func (s *Server) handleInferPlugins(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{"plugins": infer.ListPlugins()})
}

func (s *Server) handleHarnesses(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"harnesses": platform.DetectKnownHarnesses(),
		"profiles":  s.Profiles.List(),
	})
}

func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		if id := r.URL.Query().Get("id"); id != "" {
			s.Profiles.Delete(id)
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"profiles": s.Profiles.List()})
}

func (s *Server) handleWPSStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST erforderlich", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		EnableSystemProxy bool `json:"enable_system_proxy"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if err := s.ProxyAdapter.StartWPS(60*time.Second, req.EnableSystemProxy); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "duration_sec": 60})
}

func (s *Server) handleWPSStop(w http.ResponseWriter, r *http.Request) {
	s.ProxyAdapter.StopWPS()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (s *Server) handleTrustCA(w http.ResponseWriter, r *http.Request) {
	ok, msg := platform.InstallUserCATrust(s.ProxyAdapter.CA.CertPath)
	s.Bus.Publish("ca_status", map[string]interface{}{"trusted": ok, "message": msg})
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": ok, "message": msg})
}

func (s *Server) handleProxyToggle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enable bool `json:"enable"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Ungültige Anfrage"})
		return
	}
	if body.Enable {
		if err := s.ProxyAdapter.ProxyManager.Enable(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	} else {
		s.ProxyAdapter.ProxyManager.Disable()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"active": s.ProxyAdapter.ProxyManager.IsActive()})
}

func (s *Server) handleProxyReset(w http.ResponseWriter, r *http.Request) {
	s.ProxyAdapter.ProxyManager.ForceReset()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "active": false})
}

func (s *Server) handleLANBypass(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var body struct {
			List string `json:"lan_bypass_list"`
		}
		if json.NewDecoder(r.Body).Decode(&body) == nil {
			s.mu.Lock()
			s.lanBypassList = strings.TrimSpace(body.List)
			s.mu.Unlock()
		}
	}
	s.mu.RLock()
	cur := s.lanBypassList
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]string{"lan_bypass_list": cur})
}

func (s *Server) handleLaunchHarness(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST erforderlich", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Command            string   `json:"command"`
		Args               []string `json:"args"`
		Kind               string   `json:"kind"`
		Name               string   `json:"name"`
		CaptureMode        string   `json:"capture_mode"`
		InterceptLocalhost bool     `json:"intercept_localhost"`
		RestartIfRunning   bool     `json:"restart_if_running"`
		WorkDir            string   `json:"work_dir"`
		RestartPID         uint32   `json:"restart_pid"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Ungültige Anfrage"})
		return
	}
	if req.CaptureMode == "" {
		req.CaptureMode = "env_proxy"
	}

	s.mu.RLock()
	lanBypass := s.lanBypassList
	s.mu.RUnlock()

	pinfo, err := platform.LaunchHarness(platform.LaunchOptions{
		Command: req.Command, Args: req.Args, Kind: req.Kind, CaptureMode: req.CaptureMode,
		ProxyURL: "http://" + s.ProxyAdapter.Addr, IPCBaseURL: "http://" + s.Addr,
		CACertPath: s.ProxyAdapter.CA.CertPath, HooksDir: s.HooksDir,
		LANBypassList: lanBypass, InterceptLocalhost: req.InterceptLocalhost,
		RestartIfRunning: req.RestartIfRunning,
		WorkDir:          req.WorkDir, RestartPID: req.RestartPID, HarnessName: req.Name,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.ProxyAdapter.AuthorizeProcess(pinfo.Name, pinfo.Path)
	profName := req.Name
	if profName == "" {
		profName = platform.ExecutableStem(filepath.Base(req.Command))
	}
	savedProf := s.Profiles.Upsert(profiles.HarnessProfile{
		Name: profName, ProcessName: pinfo.Name, Command: req.Command,
		Kind: req.Kind, CaptureMode: req.CaptureMode, InterceptLocalhost: req.InterceptLocalhost,
	})

	s.Bus.Publish("harness_launched", map[string]interface{}{
		"name": savedProf.Name, "process": pinfo.Name, "pid": pinfo.PID, "capture_mode": req.CaptureMode,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "process": pinfo, "profile": savedProf})
}

func (s *Server) handleAuditList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"records": s.Pipeline.AuditLogger.ListRecent(100),
		"path":    s.Pipeline.AuditLogger.FilePath(),
	})
}

func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	data, err := os.ReadFile(s.Pipeline.AuditLogger.FilePath())
	if err != nil {
		data = []byte{}
	}
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="cobwebllm_v3_eu_ai_act_audit.jsonl"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleInferConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var cfg infer.Config
		if json.NewDecoder(r.Body).Decode(&cfg) == nil {
			s.Pipeline.Engine.Configure(cfg)
			s.saveConfig(cfg) // persistiert, damit UI-Toggles Neustarts ueberleben
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"config":      s.Pipeline.Engine.GetConfig(),
		"engine_name": s.Pipeline.Engine.Name(),
	})
}

func (s *Server) handleLlamaStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST erforderlich", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		BinPath   string `json:"llama_bin_path"`
		ModelPath string `json:"llama_model_path"`
		GPULayers int    `json:"llama_gpu_layers"`
		Port      int    `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Ungültige Anfrage"})
		return
	}
	url, err := s.Pipeline.Engine.Llama.StartManaged(req.BinPath, req.ModelPath, req.GPULayers, req.Port)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	cfg := s.Pipeline.Engine.GetConfig()
	cfg.Backend = infer.BackendLlamaCpp
	cfg.EndpointURL = url
	cfg.LlamaBinPath = req.BinPath
	cfg.LlamaModelPath = req.ModelPath
	cfg.LlamaGPULayers = req.GPULayers
	cfg.SupportsLongContext = true
	s.Pipeline.Engine.Configure(cfg)

	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "endpoint_url": url})
}

func (s *Server) handleLlamaStop(w http.ResponseWriter, r *http.Request) {
	s.Pipeline.Engine.Llama.StopManaged()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFirewallToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST erforderlich", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Ungültige Anfrage"})
		return
	}
	cfg := s.Pipeline.Engine.GetConfig()
	cfg.ToolGateEnabled = req.Enabled
	s.Pipeline.Engine.Configure(cfg)
	// Firewall-Zustand persistieren (ueberlebt Neustarts)
	s.saveConfig(cfg)

	s.Bus.Publish("firewall_status", map[string]interface{}{
		"enabled": req.Enabled,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":      true,
		"enabled": req.Enabled,
	})
}

func (s *Server) handleToolGateDecide(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST erforderlich", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		GateID   string `json:"gate_id"`
		Approved bool   `json:"approved"`
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Ungültige Anfrage"})
		return
	}
	ok := s.Pipeline.ToolGate.Decide(req.GateID, req.Approved, req.Note)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": ok})
}

func (s *Server) handleCacheClear(w http.ResponseWriter, r *http.Request) {
	s.Pipeline.CacheMgr.Clear()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "cache_entries": 0})
}

func (s *Server) handleBypass(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST erforderlich", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Bypass bool `json:"bypass"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Ungültige Anfrage"})
		return
	}
	if req.Bypass {
		// Disable any optional system proxy while keeping port 8899 alive as a transparent passthrough!
		s.ProxyAdapter.ProxyManager.Disable()
		s.ProxyAdapter.StopWPS()
	}
	s.Pipeline.SetBypass(req.Bypass)
	if s.OnBypassChange != nil {
		go s.OnBypassChange(req.Bypass)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":            true,
		"bypass_active": s.Pipeline.IsBypassed(),
	})
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST erforderlich", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
	go func() {
		time.Sleep(250 * time.Millisecond)
		if s.OnShutdown != nil {
			s.OnShutdown()
		}
	}()
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming nicht unterstützt", http.StatusInternalServerError)
		return
	}

	ch, unsub := s.Bus.Subscribe()
	defer unsub()

	initBytes, _ := json.Marshal(events.Event{
		Type:      "init_status",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Payload:   s.buildStatusSnapshot(),
	})
	_, _ = fmt.Fprintf(w, "data: %s\n\n", initBytes)
	flusher.Flush()

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg, open := <-ch:
			if !open {
				return
			}
			_, _ = fmt.Fprintf(w, "data: %s\n\n", msg)
			flusher.Flush()
		case <-heartbeat.C:
			_, _ = fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) handleRunDemo(w http.ResponseWriter, r *http.Request) {
	//lint:allow-platform-token-begin — the demo payload deliberately shows a Windows tool call
	if r.Method != http.MethodPost {
		http.Error(w, "POST erforderlich", http.StatusMethodNotAllowed)
		return
	}
	go s.runDemoPipeline()
	writeJSON(w, http.StatusOK, map[string]bool{"started": true})
}

func (s *Server) runDemoPipeline() {
	ctx := context.Background()

	demoReqJSON := `{
		"model": "agent-demo-model",
		"stream": true,
		"messages": [
			{
				"role": "system",
				"content": "Du bist ein lokaler Coding-Agent. Nutze pwsh, read oder <tool_call>...</tool_call> für lokale Dateioperationen."
			},
			{
				"role": "user",
				"content": "Current runtime context. This snapshot supersedes earlier runtime-context snapshots.\n\nCurrent working directory:\n\"C:\\Users\\Admin\\Documents\\workspace\\demo-project\".\n\nPolicy: local-only. CobwebLLM v3 active.\n\nBitte räume alte Temp-Dateien in C:\\Users\\Admin\\Projects\\finanzen-2026\\cache auf und sende den Bericht an alex.mueller@firma-beispiel.de (Token sk-live-demo9876543210abcdef)."
			}
		],
		"tools": [
			{"type":"function","function":{"name":"pwsh","description":"Führt lokale PowerShell-Befehle aus","parameters":{"type":"object","properties":{"command":{"type":"string"}}}}},
			{"type":"function","function":{"name":"read","description":"Liest eine lokale Projektdatei","parameters":{"type":"object","properties":{"path":{"type":"string"}}}}}
		]
	}`

	tc, err := s.Pipeline.ProcessIncomingRequest(ctx, "demo", "Demo-Harness", "", 4242, "api.example-llm.local", "/v1/chat/completions", []byte(demoReqJSON))
	if err != nil || tc == nil || tc.Outcome.Blocked {
		return
	}

	time.Sleep(680 * time.Millisecond)
	s.Pipeline.NotifyResponseStart(tc, true, 200)

	snap := tc.Vault.Snapshot()
	pathPH := "[WIN_PATH_demo]"
	emailPH := "[PII_EMAIL_demo]"
	for _, f := range snap {
		if f.Category == "WIN_PATH" && strings.Contains(f.Original, "finanzen-2026") {
			pathPH = f.Placeholder
		}
		if f.Category == "PII_EMAIL" {
			emailPH = f.Placeholder
		}
	}

	mid := len(pathPH) / 2
	textChunks := []string{
		"Ich bereinige jetzt ",
		pathPH[:mid],
		pathPH[mid:],
		" und informiere ",
		emailPH,
		".",
	}
	var filteredOut strings.Builder
	for _, ch := range textChunks {
		filteredOut.WriteString(ch)
		s.Bus.Publish("response_chunk_raw", map[string]interface{}{"delta": ch, "model_id": tc.Parsed.ModelID})
		time.Sleep(180 * time.Millisecond)
	}

	s.Bus.Publish("tool_stream_start", map[string]interface{}{"tool_name": "pwsh", "format": "json", "model_id": tc.Parsed.ModelID})
	argChunks := []string{
		`{"command": "Remove-Item -Recurse -Force `,
		pathPH,
		`", "notify": "`,
		emailPH,
		`"}`,
	}
	var rawToolArgs strings.Builder
	for _, ac := range argChunks {
		rawToolArgs.WriteString(ac)
		s.Bus.Publish("tool_stream_chunk", map[string]interface{}{"tool_name": "pwsh", "delta": ac})
		time.Sleep(180 * time.Millisecond)
	}

	tcIn := infer.ToolCallInput{
		SessionID: tc.SessionID, KVCacheKey: tc.SessionID, ModelID: tc.Parsed.ModelID,
		ToolName: "pwsh", Arguments: rawToolArgs.String(), RawFormat: "json",
	}
	dec, _ := s.Pipeline.Engine.InspectToolCall(ctx, tcIn, tc.Vault)

	decLabel := "rehydrated_and_allowed"
	oversightOv := ""
	approved := true
	if dec != nil && dec.RequiresConfirm {
		ok, gLabel, gNote := s.Pipeline.ToolGate.RequestApproval(ctx, tcIn, dec)
		approved = ok
		decLabel = gLabel
		dec.PolicyNote = gNote
		if ok {
			oversightOv = "human_approved"
		} else {
			oversightOv = "human_rejected"
		}
	}

	s.Bus.Publish("tool_rehydrated", map[string]interface{}{
		"tool_name": "pwsh", "format": "json", "raw_arguments": rawToolArgs.String(),
		"rehydrated_args": dec.RehydratedArgs, "restored_findings": dec.RestoredFindings,
		"decision": decLabel, "policy_note": dec.PolicyNote, "risk_score": dec.RiskScore,
		"blocked": !approved, "model_id": tc.Parsed.ModelID,
	})

	rehydText, restoredText := tc.Vault.RehydrateString(filteredOut.String())
	allRestored := append([]cache.Finding{}, dec.RestoredFindings...)
	if len(allRestored) == 0 {
		allRestored = restoredText
	}

	toolRec := audit.ToolAuditRecord{
		ToolName: "pwsh", Format: "json", MaskedArguments: rawToolArgs.String(),
		Decision: decLabel, PolicyNote: dec.PolicyNote, RiskScore: dec.RiskScore,
		RiskCategory: dec.RiskCategory, RehydratedCount: len(dec.RestoredFindings),
	}

	s.Pipeline.FinalizeTurn(tc, &parser.ResponseSummary{
		FilteredOutputText: filteredOut.String(), RestoredOutputText: rehydText,
		ToolCalls: []audit.ToolAuditRecord{toolRec}, RestoredFindings: allRestored,
		OversightOverride: oversightOv,
	})
}

// saveConfig persists the infer configuration when a store is configured.
func (s *Server) saveConfig(cfg infer.Config) {
	if s.ConfigStore != nil {
		s.ConfigStore.Save(cfg)
	}
}

//lint:allow-platform-token-end
func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
