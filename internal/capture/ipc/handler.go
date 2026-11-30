package ipc

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"cobwebllm/internal/audit"
	"cobwebllm/internal/core"
	"cobwebllm/internal/infer"
	"cobwebllm/internal/parser"
)

type Handler struct {
	Pipeline *core.Pipeline

	mu    sync.Mutex
	turns map[string]*core.TurnContext
}

func NewHandler(p *core.Pipeline) *Handler {
	return &Handler{Pipeline: p, turns: make(map[string]*core.TurnContext)}
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("/ipc/v1/filter_request", h.handleFilterRequest)
	mux.HandleFunc("/ipc/v1/rehydrate_text", h.handleRehydrateText)
	mux.HandleFunc("/ipc/v1/inspect_tool", h.handleInspectTool)
	mux.HandleFunc("/ipc/v1/complete_turn", h.handleCompleteTurn)
}

type filterReqPayload struct {
	Adapter     string          `json:"adapter"`
	HarnessName string          `json:"harness_name"`
	TargetURL   string          `json:"target_url"`
	Body        json.RawMessage `json:"body"`
}

func (h *Handler) handleFilterRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST erforderlich", http.StatusMethodNotAllowed)
		return
	}
	var req filterReqPayload
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Ungültiges JSON"})
		return
	}
	if h.Pipeline.IsBypassed() {
		writeJSON(w, http.StatusOK, map[string]interface{}{"is_llm": false, "bypassed": true, "body": req.Body})
		return
	}

	host, path := "custom-endpoint", "/v1/chat/completions"
	if u, err := url.Parse(req.TargetURL); err == nil && u.Host != "" {
		host = u.Host
		path = u.Path
	}
	adapter := req.Adapter
	if adapter == "" {
		adapter = "direct_ipc"
	}

	tc, err := h.Pipeline.ProcessIncomingRequest(r.Context(), adapter, req.HarnessName, "", 0, host, path, []byte(req.Body))
	if tc == nil && err == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"is_llm": false, "body": req.Body})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusGatewayTimeout, map[string]interface{}{"is_llm": true, "blocked": true, "reason": err.Error()})
		return
	}
	if tc.Outcome.Blocked {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{"is_llm": true, "blocked": true, "reason": tc.Outcome.BlockReason})
		return
	}

	turnID := newTurnID()
	h.mu.Lock()
	h.turns[turnID] = tc
	h.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"is_llm": true, "turn_id": turnID, "session_id": tc.SessionID,
		"blocked": false, "body": json.RawMessage(tc.Outcome.RewrittenBody), "cache": tc.Outcome.CacheStats,
	})
}

func (h *Handler) handleRehydrateText(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST erforderlich", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TurnID    string `json:"turn_id"`
		SessionID string `json:"session_id"`
		Text      string `json:"text"`
		JSONSafe  bool   `json:"json_safe"`
		IsFirst   bool   `json:"is_first"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Ungültiges JSON"})
		return
	}
	if h.Pipeline.IsBypassed() {
		writeJSON(w, http.StatusOK, map[string]interface{}{"text": req.Text})
		return
	}

	var tc *core.TurnContext
	if req.TurnID != "" {
		h.mu.Lock()
		tc = h.turns[req.TurnID]
		h.mu.Unlock()
	}

	sessionID := req.SessionID
	if tc != nil {
		sessionID = tc.SessionID
		if req.IsFirst {
			h.Pipeline.NotifyResponseStart(tc, true, 200)
		}
		if req.Text != "" {
			h.Pipeline.Bus.Publish("response_chunk_raw", map[string]interface{}{"delta": req.Text, "model_id": tc.Parsed.ModelID})
		}
	}

	vault := h.Pipeline.Vaults.Get(sessionID)
	var restored string
	if req.JSONSafe {
		restored, _ = vault.RehydrateJSONSafe(req.Text)
	} else {
		restored, _ = vault.RehydrateString(req.Text)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"text": restored})
}

func (h *Handler) handleInspectTool(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST erforderlich", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TurnID    string `json:"turn_id"`
		SessionID string `json:"session_id"`
		ModelID   string `json:"model_id"`
		ToolName  string `json:"tool_name"`
		Arguments string `json:"arguments"`
		RawFormat string `json:"raw_format"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Ungültiges JSON"})
		return
	}
	if req.RawFormat == "" {
		req.RawFormat = "json"
	}

	vault := h.Pipeline.Vaults.Get(req.SessionID)
	tcIn := infer.ToolCallInput{
		SessionID: req.SessionID, KVCacheKey: req.SessionID, ModelID: req.ModelID,
		ToolName: req.ToolName, Arguments: req.Arguments, RawFormat: req.RawFormat,
	}

	dec, _ := h.Pipeline.Engine.InspectToolCall(r.Context(), tcIn, vault)
	if dec != nil && dec.Allow && dec.RequiresConfirm {
		approved, _, note := h.Pipeline.ToolGate.RequestApproval(r.Context(), tcIn, dec)
		dec.Allow = approved
		if note != "" {
			dec.PolicyNote = note
		}
	}
	writeJSON(w, http.StatusOK, dec)
}

func (h *Handler) handleCompleteTurn(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST erforderlich", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TurnID         string                  `json:"turn_id"`
		FilteredOutput string                  `json:"filtered_output"`
		ToolCalls      []audit.ToolAuditRecord `json:"tool_calls"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Ungültiges JSON"})
		return
	}

	h.mu.Lock()
	tc := h.turns[req.TurnID]
	delete(h.turns, req.TurnID)
	h.mu.Unlock()

	if tc == nil {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	restoredOut, restored := tc.Vault.RehydrateString(req.FilteredOutput)
	h.Pipeline.FinalizeTurn(tc, &parser.ResponseSummary{
		FilteredOutputText: strings.TrimSpace(req.FilteredOutput),
		RestoredOutputText: restoredOut,
		ToolCalls:          req.ToolCalls,
		RestoredFindings:   restored,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func newTurnID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "turn-" + hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
