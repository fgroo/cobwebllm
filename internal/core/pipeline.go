package core

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cobwebllm/internal/audit"
	"cobwebllm/internal/cache"
	"cobwebllm/internal/events"
	"cobwebllm/internal/infer"
	"cobwebllm/internal/parser"
)

type TurnContext struct {
	SessionID      string
	TraceID        string
	ParentEventID  string
	TurnIndex      int
	CaptureAdapter string
	HarnessName    string
	HarnessPath    string
	PID            uint32
	HostOnly       string
	StartTime      time.Time
	ForwardTime    time.Time
	FirstByteTime  time.Time
	Parsed         *parser.ParsedRequest
	Outcome        *parser.FilterOutcome
	Vault          *cache.TokenVault
}

type Pipeline struct {
	CacheMgr    *cache.Manager
	Engine      *infer.HybridEngine
	Vaults      *cache.VaultStore
	AuditLogger *audit.Logger
	Bus         *events.Bus
	ToolGate    *ToolGate
	bypassed    atomic.Bool

	mu               sync.RWMutex
	lastSchemaHash   string
	totalIntercepted int
	activeHarness    string
	activeAdapter    string
}

func NewPipeline(
	cacheMgr *cache.Manager,
	engine *infer.HybridEngine,
	vaults *cache.VaultStore,
	auditLogger *audit.Logger,
	bus *events.Bus,
) *Pipeline {
	return &Pipeline{
		CacheMgr:    cacheMgr,
		Engine:      engine,
		Vaults:      vaults,
		AuditLogger: auditLogger,
		Bus:         bus,
		ToolGate:    NewToolGate(bus, 60*time.Second),
	}
}

// SetBypass switches CobwebLLM between active filtering and pure unfiltered passthrough.
// While bypassed, port 8899 and IPC remain alive so all running harnesses continue without errors!
func (p *Pipeline) SetBypass(on bool) {
	p.bypassed.Store(on)
	if on {
		p.CacheMgr.Clear()
		p.Vaults.ClearAll()
		p.Engine.Llama.StopManaged()
	}
	p.Bus.Publish("bypass_status", map[string]interface{}{
		"bypass_active": on,
	})
}

func (p *Pipeline) IsBypassed() bool {
	return p.bypassed.Load()
}

func (p *Pipeline) StatsSnapshot() map[string]interface{} {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return map[string]interface{}{
		"total_intercepted": p.totalIntercepted,
		"active_harness":    p.activeHarness,
		"active_adapter":    p.activeAdapter,
		"cache_entries":     p.CacheMgr.Len(),
		"engine_name":       p.Engine.Name(),
		"bypass_active":     p.bypassed.Load(),
	}
}

func (p *Pipeline) ProcessIncomingRequest(
	ctx context.Context,
	adapterName string,
	harnessName, harnessPath string,
	pid uint32,
	host, path string,
	rawBody []byte,
) (*TurnContext, error) {

	parsed, err := parser.ParseRequest(host, path, rawBody)
	if err != nil || parsed == nil || !parsed.IsLLM {
		return nil, nil
	}

	hostOnly := host
	if h, _, serr := net.SplitHostPort(host); serr == nil {
		hostOnly = h
	}
	if harnessName == "" {
		harnessName = "lokaler-client"
	}

	sessionID := fmt.Sprintf("%s::%s", strings.ToLower(harnessName), parsed.ModelID)
	vault := p.Vaults.Get(sessionID)
	traceID, parentID, turnIdx := p.AuditLogger.NextTraceLink(sessionID)

	p.mu.Lock()
	schemaChanged := p.lastSchemaHash != parsed.Schema.SignatureHash
	if schemaChanged {
		p.lastSchemaHash = parsed.Schema.SignatureHash
	}
	p.totalIntercepted++
	p.activeHarness = harnessName
	p.activeAdapter = adapterName
	p.mu.Unlock()

	tc := &TurnContext{
		SessionID: sessionID, TraceID: traceID, ParentEventID: parentID, TurnIndex: turnIdx,
		CaptureAdapter: adapterName, HarnessName: harnessName, HarnessPath: harnessPath,
		PID: pid, HostOnly: hostOnly, StartTime: time.Now().UTC(), Parsed: parsed, Vault: vault,
	}

	p.Bus.Publish("schema_detected", map[string]interface{}{
		"schema": parsed.Schema, "changed": schemaChanged, "harness": harnessName, "adapter": adapterName, "pid": pid,
	})

	p.Bus.Publish("request_raw", map[string]interface{}{
		"direction":            "user_to_agent",
		"capture_adapter":      adapterName,
		"harness":              harnessName,
		"harness_path":         harnessPath,
		"pid":                  pid,
		"model_id":             parsed.ModelID,
		"protocol":             string(parsed.Protocol),
		"endpoint":             parsed.Endpoint,
		"role":                 parsed.LatestRole,
		"untrusted_tool_input": parsed.UntrustedToolInput,
		"raw_text":             parsed.RawInputText,
		"stream":               parsed.Stream,
		"trace_id":             traceID,
		"turn_index":           turnIdx,
	})

	outcome, ferr := parser.ApplyCachedFilter(ctx, parsed, p.CacheMgr, p.Engine, vault, sessionID)
	tc.Outcome = outcome
	tc.ForwardTime = time.Now().UTC()

	if ferr != nil {
		errMsg := fmt.Sprintf("Klassifizierung abgebrochen: %v", ferr)
		p.Bus.Publish("request_error", map[string]interface{}{
			"stage": "filter", "message": errMsg, "cache_stats": outcome.CacheStats, "model_id": parsed.ModelID,
		})
		p.RecordError(tc, "timeout_abort", errMsg)
		return tc, ferr
	}

	if outcome.Blocked {
		p.Bus.Publish("request_error", map[string]interface{}{
			"stage": "blocked", "message": "Blockiert: " + outcome.BlockReason, "cache_stats": outcome.CacheStats, "model_id": parsed.ModelID,
		})
		p.RecordError(tc, "blocked_policy", outcome.BlockReason)
		return tc, nil
	}

	p.Bus.Publish("request_filtered", map[string]interface{}{
		"direction":       "user_to_agent",
		"capture_adapter": adapterName,
		"raw_text":        parsed.RawInputText,
		"filtered_text":   outcome.FilteredPreview,
		"findings":        outcome.Findings,
		"vault":           vault.Snapshot(),
		"engine":          outcome.EngineName,
		"cache_stats":     outcome.CacheStats,
		"used_fallback":   outcome.UsedFallback,
		"fallback_error":  outcome.FallbackError,
		"endpoint":        parsed.Endpoint,
		"model_id":        parsed.ModelID,
		"forwarded":       true,
	})

	return tc, nil
}

func (p *Pipeline) NewStreamProcessor(tc *TurnContext) *parser.StreamProcessor {
	return &parser.StreamProcessor{
		Protocol: tc.Parsed.Protocol, Schema: tc.Parsed.Schema, SessionID: tc.SessionID,
		ModelID: tc.Parsed.ModelID, Engine: p.Engine, Vault: tc.Vault, Bus: p.Bus,
		ToolGate: p.ToolGate.RequestApproval,
	}
}

func (p *Pipeline) NotifyResponseStart(tc *TurnContext, isSSE bool, statusCode int) {
	tc.FirstByteTime = time.Now().UTC()
	ttftMs := int64(0)
	if !tc.ForwardTime.IsZero() {
		ttftMs = tc.FirstByteTime.Sub(tc.ForwardTime).Milliseconds()
	}
	p.Bus.Publish("response_start", map[string]interface{}{
		"direction": "agent_to_user",
		"model_id":  tc.Parsed.ModelID,
		"protocol":  string(tc.Parsed.Protocol),
		"endpoint":  tc.Parsed.Endpoint,
		"is_sse":    isSSE,
		"status":    statusCode,
		"ttft_ms":   ttftMs,
	})
}

func (p *Pipeline) FinalizeTurn(tc *TurnContext, sum *parser.ResponseSummary) {
	if sum == nil {
		sum = &parser.ResponseSummary{}
	}
	endTime := time.Now().UTC()
	durationMs := endTime.Sub(tc.StartTime).Milliseconds()
	ttftMs := int64(0)
	if !tc.FirstByteTime.IsZero() && !tc.ForwardTime.IsZero() {
		ttftMs = tc.FirstByteTime.Sub(tc.ForwardTime).Milliseconds()
	}

	p.Bus.Publish("response_complete", map[string]interface{}{
		"direction":         "agent_to_user",
		"model_id":          tc.Parsed.ModelID,
		"filtered_output":   sum.FilteredOutputText,
		"restored_output":   sum.RestoredOutputText,
		"restored_findings": sum.RestoredFindings,
		"tool_calls":        sum.ToolCalls,
		"forwarded_to_tool": len(sum.ToolCalls) > 0,
		"ttft_ms":           ttftMs,
		"duration_ms":       durationMs,
	})

	redCounts := make(map[string]int)
	for _, f := range tc.Outcome.Findings {
		redCounts[f.Category]++
	}

	oversight := "auto_policy"
	errState := ""
	if tc.Outcome.UsedFallback {
		oversight = "fallback_prescan"
		errState = tc.Outcome.FallbackError
	}
	if sum.OversightOverride != "" {
		oversight = sum.OversightOverride
	}

	rec, err := p.AuditLogger.Append(tc.SessionID, audit.AuditRecord{
		TraceID:            tc.TraceID,
		ParentEventID:      tc.ParentEventID,
		TurnIndex:          tc.TurnIndex,
		CaptureAdapter:     tc.CaptureAdapter,
		TimestampStart:     tc.StartTime.Format(time.RFC3339),
		TimestampEnd:       endTime.Format(time.RFC3339),
		TTFTMs:             ttftMs,
		DurationMs:         durationMs,
		HarnessProcess:     tc.HarnessName,
		Protocol:           string(tc.Parsed.Protocol),
		EndpointHost:       tc.HostOnly,
		ModelID:            tc.Parsed.ModelID,
		PolicyVersion:      tc.Outcome.EngineName,
		SystemPromptSHA256: tc.Parsed.Schema.SystemPromptSHA256,
		DeclaredTools:      tc.Parsed.Schema.ToolNames(),
		InputRole:          tc.Parsed.LatestRole,
		UntrustedToolInput: tc.Parsed.UntrustedToolInput,
		InputSHA256:        audit.HashText(tc.Parsed.RawInputText),
		FilteredInput:      tc.Outcome.FilteredPreview,
		FilteredOutput:     sum.FilteredOutputText,
		RedactionSummary:   redCounts,
		ToolCalls:          sum.ToolCalls,
		RehydratedCount:    len(sum.RestoredFindings),
		CacheStats: audit.CacheAuditStats{
			RawParagraphs:   tc.Outcome.CacheStats.RawParagraphs,
			TotalBlocks:     tc.Outcome.CacheStats.TotalBlocks,
			CachedBlocks:    tc.Outcome.CacheStats.CachedBlocks,
			FastPathBlocks:  tc.Outcome.CacheStats.FastPathBlocks,
			EvaluatedBlocks: tc.Outcome.CacheStats.EvaluatedBlocks,
			PreScanHits:     tc.Outcome.CacheStats.PreScanHits,
			FilterMs:        tc.Outcome.CacheStats.FilterMs,
		},
		OversightStatus: oversight,
		ErrorState:      errState,
	})
	if err == nil {
		p.Bus.Publish("audit_appended", rec)
	}
}

func (p *Pipeline) RecordError(tc *TurnContext, oversight, errMsg string) {
	if tc == nil || tc.Parsed == nil {
		return
	}
	endTime := time.Now().UTC()
	var cs audit.CacheAuditStats
	filteredIn := ""
	engineName := p.Engine.Name()
	if tc.Outcome != nil {
		filteredIn = tc.Outcome.FilteredPreview
		if tc.Outcome.EngineName != "" {
			engineName = tc.Outcome.EngineName
		}
		cs = audit.CacheAuditStats{
			RawParagraphs:   tc.Outcome.CacheStats.RawParagraphs,
			TotalBlocks:     tc.Outcome.CacheStats.TotalBlocks,
			CachedBlocks:    tc.Outcome.CacheStats.CachedBlocks,
			FastPathBlocks:  tc.Outcome.CacheStats.FastPathBlocks,
			EvaluatedBlocks: tc.Outcome.CacheStats.EvaluatedBlocks,
			PreScanHits:     tc.Outcome.CacheStats.PreScanHits,
			FilterMs:        tc.Outcome.CacheStats.FilterMs,
		}
	}
	rec, err := p.AuditLogger.Append(tc.SessionID, audit.AuditRecord{
		TraceID:            tc.TraceID,
		ParentEventID:      tc.ParentEventID,
		TurnIndex:          tc.TurnIndex,
		CaptureAdapter:     tc.CaptureAdapter,
		TimestampStart:     tc.StartTime.Format(time.RFC3339),
		TimestampEnd:       endTime.Format(time.RFC3339),
		DurationMs:         endTime.Sub(tc.StartTime).Milliseconds(),
		HarnessProcess:     tc.HarnessName,
		Protocol:           string(tc.Parsed.Protocol),
		EndpointHost:       tc.HostOnly,
		ModelID:            tc.Parsed.ModelID,
		PolicyVersion:      engineName,
		SystemPromptSHA256: tc.Parsed.Schema.SystemPromptSHA256,
		DeclaredTools:      tc.Parsed.Schema.ToolNames(),
		InputRole:          tc.Parsed.LatestRole,
		UntrustedToolInput: tc.Parsed.UntrustedToolInput,
		InputSHA256:        audit.HashText(tc.Parsed.RawInputText),
		FilteredInput:      filteredIn,
		OversightStatus:    oversight,
		ErrorState:         errMsg,
		CacheStats:         cs,
	})
	if err == nil {
		p.Bus.Publish("audit_appended", rec)
	}
}
