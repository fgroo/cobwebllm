package infer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"cobwebllm/internal/cache"
)

// HybridEngine combines:
//  1. <0.2ms deterministic Go Pre-Scan
//  2. Built-in backends (pre_scan, llama_cpp, ipc_worker)
//  3. ANY drop-in compile-time plugin registered via plugins/ -> infer.RegisterPlugin(...)!
type HybridEngine struct {
	mu      sync.RWMutex
	cfg     Config
	client  *http.Client
	PreScan *PreScanEngine
	Llama   *LlamaCppClient

	activePluginID string
	activePlugin   Engine

	v1SpansUnsupp     bool
	batchUnsupp       bool
	toolInspectUnsupp bool
}

func NewHybridEngine(initial Config) *HybridEngine {
	if initial.Backend == "" {
		if initial.EndpointURL != "" {
			initial.Backend = BackendIPCWorker
		} else {
			initial.Backend = BackendPreScan
		}
	}
	if initial.TimeoutSec <= 0 {
		initial.TimeoutSec = 15
	}
	if initial.FailMode == "" {
		initial.FailMode = FailOpen
	}
	if initial.ToolRiskThreshold <= 0 {
		initial.ToolRiskThreshold = 0.70
	}
	if initial.CategoryThresholds == nil {
		initial.CategoryThresholds = map[string]float64{
			"SECRET_KEY":   0.30,
			"PII_IBAN":     0.35,
			"PII_EMAIL":    0.35,
			"WIN_PATH":     0.35,
			"PERSON":       0.55,
			"ORG":          0.60,
			"LINUX_PATH":   0.40,
			"PII_PASSWORD": 0.45,
		}
	}

	e := &HybridEngine{
		cfg:     initial,
		client:  &http.Client{Timeout: time.Duration(initial.TimeoutSec) * time.Second},
		PreScan: NewPreScanEngine(),
		Llama:   NewLlamaCppClient(),
	}
	e.reloadPluginLocked()
	return e
}

func (e *HybridEngine) Configure(cfg Config) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if cfg.EndpointURL != e.cfg.EndpointURL || cfg.Backend != e.cfg.Backend {
		e.v1SpansUnsupp = false
		e.batchUnsupp = false
		e.toolInspectUnsupp = false
	}
	if cfg.Backend == "" {
		cfg.Backend = e.cfg.Backend
	}
	if cfg.TimeoutSec < 2 || cfg.TimeoutSec > 120 {
		cfg.TimeoutSec = e.cfg.TimeoutSec
	}
	if cfg.FailMode != FailOpen && cfg.FailMode != FailClosed {
		cfg.FailMode = e.cfg.FailMode
	}
	if cfg.ToolRiskThreshold <= 0 || cfg.ToolRiskThreshold > 1 {
		cfg.ToolRiskThreshold = e.cfg.ToolRiskThreshold
	}
	if cfg.CategoryThresholds == nil {
		cfg.CategoryThresholds = e.cfg.CategoryThresholds
	}
	if cfg.Backend == BackendLlamaCpp {
		cfg.SupportsLongContext = true
	}

	e.cfg = cfg
	e.client = &http.Client{Timeout: time.Duration(cfg.TimeoutSec) * time.Second}
	e.reloadPluginLocked()
}

func (e *HybridEngine) reloadPluginLocked() {
	id := string(e.cfg.Backend)
	// Close any previous compile-time plugin cleanly before switching
	if e.activePlugin != nil {
		if cl, ok := e.activePlugin.(Closer); ok {
			_ = cl.Close()
		}
		e.activePlugin = nil
		e.activePluginID = ""
	}
	if HasPlugin(id) {
		if inst, err := BuildPlugin(id, e.cfg); err == nil && inst != nil {
			e.activePlugin = inst
			e.activePluginID = id
		}
	}
}

func (e *HybridEngine) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.activePlugin != nil {
		if cl, ok := e.activePlugin.(Closer); ok {
			_ = cl.Close()
		}
		e.activePlugin = nil
		e.activePluginID = ""
	}
	e.Llama.StopManaged()
}

func (e *HybridEngine) GetConfig() Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := e.cfg
	if cp.CategoryThresholds != nil {
		m := make(map[string]float64, len(cp.CategoryThresholds))
		for k, v := range cp.CategoryThresholds {
			m[k] = v
		}
		cp.CategoryThresholds = m
	}
	return cp
}

// MaxWorkerBatch reports the per-request block budget for the external worker.
func (e *HybridEngine) MaxWorkerBatch() int { return workerBatchSize }

func (e *HybridEngine) Name() string {
	e.mu.RLock()
	pl := e.activePlugin
	cfg := e.cfg
	e.mu.RUnlock()

	if pl != nil {
		return "plugin:" + pl.Name()
	}
	switch cfg.Backend {
	case BackendLlamaCpp:
		return "llama.cpp:" + cfg.EndpointURL
	case BackendIPCWorker:
		if cfg.EndpointURL != "" {
			return "ipc-worker:" + cfg.EndpointURL
		}
		return e.PreScan.Name()
	default:
		return e.PreScan.Name()
	}
}

func (e *HybridEngine) SupportsLongContext() bool {
	e.mu.RLock()
	pl := e.activePlugin
	cfg := e.cfg
	e.mu.RUnlock()

	if pl != nil {
		return pl.SupportsLongContext()
	}
	return cfg.SupportsLongContext || cfg.Backend == BackendLlamaCpp || cfg.Backend == BackendPreScan
}

func (e *HybridEngine) FilterRequest(ctx context.Context, input RequestInput, vault *cache.TokenVault) (*FilterResult, error) {
	out, err := e.FilterBatch(ctx, []RequestInput{input}, vault)
	if err != nil {
		return nil, err
	}
	return out[0], nil
}

func (e *HybridEngine) FilterBatch(ctx context.Context, inputs []RequestInput, vault *cache.TokenVault) ([]*FilterResult, error) {
	if len(inputs) == 0 {
		return nil, nil
	}
	e.mu.RLock()
	cfg := e.cfg
	pl := e.activePlugin
	cli := e.client
	e.mu.RUnlock()

	// Step 1: Ultra-fast Go Pre-Scan (<0.2 ms)
	preResults := make([]*FilterResult, len(inputs))
	nextInputs := make([]RequestInput, len(inputs))
	for i, in := range inputs {
		if cfg.EnablePreScan || (pl == nil && (cfg.Backend == BackendPreScan || cfg.EndpointURL == "")) {
			pr, _ := e.PreScan.FilterRequest(ctx, in, vault)
			preResults[i] = pr
			in.Text = pr.FilteredText
		} else {
			preResults[i] = &FilterResult{FilteredText: in.Text, Action: "allow", EngineName: "none"}
		}
		nextInputs[i] = in
	}

	// Step 2P: Compiled-In Go Plugin (e.g. drop-in llama.cpp / Rust FFI plugin inside plugins/)
	if pl != nil {
		plRes, err := pl.FilterBatch(ctx, nextInputs, vault)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			out := make([]*FilterResult, len(preResults))
			for i := range preResults {
				out[i] = e.applyFailure(preResults[i], cfg, err)
			}
			return out, nil
		}
		out := make([]*FilterResult, len(preResults))
		for i := range preResults {
			if i < len(plRes) {
				out[i] = mergeResults(preResults[i], plRes[i])
			} else {
				out[i] = preResults[i]
			}
		}
		return out, nil
	}

	if cfg.Backend == BackendPreScan || strings.TrimSpace(cfg.EndpointURL) == "" {
		return preResults, nil
	}

	// Step 2A: Native llama-server Backend (GBNF + Prefix KV-Cache)
	if cfg.Backend == BackendLlamaCpp {
		out := make([]*FilterResult, len(nextInputs))
		for i, in := range nextInputs {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			lres, err := e.Llama.ClassifySpans(ctx, cli, cfg.EndpointURL, in, vault, cfg.CategoryThresholds)
			if err != nil {
				out[i] = e.applyFailure(preResults[i], cfg, err)
				for j := i + 1; j < len(nextInputs); j++ {
					out[j] = e.applyFailure(preResults[j], cfg, err)
				}
				break
			}
			out[i] = mergeResults(preResults[i], lres)
		}
		return out, nil
	}

	// Step 2B: External IPC Worker (External worker /v1/filter_spans or /classify_batch).
	// Only the newest blocks go to the worker (maxWorkerBatch); older ones keep the Go pre-scan
	// result instead of the whole request running into the timeout.
	startIdx := budgetStart(len(nextInputs))
	workerResults, err := e.callIPCWorkerBatch(ctx, cfg, nextInputs[startIdx:], vault)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		out := make([]*FilterResult, len(preResults))
		for i := range preResults {
			out[i] = e.applyFailure(preResults[i], cfg, err)
		}
		return out, nil
	}

	out := make([]*FilterResult, len(preResults))
	for i := range preResults {
		out[i] = preResults[i]
	}
	for i := range workerResults {
		out[startIdx+i] = mergeResults(preResults[startIdx+i], workerResults[i])
	}
	return out, nil
}

type ipcSpan struct {
	Start      int     `json:"start"`
	End        int     `json:"end"`
	Text       string  `json:"text"`
	Category   string  `json:"category"`
	Confidence float64 `json:"confidence"`
}

type ipcSingleResp struct {
	Spans        []ipcSpan `json:"spans"`
	Blocked      bool      `json:"blocked"`
	BlockReason  string    `json:"block_reason"`
	Action       string    `json:"action"`
	RiskScore    float64   `json:"risk_score"`
	RiskCategory string    `json:"risk_category"`
	ModelName    string    `json:"model_name"`
}

type ipcBatchReq struct {
	Items []RequestInput `json:"items"`
}

type ipcBatchResp struct {
	Results   []ipcSingleResp `json:"results"`
	ModelName string          `json:"model_name"`
}

func (e *HybridEngine) callIPCWorkerBatch(ctx context.Context, cfg Config, inputs []RequestInput, vault *cache.TokenVault) ([]*FilterResult, error) {
	e.mu.RLock()
	cli := e.client
	skipV1 := e.v1SpansUnsupp
	skipBatch := e.batchUnsupp
	e.mu.RUnlock()

	base := strings.TrimRight(cfg.EndpointURL, "/")

	if !skipV1 && !strings.HasSuffix(base, "/classify") {
		u := deriveWorkerPath(base, "/v1/filter_spans")
		if res, code, err := postBatchJSON(ctx, cli, u, inputs); err == nil && len(res.Results) == len(inputs) {
			return convertBatchResp(inputs, res, vault, cfg.CategoryThresholds), nil
		} else if code == http.StatusNotFound || code == http.StatusMethodNotAllowed {
			e.mu.Lock()
			e.v1SpansUnsupp = true
			e.mu.Unlock()
		} else if err != nil {
			return nil, err
		}
	}

	if !skipBatch && len(inputs) > 1 {
		u := deriveWorkerPath(base, "/classify_batch")
		if res, code, err := postBatchJSON(ctx, cli, u, inputs); err == nil && len(res.Results) == len(inputs) {
			return convertBatchResp(inputs, res, vault, cfg.CategoryThresholds), nil
		} else if code == http.StatusNotFound || code == http.StatusMethodNotAllowed {
			e.mu.Lock()
			e.batchUnsupp = true
			e.mu.Unlock()
		} else if err != nil {
			return nil, err
		}
	}

	singleURL := base
	if !strings.HasSuffix(singleURL, "/classify") && !strings.HasSuffix(singleURL, "/filter_spans") {
		singleURL = base + "/classify"
	}
	out := make([]*FilterResult, len(inputs))
	for i, in := range inputs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		sr, err := postSingleJSON(ctx, cli, singleURL, in)
		if err != nil {
			return nil, err
		}
		out[i] = convertSingleResp(in.Text, sr, "", vault, cfg.CategoryThresholds)
	}
	return out, nil
}

func (e *HybridEngine) RehydrateResponse(ctx context.Context, text string, vault *cache.TokenVault) (*RehydrateResult, error) {
	return e.PreScan.RehydrateResponse(ctx, text, vault)
}

type ipcToolResp struct {
	Allow        bool    `json:"allow"`
	Action       string  `json:"action"`
	RiskScore    float64 `json:"risk_score"`
	RiskCategory string  `json:"risk_category"`
	BlockReason  string  `json:"block_reason"`
	PolicyNote   string  `json:"policy_note"`
}

func (e *HybridEngine) InspectToolCall(ctx context.Context, tc ToolCallInput, vault *cache.TokenVault) (*ToolDecision, error) {
	dec, err := e.PreScan.InspectToolCall(ctx, tc, vault)
	if err != nil {
		return dec, err
	}

	e.mu.RLock()
	cfg := e.cfg
	pl := e.activePlugin
	cli := e.client
	skipTool := e.toolInspectUnsupp
	e.mu.RUnlock()

	// Compiled-In Go Plugin tool inspection
	if pl != nil {
		if pdec, perr := pl.InspectToolCall(ctx, tc, vault); perr == nil && pdec != nil {
			if pdec.RiskScore > dec.RiskScore {
				dec.RiskScore = pdec.RiskScore
				dec.RiskCategory = pdec.RiskCategory
				if pdec.PolicyNote != "" {
					dec.PolicyNote = pdec.PolicyNote
				}
			}
			if !pdec.Allow || strings.EqualFold(pdec.Action, "block") {
				dec.Allow = false
				dec.Action = "block"
				dec.BlockReason = pdec.BlockReason
			} else if pdec.RequiresConfirm || strings.EqualFold(pdec.Action, "confirm") {
				dec.Action = "confirm"
				dec.RequiresConfirm = true
			}
		}
	} else if cfg.Backend == BackendLlamaCpp && strings.TrimSpace(cfg.EndpointURL) != "" {
		if lout, lerr := e.Llama.InspectToolIntent(ctx, cli, cfg.EndpointURL, tc); lerr == nil && lout != nil {
			if lout.RiskScore > dec.RiskScore {
				dec.RiskScore = lout.RiskScore
				dec.RiskCategory = lout.RiskCategory
				if lout.PolicyNote != "" {
					dec.PolicyNote = lout.PolicyNote
				}
			}
			switch strings.ToLower(lout.Action) {
			case "block":
				dec.Allow = false
				dec.Action = "block"
				dec.BlockReason = lout.PolicyNote
			case "confirm":
				dec.Action = "confirm"
				dec.RequiresConfirm = true
			}
		}
	} else if cfg.Backend == BackendIPCWorker && strings.TrimSpace(cfg.EndpointURL) != "" && !skipTool {
		u := deriveWorkerPath(cfg.EndpointURL, "/v1/inspect_tool")
		if b, merr := json.Marshal(tc); merr == nil {
			req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
			if rerr == nil {
				req.Header.Set("Content-Type", "application/json")
				resp, derr := cli.Do(req)
				if derr == nil {
					defer resp.Body.Close()
					if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
						e.mu.Lock()
						e.toolInspectUnsupp = true
						e.mu.Unlock()
					} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
						var tr ipcToolResp
						if json.NewDecoder(resp.Body).Decode(&tr) == nil {
							if tr.RiskScore > dec.RiskScore {
								dec.RiskScore = tr.RiskScore
								dec.RiskCategory = tr.RiskCategory
							}
							if tr.PolicyNote != "" {
								dec.PolicyNote = tr.PolicyNote
							}
							if !tr.Allow || strings.EqualFold(tr.Action, "block") {
								dec.Allow = false
								dec.Action = "block"
								dec.BlockReason = tr.BlockReason
							} else if strings.EqualFold(tr.Action, "confirm") {
								dec.Action = "confirm"
								dec.RequiresConfirm = true
							}
						}
					}
				}
			}
		}
	}

	if cfg.ToolGateEnabled && dec.Allow && dec.RiskScore >= cfg.ToolRiskThreshold {
		dec.RequiresConfirm = true
		dec.Action = "confirm"
	} else if !cfg.ToolGateEnabled && dec.RequiresConfirm {
		dec.RequiresConfirm = false
	}
	return dec, nil
}

func (e *HybridEngine) applyFailure(pre *FilterResult, cfg Config, cause error) *FilterResult {
	errMsg := fmt.Sprintf("Worker-Timeout/Fehler (%v)", cause)
	if cfg.FailMode == FailClosed {
		return &FilterResult{
			FilteredText:  pre.FilteredText,
			Findings:      pre.Findings,
			Blocked:       true,
			BlockReason:   "Fail-Closed aktiv: " + errMsg,
			Action:        "block",
			EngineName:    "fail-closed",
			PreScanHits:   pre.PreScanHits,
			UsedFallback:  true,
			FallbackError: errMsg,
		}
	}
	cp := *pre
	cp.UsedFallback = true
	cp.FallbackError = errMsg
	cp.EngineName = e.PreScan.Name() + " (fallback)"
	return &cp
}

func mergeResults(pre, worker *FilterResult) *FilterResult {
	if worker == nil {
		return pre
	}
	seen := make(map[string]bool)
	var all []cache.Finding
	for _, f := range pre.Findings {
		if !seen[f.Placeholder] {
			seen[f.Placeholder] = true
			all = append(all, f)
		}
	}
	for _, f := range worker.Findings {
		if !seen[f.Placeholder] {
			seen[f.Placeholder] = true
			all = append(all, f)
		}
	}
	out := *worker
	out.Findings = all
	out.PreScanHits = pre.PreScanHits
	if len(all) > 0 && !out.Blocked && out.Action == "allow" {
		out.Action = "mask"
	}
	return &out
}

func postBatchJSON(ctx context.Context, cli *http.Client, url string, inputs []RequestInput) (*ipcBatchResp, int, error) {
	b, err := json.Marshal(ipcBatchReq{Items: inputs})
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var parsed ipcBatchResp
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, resp.StatusCode, err
	}
	return &parsed, resp.StatusCode, nil
}

func postSingleJSON(ctx context.Context, cli *http.Client, url string, in RequestInput) (*ipcSingleResp, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var parsed ipcSingleResp
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	return &parsed, nil
}

func convertBatchResp(inputs []RequestInput, br *ipcBatchResp, vault *cache.TokenVault, catThresholds map[string]float64) []*FilterResult {
	out := make([]*FilterResult, len(inputs))
	for i := range inputs {
		out[i] = convertSingleResp(inputs[i].Text, &br.Results[i], br.ModelName, vault, catThresholds)
	}
	return out
}

func convertSingleResp(rawText string, parsed *ipcSingleResp, defaultModel string, vault *cache.TokenVault, catThresholds map[string]float64) *FilterResult {
	engineName := parsed.ModelName
	if engineName == "" {
		engineName = defaultModel
	}
	if engineName == "" {
		engineName = "ipc-worker"
	}

	// Spans whose offsets agree with their text are applied positionally (longest first, no
	// overlap). Spans without usable offsets — or whose offsets disagree with the text, e.g. a
	// worker counting code points where Go slices bytes — are applied to every occurrence of the
	// text, as the pre-scan does. Offsets are never trusted over the text: a wrong byte range
	// corrupts the output and lets the entity survive, and masking only the first occurrence
	// leaks every repeat of it.
	var spans []spanMatch
	var everyOccurrence []ipcSpan
	existing := placeholderRanges(rawText)
	for _, sp := range parsed.Spans {
		target := sp.Text
		offsetsOK := sp.Start >= 0 && sp.End <= len(rawText) && sp.Start < sp.End
		if target == "" {
			if !offsetsOK {
				continue
			}
			target = rawText[sp.Start:sp.End]
		} else if !offsetsOK || rawText[sp.Start:sp.End] != target {
			if !strings.HasPrefix(target, "[") && !insidePlaceholder(rawText, target, existing) &&
				passesNoiseAndThreshold(sp.Category, target, sp.Confidence, catThresholds) {
				everyOccurrence = append(everyOccurrence, ipcSpan{Text: target, Category: sp.Category, Confidence: sp.Confidence})
			}
			continue
		}
		if strings.HasPrefix(target, "[") || touchesPlaceholder(sp.Start, sp.End, existing) ||
			!passesNoiseAndThreshold(sp.Category, target, sp.Confidence, catThresholds) {
			continue
		}
		spans = append(spans, spanMatch{start: sp.Start, end: sp.End, category: sp.Category, confidence: sp.Confidence, source: engineName})
	}
	filtered, findings := applyPositionalSpans(rawText, spans, vault)
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		seen[f.Placeholder] = true
	}
	for _, sp := range everyOccurrence {
		if !strings.Contains(filtered, sp.Text) {
			continue // already masked by a positional span: do not register a phantom finding
		}
		f := vault.Register(sp.Category, sp.Text, sp.Confidence, engineName)
		filtered = strings.ReplaceAll(filtered, sp.Text, f.Placeholder)
		if !seen[f.Placeholder] {
			seen[f.Placeholder] = true
			findings = append(findings, f)
		}
	}

	blocked := parsed.Blocked || strings.EqualFold(parsed.Action, "block")
	action := parsed.Action
	if action == "" {
		if blocked {
			action = "block"
		} else if len(findings) > 0 {
			action = "mask"
		} else {
			action = "allow"
		}
	}

	return &FilterResult{
		FilteredText: filtered,
		Findings:     findings,
		Blocked:      blocked,
		BlockReason:  parsed.BlockReason,
		Action:       action,
		RiskScore:    parsed.RiskScore,
		RiskCategory: parsed.RiskCategory,
		EngineName:   engineName,
	}
}

// A worker sees the text after the deterministic layer, placeholders included. The words inside
// a placeholder ("SECRET", "KEY", "PASSWORD") trigger the worker's own rules, and applying such a
// span yields "[[PII_…]]", which rehydration cannot resolve. A span that overlaps or lies inside
// an existing placeholder is therefore never applied.
var placeholderToken = regexp.MustCompile(`\[[A-Z][A-Z0-9_]*_[0-9a-f]{4,8}\]`)

func placeholderRanges(text string) [][]int { return placeholderToken.FindAllStringIndex(text, -1) }

func touchesPlaceholder(start, end int, ranges [][]int) bool {
	for _, r := range ranges {
		if start < r[1] && r[0] < end {
			return true
		}
	}
	return false
}

func insidePlaceholder(text, target string, ranges [][]int) bool {
	for _, r := range ranges {
		if strings.Contains(text[r[0]:r[1]], target) {
			return true
		}
	}
	return false
}

func passesCategoryThreshold(cat string, conf float64, thresholds map[string]float64) bool {
	if conf <= 0 || len(thresholds) == 0 {
		return true
	}
	upper := strings.ToUpper(strings.TrimSpace(cat))
	if th, ok := thresholds[upper]; ok {
		return conf >= th
	}
	return true
}

// maxWorkerBatch bounds how many blocks of one request go to the external worker
// (COBWEBLLM_MAX_BATCH, 1..200; default 24). Invalid values fall back to the default and are
// reported once instead of being ignored silently.
var workerBatchSize = parseWorkerBatch(os.Getenv("COBWEBLLM_MAX_BATCH"))

func parseWorkerBatch(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 24
	}
	n, err := strconv.Atoi(raw)
	switch {
	case err != nil || n < 1:
		log.Printf("[CobwebLLM] COBWEBLLM_MAX_BATCH=%q ist ungueltig (1..200); es gilt der Standard 24.", raw)
		return 24
	case n > 200:
		return 200
	}
	return n
}

// budgetStart returns the first block index that still goes to the worker.
func budgetStart(n int) int {
	if n > workerBatchSize {
		return n - workerBatchSize
	}
	return 0
}

// dropsNoise reports whether a finding is a single-word generic entity below the noise-guard bar.
// The guard exists because code tokens and runtime headers are often misclassified as PERSON, ORG
// or LOC. It is off by default (COBWEBLLM_NOISE_GUARD=1): single-token names ("Anna", "Müller") are the
// normal case for a person, so the guard lowers recall. COBWEBLLM_NOISE_GUARD_MIN sets the bar (0..1).
func dropsNoise(cat, target string, conf, bar float64) bool {
	switch strings.ToUpper(strings.TrimSpace(cat)) {
	case "PERSON", "ORG", "ORGANIZATION", "LOC", "LOCATION", "GPE":
		return !strings.Contains(strings.TrimSpace(target), " ") && conf > 0 && conf < bar
	}
	return false
}

var (
	noiseGuardOn  = isSwitchedOn(os.Getenv("COBWEBLLM_NOISE_GUARD"))
	noiseGuardBar = noiseBar(os.Getenv("COBWEBLLM_NOISE_GUARD_MIN"))
)

func isSwitchedOn(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "on", "true", "yes":
		return true
	}
	return false
}

func noiseBar(raw string) float64 {
	f, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || f <= 0 || f >= 1 {
		return 0.88
	}
	return f
}

// passesNoiseAndThreshold applies the category threshold and, when enabled, the noise guard.
func passesNoiseAndThreshold(cat, target string, conf float64, thresholds map[string]float64) bool {
	if !passesCategoryThreshold(cat, conf, thresholds) {
		return false
	}
	return !(noiseGuardOn && dropsNoise(cat, target, conf, noiseGuardBar))
}

func deriveWorkerPath(baseURL, targetPath string) string {
	u := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	for _, suf := range []string{"/classify", "/classify_batch", "/v1/filter_spans", "/v1/inspect_tool", "/inspect_tool"} {
		if strings.HasSuffix(u, suf) {
			u = strings.TrimSuffix(u, suf)
			break
		}
	}
	return u + targetPath
}
