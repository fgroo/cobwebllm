package infer

import (
	"cobwebllm/internal/cache"
	"context"
)

// BackendMode selects which inference engine or compiled plugin backs CobwebLLM v3.
// Any custom plugin registered via RegisterPlugin(PluginInfo{ID: "my_plugin", ...})
// can be selected directly by its ID here!
type BackendMode string

const (
	BackendPreScan   BackendMode = "pre_scan"   // Pure Go deterministic Pre-Scan (<0.2 ms)
	BackendLlamaCpp  BackendMode = "llama_cpp"  // llama-server HTTP (GBNF + Prefix KV-Cache)
	BackendIPCWorker BackendMode = "ipc_worker" // External worker (/v1/filter_spans or /classify_batch)
)

type FailMode string

const (
	FailOpen   FailMode = "fail_open"
	FailClosed FailMode = "fail_closed"
)

type Config struct {
	Backend             BackendMode        `json:"backend"`
	EndpointURL         string             `json:"endpoint_url"`
	LlamaBinPath        string             `json:"llama_bin_path"`
	LlamaModelPath      string             `json:"llama_model_path"`
	LlamaGPULayers      int                `json:"llama_gpu_layers"`
	TimeoutSec          int                `json:"timeout_sec"`
	FailMode            FailMode           `json:"fail_mode"`
	SupportsLongContext bool               `json:"supports_long_context"`
	EnablePreScan       bool               `json:"enable_prescan"`
	ToolGateEnabled     bool               `json:"tool_gate_enabled"`
	ToolRiskThreshold   float64            `json:"tool_risk_threshold"`
	CategoryThresholds  map[string]float64 `json:"category_thresholds"`
	PluginOptions       map[string]string  `json:"plugin_options,omitempty"` // Arbitrary key/value options forwarded to compile-time plugins
}

type RequestInput struct {
	SessionID          string            `json:"session_id"`
	KVCacheKey         string            `json:"kv_cache_key,omitempty"`
	ModelID            string            `json:"model_id"`
	Endpoint           string            `json:"endpoint"`
	Protocol           string            `json:"protocol"`
	Text               string            `json:"text"`
	Role               string            `json:"role"`
	UntrustedToolInput bool              `json:"untrusted_tool_input,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
}

type FilterResult struct {
	FilteredText  string          `json:"filtered_text"`
	Findings      []cache.Finding `json:"findings"`
	Blocked       bool            `json:"blocked"`
	BlockReason   string          `json:"block_reason,omitempty"`
	Action        string          `json:"action,omitempty"`
	RiskScore     float64         `json:"risk_score,omitempty"`
	RiskCategory  string          `json:"risk_category,omitempty"`
	EngineName    string          `json:"engine_name"`
	PreScanHits   int             `json:"prescan_hits,omitempty"`
	UsedFallback  bool            `json:"used_fallback,omitempty"`
	FallbackError string          `json:"fallback_error,omitempty"`
}

type ToolCallInput struct {
	SessionID  string `json:"session_id"`
	KVCacheKey string `json:"kv_cache_key,omitempty"`
	ModelID    string `json:"model_id"`
	ToolName   string `json:"tool_name"`
	Arguments  string `json:"arguments"`
	RawFormat  string `json:"raw_format"`
}

type ToolDecision struct {
	Allow            bool            `json:"allow"`
	RequiresConfirm  bool            `json:"requires_confirm,omitempty"`
	Action           string          `json:"action,omitempty"`
	RehydratedArgs   string          `json:"rehydrated_args"`
	RestoredFindings []cache.Finding `json:"restored_findings"`
	RiskScore        float64         `json:"risk_score,omitempty"`
	RiskCategory     string          `json:"risk_category,omitempty"`
	BlockReason      string          `json:"block_reason,omitempty"`
	PolicyNote       string          `json:"policy_note,omitempty"`
}

type RehydrateResult struct {
	RestoredText     string          `json:"restored_text"`
	RestoredFindings []cache.Finding `json:"restored_findings"`
}

// Engine is the pluggable inference backend interface (Go Pre-Scan, llama.cpp, Rust FFI/IPC, or any drop-in Go plugin).
type Engine interface {
	Name() string
	SupportsLongContext() bool
	FilterRequest(ctx context.Context, input RequestInput, vault *cache.TokenVault) (*FilterResult, error)
	FilterBatch(ctx context.Context, inputs []RequestInput, vault *cache.TokenVault) ([]*FilterResult, error)
	RehydrateResponse(ctx context.Context, text string, vault *cache.TokenVault) (*RehydrateResult, error)
	InspectToolCall(ctx context.Context, tc ToolCallInput, vault *cache.TokenVault) (*ToolDecision, error)
}

// Closer is an optional interface that compile-time plugins (e.g. embedded llama.cpp / Rust FFI)
// can implement to free native memory/VRAM cleanly on shutdown or backend switch.
type Closer interface {
	Close() error
}
