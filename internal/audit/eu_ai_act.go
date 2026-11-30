package audit

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type CacheAuditStats struct {
	RawParagraphs   int   `json:"raw_paragraphs"`
	TotalBlocks     int   `json:"total_blocks"`
	CachedBlocks    int   `json:"cached_blocks"`
	FastPathBlocks  int   `json:"fast_path_blocks"`
	EvaluatedBlocks int   `json:"evaluated_blocks"`
	PreScanHits     int   `json:"prescan_hits"`
	FilterMs        int64 `json:"filter_ms"`
}

type ToolAuditRecord struct {
	ToolName        string  `json:"tool_name"`
	Format          string  `json:"format"`
	MaskedArguments string  `json:"masked_arguments"`
	Decision        string  `json:"decision"`
	PolicyNote      string  `json:"policy_note,omitempty"`
	RiskScore       float64 `json:"risk_score,omitempty"`
	RiskCategory    string  `json:"risk_category,omitempty"`
	RehydratedCount int     `json:"rehydrated_count"`
}

type AuditRecord struct {
	EventID            string            `json:"event_id"`
	TraceID            string            `json:"trace_id"`
	ParentEventID      string            `json:"parent_event_id,omitempty"`
	TurnIndex          int               `json:"turn_index"`
	CaptureAdapter     string            `json:"capture_adapter"`
	TimestampStart     string            `json:"timestamp_start"`
	TimestampEnd       string            `json:"timestamp_end"`
	TTFTMs             int64             `json:"ttft_ms"`
	DurationMs         int64             `json:"duration_ms"`
	RetentionUntil     string            `json:"retention_until"`
	HarnessProcess     string            `json:"harness_process"`
	Protocol           string            `json:"protocol"`
	EndpointHost       string            `json:"endpoint_host"`
	ModelID            string            `json:"model_id"`
	PolicyVersion      string            `json:"policy_version"`
	SystemPromptSHA256 string            `json:"system_prompt_sha256,omitempty"`
	DeclaredTools      []string          `json:"declared_tools,omitempty"`
	InputRole          string            `json:"input_role"`
	UntrustedToolInput bool              `json:"untrusted_tool_input,omitempty"`
	InputSHA256        string            `json:"input_sha256"`
	FilteredInput      string            `json:"filtered_input"`
	FilteredOutput     string            `json:"filtered_output"`
	RedactionSummary   map[string]int    `json:"redaction_summary"`
	ToolCalls          []ToolAuditRecord `json:"tool_calls"`
	RehydratedCount    int               `json:"rehydrated_count"`
	CacheStats         CacheAuditStats   `json:"cache_stats"`
	OversightStatus    string            `json:"oversight_status"`
	ErrorState         string            `json:"error_state,omitempty"`
	PrevHash           string            `json:"prev_hash"`
	RecordHash         string            `json:"record_hash"`
}

type traceState struct {
	TraceID       string
	LastEventID   string
	TurnIndex     int
	LastUpdatedAt time.Time
}

type Logger struct {
	mu       sync.Mutex
	filePath string
	lastHash string
	records  []AuditRecord
	traces   map[string]*traceState
}

func NewLogger(dataDir string) (*Logger, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	fp := filepath.Join(dataDir, "audit_eu_ai_act_v3.jsonl")
	l := &Logger{
		filePath: fp,
		lastHash: "GENESIS",
		records:  make([]AuditRecord, 0, 128),
		traces:   make(map[string]*traceState),
	}
	l.loadExisting()
	return l, nil
}

func (l *Logger) loadExisting() {
	f, err := os.Open(l.filePath)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 4*1024*1024)
	for scanner.Scan() {
		var rec AuditRecord
		if err := json.Unmarshal(scanner.Bytes(), &rec); err == nil {
			if rec.RecordHash != "" {
				l.lastHash = rec.RecordHash
			}
			l.records = append(l.records, rec)
		}
	}
	if len(l.records) > 300 {
		l.records = l.records[len(l.records)-300:]
	}
}

func (l *Logger) NextTraceLink(sessionKey string) (string, string, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now().UTC()
	st, ok := l.traces[sessionKey]
	if !ok || now.Sub(st.LastUpdatedAt) > 20*time.Minute {
		st = &traceState{
			TraceID:       newTraceID(),
			TurnIndex:     1,
			LastUpdatedAt: now,
		}
		l.traces[sessionKey] = st
		return st.TraceID, "", st.TurnIndex
	}
	st.TurnIndex++
	st.LastUpdatedAt = now
	return st.TraceID, st.LastEventID, st.TurnIndex
}

func (l *Logger) Append(sessionKey string, rec AuditRecord) (AuditRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now().UTC()
	if rec.EventID == "" {
		rec.EventID = newEventID()
	}
	if rec.TraceID == "" {
		rec.TraceID = newTraceID()
	}
	if rec.TurnIndex <= 0 {
		rec.TurnIndex = 1
	}
	if rec.TimestampStart == "" {
		rec.TimestampStart = now.Format(time.RFC3339)
	}
	if rec.TimestampEnd == "" {
		rec.TimestampEnd = now.Format(time.RFC3339)
	}
	if rec.RetentionUntil == "" {
		rec.RetentionUntil = now.AddDate(0, 6, 0).Format(time.RFC3339)
	}
	if rec.OversightStatus == "" {
		rec.OversightStatus = "auto_policy"
	}
	if rec.RedactionSummary == nil {
		rec.RedactionSummary = map[string]int{}
	}
	if rec.ToolCalls == nil {
		rec.ToolCalls = []ToolAuditRecord{}
	}

	if len(rec.FilteredInput) > 32768 {
		rec.FilteredInput = rec.FilteredInput[:32768] + "\n…[Audit-Limit 32KB erreicht]"
	}
	if len(rec.FilteredOutput) > 32768 {
		rec.FilteredOutput = rec.FilteredOutput[:32768] + "\n…[Audit-Limit 32KB erreicht]"
	}

	rec.PrevHash = l.lastHash
	rec.RecordHash = ""
	canonical, err := json.Marshal(rec)
	if err != nil {
		return rec, err
	}
	sum := sha256.Sum256(canonical)
	rec.RecordHash = "sha256:" + hex.EncodeToString(sum[:])

	line, err := json.Marshal(rec)
	if err != nil {
		return rec, err
	}

	f, err := os.OpenFile(l.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return rec, err
	}
	_, writeErr := f.Write(append(line, '\n'))
	closeErr := f.Close()
	if writeErr != nil {
		return rec, writeErr
	}
	if closeErr != nil {
		return rec, closeErr
	}

	l.lastHash = rec.RecordHash
	if sessionKey != "" {
		if st, ok := l.traces[sessionKey]; ok {
			st.LastEventID = rec.EventID
			st.LastUpdatedAt = now
		}
	}

	l.records = append(l.records, rec)
	if len(l.records) > 300 {
		l.records = l.records[len(l.records)-300:]
	}
	return rec, nil
}

func (l *Logger) ListRecent(limit int) []AuditRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit <= 0 || limit > len(l.records) {
		limit = len(l.records)
	}
	out := make([]AuditRecord, 0, limit)
	for i := len(l.records) - 1; i >= len(l.records)-limit; i-- {
		out = append(out, l.records[i])
	}
	return out
}

func (l *Logger) FilePath() string {
	return l.filePath
}

func HashText(raw string) string {
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func newEventID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return fmt.Sprintf("evt-%s-%s", time.Now().UTC().Format("20060102-150405"), hex.EncodeToString(b[:4]))
}

func newTraceID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return fmt.Sprintf("trc-%s", hex.EncodeToString(b))
}
