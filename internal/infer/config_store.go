package infer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// ConfigStore persists the user's infer settings in infer_config.json so they survive restarts.
//
// Precedence: the file decides FailMode, the Agent-Firewall toggle and its threshold, long-context
// support and per-category thresholds (merged over the defaults, so a category the file does not
// mention keeps its default). Flags given on the command line stay authoritative for the backend,
// the worker URL, model paths, GPU layers and the timeout.
type ConfigStore struct {
	mu       sync.Mutex
	filePath string
}

func NewConfigStore(dataDir string) *ConfigStore {
	_ = os.MkdirAll(dataDir, 0o700)
	return &ConfigStore{filePath: filepath.Join(dataDir, "infer_config.json")}
}

// Load returns base with the persisted choices applied, and whether a readable file existed.
// base must already carry the defaults, i.e. come from a configured engine.
func (cs *ConfigStore) Load(base Config) (Config, bool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	b, err := os.ReadFile(cs.filePath)
	if err != nil {
		return base, false
	}
	var saved Config
	if json.Unmarshal(b, &saved) != nil {
		return base, false
	}
	if saved.FailMode == FailOpen || saved.FailMode == FailClosed {
		base.FailMode = saved.FailMode
	}
	base.ToolGateEnabled = saved.ToolGateEnabled
	if saved.ToolRiskThreshold > 0 && saved.ToolRiskThreshold < 1 {
		base.ToolRiskThreshold = saved.ToolRiskThreshold
	}
	base.SupportsLongContext = saved.SupportsLongContext
	for cat, th := range saved.CategoryThresholds {
		if th > 0 && th <= 1 {
			if base.CategoryThresholds == nil {
				base.CategoryThresholds = map[string]float64{}
			}
			base.CategoryThresholds[cat] = th
		}
	}
	return base, true
}

// Save writes the configuration for the next start.
func (cs *ConfigStore) Save(cfg Config) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if b, err := json.MarshalIndent(cfg, "", "  "); err == nil {
		_ = os.WriteFile(cs.filePath, b, 0o600)
	}
}
