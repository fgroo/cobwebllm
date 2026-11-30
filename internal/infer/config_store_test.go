package infer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func cliBase() Config {
	cfg := NewHybridEngine(Config{Backend: BackendLlamaCpp, EndpointURL: "http://cli-worker:8081", TimeoutSec: 15}).GetConfig()
	cfg.LlamaBinPath, cfg.LlamaModelPath, cfg.LlamaGPULayers = "cli-llama", "cli.gguf", 42
	return cfg
}

func writeSaved(t *testing.T, dir string, saved map[string]interface{}) string {
	t.Helper()
	_ = os.MkdirAll(dir, 0o700)
	b, _ := json.Marshal(saved)
	if err := os.WriteFile(filepath.Join(dir, "infer_config.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestConfigStoreCLIFlagsStayAuthoritative(t *testing.T) {
	dir := writeSaved(t, t.TempDir(), map[string]interface{}{
		"backend": "pre_scan", "endpoint_url": "http://saved-worker:1", "llama_bin_path": "saved-bin",
		"llama_model_path": "saved.gguf", "llama_gpu_layers": 0, "timeout_sec": 99,
		"tool_gate_enabled": true,
	})
	cfg, ok := NewConfigStore(dir).Load(cliBase())
	if !ok {
		t.Fatal("saved file not recognised")
	}
	if cfg.Backend != BackendLlamaCpp || cfg.EndpointURL != "http://cli-worker:8081" || cfg.TimeoutSec != 15 ||
		cfg.LlamaBinPath != "cli-llama" || cfg.LlamaModelPath != "cli.gguf" || cfg.LlamaGPULayers != 42 {
		t.Errorf("command-line settings were overwritten by the file: %+v", cfg)
	}
	if !cfg.ToolGateEnabled {
		t.Errorf("toggle from the file not applied")
	}
}

func TestConfigStoreFileDecidesTogglesAndThresholds(t *testing.T) {
	dir := writeSaved(t, t.TempDir(), map[string]interface{}{
		"fail_mode": "fail_closed", "tool_gate_enabled": true, "tool_risk_threshold": 0.8,
		"supports_long_context": true, "category_thresholds": map[string]float64{"PERSON": 0.8, "LINUX_PATH": 0.4},
	})
	cfg, _ := NewConfigStore(dir).Load(cliBase())
	if cfg.FailMode != FailClosed || !cfg.ToolGateEnabled || cfg.ToolRiskThreshold != 0.8 || !cfg.SupportsLongContext {
		t.Errorf("file decisions not applied: %+v", cfg)
	}
	if cfg.CategoryThresholds["PERSON"] != 0.8 || cfg.CategoryThresholds["LINUX_PATH"] != 0.4 {
		t.Errorf("saved thresholds not merged: %v", cfg.CategoryThresholds)
	}
	// Categories the file does not mention keep their defaults instead of being masked unconditionally.
	for _, cat := range []string{"SECRET_KEY", "PII_EMAIL", "ORG"} {
		if _, ok := cfg.CategoryThresholds[cat]; !ok {
			t.Errorf("default threshold for %s lost: %v", cat, cfg.CategoryThresholds)
		}
	}
}

func TestConfigStoreIgnoresInvalidValuesAndMissingFile(t *testing.T) {
	dir := writeSaved(t, t.TempDir(), map[string]interface{}{
		"fail_mode": "nonsense", "tool_risk_threshold": 1.5,
		"category_thresholds": map[string]float64{"PERSON": 0, "ORG": 1.7},
	})
	base := cliBase()
	cfg, ok := NewConfigStore(dir).Load(base)
	if !ok || cfg.FailMode != base.FailMode || cfg.ToolRiskThreshold != base.ToolRiskThreshold {
		t.Errorf("invalid values applied: %+v", cfg)
	}
	if th, ok := cfg.CategoryThresholds["PERSON"]; !ok || th != base.CategoryThresholds["PERSON"] {
		t.Errorf("invalid threshold changed PERSON: %v", th)
	}
	if _, seen := cfg.CategoryThresholds["ORG"]; !seen || len(cfg.CategoryThresholds) != len(base.CategoryThresholds) {
		t.Errorf("invalid values added categories: %v", cfg.CategoryThresholds)
	}

	empty := t.TempDir()
	if cfg, ok := NewConfigStore(empty).Load(base); ok || cfg.ToolGateEnabled != base.ToolGateEnabled {
		t.Errorf("missing file reported as loaded")
	}
	broken := filepath.Join(t.TempDir(), "infer_config.json")
	_ = os.WriteFile(broken, []byte("{not json"), 0o600)
	if _, ok := NewConfigStore(filepath.Dir(broken)).Load(base); ok {
		t.Errorf("corrupt file reported as loaded")
	}
}

func TestConfigStoreSaveRoundTrip(t *testing.T) {
	cs := NewConfigStore(t.TempDir())
	base := cliBase()
	base.ToolGateEnabled = true
	base.CategoryThresholds["PERSON"] = 0.75
	cs.Save(base)
	cfg, ok := cs.Load(cliBase())
	if !ok || !cfg.ToolGateEnabled || cfg.CategoryThresholds["PERSON"] != 0.75 {
		t.Errorf("round trip lost settings: %+v", cfg)
	}
	if st, err := os.Stat(cs.filePath); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("config file mode = %v, err = %v; want 0600", st, err)
	}
}
