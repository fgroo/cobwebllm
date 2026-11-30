package platform

import (
	"path/filepath"
	"strings"
)

// isEngineProgram: whether a name — a program, or one of a command line's arguments — is a local
// LLM engine: Ollama, llama.cpp, LM Studio and vLLM by their program; Strata by its command line,
// because a Python interpreter starts it (`--engine strata`, the polystrata.py launcher).
func isEngineProgram(name string) bool {
	n := strings.ToLower(ExecutableStem(filepath.Base(strings.TrimSpace(name))))
	switch n {
	case "strata", "polystrata", "polystrata.py", "ollama", "llama-server", "llama-server-cli", "lm-studio", "lm studio":
		return true
	}
	return n == "vllm" || strings.HasPrefix(n, "vllm.")
}
