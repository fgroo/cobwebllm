package platform

import (
	"path/filepath"
	"strings"
)

// isChromiumHelper: whether a command line is that of a helper process of Chromium/Electron. The
// application starts such helpers with --type=<kind>; other programs take --type= arguments too.
func isChromiumHelper(args []string) bool {
	for _, a := range args {
		if kind, ok := strings.CutPrefix(a, "--type="); ok {
			switch kind {
			case "renderer", "utility", "zygote", "gpu-process", "crashpad-handler":
				return true
			}
		}
	}
	return false
}

// isInterpreter: a runtime many different harnesses share — never stopped by name.
func isInterpreter(name string) bool {
	n := strings.ToLower(ExecutableStem(filepath.Base(strings.TrimSpace(name))))
	switch n {
	case "node", "nodejs", "bun", "deno", "electron", "py", "uv", "uvx", "npx", "pipx":
		return true
	}
	return strings.HasPrefix(n, "python") || strings.HasPrefix(n, "pypy")
}

// runsInTerminal: a harness that needs a terminal — it runs on an interpreter, or it is one of the
// command-line harnesses — as opposed to a desktop application that opens a window.
func runsInTerminal(name string) bool {
	if isInterpreter(name) {
		return true
	}
	switch strings.ToLower(ExecutableStem(filepath.Base(strings.TrimSpace(name)))) {
	case "claude", "claude-code", "codex", "gemini", "aider", "opencode", "goose", "crush", "kilo", "amp",
		"droid", "factory", "kiro", "qwen", "copilot", "deepseek harness", "auggie":
		return true
	}
	return false
}

// isHarnessProgram: a program that is itself a harness — a command-line harness, or a desktop
// application that is one — so that "restart the running app" may end its running instances by
// name. Interpreters (many harnesses share them) and engines (Ollama serves, it is no harness)
// are not: they are never stopped by name.
func isHarnessProgram(name string) bool {
	if isInterpreter(name) || isEngineProgram(name) {
		return false
	}
	if runsInTerminal(name) {
		return true
	}
	return isDesktopHarness(name)
}

// isDesktopHarness: the harness applications built on Chromium/Electron. They keep their network
// connections in a helper process that they restart whenever it ends.
func isDesktopHarness(name string) bool {
	switch strings.ToLower(ExecutableStem(filepath.Base(strings.TrimSpace(name)))) {
	case "cursor", "code", "windsurf":
		return true
	}
	return false
}

// isHarnessExecutable: whether a program may be an AI harness at all — an interpreter they run
// on, one of the harness programs, or a browser shell such as Electron. The radar reports
// connections to the public internet only for these: every desktop shell has HTTPS open.
func isHarnessExecutable(name string) bool {
	if isInterpreter(name) || isHarnessProgram(name) {
		return true
	}
	n := strings.ToLower(ExecutableStem(filepath.Base(strings.TrimSpace(name))))
	switch n {
	case "zed", "zed-editor", "zeditor", "tabby", "cline", "roo", "continue":
		return true
	}
	return false
}
