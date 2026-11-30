//go:build windows

package platform

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// SupportLevel reports how completely this build implements the platform layer.
func SupportLevel() string { return "full" }

// LogSink returns the log destination: a windowsgui build has no console, so the log goes to a
// file. nil means "keep stderr".
func LogSink(dataDir string) io.Writer {
	_ = os.MkdirAll(dataDir, 0o700)
	f, err := os.OpenFile(filepath.Join(dataDir, "cobwebllm.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil
	}
	return f
}

// IsMajorBrowser names the browsers that are never treated as harnesses: their traffic is
// tunnelled, not intercepted.
func IsMajorBrowser(name string) bool {
	switch strings.ToLower(name) {
	case "msedge.exe", "chrome.exe", "firefox.exe", "brave.exe", "opera.exe":
		return true
	}
	return false
}

// ExecutableStem is the display name of a process image ("claude.exe" → "claude").
func ExecutableStem(name string) string { return strings.TrimSuffix(name, ".exe") }

// ResolvePython returns the interpreter used for the Python sidecar. // Windows first: a "python3" there may be the Store alias stub rather than an interpreter.
func ResolvePython() string {
	for _, name := range []string{"python", "python3"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return "python3"
}

// CAEnvPrepared: trust anchors are not distributed through an environment file on this platform.
func CAEnvPrepared(string) bool { return false }
