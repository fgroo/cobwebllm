//go:build linux

package platform

import (
	"io"
	"os/exec"
	"strings"
)

// SupportLevel reports how completely this build implements the platform layer.
func SupportLevel() string { return "full" }

// LogSink returns nil: the process stays in the foreground and logs to stderr, which systemd
// captures in the journal.
func LogSink(string) io.Writer { return nil }

// IsMajorBrowser names the browsers that are never treated as harnesses: their traffic is
// tunnelled, not intercepted.
func IsMajorBrowser(name string) bool {
	switch strings.ToLower(name) {
	case "msedge", "microsoft-edge", "chrome", "google-chrome", "chromium", "chromium-browser",
		"firefox", "firefox-esr", "brave", "brave-browser", "opera", "vivaldi", "vivaldi-stable":
		return true
	}
	return false
}

// ExecutableStem is the display name of a process image; Unix names carry no extension to strip.
func ExecutableStem(name string) string { return name }

// ResolvePython returns the interpreter used for the Python sidecar. // Unix prefers python3; many distributions ship no bare "python".
func ResolvePython() string {
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return "python"
}
