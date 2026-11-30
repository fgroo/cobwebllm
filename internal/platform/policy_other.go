//go:build !windows && !linux

package platform

import (
	"io"
	"os/exec"
)

// SupportLevel reports how completely this build implements the platform layer: without a
// dedicated implementation the process lookup, the proxy policy and harness launch are stubs.
func SupportLevel() string { return "degraded" }

// LogSink returns nil: keep stderr.
func LogSink(string) io.Writer { return nil }

// IsMajorBrowser: no browser list is known for this platform, so nothing is exempted.
func IsMajorBrowser(string) bool { return false }

// ExecutableStem is the display name of a process image.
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

// CAEnvPrepared: trust anchors are not distributed through an environment file on this platform.
func CAEnvPrepared(string) bool { return false }
