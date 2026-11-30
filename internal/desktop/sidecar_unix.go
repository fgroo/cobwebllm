//go:build !windows

package desktop

import (
	"os/exec"
	"syscall"
)

// setPlatformAttrs puts the sidecar into its own process group: a Ctrl+C in the launching terminal
// does not reach it, and Stop can take the whole group down.
func setPlatformAttrs(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killPlatform(cmd *exec.Cmd) {
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // the group …
	_ = cmd.Process.Kill()                              // … and the leader, should the group already be gone
}
