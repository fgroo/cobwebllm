//go:build windows

package desktop

import (
	"os/exec"
	"syscall"
)

const createNoWindow = 0x08000000

// setPlatformAttrs starts the sidecar without a console window (CREATE_NO_WINDOW + HideWindow).
func setPlatformAttrs(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
}

func killPlatform(cmd *exec.Cmd) {
	_ = cmd.Process.Kill()
}
