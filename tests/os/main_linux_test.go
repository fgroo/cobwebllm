//go:build linux

package ostest

import (
	"fmt"
	"os"
	"os/exec"
	"testing"
)

// The installer tests start watchdogs and instances. In a process namespace of their own, a test
// that fails before its cleanup leaves them inside the namespace, where they die with it — not on
// the user's machine, polling a port nobody serves.
func TestMain(m *testing.M) {
	if !inOwnProcessNamespace() {
		if unshare, err := exec.LookPath("unshare"); err == nil {
			ns := []string{"--user", "--map-root-user", "--pid", "--fork", "--mount-proc"}
			if err := exec.Command(unshare, append(append([]string{}, ns...), "true")...).Run(); err == nil {
				cmd := exec.Command(unshare, append(append([]string{}, ns...), os.Args...)...)
				cmd.Env = append(os.Environ(), "COBWEBLLM_TEST_PIDNS=1")
				cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
				code := 1
				if err := cmd.Run(); err == nil {
					code = 0
				} else if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() > 0 {
					code = ee.ExitCode()
				}
				os.Exit(code)
			}
		}
		fmt.Fprintln(os.Stderr, "ostest: no process namespace of its own — running in the machine's")
	}
	os.Exit(m.Run())
}

// inOwnProcessNamespace: the test binary is the first process of a process namespace of its own.
func inOwnProcessNamespace() bool {
	return os.Getenv("COBWEBLLM_TEST_PIDNS") == "1" && os.Getpid() == 1
}
