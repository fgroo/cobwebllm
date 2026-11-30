//go:build linux

package systemtest

import (
	"fmt"
	"os"
	"os/exec"
	"testing"
)

// The system tests start and stop processes. They run in a process namespace of their own, where
// they can only see — and so only ever stop — the processes they started themselves, never the
// user's. A test that stops processes by name refuses to run without it.
func TestMain(m *testing.M) {
	if !inOwnProcessNamespace() {
		if unshare, err := exec.LookPath("unshare"); err == nil {
			ns := []string{"--user", "--map-root-user", "--pid", "--fork", "--mount-proc"}
			if err := exec.Command(unshare, append(append([]string{}, ns...), "true")...).Run(); err == nil {
				cmd := exec.Command(unshare, append(append([]string{}, ns...), os.Args...)...)
				cmd.Env = append(os.Environ(), "COBWEBLLM_TEST_PIDNS=1")
				cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
				code := 1 // also when the run in the namespace ended by a signal: never a second run in the machine's
				if err := cmd.Run(); err == nil {
					code = 0
				} else if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() > 0 {
					code = ee.ExitCode() // the tests' own verdict
				}
				os.Exit(code)
			}
		}
		fmt.Fprintln(os.Stderr, "systemtest: no process namespace of its own (unshare missing or not permitted) —"+
			" running in the machine's; tests that stop processes by name are skipped")
	}
	os.Exit(m.Run())
}

// inOwnProcessNamespace: the test binary is the first process of a process namespace of its own.
// The marker alone would not do: anyone could set it in the environment.
func inOwnProcessNamespace() bool {
	return os.Getenv("COBWEBLLM_TEST_PIDNS") == "1" && os.Getpid() == 1
}
