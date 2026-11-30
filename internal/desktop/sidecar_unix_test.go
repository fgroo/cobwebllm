//go:build !windows

package desktop

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSidecarSkipsSpawnWhenHealthURLOnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	s := NewSidecar(SidecarConfig{Command: "sleep", Args: []string{"30"}, HealthURL: srv.URL})
	defer s.Stop()
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	spawned := s.cmd != nil
	s.mu.Unlock()
	if spawned {
		t.Fatal("sidecar was spawned although the health URL already answered")
	}
}

func TestSidecarRunsInOwnGroupAndStopEndsIt(t *testing.T) {
	if err := syscall.Kill(0, 0); err != nil {
		t.Skip("signals unavailable")
	}
	logDir := t.TempDir()
	s := NewSidecar(SidecarConfig{Command: "sleep", Args: []string{"30"}, LogDir: logDir, Env: map[string]string{"COBWEBLLM_TEST": "1"}})
	if err := s.Start(); err != nil {
		t.Skipf("sleep not available: %v", err)
	}
	s.mu.Lock()
	pid := s.cmd.Process.Pid
	s.mu.Unlock()

	if pgid, err := syscall.Getpgid(pid); err != nil || pgid != pid {
		t.Errorf("sidecar is not in its own process group: pgid=%d err=%v", pgid, err)
	}
	if st, err := os.Stat(filepath.Join(logDir, "sidecar.log")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("sidecar.log missing or not 0600: %v %v", st, err)
	}

	s.Stop()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if err := syscall.Kill(pid, 0); err == syscall.ESRCH {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sidecar pid %d still alive after Stop", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestEmptyCommandStartsNothing(t *testing.T) {
	s := NewSidecar(SidecarConfig{})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	s.Stop()
}
