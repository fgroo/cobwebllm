//go:build !windows

package desktop

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The watcher respawns a sidecar that keeps exiting (model missing). Every spawn used to open the
// log again and forget the old descriptor: one leaked descriptor per attempt, until the program
// cannot accept connections any more.
func TestRespawningSidecarKeepsOneLogFile(t *testing.T) {
	dir := t.TempDir()
	s := NewSidecar(SidecarConfig{
		Command: "/bin/sh", Args: []string{"-c", "exit 3"}, WorkDir: dir,
		HealthURL: "http://127.0.0.1:1/health", // nothing listens: never healthy
		LogDir:    dir,
	})
	before := openFDs(t)
	for i := 0; i < 5; i++ {
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(5 * time.Second); s.Running(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("spawn %d: the sidecar did not exit", i)
			}
		}
	}
	if after := openFDs(t); after > before+1 {
		t.Errorf("open descriptors grew from %d to %d over five respawns", before, after)
	}
	s.Stop()
	if _, err := os.Stat(filepath.Join(dir, "sidecar.log")); err != nil {
		t.Errorf("the log was not written: %v", err)
	}
}

func openFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("/proc/self/fd: %v", err)
	}
	return len(entries)
}
