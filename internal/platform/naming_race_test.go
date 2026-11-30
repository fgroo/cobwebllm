//go:build linux

package platform

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// The memo is reached from the radar loop, from every proxied request and from the harness list at
// once. Under the race detector this fails with a plain map (and a plain map crashes the process in
// production: concurrent map writes are fatal, not a panic).
func TestPackageNameMemoIsSafeUnderConcurrentUse(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			dir := t.TempDir() // a different directory per goroutine: every answer is a write
			if i%2 == 0 {
				os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"@example/race"}`), 0o600)
			}
			for n := 0; n < 50; n++ {
				nearestPackageName(dir)
			}
		}(i)
	}
	wg.Wait()
}

// The memo answers from memory for the directory that was asked — the walk must not store under
// the directory it happened to stop at.
func TestPackageNameMemoHitsForTheAskedDirectory(t *testing.T) {
	proj := t.TempDir()
	if err := os.WriteFile(filepath.Join(proj, "package.json"), []byte(`{"name":"@example/deep"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(proj, "apps", "cli", "lib")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	packageNames = packageMemo{byDir: make(map[string]string)}
	if got := nearestPackageName(deep); got != "deep" {
		t.Fatalf("first answer = %q, want deep", got)
	}
	if _, ok := packageNames.get(deep); !ok {
		t.Fatalf("the answer was not remembered for the asked directory: %v", packageNames.byDir)
	}
	// The package disappears from disk: the remembered answer still serves (documented behaviour).
	if err := os.Remove(filepath.Join(proj, "package.json")); err != nil {
		t.Fatal(err)
	}
	if got := nearestPackageName(deep); got != "deep" {
		t.Errorf("after the package.json vanished the memo gave %q, want the remembered answer", got)
	}
}
