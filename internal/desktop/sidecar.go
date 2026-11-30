package desktop

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// SidecarConfig configures an embedded background process (e.g. an external ML worker or
// llama-server) that runs without a visible terminal or console window.
type SidecarConfig struct {
	Command   string            // e.g. "python3" or "llama-server"
	Args      []string          // e.g. ["pii_sidecar.py"]
	WorkDir   string            // Working directory for the sidecar
	Env       map[string]string // Extra env vars, e.g. COBWEBLLM_THRESHOLD=0.6
	HealthURL string            // Checked before spawning: skips the spawn when already running
	LogDir    string            // Directory for sidecar.log
}

// Sidecar manages the lifecycle of a background inference worker. The lifecycle is the same on
// every platform; the platform files contribute only the spawn attributes and the kill.
type Sidecar struct {
	cfg         SidecarConfig
	mu          sync.Mutex
	cmd         *exec.Cmd
	logFile     *os.File
	spawnActive atomic.Bool  // a spawned sidecar that has not exited yet
	lastHealth  atomic.Value // time.Time of the last healthy answer
}

func NewSidecar(cfg SidecarConfig) *Sidecar {
	return &Sidecar{cfg: cfg}
}

// Start launches the sidecar unless HealthURL is already answering or a spawned one is still
// starting up (loading its model). Calling it repeatedly is safe — the watcher in main relies on
// that to bring the sidecar up late, without a restart of the program.
func (s *Sidecar) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cfg.Command == "" {
		return nil
	}
	if s.cfg.HealthURL != "" && isHealthy(s.cfg.HealthURL) {
		return nil
	}
	if s.spawnActive.Load() {
		return nil // still loading; another spawn would only fight for the port
	}
	return s.spawnLocked()
}

// Healthy: the sidecar's health endpoint answers. A healthy answer is trusted for a second, so
// that /api/status polls do not hammer the sidecar.
func (s *Sidecar) Healthy() bool {
	if s.cfg.HealthURL == "" {
		return false
	}
	if t, ok := s.lastHealth.Load().(time.Time); ok && time.Since(t) < time.Second {
		return true
	}
	ok := isHealthy(s.cfg.HealthURL)
	if ok {
		s.lastHealth.Store(time.Now())
	}
	return ok
}

// Running: a spawned sidecar process has not exited (it may still be loading its model).
func (s *Sidecar) Running() bool { return s.spawnActive.Load() }

// Status: what the UI and the status endpoint report about ML detection.
func (s *Sidecar) Status() map[string]any {
	if s.cfg.Command == "" {
		return map[string]any{"available": false}
	}
	return map[string]any{
		"available": true,
		"running":   s.Running(),
		"healthy":   s.Healthy(),
		"endpoint":  s.cfg.HealthURL,
	}
}

func (s *Sidecar) spawnLocked() error {
	// Opened once and reused across respawns: the watcher may spawn every minute for hours.
	if s.cfg.LogDir != "" && s.logFile == nil {
		_ = os.MkdirAll(s.cfg.LogDir, 0o700)
		lf, err := os.OpenFile(filepath.Join(s.cfg.LogDir, "sidecar.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err == nil {
			s.logFile = lf
		}
	}

	cmd := exec.Command(s.cfg.Command, s.cfg.Args...)
	if s.cfg.WorkDir != "" {
		cmd.Dir = s.cfg.WorkDir
	}
	setPlatformAttrs(cmd)

	env := append([]string{}, os.Environ()...)
	for k, v := range s.cfg.Env {
		env = append(env, fmt.Sprintf("%s=%s", k, v))
	}
	cmd.Env = env

	if s.logFile != nil {
		cmd.Stdout = s.logFile
		cmd.Stderr = s.logFile
	}

	if err := cmd.Start(); err != nil {
		return err
	}
	s.cmd = cmd
	s.spawnActive.Store(true)

	// Reap in the background so the process handles are released when the sidecar exits.
	go func(c *exec.Cmd) {
		_ = c.Wait()
		s.spawnActive.Store(false)
	}(cmd)
	return nil
}

// Stop terminates the managed sidecar when the main program exits.
func (s *Sidecar) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cmd != nil && s.cmd.Process != nil {
		killPlatform(s.cmd)
		s.cmd = nil
	}
	if s.logFile != nil {
		_ = s.logFile.Close()
		s.logFile = nil
	}
}

func isHealthy(url string) bool {
	cli := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := cli.Get(url)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 500
}
