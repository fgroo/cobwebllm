//go:build !windows && !linux

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

type ProcessInfo struct {
	PID     uint32   `json:"pid"`
	Name    string   `json:"name"`
	Path    string   `json:"path"`
	Args    []string `json:"args,omitempty"`
	WorkDir string   `json:"work_dir,omitempty"`
}

type ActiveConnection struct {
	PID        uint32   `json:"pid"`
	Process    string   `json:"process"`
	Path       string   `json:"path"`
	RemoteIP   string   `json:"remote_ip"`
	RemotePort uint16   `json:"remote_port"`
	IPVersion  string   `json:"ip_version"`
	Command    string   `json:"command,omitempty"`
	Args       []string `json:"args,omitempty"`
	WorkDir    string   `json:"work_dir,omitempty"`
	Kind       string   `json:"kind,omitempty"`
	Key        string   `json:"-"`
}

type KnownHarness struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Runtime     string `json:"runtime"`
	Command     string `json:"command"`
	ProcessName string `json:"process_name"`
	Installed   bool   `json:"installed"`
	Running     bool   `json:"running"`
	Description string `json:"description"`
}

type LaunchOptions struct {
	Command            string
	Kind               string
	CaptureMode        string
	ProxyURL           string
	IPCBaseURL         string
	IPCSocketPath      string
	CACertPath         string
	HooksDir           string
	LANBypassList      string
	InterceptLocalhost bool
	RestartIfRunning   bool
	WorkDir            string
	RestartPID         uint32
	Args               []string
	HarnessName        string
}

func AcquireSingleInstance() (bool, func())                 { return true, func() {} }
func LookupProcessByLocalPort(localPort uint16) ProcessInfo { return ProcessInfo{Name: "local-client"} }
func ScanActiveLLMConnections() []ActiveConnection          { return nil }
func IsProcessRunning(imageName string) bool                { return false }
func KillProcessByName(imageName string) error              { return nil }

type SystemProxyManager struct {
	mu     sync.Mutex
	active bool
}

func RecoverNormalOperation(RecoveryOptions) []RecoveryStep { return nil }

func RecoverSupported() bool { return false }

func NewSystemProxyManager(dataDir, proxyAddr, uiBypassAddress string) *SystemProxyManager {
	return &SystemProxyManager{}
}

func (m *SystemProxyManager) RecoverFromCrashChecked() (bool, error) { return false, nil }
func (m *SystemProxyManager) Enable() error                          { m.mu.Lock(); m.active = true; m.mu.Unlock(); return nil }
func (m *SystemProxyManager) Disable()                               { m.mu.Lock(); m.active = false; m.mu.Unlock() }
func (m *SystemProxyManager) ProxyMode() string                      { return "none" }
func (m *SystemProxyManager) ForceReset()                            { m.Disable() }
func (m *SystemProxyManager) IsActive() bool                         { m.mu.Lock(); defer m.mu.Unlock(); return m.active }

func InstallUserCATrust(caCertPath string) (bool, string) { return true, "CA bereit: " + caCertPath }
func IsCATrusted(caCertPath string) bool                  { _, err := os.Stat(caCertPath); return err == nil }

func DetectKnownHarnesses() []KnownHarness {
	bins := []struct{ id, name, rt, bin, desc string }{
		{"claude-code", "Claude Code", "node", "claude", "Anthropic Terminal Agent"},
		{"gemini-cli", "Gemini CLI", "node", "gemini", "Google Terminal Agent"},
		{"codex-cli", "Codex CLI", "node", "codex", "OpenAI Terminal Agent"},
		{"aider", "Aider", "python", "aider", "Python Coding Agent"},
		{"opencode", "OpenCode", "native", "opencode", "Terminal Harness"},
	}
	var res []KnownHarness
	for _, b := range bins {
		p, err := exec.LookPath(b.bin)
		res = append(res, KnownHarness{
			ID: b.id, Name: b.name, Kind: "cli", Runtime: b.rt, Command: b.bin,
			ProcessName: b.bin, Installed: err == nil && p != "", Description: b.desc,
		})
	}
	return res
}

func LaunchHarness(opts LaunchOptions) (ProcessInfo, error) {
	parts := strings.Fields(opts.Command)
	if len(parts) == 0 {
		return ProcessInfo{}, fmt.Errorf("kein Befehl angegeben")
	}
	cmd := exec.Command(parts[0], parts[1:]...)
	env := append([]string{}, os.Environ()...)
	if opts.CaptureMode == "runtime_hook" && opts.HooksDir != "" {
		env = append(env,
			"NODE_OPTIONS=--require "+filepath.Join(opts.HooksDir, "node-preload.cjs"),
			"PYTHONPATH="+filepath.Join(opts.HooksDir, "python_hook"),
			"COBWEBLLM_IPC_URL="+opts.IPCBaseURL,
		)
	} else {
		env = append(env,
			"HTTP_PROXY="+opts.ProxyURL,
			"HTTPS_PROXY="+opts.ProxyURL,
			"NODE_USE_ENV_PROXY=1",
			"NODE_EXTRA_CA_CERTS="+opts.CACertPath,
			"SSL_CERT_FILE="+opts.CACertPath,
		)
	}
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		return ProcessInfo{}, err
	}
	return ProcessInfo{PID: uint32(cmd.Process.Pid), Name: filepath.Base(parts[0]), Path: parts[0]}, nil
}

func OpenUIWindow(url string) {
	_ = exec.Command("xdg-open", url).Start()
}
