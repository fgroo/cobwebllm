//go:build linux

package platform

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The system proxy on Linux is the desktop's proxy setting, as the registry is on Windows: enable
// with a backup, restore on disable, restore after a crash. GNOME (gsettings) and KDE Plasma
// (kioslaverc) are supported; without either, the proxy is only published as an environment file.

const (
	proxyBackendNone  = "none"
	proxyBackendGNOME = "gnome"
	proxyBackendKDE   = "kde"
	proxyBackendEnv   = "env"
	kdeProxyGroup     = "Proxy Settings"
)

var gnomeProxyKeys = []struct{ schema, key string }{
	{"org.gnome.system.proxy", "mode"},
	{"org.gnome.system.proxy", "use-same-proxy"},
	{"org.gnome.system.proxy", "ignore-hosts"},
	{"org.gnome.system.proxy.http", "host"},
	{"org.gnome.system.proxy.http", "port"},
	{"org.gnome.system.proxy.https", "host"},
	{"org.gnome.system.proxy.https", "port"},
}

// proxyLockState is written before the desktop setting is changed and removed after it is
// restored; finding it at start means the previous run did not get to restore.
type proxyLockState struct {
	Backend       string            `json:"backend"`
	Settings      map[string]string `json:"settings,omitempty"`   // GNOME: previous literal per "schema key"
	Kioslaverc    string            `json:"kioslaverc,omitempty"` // KDE: previous file content
	HadKioslaverc bool              `json:"had_kioslaverc"`
}

type SystemProxyManager struct {
	mu        sync.Mutex
	active    bool
	backend   string
	envPath   string
	lockPath  string
	proxyAddr string
	prev      proxyLockState
}

func NewSystemProxyManager(dataDir, proxyAddr, _ string) *SystemProxyManager {
	_ = os.MkdirAll(dataDir, 0o700)
	return &SystemProxyManager{
		backend:   detectProxyBackend(),
		envPath:   filepath.Join(dataDir, "proxy.env"),
		lockPath:  filepath.Join(dataDir, "proxy_state.lock"),
		proxyAddr: proxyAddr,
	}
}

// ProxyMode names what "system proxy" means on this machine: gnome, kde, env or none.
func (m *SystemProxyManager) ProxyMode() string { return m.backend }

func detectProxyBackend() string {
	if forced := strings.ToLower(strings.TrimSpace(os.Getenv("COBWEBLLM_PROXY_BACKEND"))); forced != "" {
		switch forced {
		case proxyBackendGNOME, proxyBackendKDE, proxyBackendEnv, proxyBackendNone:
			return forced
		}
	}
	desktop := strings.ToLower(os.Getenv("XDG_CURRENT_DESKTOP") + " " + os.Getenv("DESKTOP_SESSION"))
	kdeFirst := os.Getenv("KDE_FULL_SESSION") != "" || strings.Contains(desktop, "kde") || strings.Contains(desktop, "plasma")
	tryKDE := func() bool { return kdeWriteTool() != "" }
	tryGNOME := func() bool { return gnomeAvailable() }
	if kdeFirst {
		if tryKDE() {
			return proxyBackendKDE
		}
		if tryGNOME() {
			return proxyBackendGNOME
		}
		return proxyBackendEnv
	}
	if tryGNOME() {
		return proxyBackendGNOME
	}
	if tryKDE() {
		return proxyBackendKDE
	}
	return proxyBackendEnv
}

func runTool(timeout time.Duration, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	done := make(chan struct{})
	var out []byte
	var err error
	go func() {
		out, err = cmd.Output()
		close(done)
	}()
	select {
	case <-done:
		return string(out), err
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		<-done
		return "", fmt.Errorf("%s: Zeitüberschreitung", name)
	}
}

// --- GNOME (gsettings) ---

func gsettings(args ...string) (string, error) {
	return runTool(5*time.Second, "gsettings", args...)
}

// sessionBusReachable: gsettings needs the session bus. Without one it does not fail — it answers
// every set with exit 0 and every get with a default — which would make a restore a silent no-op
// and a backup a copy of defaults. TTY, SSH and minimal window managers have no bus.
func sessionBusReachable() bool {
	if addr := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); addr != "" {
		return true
	}
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" {
		if st, err := os.Stat(filepath.Join(runtimeDir, "bus")); err == nil && st.Mode()&os.ModeSocket != 0 {
			return true
		}
	}
	return false
}

func gnomeAvailable() bool {
	if !sessionBusReachable() {
		return false
	}
	if _, err := exec.LookPath("gsettings"); err != nil {
		return false
	}
	for _, k := range gnomeProxyKeys {
		if _, err := gsettings("get", k.schema, k.key); err != nil {
			return false
		}
	}
	return true
}

// --- KDE Plasma (kioslaverc) ---

func kdeWriteTool() string {
	for _, t := range []string{"kwriteconfig6", "kwriteconfig5"} {
		if _, err := exec.LookPath(t); err == nil {
			return t
		}
	}
	return ""
}

func kioslavercPath() string {
	cfg, err := os.UserConfigDir()
	if err != nil {
		cfg = "."
	}
	return filepath.Join(cfg, "kioslaverc")
}

func kdeWrite(tool, key, value string) error {
	_, err := runTool(5*time.Second, tool, "--file", "kioslaverc", "--group", kdeProxyGroup, "--key", key, value)
	return err
}

// --- lifecycle ---

// RecoverFromCrashChecked is RecoverFromCrash with its result: whether the desktop was changed,
// and whether putting its settings back failed — then the state file stays for the next attempt.
func (m *SystemProxyManager) RecoverFromCrashChecked() (changed bool, restoreErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b, err := os.ReadFile(m.lockPath); err == nil {
		var st proxyLockState
		if json.Unmarshal(b, &st) == nil {
			m.prev = st
			if st.Backend == proxyBackendGNOME && !sessionBusReachable() {
				err := fmt.Errorf("kein Sitzungs-Bus: gsettings würde nur Standardwerte setzen; die Sicherung bleibt")
				log.Printf("[CobwebLLM] Proxy-Einstellungen konnten nicht zurückgestellt werden — %v", err)
				return true, err
			}
			if err := m.restoreLocked(); err != nil {
				log.Printf("[CobwebLLM] Proxy-Einstellungen konnten nicht zurückgestellt werden — die Sicherung bleibt: %v", err)
				return true, err
			}
		} else {
			m.forceOffLocked()
		}
		_ = os.Remove(m.lockPath)
		return true, nil
	}
	// No state file, but the desktop still points at this proxy: switch it off rather than
	// leaving a dead proxy behind.
	if m.desktopPointsAtProxy() {
		m.forceOffLocked()
		return true, nil
	}
	return false, nil
}

func (m *SystemProxyManager) Enable() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active {
		return nil
	}
	// A backup from a session that could not restore it is the only copy of the user's settings:
	// it is never overwritten here; the recovery or a clean restore has to clear it first.
	if _, err := os.Stat(m.lockPath); err == nil && m.backend != proxyBackendEnv {
		return fmt.Errorf("die Proxy-Einstellungen einer früheren Sitzung sind noch nicht zurückgestellt (Sicherung vorhanden) — cobwebllm-reset-proxy ausführen")
	}
	st := proxyLockState{Backend: m.backend}
	switch m.backend {
	case proxyBackendGNOME:
		st.Settings = map[string]string{}
		for _, k := range gnomeProxyKeys {
			v, err := gsettings("get", k.schema, k.key)
			if err != nil {
				return err
			}
			st.Settings[k.schema+" "+k.key] = strings.TrimSpace(v)
		}
	case proxyBackendKDE:
		prev, err := os.ReadFile(kioslavercPath())
		st.HadKioslaverc = err == nil
		st.Kioslaverc = string(prev)
	}
	if st.Backend == proxyBackendGNOME || st.Backend == proxyBackendKDE {
		if lb, err := json.Marshal(st); err == nil {
			_ = os.WriteFile(m.lockPath, lb, 0o600)
		}
	}
	// The backup is what a failed switch is put back from: it must be in place before the desktop
	// is touched, or the restore below has nothing to restore from.
	m.prev = st
	if err := m.applyLocked(); err != nil {
		// Put the desktop back; only a verified restore may drop the backup. A half-applied
		// desktop without its backup would become the "previous" state of the next Enable.
		if rerr := m.restoreLocked(); rerr != nil {
			return fmt.Errorf("Proxy konnte nicht eingeschaltet werden (%v) und der vorherige Zustand konnte nicht zurückgestellt werden — die Sicherung bleibt: %w", err, rerr)
		}
		_ = os.Remove(m.lockPath)
		return err
	}
	m.writeEnvFile()
	m.active = true
	return nil
}

func (m *SystemProxyManager) Disable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		// Only the proxy environment is this call's to remove. The state file belongs to the
		// session that wrote it: a backup whose restore failed must outlive a normal exit, or the
		// user's own settings are gone while the desktop still points at the filter.
		_ = os.Remove(m.envPath)
		return
	}
	if err := m.restoreLocked(); err != nil {
		log.Printf("[CobwebLLM] Proxy-Einstellungen konnten nicht zurückgestellt werden — die Sicherung bleibt: %v", err)
		return
	}
	_ = os.Remove(m.lockPath)
	_ = os.Remove(m.envPath)
	m.active = false
}

func (m *SystemProxyManager) ForceReset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forceOffLocked()
	_ = os.Remove(m.lockPath)
	_ = os.Remove(m.envPath)
	m.active = false
}

func (m *SystemProxyManager) IsActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

// --- internals (mu held) ---

func (m *SystemProxyManager) hostPort() (string, string) {
	host, port, err := net.SplitHostPort(m.proxyAddr)
	if err != nil {
		return "127.0.0.1", "8899"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return host, port
}

// bypassHosts: loopback and the local network never go through the proxy, like the Windows
// override list (localhost, 127.0.0.1, <local>).
func (m *SystemProxyManager) bypassHosts() []string {
	return []string{"localhost", "127.0.0.0/8", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", ".local"}
}

func (m *SystemProxyManager) applyLocked() error {
	host, port := m.hostPort()
	switch m.backend {
	case proxyBackendGNOME:
		p, err := strconv.Atoi(port)
		if err != nil {
			return fmt.Errorf("Proxy-Port %q: %w", port, err)
		}
		quoted := make([]string, 0, len(m.bypassHosts()))
		for _, h := range m.bypassHosts() {
			quoted = append(quoted, "'"+h+"'")
		}
		steps := [][3]string{
			{"org.gnome.system.proxy", "mode", "'manual'"},
			{"org.gnome.system.proxy", "use-same-proxy", "false"},
			{"org.gnome.system.proxy", "ignore-hosts", "[" + strings.Join(quoted, ", ") + "]"},
			{"org.gnome.system.proxy.http", "host", "'" + host + "'"},
			{"org.gnome.system.proxy.http", "port", strconv.Itoa(p)},
			{"org.gnome.system.proxy.https", "host", "'" + host + "'"},
			{"org.gnome.system.proxy.https", "port", strconv.Itoa(p)},
		}
		for _, s := range steps {
			if _, err := gsettings("set", s[0], s[1], s[2]); err != nil {
				return fmt.Errorf("gsettings set %s %s: %w", s[0], s[1], err)
			}
		}
	case proxyBackendKDE:
		tool := kdeWriteTool()
		if tool == "" {
			return fmt.Errorf("kwriteconfig nicht gefunden")
		}
		for _, kv := range [][2]string{
			{"ProxyType", "1"},
			{"httpProxy", "http://" + host + ":" + port},
			{"httpsProxy", "http://" + host + ":" + port},
			{"NoProxyFor", strings.Join(m.bypassHosts(), ",")},
		} {
			if err := kdeWrite(tool, kv[0], kv[1]); err != nil {
				return fmt.Errorf("%s %s: %w", tool, kv[0], err)
			}
		}
	}
	return nil
}

// restoreLocked puts the desktop's own proxy settings back and says whether it succeeded. A
// failure must be reported: the state file is the only copy of those settings, and it must not be
// removed while the desktop still points at the filter.
func (m *SystemProxyManager) restoreLocked() error {
	switch m.prev.Backend {
	case proxyBackendGNOME:
		for _, k := range gnomeProxyKeys {
			v, ok := m.prev.Settings[k.schema+" "+k.key]
			if !ok {
				continue
			}
			if _, err := gsettings("set", k.schema, k.key, v); err != nil {
				return err
			}
		}
		// gsettings without a session bus answers with defaults and exit 0 instead of failing,
		// so the result is read back and compared with what was backed up.
		for _, k := range gnomeProxyKeys {
			want, ok := m.prev.Settings[k.schema+" "+k.key]
			if !ok {
				continue
			}
			got, err := gsettings("get", k.schema, k.key)
			if err != nil || strings.TrimSpace(got) != want {
				return fmt.Errorf("%s %s: sollte %q sein, steht aber %q", k.schema, k.key, want, strings.TrimSpace(got))
			}
		}
	case proxyBackendKDE:
		path := kioslavercPath()
		var err error
		if m.prev.HadKioslaverc {
			err = os.WriteFile(path, []byte(m.prev.Kioslaverc), 0o600)
		} else {
			err = os.Remove(path)
		}
		if err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// forceOffLocked switches the desktop proxy off without touching anything else.
func (m *SystemProxyManager) forceOffLocked() {
	switch m.backend {
	case proxyBackendGNOME:
		_, _ = gsettings("set", "org.gnome.system.proxy", "mode", "'none'")
	case proxyBackendKDE:
		if tool := kdeWriteTool(); tool != "" {
			_ = kdeWrite(tool, "ProxyType", "0")
		}
	}
}

func (m *SystemProxyManager) desktopPointsAtProxy() bool {
	host, port := m.hostPort()
	switch m.backend {
	case proxyBackendGNOME:
		mode, err1 := gsettings("get", "org.gnome.system.proxy", "mode")
		h, err2 := gsettings("get", "org.gnome.system.proxy.http", "host")
		p, err3 := gsettings("get", "org.gnome.system.proxy.http", "port")
		return err1 == nil && err2 == nil && err3 == nil &&
			strings.Contains(mode, "manual") && strings.Contains(h, host) && strings.Contains(p, port)
	case proxyBackendKDE:
		b, err := os.ReadFile(kioslavercPath())
		return err == nil && strings.Contains(string(b), "http://"+host+":"+port)
	}
	return false
}

func (m *SystemProxyManager) writeEnvFile() {
	host, port := m.hostPort()
	addr := "http://" + host + ":" + port
	no := strings.Join(m.bypassHosts(), ",")
	content := fmt.Sprintf("export HTTP_PROXY=%s\nexport HTTPS_PROXY=%s\nexport ALL_PROXY=%s\nexport http_proxy=%s\nexport https_proxy=%s\nexport NO_PROXY=%s\nexport no_proxy=%s\nexport NODE_USE_ENV_PROXY=1\n",
		addr, addr, addr, addr, addr, no, no)
	_ = os.WriteFile(m.envPath, []byte(content), 0o600)
}
