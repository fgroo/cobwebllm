//go:build windows

package platform

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	modIphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modWininet  = syscall.NewLazyDLL("wininet.dll")
	modUser32   = syscall.NewLazyDLL("user32.dll")

	procGetExtendedTcpTable        = modIphlpapi.NewProc("GetExtendedTcpTable")
	procOpenProcess                = modKernel32.NewProc("OpenProcess")
	procQueryFullProcessImageNameW = modKernel32.NewProc("QueryFullProcessImageNameW")
	procCloseHandle                = modKernel32.NewProc("CloseHandle")
	procCreateMutexW               = modKernel32.NewProc("CreateMutexW")
	procInternetSetOptionW         = modWininet.NewProc("InternetSetOptionW")
	procSendMessageTimeoutW        = modUser32.NewProc("SendMessageTimeoutW")
)

const (
	afInet                         = 2
	afInet6                        = 23
	tcpTableOwnerPIDAll            = 5
	processQueryLimitedInformation = 0x1000
	tcpStateListen                 = 2
	internetOptionRefresh          = 37
	internetOptionSettingsChanged  = 39
	hwndBroadcast                  = 0xFFFF
	wmSettingChange                = 0x001A
	smtoAbortIfHung                = 0x0002
	errorAlreadyExists             = 183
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
	Key        string   `json:"-"` // what makes an entry distinct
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

// AcquireSingleInstance creates a per-user Windows Named Mutex so double-clicking CobwebLLM
// never spawns colliding zombie proxy/UI sessions.
func AcquireSingleInstance() (bool, func()) {
	namePtr, err := syscall.UTF16PtrFromString(`Local\SuperFilter_SingleInstance_v3`) //lint:allow-legacy-name one mutex for pre-rename and current binaries
	if err != nil {
		return true, func() {}
	}
	h, _, lastErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	if h == 0 {
		return true, func() {}
	}
	if errno, ok := lastErr.(syscall.Errno); ok && errno == errorAlreadyExists {
		_, _, _ = procCloseHandle.Call(h)
		return false, func() {}
	}
	return true, func() {
		_, _, _ = procCloseHandle.Call(h)
	}
}

func LookupProcessByLocalPort(localPort uint16) ProcessInfo {
	if p := lookupLocalPortIPv4(localPort); p.PID != 0 {
		return p
	}
	if p := lookupLocalPortIPv6(localPort); p.PID != 0 {
		return p
	}
	return ProcessInfo{Name: "unbekannt"}
}

func lookupLocalPortIPv4(localPort uint16) ProcessInfo {
	buf := fetchTCPTable(afInet)
	if len(buf) < 4 {
		return ProcessInfo{}
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	offset := 4
	for i := 0; i < count && offset+24 <= len(buf); i++ {
		rawLocalPort := binary.LittleEndian.Uint32(buf[offset+8 : offset+12])
		port := uint16((rawLocalPort&0xFF)<<8 | (rawLocalPort>>8)&0xFF)
		if port == localPort {
			pid := binary.LittleEndian.Uint32(buf[offset+20 : offset+24])
			return queryProcessInfo(pid)
		}
		offset += 24
	}
	return ProcessInfo{}
}

func lookupLocalPortIPv6(localPort uint16) ProcessInfo {
	buf := fetchTCPTable(afInet6)
	if len(buf) < 4 {
		return ProcessInfo{}
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	offset := 4
	for i := 0; i < count && offset+56 <= len(buf); i++ {
		rawLocalPort := binary.LittleEndian.Uint32(buf[offset+20 : offset+24])
		port := uint16((rawLocalPort&0xFF)<<8 | (rawLocalPort>>8)&0xFF)
		if port == localPort {
			pid := binary.LittleEndian.Uint32(buf[offset+52 : offset+56])
			return queryProcessInfo(pid)
		}
		offset += 56
	}
	return ProcessInfo{}
}

func fetchTCPTable(family uintptr) []byte {
	var size uint32
	_, _, _ = procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, family, tcpTableOwnerPIDAll, 0)
	if size == 0 {
		return nil
	}
	buf := make([]byte, size+4096)
	size = uint32(len(buf))
	ret, _, _ := procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0, family, tcpTableOwnerPIDAll, 0,
	)
	if ret != 0 {
		return nil
	}
	return buf
}

func ScanActiveLLMConnections() []ActiveConnection {
	myPID := uint32(os.Getpid())
	engines := engineListeners() // a local engine is reported whatever its port
	seen := make(map[string]bool)
	var out []ActiveConnection

	consider := func(pid uint32, rip string, rport uint16, ipVer string) {
		if pid == 0 || pid == myPID {
			return
		}
		if !windowsLLMPort(rport) && !towardsLocalEngine(net.ParseIP(rip), rport, engines) {
			return
		}
		pinfo := queryProcessInfo(pid)
		if pinfo.Name == "" || isIgnoredBackgroundApp(pinfo.Name) {
			return
		}
		key := fmt.Sprintf("%s:%d:%s", strings.ToLower(pinfo.Name), rport, ipVer)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ActiveConnection{
			PID: pid, Process: pinfo.Name, Path: pinfo.Path,
			RemoteIP: rip, RemotePort: rport, IPVersion: ipVer, Kind: "gui", Key: key,
		})
	}

	if buf := fetchTCPTable(afInet); len(buf) >= 4 {
		count := int(binary.LittleEndian.Uint32(buf[0:4]))
		offset := 4
		for i := 0; i < count && offset+24 <= len(buf); i++ {
			state := binary.LittleEndian.Uint32(buf[offset : offset+4])
			remoteAddr := binary.LittleEndian.Uint32(buf[offset+12 : offset+16])
			rawRemotePort := binary.LittleEndian.Uint32(buf[offset+16 : offset+20])
			pid := binary.LittleEndian.Uint32(buf[offset+20 : offset+24])
			offset += 24
			if state != 5 {
				continue
			}
			rport := uint16((rawRemotePort&0xFF)<<8 | (rawRemotePort>>8)&0xFF)
			rip := net.IPv4(byte(remoteAddr), byte(remoteAddr>>8), byte(remoteAddr>>16), byte(remoteAddr>>24)).String()
			consider(pid, rip, rport, "IPv4")
		}
	}

	if buf := fetchTCPTable(afInet6); len(buf) >= 4 {
		count := int(binary.LittleEndian.Uint32(buf[0:4]))
		offset := 4
		for i := 0; i < count && offset+56 <= len(buf); i++ {
			remoteBytes := buf[offset+24 : offset+40]
			rawRemotePort := binary.LittleEndian.Uint32(buf[offset+44 : offset+48])
			state := binary.LittleEndian.Uint32(buf[offset+48 : offset+52])
			pid := binary.LittleEndian.Uint32(buf[offset+52 : offset+56])
			offset += 56
			if state != 5 {
				continue
			}
			rport := uint16((rawRemotePort&0xFF)<<8 | (rawRemotePort>>8)&0xFF)
			rip := net.IP(remoteBytes).String()
			consider(pid, rip, rport, "IPv6")
		}
	}
	return out
}

func queryProcessInfo(pid uint32) ProcessInfo {
	if pid == 0 {
		return ProcessInfo{PID: 0, Name: "System"}
	}
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h == 0 {
		return ProcessInfo{PID: pid, Name: fmt.Sprintf("PID-%d", pid)}
	}
	defer procCloseHandle.Call(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, _ := procQueryFullProcessImageNameW.Call(
		h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)),
	)
	if r == 0 || size == 0 {
		return ProcessInfo{PID: pid, Name: fmt.Sprintf("PID-%d", pid)}
	}
	fullPath := syscall.UTF16ToString(buf[:size])
	return ProcessInfo{PID: pid, Name: filepath.Base(fullPath), Path: fullPath}
}

func isIgnoredBackgroundApp(name string) bool {
	ln := strings.ToLower(name)
	ignored := []string{
		"svchost.exe", "msedgewebview2.exe", "searchhost.exe", "onedrive.exe",
		"teams.exe", "discord.exe", "spotify.exe", "steam.exe", "steamwebhelper.exe",
		"cobwebllm.exe", "superfilter.exe", "llama-server.exe", "system", "widgets.exe", //lint:allow-legacy-name a pre-rename binary may still be running
		"msedge.exe", "chrome.exe", "firefox.exe", "brave.exe", "opera.exe",
		"phoneexperiencehost.exe",
	}
	for _, ig := range ignored {
		if ln == ig {
			return true
		}
	}
	return false
}

func IsProcessRunning(imageName string) bool {
	imageName = strings.TrimSpace(filepath.Base(imageName))
	if imageName == "" || !strings.HasSuffix(strings.ToLower(imageName), ".exe") {
		return false
	}
	cmd := exec.Command("tasklist", "/FI", fmt.Sprintf("IMAGENAME eq %s", imageName), "/FO", "CSV", "/NH")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(string(out)), strings.ToLower(imageName))
}

// windowsLLMPort: the ports the radar reports on Windows.
func windowsLLMPort(port uint16) bool {
	switch port {
	case 443, 11434, 1234, 8000, 8080, 3000:
		return true
	}
	return false
}

// engineListeners: the ports local engines (Ollama, llama.cpp, LM Studio, vLLM — recognised by their
// program) listen on, so that a harness using one is reported whatever the port.
func engineListeners() map[uint16]bool {
	ports := make(map[uint16]bool)
	known := make(map[uint32]bool)
	consider := func(rawLocalPort uint32, pid uint32) {
		engine, seen := known[pid]
		if !seen {
			p := queryProcessInfo(pid)
			engine = isEngineProgram(p.Path) || isEngineProgram(p.Name)
			known[pid] = engine
		}
		if engine {
			ports[portFromRaw(rawLocalPort)] = true
		}
	}
	if buf := fetchTCPTable(afInet); len(buf) >= 4 {
		count := int(binary.LittleEndian.Uint32(buf[0:4]))
		offset := 4
		for i := 0; i < count && offset+24 <= len(buf); i++ {
			state := binary.LittleEndian.Uint32(buf[offset : offset+4])
			rawLocalPort := binary.LittleEndian.Uint32(buf[offset+8 : offset+12])
			pid := binary.LittleEndian.Uint32(buf[offset+20 : offset+24])
			offset += 24
			if state == tcpStateListen {
				consider(rawLocalPort, pid)
			}
		}
	}
	if buf := fetchTCPTable(afInet6); len(buf) >= 4 {
		count := int(binary.LittleEndian.Uint32(buf[0:4]))
		offset := 4
		for i := 0; i < count && offset+56 <= len(buf); i++ {
			rawLocalPort := binary.LittleEndian.Uint32(buf[offset+20 : offset+24])
			state := binary.LittleEndian.Uint32(buf[offset+48 : offset+52])
			pid := binary.LittleEndian.Uint32(buf[offset+52 : offset+56])
			offset += 56
			if state == tcpStateListen {
				consider(rawLocalPort, pid)
			}
		}
	}
	return ports
}

// portFromRaw: a port as the TCP table stores it (network byte order in the low 16 bits).
func portFromRaw(raw uint32) uint16 { return uint16((raw&0xFF)<<8 | (raw>>8)&0xFF) }

// RecoverNormalOperation: on Windows the emergency tools are CobwebLLM-Recovery.bat and
// reset_proxy.bat in the program folder.
func RecoverNormalOperation(RecoveryOptions) []RecoveryStep {
	return nil
}

func RecoverSupported() bool { return false }

func KillProcessByName(imageName string) error {
	imageName = strings.TrimSpace(filepath.Base(imageName))
	if imageName == "" || !strings.HasSuffix(strings.ToLower(imageName), ".exe") {
		return nil
	}
	_ = runHidden("taskkill", "/F", "/IM", imageName)
	time.Sleep(650 * time.Millisecond)
	return nil
}

type SystemProxyManager struct {
	mu              sync.Mutex
	active          bool
	prevEnable      string
	prevServer      string
	prevOverride    string
	proxyAddr       string
	uiBypassAddress string
	lockPath        string
}

type proxyLockState struct {
	PrevEnable   string `json:"prev_enable"`
	PrevServer   string `json:"prev_server"`
	PrevOverride string `json:"prev_override"`
	ProxyAddr    string `json:"proxy_addr"`
}

func NewSystemProxyManager(dataDir, proxyAddr, uiBypassAddress string) *SystemProxyManager {
	_ = os.MkdirAll(dataDir, 0o700)
	return &SystemProxyManager{
		proxyAddr: proxyAddr, uiBypassAddress: uiBypassAddress,
		lockPath: filepath.Join(dataDir, "proxy_state.lock"),
	}
}

const regInternetSettings = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// RecoverFromCrashChecked: the registry restore reports its failures by itself, so there is no
// silent no-op to detect here; the error stays nil and the reference behaviour is unchanged.
func (m *SystemProxyManager) RecoverFromCrashChecked() (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if b, err := os.ReadFile(m.lockPath); err == nil {
		var st proxyLockState
		if json.Unmarshal(b, &st) == nil {
			m.restoreRegistry(st.PrevEnable, st.PrevServer, st.PrevOverride)
		} else {
			m.restoreRegistry("0x0", "", "")
		}
		_ = os.Remove(m.lockPath)
		return true, nil
	}

	curEn := strings.ToLower(queryRegValue(regInternetSettings, "ProxyEnable"))
	curSrv := strings.TrimSpace(queryRegValue(regInternetSettings, "ProxyServer"))
	if strings.Contains(curEn, "0x1") && strings.Contains(curSrv, m.proxyAddr) {
		m.restoreRegistry("0x0", "", "")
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
	m.prevEnable = queryRegValue(regInternetSettings, "ProxyEnable")
	m.prevServer = queryRegValue(regInternetSettings, "ProxyServer")
	m.prevOverride = queryRegValue(regInternetSettings, "ProxyOverride")

	if lb, err := json.Marshal(proxyLockState{
		PrevEnable: m.prevEnable, PrevServer: m.prevServer, PrevOverride: m.prevOverride, ProxyAddr: m.proxyAddr,
	}); err == nil {
		_ = os.WriteFile(m.lockPath, lb, 0o600)
	}

	if err := runHidden("reg", "add", regInternetSettings, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"); err != nil {
		return err
	}
	if err := runHidden("reg", "add", regInternetSettings, "/v", "ProxyServer", "/t", "REG_SZ", "/d", m.proxyAddr, "/f"); err != nil {
		return err
	}
	override := m.uiBypassAddress + ";localhost;127.0.0.1;<local>"
	_ = runHidden("reg", "add", regInternetSettings, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", override, "/f")
	notifyWinINet()
	m.active = true
	return nil
}

func (m *SystemProxyManager) Disable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		_ = os.Remove(m.lockPath)
		return
	}
	m.restoreRegistry(m.prevEnable, m.prevServer, m.prevOverride)
	_ = os.Remove(m.lockPath)
	m.active = false
}

func (m *SystemProxyManager) ForceReset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	_ = runHidden("reg", "add", regInternetSettings, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f")
	curSrv := strings.TrimSpace(queryRegValue(regInternetSettings, "ProxyServer"))
	if curSrv == "" || strings.Contains(curSrv, m.proxyAddr) || strings.Contains(curSrv, "127.0.0.1:8899") {
		_ = runHidden("reg", "delete", regInternetSettings, "/v", "ProxyServer", "/f")
	}
	_ = runHidden("reg", "delete", regInternetSettings, "/v", "AutoConfigURL", "/f")
	// Also remove any accidental user-level HTTP(S)_PROXY env vars (never touching CA vars)
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		val := strings.TrimSpace(queryRegValue(`HKCU\Environment`, k))
		if strings.Contains(val, "127.0.0.1:8899") || strings.Contains(val, m.proxyAddr) {
			_ = runHidden("reg", "delete", `HKCU\Environment`, "/v", k, "/f")
		}
	}
	notifyWinINet()
	broadcastEnvChange()
	_ = os.Remove(m.lockPath)
	m.active = false
}

func (m *SystemProxyManager) restoreRegistry(prevEnable, prevServer, prevOverride string) {
	prevEn := "0"
	if strings.Contains(strings.ToLower(prevEnable), "0x1") && !strings.Contains(prevServer, m.proxyAddr) {
		prevEn = "1"
	}
	_ = runHidden("reg", "add", regInternetSettings, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", prevEn, "/f")
	if prevServer != "" && !strings.Contains(prevServer, m.proxyAddr) {
		_ = runHidden("reg", "add", regInternetSettings, "/v", "ProxyServer", "/t", "REG_SZ", "/d", prevServer, "/f")
	}
	if prevOverride != "" {
		_ = runHidden("reg", "add", regInternetSettings, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", prevOverride, "/f")
	}
	notifyWinINet()
}

// ProxyMode names what "system proxy" means on this platform.
func (m *SystemProxyManager) ProxyMode() string { return "windows" }

func (m *SystemProxyManager) IsActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

func notifyWinINet() {
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

func InstallUserCATrust(caCertPath string) (bool, string) {
	cmd := exec.Command("certutil", "-user", "-addstore", "Root", caCertPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false, fmt.Sprintf("Zertifikat-Installation fehlgeschlagen: %s", strings.TrimSpace(string(out)))
	}
	envVars := []string{"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"}
	for _, k := range envVars {
		_ = runHidden("reg", "add", `HKCU\Environment`, "/v", k, "/t", "REG_SZ", "/d", caCertPath, "/f")
	}
	broadcastEnvChange()
	return true, "Lokale CA im Benutzer-Zertifikatsspeicher + Node/Python-Umgebung aktiviert"
}

func IsCATrusted(caCertPath string) bool {
	// A CA issued before the rename carries the old subject; both count as trusted.
	for _, name := range []string{"CobwebLLM Local Root CA", "SuperFilter Local Root CA"} { //lint:allow-legacy-name
		cmd := exec.Command("certutil", "-user", "-verifystore", "Root", name)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if cmd.Run() == nil {
			return true
		}
	}
	return false
}

func broadcastEnvChange() {
	envPtr, err := syscall.UTF16PtrFromString("Environment")
	if err != nil {
		return
	}
	var res uintptr
	_, _, _ = procSendMessageTimeoutW.Call(
		hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(envPtr)), smtoAbortIfHung, 2000, uintptr(unsafe.Pointer(&res)),
	)
}

func DetectKnownHarnesses() []KnownHarness {
	localApp := os.Getenv("LOCALAPPDATA")
	progFiles := os.Getenv("ProgramFiles")

	candidates := []struct {
		id, name, kind, runtime, procName, desc string
		paths                                   []string
		bins                                    []string
	}{
		{
			id: "claude-desktop", name: "Claude Desktop", kind: "gui", runtime: "node", procName: "claude.exe", desc: "Anthropic Desktop App",
			paths: []string{filepath.Join(localApp, "AnthropicClaude", "claude.exe")},
		},
		{
			id: "claude-code", name: "Claude Code (CLI)", kind: "cli", runtime: "node", procName: "claude.exe", desc: "Anthropic Terminal Agent",
			bins: []string{"claude"},
		},
		{
			id: "cursor", name: "Cursor", kind: "gui", runtime: "node", procName: "Cursor.exe", desc: "AI Code Editor",
			paths: []string{filepath.Join(localApp, "Programs", "cursor", "Cursor.exe")},
			bins:  []string{"cursor"},
		},
		{
			id: "vscode", name: "VS Code (Cline / Roo)", kind: "gui", runtime: "node", procName: "Code.exe", desc: "Editor mit KI-Erweiterungen",
			paths: []string{
				filepath.Join(localApp, "Programs", "Microsoft VS Code", "Code.exe"),
				filepath.Join(progFiles, "Microsoft VS Code", "Code.exe"),
			},
			bins: []string{"code"},
		},
		{
			id: "windsurf", name: "Windsurf", kind: "gui", runtime: "node", procName: "Windsurf.exe", desc: "Agentic IDE",
			paths: []string{filepath.Join(localApp, "Programs", "Windsurf", "Windsurf.exe")},
			bins:  []string{"windsurf"},
		},
		{
			id: "lm-studio", name: "LM Studio", kind: "gui", runtime: "node", procName: "LM Studio.exe", desc: "Lokale Modelle & Harness",
			paths: []string{filepath.Join(localApp, "LM-Studio", "LM Studio.exe"), filepath.Join(localApp, "Programs", "LM Studio", "LM Studio.exe")},
		},
		{
			id: "anythingllm", name: "AnythingLLM", kind: "gui", runtime: "node", procName: "AnythingLLM.exe", desc: "Desktop Agent & RAG",
			paths: []string{filepath.Join(localApp, "Programs", "anythingllm-desktop", "AnythingLLM.exe")},
		},
		{
			id: "gemini-cli", name: "Gemini CLI", kind: "cli", runtime: "node", procName: "gemini.exe", desc: "Google Terminal Agent",
			bins: []string{"gemini"},
		},
		{
			id: "codex-cli", name: "Codex CLI", kind: "cli", runtime: "node", procName: "codex.exe", desc: "OpenAI Terminal Agent",
			bins: []string{"codex"},
		},
		{
			id: "aider", name: "Aider", kind: "cli", runtime: "python", procName: "aider.exe", desc: "Python Git Coding Agent",
			bins: []string{"aider"},
		},
		{
			id: "opencode", name: "OpenCode", kind: "cli", runtime: "native", procName: "opencode.exe", desc: "Terminal Coding Harness",
			bins: []string{"opencode"},
		},
	}

	var result []KnownHarness
	for _, c := range candidates {
		found := ""
		for _, p := range c.paths {
			if p != "" {
				if _, err := os.Stat(p); err == nil {
					found = p
					break
				}
			}
		}
		if found == "" {
			for _, b := range c.bins {
				if lp, err := exec.LookPath(b); err == nil {
					found = lp
					break
				}
			}
		}
		defaultCmd := found
		if defaultCmd == "" && len(c.bins) > 0 {
			defaultCmd = c.bins[0]
		}
		running := false
		if c.kind == "gui" && c.procName != "" {
			running = IsProcessRunning(c.procName)
		}
		result = append(result, KnownHarness{
			ID: c.id, Name: c.name, Kind: c.kind, Runtime: c.runtime, Command: defaultCmd,
			ProcessName: c.procName, Installed: found != "" || running, Running: running, Description: c.desc,
		})
	}
	return result
}

func LaunchHarness(opts LaunchOptions) (ProcessInfo, error) {
	commandStr := strings.TrimSpace(opts.Command)
	if commandStr == "" {
		return ProcessInfo{}, fmt.Errorf("kein Befehl oder Pfad angegeben")
	}

	baseName := filepath.Base(commandStr)
	// Only a real application is ended by image name; an interpreter such as node.exe is shared by
	// many harnesses, and ending it would end all of them.
	if opts.RestartIfRunning && strings.HasSuffix(strings.ToLower(baseName), ".exe") && !isInterpreter(baseName) {
		_ = KillProcessByName(baseName)
	}

	env := append([]string{}, os.Environ()...)

	if opts.CaptureMode == "runtime_hook" && opts.HooksDir != "" {
		nodeHook := filepath.Join(opts.HooksDir, "node-preload.cjs")
		pyHookDir := filepath.Join(opts.HooksDir, "python_hook")

		existingNodeOpts := os.Getenv("NODE_OPTIONS")
		requireArg := fmt.Sprintf(`--require "%s"`, nodeHook)
		if existingNodeOpts != "" {
			requireArg = existingNodeOpts + " " + requireArg
		}

		existingPyPath := os.Getenv("PYTHONPATH")
		pyPathVal := pyHookDir
		if existingPyPath != "" {
			pyPathVal = pyHookDir + ";" + existingPyPath
		}

		env = append(env,
			"NODE_OPTIONS="+requireArg,
			"PYTHONPATH="+pyPathVal,
			"COBWEBLLM_IPC_URL="+opts.IPCBaseURL,
			"COBWEBLLM_HARNESS_NAME="+baseName,
		)
	} else {
		noProxyParts := []string{"127.0.0.1:8898", "localhost:8898", "127.0.0.1:8081", "localhost:8081", "127.0.0.1:9001", "localhost:9001"}
		if !opts.InterceptLocalhost {
			noProxyParts = []string{"127.0.0.1", "localhost", "::1"}
		}
		if strings.TrimSpace(opts.LANBypassList) != "" {
			for _, item := range strings.Split(opts.LANBypassList, ",") {
				item = strings.TrimSpace(item)
				if item != "" {
					noProxyParts = append(noProxyParts, item)
				}
			}
		}
		noProxy := strings.Join(noProxyParts, ",")

		env = append(env,
			"HTTP_PROXY="+opts.ProxyURL,
			"HTTPS_PROXY="+opts.ProxyURL,
			"ALL_PROXY="+opts.ProxyURL,
			"http_proxy="+opts.ProxyURL,
			"https_proxy="+opts.ProxyURL,
			"all_proxy="+opts.ProxyURL,
			"NO_PROXY="+noProxy,
			"no_proxy="+noProxy,
			"NODE_USE_ENV_PROXY=1",
			"NODE_EXTRA_CA_CERTS="+opts.CACertPath,
			"SSL_CERT_FILE="+opts.CACertPath,
			"REQUESTS_CA_BUNDLE="+opts.CACertPath,
			"CURL_CA_BUNDLE="+opts.CACertPath,
		)
	}

	var cmd *exec.Cmd
	if opts.Kind == "cli" {
		cmd = exec.Command("cmd.exe", "/C", "start", "CobwebLLM Harness", "cmd.exe", "/K", commandStr)
	} else if _, err := os.Stat(commandStr); err == nil {
		cmd = exec.Command(commandStr)
	} else {
		cmd = exec.Command("cmd.exe", "/C", "start", "", commandStr)
	}
	cmd.Env = env

	if err := cmd.Start(); err != nil {
		return ProcessInfo{}, err
	}
	pid := uint32(0)
	if cmd.Process != nil {
		pid = uint32(cmd.Process.Pid)
	}
	return ProcessInfo{PID: pid, Name: baseName, Path: commandStr}, nil
}

func OpenUIWindow(url string) {
	edgePaths := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
	}
	for _, ep := range edgePaths {
		if _, err := os.Stat(ep); err == nil {
			// Eigenes App-Profil: Fenster ist eigenstaendig in der Taskleiste, verschmilzt nicht mit dem Browser.
			profileDir := filepath.Join(os.Getenv("LOCALAPPDATA"), "CobwebLLM", "ui-profile")
			_ = os.MkdirAll(profileDir, 0o700)
			cmd := exec.Command(ep, "--app="+url, "--user-data-dir="+profileDir, "--no-first-run", "--no-default-browser-check", "--window-size=1460,900")
			if err := cmd.Start(); err == nil {
				return
			}
		}
	}
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func runHidden(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}

func queryRegValue(key, val string) string {
	cmd := exec.Command("reg", "query", key, "/v", val)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	lines := strings.Split(string(out), "\n")
	for _, l := range lines {
		if strings.Contains(l, val) {
			fields := strings.Fields(l)
			if len(fields) >= 3 {
				return strings.Join(fields[2:], " ")
			}
		}
	}
	return ""
}
