//go:build linux

package platform

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type ProcessInfo struct {
	PID     uint32   `json:"pid"`
	Name    string   `json:"name"`
	Path    string   `json:"path"`
	Args    []string `json:"args,omitempty"` // the full command line
	WorkDir string   `json:"work_dir,omitempty"`
}

type ActiveConnection struct {
	PID        uint32   `json:"pid"`
	Process    string   `json:"process"`
	Path       string   `json:"path"`
	RemoteIP   string   `json:"remote_ip"`
	RemotePort uint16   `json:"remote_port"`
	IPVersion  string   `json:"ip_version"`
	Command    string   `json:"command,omitempty"`  // how the process was started
	Args       []string `json:"args,omitempty"`     // the same, unsplit
	WorkDir    string   `json:"work_dir,omitempty"` // where it was started
	Kind       string   `json:"kind,omitempty"`     // cli: in a terminal · gui: as a window
	Key        string   `json:"-"`                  // what makes an entry distinct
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
	WorkDir            string   // start the command in this directory
	RestartPID         uint32   // stop exactly this instance before starting
	Args               []string // the command's exact arguments, when it comes from the radar
	HarnessName        string   // name the harness reports to CobwebLLM
}

// AcquireSingleInstance uses POSIX flock on $XDG_RUNTIME_DIR/cobwebllm.lock
// so duplicate launches open the existing UI instead of colliding on ports.
func AcquireSingleInstance() (bool, func()) {
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = os.TempDir()
	}
	lockPath := filepath.Join(runtimeDir, fmt.Sprintf("cobwebllm-%d.lock", os.Getuid()))
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return true, func() {}
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return false, func() {}
	}
	return true, func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
		_ = os.Remove(lockPath)
	}
}

// LookupProcessByLocalPort resolves a local TCP source port to PID + binary path on Linux
// via /proc/net/tcp + /proc/net/tcp6 -> socket inode -> /proc/<pid>/fd.
func LookupProcessByLocalPort(localPort uint16) ProcessInfo {
	inode := findInodeByLocalPort("/proc/net/tcp", localPort)
	if inode == "" {
		inode = findInodeByLocalPort("/proc/net/tcp6", localPort)
	}
	if inode == "" {
		return ProcessInfo{Name: "lokaler-client"}
	}
	if pid := findPIDBySocketInode(inode); pid > 0 {
		return queryProcPID(pid)
	}
	return ProcessInfo{Name: "lokaler-client"}
}

// ScanActiveLLMConnections passively scans /proc/net/tcp & /proc/net/tcp6 for ESTABLISHED
// connections to HTTPS (443) or common local LLM ports (11434, 1234, 8000, 8080, 3000) — or to a
// port a local engine such as Strata listens on, whatever its number.
func ScanActiveLLMConnections() []ActiveConnection {
	myPID := uint32(os.Getpid())
	inodeMap := buildSocketInodeToPIDMap()
	procs := newProcCache()
	engines := engineListeners(inodeMap, procs)
	seen := make(map[string]bool)
	var out []ActiveConnection

	scanFile := func(procPath string, ipVer string) {
		f, err := os.Open(procPath)
		if err != nil {
			return
		}
		defer f.Close()

		sc := bufio.NewScanner(f)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 {
				continue
			}
			// 01 = TCP_ESTABLISHED
			if fields[3] != "01" {
				continue
			}
			rip, rport, ok := parseProcAddr(fields[2], ipVer == "IPv6")
			if !ok {
				continue
			}
			if ip := net.ParseIP(rip); !reportsEndpoint(ip, rport) && !towardsLocalEngine(ip, rport, engines) {
				continue
			}
			inode := fields[9]
			pid, found := inodeMap[inode]
			if !found || pid == 0 || pid == myPID {
				continue
			}
			pinfo := procs.get(pid)
			if isIgnoredLinuxApp(pinfo.Name) {
				continue
			}
			// Towards the public internet every desktop shell and updater has an HTTPS connection
			// open; only harness runtimes and known harness programs are reported there.
			if ip := net.ParseIP(rip); rport == 443 && ip != nil && !ip.IsLoopback() && !ip.IsPrivate() &&
				!isHarnessExecutable(pinfo.Path) && !isHarnessExecutable(pinfo.Name) {
				continue
			}
			owner, restartable := ownerProcess(pinfo, procs)
			key := fmt.Sprintf("%d:%s:%d:%s", owner.PID, strings.ToLower(owner.Name), rport, ipVer)
			if seen[key] {
				continue
			}
			seen[key] = true
			kind := launchKind(owner)
			if !restartable {
				kind = "" // a helper whose application cannot be found cannot be restarted
			}
			out = append(out, ActiveConnection{
				PID: owner.PID, Process: owner.Name, Path: owner.Path,
				RemoteIP: rip, RemotePort: rport, IPVersion: ipVer,
				Command: strings.Join(owner.Args, " "), Args: owner.Args, WorkDir: owner.WorkDir,
				Kind: kind, Key: key,
			})
		}
	}

	scanFile("/proc/net/tcp", "IPv4")
	scanFile("/proc/net/tcp6", "IPv6")
	return out
}

// procCache answers queryProcPID for a pid once per scan: the radar reads every process that
// owns a reported connection, and a process with several connections was read several times.
type procCache map[uint32]ProcessInfo

func newProcCache() procCache { return make(procCache) }

func (c procCache) get(pid uint32) ProcessInfo {
	if p, ok := c[pid]; ok {
		return p
	}
	p := queryProcPID(pid)
	c[pid] = p
	return p
}

// engineListeners: the ports local engines (Strata, Ollama, llama.cpp, LM Studio, vLLM) listen on,
// each recognised by what it was started as — so a harness using one is reported on any port.
func engineListeners(inodeMap map[string]uint32, procs procCache) map[uint16]bool {
	ports := make(map[uint16]bool)
	known := make(map[uint32]bool)
	scanFile := func(procPath string, isV6 bool) {
		f, err := os.Open(procPath)
		if err != nil {
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 || fields[3] != "0A" { // 0A = TCP_LISTEN
				continue
			}
			_, lport, ok := parseProcAddr(fields[1], isV6)
			pid, found := inodeMap[fields[9]]
			if !ok || !found || pid == 0 {
				continue
			}
			engine, seen := known[pid]
			if !seen {
				p := procs.get(pid)
				engine = isEngineProgram(p.Path)
				for _, arg := range p.Args {
					if isEngineProgram(arg) {
						engine = true
					}
				}
				known[pid] = engine
			}
			if engine {
				ports[lport] = true
			}
		}
	}
	scanFile("/proc/net/tcp", false)
	scanFile("/proc/net/tcp6", true)
	return ports
}

// launchKind: how the radar's "restart & couple" can start the process again — in a terminal
// ("cli") or as a window ("gui").
func launchKind(p ProcessInfo) string {
	if runsInTerminal(p.Path) || (len(p.Args) > 0 && runsInTerminal(p.Args[0])) {
		return "cli"
	}
	return "gui"
}

func findInodeByLocalPort(procFile string, targetPort uint16) string {
	f, err := os.Open(procFile)
	if err != nil {
		return ""
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		_, lport, ok := parseProcAddr(fields[1], strings.HasSuffix(procFile, "6"))
		if ok && lport == targetPort && fields[9] != "0" {
			return fields[9]
		}
	}
	return ""
}

func parseProcAddr(hexAddrPort string, isV6 bool) (string, uint16, bool) {
	parts := strings.Split(hexAddrPort, ":")
	if len(parts) != 2 {
		return "", 0, false
	}
	p64, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return "", 0, false
	}
	b, err := hex.DecodeString(parts[0])
	if err != nil {
		return "", 0, false
	}
	if !isV6 && len(b) == 4 {
		ip := net.IPv4(b[3], b[2], b[1], b[0]).String()
		return ip, uint16(p64), true
	}
	if isV6 && len(b) == 16 {
		// Linux /proc/net/tcp6 stores four 32-bit little-endian words
		ipBytes := make([]byte, 16)
		for w := 0; w < 4; w++ {
			ipBytes[w*4+0] = b[w*4+3]
			ipBytes[w*4+1] = b[w*4+2]
			ipBytes[w*4+2] = b[w*4+1]
			ipBytes[w*4+3] = b[w*4+0]
		}
		return net.IP(ipBytes).String(), uint16(p64), true
	}
	return "", 0, false
}

func processIDs() []uint32 {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []uint32
	for _, ent := range entries {
		if pid, err := strconv.ParseUint(ent.Name(), 10, 32); err == nil {
			out = append(out, uint32(pid))
		}
	}
	return out
}

// socketOwners walks every process's descriptors and calls visit(pid, inode) for each socket,
// until visit says stop.
func socketOwners(visit func(pid, inode uint32) bool) {
	for _, pid := range processIDs() {
		fdDir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode, err := strconv.ParseUint(target[len("socket:["):len(target)-1], 10, 32)
			if err == nil && !visit(pid, uint32(inode)) {
				return
			}
		}
	}
}

func buildSocketInodeToPIDMap() map[string]uint32 {
	m := make(map[string]uint32, 256)
	socketOwners(func(pid, inode uint32) bool {
		m[strconv.FormatUint(uint64(inode), 10)] = pid
		return true
	})
	return m
}

func findPIDBySocketInode(targetInode string) uint32 {
	want, err := strconv.ParseUint(targetInode, 10, 32)
	if err != nil {
		return 0
	}
	var found uint32
	socketOwners(func(pid, inode uint32) bool {
		if inode != uint32(want) {
			return true
		}
		found = pid
		return false // found the owner: stop
	})
	return found
}

func queryProcPID(pid uint32) ProcessInfo {
	base := fmt.Sprintf("/proc/%d", pid)
	exePath, _ := os.Readlink(filepath.Join(base, "exe"))
	commBytes, _ := os.ReadFile(filepath.Join(base, "comm"))
	workDir, _ := os.Readlink(filepath.Join(base, "cwd"))
	args := readCmdline(pid)
	name := displayNameArgs(strings.TrimSpace(string(commBytes)), args, workDir)
	if name == "" && exePath != "" {
		name = filepath.Base(exePath)
	}
	if name == "" {
		name = fmt.Sprintf("pid-%d", pid)
	}
	return ProcessInfo{PID: pid, Name: name, Path: exePath, Args: args, WorkDir: workDir}
}

func isIgnoredLinuxApp(name string) bool {
	ln := strings.ToLower(name)
	ignored := []string{
		"cobwebllm", "llama-server", "systemd", "dbus-daemon", "NetworkManager",
		"firefox", "firefox-esr", "chrome", "chromium", "chromium-browser",
		"brave", "vivaldi", "opera", "spotify", "discord", "steam", "slack",
	}
	for _, ig := range ignored {
		if ln == strings.ToLower(ig) {
			return true
		}
	}
	return false
}

// IsProcessRunning: whether a program of that name runs — started under it (see isStartedAs),
// or named so by what it runs.
func IsProcessRunning(procName string) bool {
	target := strings.ToLower(strings.TrimSpace(filepath.Base(procName)))
	if target == "" {
		return false
	}
	for _, pid := range processIDs() {
		if isStartedAs(uint64(pid), target) {
			return true
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		if err == nil && strings.EqualFold(displayNameArgs(strings.TrimSpace(string(b)), readCmdline(pid), ""), target) {
			return true
		}
	}
	return false
}

// displayNameArgs names a process the way users think of it. Node.js calls its main thread
// "MainThread" in comm, which hid every Node-based harness; such processes are named after the
// package they belong to (DeepSeek Harness, Claude Code ...), else after their script.
func displayNameArgs(comm string, args []string, workDir string) string {
	if comm != "MainThread" && comm != "node" {
		return comm
	}
	if name := nodeProjectName(args, workDir); name != "" {
		return name
	}
	if len(args) < 2 {
		if comm == "MainThread" {
			return "node"
		}
		return comm
	}
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if strings.Contains(a, "/") || strings.HasPrefix(a, ".") || strings.HasSuffix(a, ".js") || strings.HasSuffix(a, ".mjs") {
			return strings.TrimSuffix(strings.TrimSuffix(filepath.Base(a), ".js"), ".mjs")
		}
		break
	}
	if comm == "MainThread" {
		return "node"
	}
	return comm
}

func readCmdline(pid uint32) []string {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return nil
	}
	var args []string
	for _, a := range strings.Split(string(raw), "\x00") {
		if a != "" {
			args = append(args, a)
		}
	}
	return args
}

// stopRunningInstances ends the running instances of a harness program that was started by its
// name — and only those: never an interpreter many harnesses share, never an engine that merely
// carries the name (Ollama serves, it is no harness), never a shell.
func stopRunningInstances(command string) {
	name := filepath.Base(strings.TrimSpace(command))
	if !isHarnessProgram(name) {
		return
	}
	for _, pid := range processIDs() {
		if pid != uint32(os.Getpid()) && isStartedAs(uint64(pid), name) {
			stopTree(pid)
		}
	}
}

// isStartedAs: whether pid was started under name. This is read from the command line's first
// element, not from the kernel's process name: Node calls every main thread "MainThread", so a
// harness that runs on it — Claude Code, Codex CLI — is not called by its name there.
func isStartedAs(pid uint64, name string) bool {
	args := readCmdline(uint32(pid))
	return len(args) > 0 && strings.EqualFold(filepath.Base(args[0]), name)
}

// isReportedInstance: pid is still the process whose command line the radar reported — a pid can
// belong to a different process by the time the user clicks.
func isReportedInstance(pid uint32, command string) bool {
	if pid == 0 || pid == uint32(os.Getpid()) || strings.TrimSpace(command) == "" {
		return false
	}
	return strings.Join(readCmdline(pid), " ") == strings.TrimSpace(command)
}

// stopTree ends a process together with the processes it started (a harness's MCP servers, tool
// shells): SIGTERM to all, a few seconds to exit cleanly, then SIGKILL to what is left.
func stopTree(pid uint32) {
	self := uint32(os.Getpid())
	if pid <= 1 || pid == self {
		return // never init; never CobwebLLM itself (it may run inside the harness's tool shell)
	}
	pids := []uint32{pid} // the parent first
	for _, p := range descendants(pid) {
		if p != self {
			pids = append(pids, p)
		}
	}
	signalTree(pids, syscall.SIGSTOP)       // so that none of them starts something else on the way
	defer signalTree(pids, syscall.SIGCONT) // whatever happens below: nothing is left stopped
	signalTree(pids, syscall.SIGTERM)
	signalTree(pids, syscall.SIGCONT) // a stopped process acts on the request to terminate only once it runs again
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if !anyRunning(pids) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	signalTree(pids, syscall.SIGKILL)
}

func signalTree(pids []uint32, sig syscall.Signal) {
	for _, p := range pids {
		_ = syscall.Kill(int(p), sig)
	}
}

func anyRunning(pids []uint32) bool {
	for _, p := range pids {
		if isRunning(p) {
			return true
		}
	}
	return false
}

// isRunning: the process exists and has not exited. An exited one stays in the process table as a
// zombie until its parent reaps it; it must not keep a restart waiting.
func isRunning(pid uint32) bool {
	if syscall.Kill(int(pid), 0) != nil {
		return false
	}
	state, _, ok := procStat(pid)
	return !ok || state != 'Z'
}

// procStat reads the state and the parent pid out of /proc/<pid>/stat. The comm field may contain
// spaces and parentheses, so the fields are taken from after the last ')'.
func procStat(pid uint32) (state byte, ppid uint32, ok bool) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, false
	}
	s := string(stat)
	i := strings.LastIndex(s, ")")
	if i < 0 {
		return 0, 0, false
	}
	fields := strings.Fields(s[i+1:]) // state, ppid, ...
	if len(fields) < 2 {
		return 0, 0, false
	}
	parent, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return 0, 0, false
	}
	return fields[0][0], uint32(parent), true
}

// descendants: the processes started by pid, directly or through their children.
func descendants(pid uint32) []uint32 {
	children := make(map[uint32][]uint32)
	for _, child := range processIDs() {
		if parent := parentPID(child); parent != child {
			children[parent] = append(children[parent], child)
		}
	}
	var out []uint32
	for stack := []uint32{pid}; len(stack) > 0; {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, c := range children[n] {
			out = append(out, c)
			stack = append(stack, c)
		}
	}
	return out
}

// ownerProcess: the application a helper process belongs to. Chromium and Electron applications
// (VS Code, Cursor, Windsurf) keep their network connections in a helper — started with --type=…
// and restarted whenever it ends. The radar reports the application itself, so that it is what
// gets restarted. The second value is false for a helper whose application cannot be found.
func ownerProcess(p ProcessInfo, procs procCache) (ProcessInfo, bool) {
	for isChromiumHelper(p.Args) {
		ppid := parentPID(p.PID)
		if ppid <= 1 || ppid == uint32(os.Getpid()) {
			return p, false
		}
		parent := procs.get(ppid)
		if parent.Path == "" || parent.Path != p.Path { // the application runs the helper's program
			return p, false
		}
		p = parent
	}
	return p, true
}

// parentPID: the process that started pid.
func parentPID(pid uint32) uint32 {
	_, ppid, _ := procStat(pid)
	return ppid
}

// launcherMarker: the prompt CobwebLLM appends to a harness it started in a terminal. The
// recovery recognises its own launches by it — the coupling environment variable alone is
// not enough, because every child of the harness inherits it (shells, tools, test runners).
const launcherMarker = "[CobwebLLM] Beendet - Enter zum Schließen..."

// userShell: the user's login shell, else bash, else sh — whichever exists.
func userShell() (string, error) {
	for _, s := range []string{os.Getenv("SHELL"), "/bin/bash", "/bin/sh"} {
		if s != "" {
			if _, err := exec.LookPath(s); err == nil {
				return s, nil
			}
		}
	}
	return "", fmt.Errorf("keine Shell gefunden")
}

// InstallUserCATrust prepares ~/.config/cobwebllm/ca.env (for Node/Python/Go/curl without sudo)
// and attempts NSS user trust if libnss3-tools certutil is installed.
func InstallUserCATrust(caCertPath string) (bool, string) {
	cfgDir := filepath.Dir(caCertPath)
	caEnv := fmt.Sprintf(
		"export NODE_EXTRA_CA_CERTS=%q\nexport SSL_CERT_FILE=%q\nexport REQUESTS_CA_BUNDLE=%q\nexport CURL_CA_BUNDLE=%q\n",
		caCertPath, caCertPath, caCertPath, caCertPath,
	)
	_ = os.WriteFile(filepath.Join(cfgDir, "ca.env"), []byte(caEnv), 0o600)

	// Optional: trust in Chromium/Chrome user NSS DB (~/.pki/nssdb) if certutil is available
	nssDB := filepath.Join(os.Getenv("HOME"), ".pki", "nssdb")
	if _, err := exec.LookPath("certutil"); err == nil {
		if st, serr := os.Stat(nssDB); serr == nil && st.IsDir() {
			_ = exec.Command("certutil", "-d", "sql:"+nssDB, "-A", "-t", "C,,", "-n", "CobwebLLM Local Root CA", "-i", caCertPath).Run()
		}
	}

	return true, "CA bereit (ca.env erzeugt · für systemweites OS-Trust optional scripts/install_ca_linux.sh ausführen)"
}

func IsCATrusted(caCertPath string) bool {
	// Check if installed in system CA bundle or ca.env prepared
	for _, sysPath := range []string{
		"/usr/local/share/ca-certificates/cobwebllm-ca.crt",
		"/etc/pki/ca-trust/source/anchors/cobwebllm-ca.crt",
		"/etc/ca-certificates/trust-source/anchors/cobwebllm-ca.crt",
		// installed before the rename
		"/usr/local/share/ca-certificates/superfilter-ca.crt",          //lint:allow-legacy-name
		"/etc/pki/ca-trust/source/anchors/superfilter-ca.crt",          //lint:allow-legacy-name
		"/etc/ca-certificates/trust-source/anchors/superfilter-ca.crt", //lint:allow-legacy-name
	} {
		if _, err := os.Stat(sysPath); err == nil {
			return true
		}
	}
	return false
}

// CAEnvPrepared reports whether ca.env was written for shells and SDKs that read the trust
// anchors from the environment. It is a convenience, not system trust.
func CAEnvPrepared(caCertPath string) bool {
	_, err := os.Stat(filepath.Join(filepath.Dir(caCertPath), "ca.env"))
	return err == nil
}

func DetectKnownHarnesses() []KnownHarness {
	candidates := []struct {
		id, name, kind, runtime, bin, desc string
	}{
		{"claude-code", "Claude Code", "cli", "node", "claude", "Anthropic Terminal Agent"},
		{"gemini-cli", "Gemini CLI", "cli", "node", "gemini", "Google Terminal Agent"},
		{"codex-cli", "Codex CLI", "cli", "node", "codex", "OpenAI Terminal Agent"},
		{"opencode", "OpenCode", "cli", "native", "opencode", "Terminal Coding Harness"},
		{"aider", "Aider", "cli", "python", "aider", "Python Git Coding Agent"},
		{"goose", "Goose", "cli", "native", "goose", "Block Developer Agent"},
		{"cursor", "Cursor", "gui", "node", "cursor", "AI Code Editor"},
		{"vscode", "VS Code (Cline / Roo)", "gui", "node", "code", "Editor mit KI-Erweiterungen"},
		{"windsurf", "Windsurf", "gui", "node", "windsurf", "Agentic IDE"},
		{"ollama", "Ollama CLI", "cli", "native", "ollama", "Lokale LLM Runtime"},
	}

	var res []KnownHarness
	for _, c := range candidates {
		foundPath, err := exec.LookPath(c.bin)
		running := IsProcessRunning(c.bin)
		cmd := foundPath
		if cmd == "" {
			cmd = c.bin
		}
		res = append(res, KnownHarness{
			ID: c.id, Name: c.name, Kind: c.kind, Runtime: c.runtime,
			Command: cmd, ProcessName: c.bin,
			Installed: (err == nil && foundPath != "") || running,
			Running:   running, Description: c.desc,
		})
	}
	return res
}

// LaunchHarness launches any Linux GUI app, CLI binary, OR Bash/Zsh alias/function!
// Supports both Env-Proxy and Certificate-Free Runtime-Hook (Node + Python + Unix Socket).
func LaunchHarness(opts LaunchOptions) (ProcessInfo, error) {
	commandStr := strings.TrimSpace(opts.Command)
	parts := opts.Args
	if len(parts) == 0 {
		parts = strings.Fields(commandStr)
	}
	if len(parts) == 0 {
		return ProcessInfo{}, fmt.Errorf("kein Befehl oder Pfad angegeben")
	}
	harnessName := opts.HarnessName
	if harnessName == "" {
		harnessName = filepath.Base(parts[0])
	}
	// Everything the new instance needs must exist before the old one is given up.
	if opts.WorkDir != "" {
		if st, err := os.Stat(opts.WorkDir); err != nil || !st.IsDir() {
			return ProcessInfo{}, fmt.Errorf("Arbeitsverzeichnis nicht gefunden: %s", opts.WorkDir)
		}
	}
	if opts.CaptureMode == "runtime_hook" && opts.HooksDir != "" {
		if _, err := os.Stat(filepath.Join(opts.HooksDir, "node-preload.cjs")); err != nil {
			return ProcessInfo{}, fmt.Errorf("Runtime-Hook nicht gefunden in %s", opts.HooksDir)
		}
	}
	var shell string
	if opts.Kind == "cli" {
		sh, err := userShell()
		if err != nil {
			return ProcessInfo{}, err
		}
		shell = sh
	} else if _, err := exec.LookPath(parts[0]); err != nil {
		sh, err := userShell()
		if err != nil {
			return ProcessInfo{}, err
		}
		shell = sh
	}
	env := append([]string{}, os.Environ()...)
	if opts.IPCSocketPath != "" {
		env = append(env, "COBWEBLLM_IPC_SOCK="+opts.IPCSocketPath)
	}
	env = append(env, "COBWEBLLM_IPC_URL="+opts.IPCBaseURL, "COBWEBLLM_HARNESS_NAME="+harnessName)

	if opts.CaptureMode == "runtime_hook" && opts.HooksDir != "" {
		nodeHook := filepath.Join(opts.HooksDir, "node-preload.cjs")
		pyHookDir := filepath.Join(opts.HooksDir, "python_hook")

		nodeOpts := "--require " + nodeHook
		if prev := os.Getenv("NODE_OPTIONS"); prev != "" {
			nodeOpts = prev + " " + nodeOpts
		}
		pyPath := pyHookDir
		if prev := os.Getenv("PYTHONPATH"); prev != "" {
			pyPath = pyHookDir + ":" + prev
		}
		env = append(env, "NODE_OPTIONS="+nodeOpts, "PYTHONPATH="+pyPath)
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

	// A command line from the radar is the process's exact arguments, quoted one by one; a command
	// typed by the user goes to the shell as it is (it may be an alias or use shell syntax).
	runCommand := commandStr
	if len(opts.Args) > 0 {
		quoted := make([]string, len(parts))
		for i, p := range parts {
			quoted[i] = shellQuote(p)
		}
		runCommand = strings.Join(quoted, " ")
	}
	if opts.WorkDir != "" {
		runCommand = "cd " + shellQuote(opts.WorkDir) + " && " + runCommand
	}
	var cmd *exec.Cmd
	if opts.Kind == "cli" {
		// Inside the user's terminal emulator, or in a shell when none is available.
		cmd = buildLinuxTerminalCmd(shell, runCommand)
	} else if shell == "" {
		cmd = exec.Command(parts[0], parts[1:]...)
	} else {
		cmd = exec.Command(shell, "-ic", runCommand)
	}
	cmd.Env = env
	if opts.WorkDir != "" {
		cmd.Dir = opts.WorkDir
	}

	// The replacement is ready to start; only now the detected instance is stopped — and only if
	// it is still the process the radar reported. Never every process with that name.
	if opts.RestartPID != 0 {
		if !isReportedInstance(opts.RestartPID, commandStr) {
			return ProcessInfo{}, fmt.Errorf("die erkannte Instanz (PID %d) gibt es nicht mehr — den Radar neu starten", opts.RestartPID)
		}
		stopTree(opts.RestartPID)
	} else if opts.RestartIfRunning {
		stopRunningInstances(parts[0])
	}
	if err := cmd.Start(); err != nil {
		return ProcessInfo{}, err
	}
	go func() { _ = cmd.Wait() }() // CobwebLLM is the parent of what it starts, and reaps it
	pid := uint32(0)
	if cmd.Process != nil {
		pid = uint32(cmd.Process.Pid)
	}
	return ProcessInfo{PID: pid, Name: harnessName, Path: commandStr, Args: parts, WorkDir: opts.WorkDir}, nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }

func buildLinuxTerminalCmd(shell, commandStr string) *exec.Cmd {
	return terminalCmd(shell, commandStr, launcherMarker)
}

// terminalCmd starts a command in the user's terminal emulator, or in a shell when none is
// available. With a prompt, the window stays open after the command ends and asks for Enter.
func terminalCmd(shell, commandStr, prompt string) *exec.Cmd {
	inner := commandStr
	if prompt != "" {
		inner = fmt.Sprintf("%s; echo ''; read -p '%s' _", commandStr, prompt)
	}
	for _, term := range []struct {
		bin  string
		args []string
	}{
		{"x-terminal-emulator", []string{"-e", shell, "-ic", inner}},
		{"gnome-terminal", []string{"--", shell, "-ic", inner}},
		{"konsole", []string{"-e", shell, "-ic", inner}},
		{"kitty", []string{shell, "-ic", inner}},
		{"alacritty", []string{"-e", shell, "-ic", inner}},
		{"xfce4-terminal", []string{"-e", shell + " -ic '" + strings.ReplaceAll(inner, "'", `'\''`) + "'"}},
		{"xterm", []string{"-e", shell, "-ic", inner}},
	} {
		if p, err := exec.LookPath(term.bin); err == nil {
			return exec.Command(p, term.args...)
		}
	}
	return exec.Command(shell, "-ic", commandStr)
}

// uiBrowsers: the browsers the UI may be opened with, most preferred first. The recovery knows
// the same list: a browser started for the UI is a helper, never a coupled harness.
var uiBrowsers = []string{"chromium", "chromium-browser", "google-chrome", "brave-browser", "microsoft-edge"}

func OpenUIWindow(url string) {
	for _, browser := range uiBrowsers {
		if p, err := exec.LookPath(browser); err == nil {
			cmd := exec.Command(p, "--app="+url, "--window-size=1460,900")
			if err := cmd.Start(); err == nil {
				return
			}
		}
	}
	_ = exec.Command("xdg-open", url).Start()
}
