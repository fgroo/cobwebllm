//go:build linux

package platform

// Linux platform layer, exercised against the real /proc, real sockets and a real flock.

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseProcAddr(t *testing.T) {
	cases := []struct {
		in   string
		v6   bool
		ip   string
		port uint16
	}{
		// Strings exactly as /proc/net/tcp{,6} prints them (32-bit words, host byte order).
		{"0100007F:1F90", false, "127.0.0.1", 8080},
		{"0A00000A:22B8", false, "10.0.0.10", 8888},
		{"00000000000000000000000001000000:1F90", true, "::1", 8080},
		{"B80D0120000000000000000001000000:0035", true, "2001:db8::1", 53},
		{"0000000000000000FFFF00000100007F:1F90", true, "127.0.0.1", 8080}, // Go prints a v4-mapped address as dotted quad
	}
	for _, c := range cases {
		ip, port, ok := parseProcAddr(c.in, c.v6)
		if !ok || ip != c.ip || port != c.port {
			t.Errorf("parseProcAddr(%q) = %q,%d,%v  want %q,%d", c.in, ip, port, ok, c.ip, c.port)
		} else {
			t.Logf("ok  %s -> %s:%d", c.in, ip, port)
		}
	}
}

func TestLookupProcessByLocalPortLive(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		ln, err := net.Listen(network, map[string]string{"tcp4": "127.0.0.1:0", "tcp6": "[::1]:0"}[network])
		if err != nil {
			t.Logf("%s unavailable: %v (skipped)", network, err)
			continue
		}
		go func() { c, _ := ln.Accept(); _ = c.Close() }()
		c, err := net.Dial(network, ln.Addr().String())
		if err != nil {
			t.Fatalf("%s dial: %v", network, err)
		}
		defer c.Close()
		port := uint16(c.LocalAddr().(*net.TCPAddr).Port)
		info := LookupProcessByLocalPort(port)
		self, _ := os.Readlink("/proc/self/exe")
		if info.PID != uint32(os.Getpid()) || info.Path != self {
			t.Errorf("%s: got PID=%d Path=%q Name=%q, want PID=%d Path=%q", network, info.PID, info.Path, info.Name, os.Getpid(), self)
		} else {
			t.Logf("ok  %s local port %d -> PID %d (%s) %s", network, port, info.PID, info.Name, info.Path)
		}
	}
}

// Child mode: hold a connection to the listener so the parent can see it in /proc.
func TestScanActiveLLMConnectionsLive(t *testing.T) {
	if target := os.Getenv("TEST_CONNECTOR"); target != "" {
		c, err := net.Dial("tcp", target)
		if err != nil {
			os.Exit(2)
		}
		fmt.Println("connected")
		time.Sleep(4 * time.Second)
		_ = c.Close()
		os.Exit(0)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:8000") // 8000 is in the scanner's LLM-port list
	if err != nil {
		t.Skipf("port 8000 busy: %v", err)
	}
	defer ln.Close()

	child := exec.Command(os.Args[0])
	child.Env = append(os.Environ(), "TEST_CONNECTOR="+ln.Addr().String())
	stdout, _ := child.StdoutPipe()
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	accepted := make(chan net.Conn, 1)
	go func() { // keep the server side OPEN so the pair stays ESTABLISHED during the scan
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	if _, err := bufio.NewReader(stdout).ReadString('\n'); err != nil {
		t.Fatalf("child did not connect: %v", err)
	}
	srvConn := <-accepted
	defer srvConn.Close()

	found := false
	for _, ac := range ScanActiveLLMConnections() {
		t.Logf("scan: PID=%d %s %s -> %s:%d %s", ac.PID, ac.Process, filepath.Base(ac.Path), ac.RemoteIP, ac.RemotePort, ac.IPVersion)
		if ac.PID == uint32(child.Process.Pid) && ac.RemotePort == 8000 {
			found = true
		}
	}
	if !found {
		t.Errorf("connection held by child PID %d to 127.0.0.1:8000 not reported", child.Process.Pid)
	}
}

func TestSingleInstanceFlock(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	ok1, rel1 := AcquireSingleInstance()
	ok2, _ := AcquireSingleInstance()
	if !ok1 || ok2 {
		t.Errorf("want first=true second=false, got %v %v", ok1, ok2)
	}
	rel1()
	ok3, rel3 := AcquireSingleInstance()
	if !ok3 {
		t.Errorf("re-acquire after release failed")
	}
	rel3()
}

func TestCATrustSemantics(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // keep the optional NSS step away from the real ~/.pki
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(ca, []byte("not-a-real-cert"), 0o644)
	before := IsCATrusted(ca)
	ok, msg := InstallUserCATrust(ca)
	after, envPrepared := IsCATrusted(ca), CAEnvPrepared(ca)
	t.Logf("IsCATrusted before=%v  InstallUserCATrust ok=%v msg=%q  after=%v  CAEnvPrepared=%v",
		before, ok, msg, after, envPrepared)
	// ca.env is a convenience for shells and SDKs, not system trust: the status must not claim
	// "trusted" before the certificate is in a system store (scripts/linux/install_ca_linux.sh).
	if before || after {
		t.Errorf("system trust reported without installation: before=%v after=%v", before, after)
	}
	if !ok || !envPrepared {
		t.Errorf("InstallUserCATrust ok=%v, CAEnvPrepared=%v; want the env file reported as prepared", ok, envPrepared)
	}
}

func TestDisplayNameArgs(t *testing.T) {
	cases := []struct {
		comm string
		args []string
		want string
	}{
		{"MainThread", []string{"/usr/bin/node", "/home/u/.local/bin/claude", "--resume"}, "claude"},
		{"MainThread", []string{"node", "--max-old-space-size=4096", "/app/server.mjs"}, "server"},
		{"MainThread", []string{"node", "-e", "console.log(1)"}, "node"},
		{"MainThread", []string{"node", "/x/y/tool.js", "serve"}, "tool"},
		{"node", []string{"node", "script.js"}, "script"},
		{"firefox", nil, "firefox"},
		{"MainThread", nil, "node"},
	}
	for _, c := range cases {
		if got := displayNameArgs(c.comm, c.args, ""); got != c.want {
			t.Errorf("displayNameArgs(%q, %q) = %q, want %q", c.comm, c.args, got, c.want)
		}
	}
}

func TestReportsEndpoint(t *testing.T) {
	cases := []struct {
		ip   string
		port uint16
		want bool
	}{
		{"127.0.0.1", 8080, true}, {"10.0.0.5", 11434, true}, {"192.168.1.9", 3000, true}, {"::1", 443, true}, {"fe80::1", 1234, true},
		{"2607:fea8::1", 8000, false}, {"1.1.1.1", 443, true}, {"8.8.8.8", 8080, false}, {"93.184.216.34", 11434, true}, {"203.0.113.9", 3000, false},
		{"", 443, false},
	}
	for _, c := range cases {
		if got := reportsEndpoint(net.ParseIP(c.ip), c.port); got != c.want {
			t.Errorf("reportsEndpoint(%q, %d) = %v, want %v", c.ip, c.port, got, c.want)
		}
	}
}

// A real Node process reports comm "MainThread"; it must be found under its script name.
func TestNodeProcessIsNamedAfterItsScript(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	script := filepath.Join(t.TempDir(), "claude-code.js")
	// Long enough to survive a parallel package run; the test ends the process itself.
	if err := os.WriteFile(script, []byte("setTimeout(() => {}, 60000);\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(node, script)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	time.Sleep(400 * time.Millisecond)

	pid := uint32(child.Process.Pid)
	if comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); strings.TrimSpace(string(comm)) != "MainThread" {
		t.Skipf("this Node reports comm %q, not MainThread", strings.TrimSpace(string(comm)))
	}
	if info := queryProcPID(pid); info.Name != "claude-code" {
		t.Errorf("queryProcPID name = %q, want claude-code", info.Name)
	}
	if !IsProcessRunning("claude-code") {
		t.Errorf("IsProcessRunning(claude-code) = false; Node-based harnesses are invisible")
	}
}

// TestScanProbeFromEnv is a diagnostic: with COBWEBLLM_SCAN_PROBE=1 it prints what the passive scan sees
// right now, including processes that are not children of this test (the real-world case).
func TestIsHarnessExecutable(t *testing.T) {
	yes := []string{"/usr/bin/node", "node", "python3.14", "/opt/Claude/claude", "code", "DeepSeek Harness", "bun"}
	no := []string{"/usr/bin/plasmashell", "plasmashell", "kded6", "firefox", "curl", "Tracker-miner-f", "/usr/bin/git"}
	for _, n := range yes {
		if !isHarnessExecutable(n) {
			t.Errorf("%q should count as a harness executable", n)
		}
	}
	for _, n := range no {
		if isHarnessExecutable(n) {
			t.Errorf("%q should not count as a harness executable", n)
		}
	}
}

func TestIsEngineProgram(t *testing.T) {
	yes := []string{"/usr/bin/ollama", "/opt/llama.cpp/llama-server", "/opt/LM Studio/lm-studio", "LM Studio",
		"vllm", "/venv/bin/vllm", "vllm.entrypoints.openai.api_server", "strata", "/home/u/polystrata-0fl01/polystrata.py"}
	for _, n := range yes {
		if !isEngineProgram(n) {
			t.Errorf("%q should be recognised as a local engine", n)
		}
	}
	// What Strata is started with, besides its name: the interpreter, its script and its model config.
	no := []string{"/usr/bin/python3.14", "serve/server.py", "server.py", "--engine", "strata-inkling-gfx1030.json",
		"build-gfx1030/strata-poly", "/usr/bin/plasmashell", "node", "claude", "", " ", "."}
	for _, n := range no {
		if isEngineProgram(n) {
			t.Errorf("%q should not be recognised as a local engine", n)
		}
	}
}

func TestTowardsLocalEngine(t *testing.T) {
	engines := map[uint16]bool{23420: true}
	yes := [][2]string{{"127.0.0.1", "23420"}, {"::1", "23420"}, {"::ffff:127.0.0.1", "23420"}}
	for _, c := range yes {
		ip, port := net.ParseIP(c[0]), uint16(23420)
		if reportsEndpoint(ip, port) || !towardsLocalEngine(ip, port, engines) {
			t.Errorf("%s:%d is a connection to a local engine on an unusual port, want reported", c[0], port)
		}
	}
	no := [][3]any{{"127.0.0.1", 23421, engines}, {"192.168.1.9", 23420, engines}, {"127.0.0.1", 23420, map[uint16]bool{}},
		{"127.0.0.1", 0, engines}, {nil, 23420, engines}}
	for _, c := range no {
		var ip net.IP
		if s, ok := c[0].(string); ok {
			ip = net.ParseIP(s)
		}
		if towardsLocalEngine(ip, uint16(c[1].(int)), c[2].(map[uint16]bool)) {
			t.Errorf("%v:%v should not count as a connection to a local engine", c[0], c[1])
		}
	}
}

func TestLaunchKind(t *testing.T) {
	cases := []struct {
		path string
		args []string
		kind string
	}{
		{"/usr/bin/node", []string{"node", "apps/cli/lib/bin.js", "web"}, "cli"},
		{"/usr/bin/node", []string{"/usr/local/bin/claude"}, "cli"}, // a harness script on a shebang
		{"/usr/bin/python3.14", []string{"python3", "tool.py"}, "cli"},
		{"/opt/Cursor/cursor", []string{"/opt/Cursor/cursor"}, "gui"},
		{"/usr/share/code/code", []string{"/usr/share/code/code"}, "gui"},
	}
	for _, c := range cases {
		if got := launchKind(ProcessInfo{Path: c.path, Args: c.args}); got != c.kind {
			t.Errorf("launchKind(%v) = %q, want %q", c.args, got, c.kind)
		}
	}
}

// An exited process stays in the process table as a zombie until its parent reaps it; it must not
// keep a restart waiting for the full grace period.
func TestAnExitedProcessDoesNotCountAsRunning(t *testing.T) {
	cmd := exec.Command("true")
	if err := cmd.Start(); err != nil {
		t.Skipf("true: %v", err)
	}
	pid := uint32(cmd.Process.Pid)
	defer cmd.Wait() // reap
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); strings.Contains(string(stat), ") Z ") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if isRunning(pid) {
		t.Errorf("an exited process (zombie, pid %d) counts as running", pid)
	}
}

func TestStopTreeEndsAProcessWithItsChildren(t *testing.T) {
	parent := exec.Command("/bin/sh", "-c", "sleep 60 & wait")
	if err := parent.Start(); err != nil {
		t.Skipf("sh: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = parent.Wait(); close(exited) }()
	t.Cleanup(func() { _ = parent.Process.Kill(); <-exited })
	pid := uint32(parent.Process.Pid)

	var kids []uint32
	deadline := time.Now().Add(5 * time.Second)
	for len(kids) == 0 && time.Now().Before(deadline) {
		kids = descendants(pid)
		time.Sleep(50 * time.Millisecond)
	}
	if len(kids) == 0 {
		t.Skip("the shell started no child process")
	}
	started := time.Now()
	stopTree(pid)
	if isRunning(pid) {
		t.Errorf("process %d still running", pid)
	}
	for _, k := range kids {
		if isRunning(k) {
			t.Errorf("child %d of %d still running", k, pid)
		}
	}
	if took := time.Since(started); took > 3*time.Second {
		t.Errorf("stopping took %s; exited processes must not keep it waiting", took)
	}
}

// A Node process whose script has no package.json above it is named after the package closest to
// its working directory: the harness may run in the user's project, not where its package lives.
func TestNodeProcessFallsBackToThePackageOfTheWorkingDirectory(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "tools"), 0o700); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "tools", "cli.js") // a bare script: no package.json anywhere above it
	if err := os.WriteFile(script, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(root, "my-project", "src")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "my-project", "package.json"), []byte(`{"name":"@example/my-project"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := displayNameArgs("MainThread", []string{"node", script}, workDir); got != "my-project" {
		t.Errorf("named %q, want my-project (the package closest to the working directory)", got)
	}
	if got := displayNameArgs("MainThread", []string{"node", script}, t.TempDir()); got != "cli" {
		t.Errorf("named %q without any package, want cli (after its script)", got)
	}
}

func TestIsHarnessProgram(t *testing.T) {
	// Only a program that is itself a harness is ever stopped by name.
	yes := []string{"claude", "/usr/local/bin/codex", "gemini", "aider", "opencode", "code", "/opt/Cursor/cursor", "windsurf"}
	no := []string{"node", "python3", "npx", "uv", "ollama", "llama-server", "strata", "bash", "sh", "zsh", "java",
		"sudo", "env", "nohup", "plasmashell", "", "."}
	for _, n := range yes {
		if !isHarnessProgram(n) {
			t.Errorf("%q is a harness program, want restartable by name", n)
		}
	}
	for _, n := range no {
		if isHarnessProgram(n) {
			t.Errorf("%q must never be stopped by name", n)
		}
	}
}

// Chromium and Electron applications keep their connections in a helper started with --type=…; the
// radar must report the application behind it. Here one Python interpreter plays both, as they
// share one program.
func TestOwnerProcessIsTheApplicationBehindAHelper(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH")
	}
	wait := "import time; time.sleep(60)"
	startHelper := "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', " + strconv.Quote(wait) +
		", '--type=utility', '--utility-sub-type=network.mojom.NetworkService']); time.sleep(60)"
	app := exec.Command(python, "-c", startHelper)
	if err := app.Start(); err != nil {
		t.Skipf("python3: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = app.Wait(); close(exited) }()
	appPID := uint32(app.Process.Pid)
	t.Cleanup(func() { stopTree(appPID); <-exited }) // the application and the helper it started

	var helper uint32
	deadline := time.Now().Add(5 * time.Second)
	for helper == 0 && time.Now().Before(deadline) {
		for _, pid := range processesStartedBy(appPID) {
			if isChromiumHelper(readCmdline(pid)) {
				helper = pid
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if helper == 0 {
		t.Skip("the application started no helper")
	}
	owner, ok := ownerProcess(queryProcPID(helper), newProcCache())
	if !ok || owner.PID != appPID {
		t.Errorf("owner of helper %d = %d (%v), want the application %d", helper, owner.PID, ok, appPID)
	}
	if isChromiumHelper(owner.Args) {
		t.Errorf("the reported process is still a helper: %q", owner.Args)
	}
	// A process that is no helper is its own owner.
	if o, ok := ownerProcess(queryProcPID(appPID), newProcCache()); !ok || o.PID != appPID {
		t.Errorf("a process without --type= is its own owner, got %d (%v)", o.PID, ok)
	}
	// A helper whose application is gone cannot be restarted.
	stray := ProcessInfo{PID: uint32(os.Getpid()), Path: "/nonexistent/program", Args: []string{"program", "--type=utility"}}
	if o, ok := ownerProcess(stray, newProcCache()); ok || o.PID != stray.PID {
		t.Errorf("a helper without its application: %d (%v), want not restartable", o.PID, ok)
	}
}

func processesStartedBy(pid uint32) []uint32 {
	var out []uint32
	entries, _ := os.ReadDir("/proc")
	for _, ent := range entries {
		if child, err := strconv.ParseUint(ent.Name(), 10, 32); err == nil && parentPID(uint32(child)) == pid {
			out = append(out, uint32(child))
		}
	}
	return out
}

// A harness that runs on Node is not called by its name in the kernel's process name (Node calls
// its main thread "MainThread"); it is found by the name it was started under. Only this test's own
// process is asked about: what else runs on the machine must not matter.
func TestRunningHarnessIsFoundByTheNameItWasStartedUnder(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	name := fmt.Sprintf("cobwebllm-test-%d", os.Getpid()) // no real program carries this name
	bin := t.TempDir()
	if err := os.Symlink(node, filepath.Join(bin, name)); err != nil {
		t.Skipf("symlink: %v", err)
	}
	h := exec.Command(filepath.Join(bin, name), "-e", "setTimeout(() => {}, 60000)")
	if err := h.Start(); err != nil {
		t.Skipf("node: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = h.Wait(); close(exited) }()
	t.Cleanup(func() { _ = h.Process.Kill(); <-exited })
	pid := uint64(h.Process.Pid)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !isStartedAs(pid, name) {
		time.Sleep(20 * time.Millisecond)
	}
	if comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); strings.TrimSpace(string(comm)) == name {
		t.Skip("this Node keeps its process name; the case this test is about does not arise here")
	}
	if !isStartedAs(pid, name) {
		t.Fatalf("the process is not found by the name it was started under (%s)", name)
	}
	if !IsProcessRunning(name) {
		t.Errorf("a harness running under the name %s is not reported as running", name)
	}
	if IsProcessRunning(name + "-x") {
		t.Errorf("reported as running under a name no process was started under")
	}
}
func TestIsChromiumHelper(t *testing.T) {
	yes := [][]string{
		{"/opt/Code/code", "--type=utility", "--utility-sub-type=network.mojom.NetworkService"},
		{"/opt/Code/code", "--type=renderer"},
		{"code", "--type=zygote"},
	}
	no := [][]string{
		{"node", "x.js", "--type=module"}, // other programs take --type= arguments too
		{"python3", "-c", "print('--type=utility')"},
		{"/opt/Code/code", "--type="},
		{"bash", "-c", "code --type=utility"},
	}
	for _, args := range yes {
		if !isChromiumHelper(args) {
			t.Errorf("%q is a Chromium helper's command line", args)
		}
	}
	for _, args := range no {
		if isChromiumHelper(args) {
			t.Errorf("%q is not a Chromium helper's command line", args)
		}
	}
}

// A process that is already stopped — suspended with Ctrl+Z, or by the stop that comes first in
// stopTree — cannot act on a request to terminate until it runs again. It must be ended by that
// request, promptly; not left stopped through the grace period and then killed by force.
func TestStopTreeEndsAStoppedProcessByTheRequestToTerminate(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("sleep: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-exited })
	pid := uint32(cmd.Process.Pid)
	if err := syscall.Kill(int(pid), syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for stateOf(pid) != 'T' && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if stateOf(pid) != 'T' {
		t.Skip("the process did not come to a stop")
	}

	started := time.Now()
	stopTree(pid)
	<-exited
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("ending a stopped process took %s — it was left stopped through the grace period", took)
	}
	ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Errorf("the process was ended by %v, want the request to terminate (SIGTERM)", cmd.ProcessState)
	}
}

func stateOf(pid uint32) byte {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	s := string(stat)
	if i := strings.LastIndex(s, ")"); i >= 0 && i+2 < len(s) {
		return s[i+2]
	}
	return 0
}

// A terminal launch is restarted as its inner command, whatever terminal the launch used — and
// never with the marker prompt, which would make the restarted harness look coupled again.
func TestInnerCommandReadsEveryTerminalShape(t *testing.T) {
	// The launch's cd is not part of the result: the restart applies the directory directly.
	const launched = "cd '/home/u/proj ect' && 'node' 'app.js' --x"
	const inner = "'node' 'app.js' --x"
	const tail = "; echo ''; read -p '" + launcherMarker + "' _"
	const full = launched + tail
	cases := []struct {
		name string
		args []string
	}{
		{"xterm / konsole / alacritty / gnome-terminal", []string{"/usr/bin/xterm", "-e", "/bin/bash", "-ic", full}},
		{"kitty", []string{"/usr/bin/kitty", "/bin/bash", "-ic", full}},
		{"fallback shell", []string{"/bin/bash", "-ic", full}},
		{"xfce4-terminal", []string{"/usr/bin/xfce4-terminal", "-e", "/bin/bash -ic '" + strings.ReplaceAll(full, "'", `'\''`) + "'"}},
	}
	for _, c := range cases {
		if got := innerCommand(c.args); got != inner {
			t.Errorf("%s: innerCommand = %q, want %q", c.name, got, inner)
		}
	}
	for _, c := range cases {
		if strings.Contains(innerCommand(c.args), launcherMarker) {
			t.Errorf("%s: the marker survived", c.name)
		}
	}
	if innerCommand(nil) != "" || innerCommand([]string{"/usr/bin/konsole"}) != "" {
		t.Errorf("a launch without an inner command must give an empty inner command")
	}
}

// The uncoupled restart carries no prompt: terminalCmd with an empty prompt runs the command bare.
func TestTerminalCmdWithoutPromptHasNoMarker(t *testing.T) {
	// Any terminal the builder knows will do; the first one installed is what it would use.
	installed := false
	for _, name := range []string{"x-terminal-emulator", "gnome-terminal", "konsole", "kitty", "alacritty", "xfce4-terminal", "xterm"} {
		if _, err := exec.LookPath(name); err == nil {
			installed = true
			break
		}
	}
	if !installed {
		t.Skip("no known terminal emulator on PATH")
	}
	cmd := terminalCmd("/bin/sh", "echo hi", "")
	joined := strings.Join(cmd.Args, " ")
	if strings.Contains(joined, launcherMarker) {
		t.Errorf("the prompt-less terminal command carries the marker: %q", joined)
	}
	if !strings.Contains(joined, "echo hi") {
		t.Errorf("the command itself is missing: %q", joined)
	}
	if withPrompt := strings.Join(buildLinuxTerminalCmd("/bin/sh", "echo hi").Args, " "); !strings.Contains(withPrompt, launcherMarker) {
		t.Errorf("a launch lost its prompt: %q", withPrompt)
	}
}
