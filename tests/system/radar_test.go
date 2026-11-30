//go:build linux

package systemtest

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"cobwebllm/tests/harness"
)

// A harness that is a Node process — the DeepSeek Harness is one — must be recognised by the
// project it runs from, and the radar must carry how and where it was started, so that it can be
// restarted coupled to CobwebLLM (the Linux counterpart of the Windows start script's coupling).
// Everything here goes through what the product exposes: processes, sockets, the API and SSE.

const harnessScript = `const net = require("net");
const s = net.connect(Number(process.argv[process.argv.length - 1]), "127.0.0.1");
s.on("error", () => {});
setTimeout(() => process.exit(0), 40000);
`

type nodeProc struct {
	cmd     *exec.Cmd
	exited  chan struct{}
	waitErr error
}

// nodeHarness lays out a project like a Node harness: package.json names the package and the
// entry script lies below it.
func nodeHarness(tb testing.TB, pkg, script string) string {
	tb.Helper()
	proj := tb.TempDir()
	if err := os.MkdirAll(filepath.Join(proj, filepath.Dir(script)), 0o700); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "package.json"), []byte(`{"name":"`+pkg+`","private":true}`), 0o600); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, script), []byte(harnessScript), 0o600); err != nil {
		tb.Fatal(err)
	}
	return proj
}

// desktopLikeHarness lays out what a Chromium/Electron application looks like to the radar: an
// application process that keeps no connection itself, and a helper it started — with --type=… —
// that keeps them. Node plays both, as they share one program.
func desktopLikeHarness(tb testing.TB) string {
	tb.Helper()
	proj := tb.TempDir()
	if err := os.WriteFile(filepath.Join(proj, "package.json"), []byte(`{"name":"@example/desktop-like","private":true}`), 0o600); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "helper.js"), []byte(harnessScript), 0o600); err != nil {
		tb.Fatal(err)
	}
	app := `const { spawn } = require("child_process");
spawn(process.execPath, ["helper.js", "--type=utility", "--utility-sub-type=network.mojom.NetworkService", process.argv[2]], { stdio: "inherit" });
setInterval(() => {}, 1000);
`
	if err := os.WriteFile(filepath.Join(proj, "app.js"), []byte(app), 0o600); err != nil {
		tb.Fatal(err)
	}
	return proj
}

// llmPort listens on a loopback port the radar reports for local LLM servers.
func llmPort(tb testing.TB) (net.Listener, int) {
	tb.Helper()
	for _, p := range []int{8080, 3000, 8000, 11434, 1234} {
		if ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p)); err == nil {
			return ln, p
		}
	}
	tb.Skip("no local LLM port free (8080/3000/8000/11434/1234)")
	return nil, 0
}

func startNode(tb testing.TB, proj, script string, port int) *nodeProc {
	tb.Helper()
	mustLookPath(tb, "node")
	mustLookPath(tb, "ss")
	n := &nodeProc{cmd: exec.Command("node", script, strconv.Itoa(port)), exited: make(chan struct{})}
	n.cmd.Dir = proj
	if err := n.cmd.Start(); err != nil {
		tb.Fatal(err)
	}
	go func() { n.waitErr = n.cmd.Wait(); close(n.exited) }() // reap, so a stopped instance really disappears
	tb.Cleanup(func() { _ = n.cmd.Process.Kill(); <-n.exited })
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if out, _ := exec.Command("ss", "-tn").Output(); strings.Contains(string(out), "127.0.0.1:"+strconv.Itoa(port)+" ") {
			time.Sleep(200 * time.Millisecond)
			if n.Alive() {
				return n
			}
			tb.Fatalf("node harness exited at start: %v", n.waitErr)
		}
		time.Sleep(100 * time.Millisecond)
	}
	tb.Fatalf("node harness did not connect to the local endpoint")
	return nil
}

// startProc starts a program under the name it was given — a link to node may be called "claude" —
// and ends it when the test is over. It waits until the kernel lists the process under that name.
func startProc(tb testing.TB, name, dir string, args ...string) *nodeProc {
	tb.Helper()
	n := &nodeProc{cmd: exec.Command(name, args...), exited: make(chan struct{})}
	n.cmd.Dir = dir
	if err := n.cmd.Start(); err != nil {
		tb.Fatal(err)
	}
	go func() { n.waitErr = n.cmd.Wait(); close(n.exited) }()
	tb.Cleanup(func() { _ = n.cmd.Process.Kill(); <-n.exited })
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		// The command line is there from the first moment; the kernel's process name is not kept
		// (Node renames its main thread to "MainThread").
		if args := strings.Split(strings.TrimRight(readCmdLine(uint32(n.PID())), " "), " "); n.Alive() && len(args) > 0 && args[0] == name {
			time.Sleep(150 * time.Millisecond) // let it get going: start its children, connect
			return n
		}
		time.Sleep(50 * time.Millisecond)
	}
	tb.Fatalf("%s did not start under its name", name)
	return nil
}

func (n *nodeProc) PID() int    { return n.cmd.Process.Pid }
func (n *nodeProc) Alive() bool { return syscall.Kill(n.cmd.Process.Pid, 0) == nil }

func waitForGone(tb testing.TB, n *nodeProc) {
	tb.Helper()
	select {
	case <-n.exited:
	case <-time.After(8 * time.Second):
		tb.Errorf("process %d still running", n.PID())
	}
}

// startRadar starts CobwebLLM and its scan, as the UI does.
func startRadar(tb testing.TB, opts harness.Options) (*harness.Instance, <-chan map[string]any) {
	tb.Helper()
	in := harness.Start(tb, opts)
	events, stop := in.Events()
	tb.Cleanup(stop)
	if code, body := in.Post("/api/wps/start", `{"enable_system_proxy":false}`); code != 200 {
		tb.Fatalf("radar start -> %d %s", code, body)
	}
	return in, events
}

// watchRadar reads the radar's events until pid is reported and then for `longer`; it returns
// every candidate by pid. One event carries several candidates, so none may be skipped on the way.
func watchRadar(events <-chan map[string]any, pid int, longer time.Duration) map[int]map[string]any {
	seen := make(map[int]map[string]any)
	deadline := time.After(10 * time.Second)
	for seen[pid] == nil {
		select {
		case <-deadline:
			return seen
		case e := <-events:
			noteCandidates(e, seen)
		}
	}
	// A while longer, so that a process which must not be reported has every chance to appear.
	deadline = time.After(longer)
	for {
		select {
		case <-deadline:
			return seen
		case e := <-events:
			noteCandidates(e, seen)
		}
	}
}

func noteCandidates(e map[string]any, seen map[int]map[string]any) {
	if e["type"] != "wps_radar_candidates" {
		return
	}
	for _, raw := range e["payload"].(map[string]any)["candidates"].([]any) {
		c := raw.(map[string]any)
		seen[int(c["pid"].(float64))] = c
	}
}

// awaitCandidate returns the radar's entry for pid: what the UI shows and replays to /api/launch.
func awaitCandidate(tb testing.TB, in *harness.Instance, events <-chan map[string]any, pid int) map[string]any {
	tb.Helper()
	seen := watchRadar(events, pid, 0)
	if c := seen[pid]; c != nil {
		return c
	}
	tb.Fatalf("the radar never reported pid %d:\n%s", pid, in.Log())
	return nil
}

func TestRadarRecognisesNodeHarnessByItsPackage(t *testing.T) {
	ln, port := llmPort(t)
	defer ln.Close()
	proj := nodeHarness(t, "@deepseek-ai/dsh", "apps/cli/lib/bin.js")
	child := startNode(t, proj, "apps/cli/lib/bin.js", port)
	in, events := startRadar(t, harness.Options{})

	c := awaitCandidate(t, in, events, child.PID())
	if c["process"] != "DeepSeek Harness" {
		t.Errorf("process = %v, want DeepSeek Harness (named by its package)", c["process"])
	}
	if cmd, _ := c["command"].(string); !strings.Contains(cmd, "apps/cli/lib/bin.js") {
		t.Errorf("command = %v", cmd)
	}
	if c["kind"] != "cli" {
		t.Errorf("kind = %v, want cli (a harness on an interpreter is restarted in a terminal)", c["kind"])
	}
	var args []string
	raw, _ := json.Marshal(c["args"])
	if err := json.Unmarshal(raw, &args); err != nil {
		t.Fatalf("args = %v: %v", c["args"], err)
	}
	if want := "node apps/cli/lib/bin.js " + strconv.Itoa(port); strings.Join(args, " ") != want {
		t.Errorf("args = %q, want %q — the command line must arrive unsplit", args, want)
	}
	if int(c["remote_port"].(float64)) != port {
		t.Errorf("remote_port = %v, want %d", c["remote_port"], port)
	}
	// /proc reports the resolved directory; a temporary directory may lie behind a symlink.
	resolved, err := filepath.EvalSymlinks(proj)
	if err != nil {
		t.Fatal(err)
	}
	if dir, _ := c["work_dir"].(string); dir != resolved {
		t.Errorf("work_dir = %v, want %v", dir, resolved)
	}
}

// "Neu starten & koppeln" replays the radar's entry: the detected instance is stopped, and the
// same command line starts again in the same directory, coupled through the runtime hook — while
// an unrelated node process keeps running.
func TestLaunchRestartsTheDetectedHarnessAndCouplesIt(t *testing.T) {
	mustLookPath(t, "pgrep")
	ln, port := llmPort(t)
	defer ln.Close()
	proj := nodeHarness(t, "@deepseek-ai/dsh", "apps/cli/lib/bin.js")
	old := startNode(t, proj, "apps/cli/lib/bin.js", port)
	otherProj := nodeHarness(t, "@example/unrelated", "apps/cli/lib/server.js")
	other := startNode(t, otherProj, "apps/cli/lib/server.js", port) // another node process that must survive

	// No terminal emulator on PATH: the launch falls back to a plain shell, so no window opens.
	bare := t.TempDir()
	if err := os.Symlink(mustLookPath(t, "node"), filepath.Join(bare, "node")); err != nil {
		t.Fatal(err)
	}
	in, events := startRadar(t, harness.Options{Env: []string{"PATH=" + bare, "HOME=" + t.TempDir()}})

	// What the button sends: the entry as the radar reported it.
	entry := awaitCandidate(t, in, events, old.PID())
	req := map[string]any{
		"command": entry["command"], "args": entry["args"], "kind": entry["kind"], "name": entry["process"],
		"work_dir": entry["work_dir"], "restart_pid": entry["pid"], "capture_mode": "runtime_hook",
	}
	body, _ := json.Marshal(req)
	code, resp := in.Post("/api/launch", string(body))
	if code != 200 {
		t.Fatalf("launch -> %d %s", code, resp)
	}
	var r struct {
		Process struct {
			PID  uint32 `json:"pid"`
			Name string `json:"name"`
		} `json:"process"`
	}
	if err := json.Unmarshal([]byte(resp), &r); err != nil {
		t.Fatal(err)
	}
	if r.Process.Name != "DeepSeek Harness" {
		t.Errorf("launched as %q", r.Process.Name)
	}
	t.Cleanup(func() {
		if strings.Contains(readCmdLine(r.Process.PID), "apps/cli/lib/bin.js") { // still what this test started
			killTree(r.Process.PID)
		}
	})

	waitForGone(t, old)
	if !other.Alive() {
		t.Errorf("an unrelated node process (%d) was stopped — restart must be by pid", other.PID())
	}

	// The launcher is a shell around the command — or, when bash execs its final command, node
	// itself. Either way node itself must run the real command, in its directory, with the hook.
	projResolved, err := filepath.EvalSymlinks(proj)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if findCoupled(r.Process.PID, "apps/cli/lib/bin.js", projResolved) != 0 {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Errorf("the relaunched harness is not coupled:\n%s\nlog:\n%s", describe(r.Process.PID), in.Log())
}

// VS Code, Cursor and Windsurf keep their connections in a helper process (--type=…) that the
// application starts again whenever it ends. The radar must report the application, with its own
// command line — only that is what "restart & couple" can start again.
func TestRadarReportsTheApplicationBehindAChromiumHelper(t *testing.T) {
	mustLookPath(t, "pgrep")
	ln, port := llmPort(t)
	defer ln.Close()
	app := startNode(t, desktopLikeHarness(t), "app.js", port) // its helper holds the connection
	var helper int
	for _, c := range children(uint32(app.PID())) {
		if strings.Contains(readCmdLine(c), "--type=utility") {
			helper = int(c)
		}
	}
	if helper == 0 {
		t.Skip("the application started no helper")
	}

	_, events := startRadar(t, harness.Options{})
	seen := watchRadar(events, app.PID(), 2*time.Second)
	c := seen[app.PID()]
	if c == nil {
		t.Fatalf("the radar never reported the application (pid %d) behind the helper %d", app.PID(), helper)
	}
	if cmd, _ := c["command"].(string); !strings.Contains(cmd, "app.js") || strings.Contains(cmd, "--type=") {
		t.Errorf("command = %q, want the application's own command line", cmd)
	}
	if seen[helper] != nil {
		t.Errorf("the helper %d was reported instead of — or besides — its application", helper)
	}
}

// "Laufende App sauber mit Schutz neu starten" ends the running instances of a harness program —
// and only those. An engine that shares the name (ollama), a shell or an interpreter keeps running,
// however many harnesses run on it.
func TestLaunchRestartsRunningHarnessesButNeverEnginesOrShells(t *testing.T) {
	if !inOwnProcessNamespace() {
		t.Skip("stops processes by name: runs only in a process namespace of its own (needs unshare)")
	}
	ln, port := llmPort(t)
	defer ln.Close()
	bin := t.TempDir()
	node := mustLookPath(t, "node")
	for _, link := range []struct{ name, target string }{{"claude", node}, {"ollama", mustLookPath(t, "python3")}} {
		if err := os.Symlink(link.target, filepath.Join(bin, link.name)); err != nil {
			t.Skipf("cannot create %s: %v", link.name, err)
		}
	}
	proj := nodeHarness(t, "@example/on-claude", "h.js")
	running := startProc(t, filepath.Join(bin, "claude"), proj, "h.js", strconv.Itoa(port))        // comm "claude"
	engine := startProc(t, filepath.Join(bin, "ollama"), bin, "-c", "import time; time.sleep(60)") // comm "ollama"
	shell := startProc(t, "/bin/sh", bin, "-c", "sleep 60 & wait")

	// Nothing of this is on the way: the launches themselves find no program and end at once.
	bare := t.TempDir()
	in, _ := startRadar(t, harness.Options{Env: []string{"PATH=" + bare, "HOME=" + t.TempDir()}})
	launch := func(command string) {
		t.Helper()
		if code, body := in.Post("/api/launch", `{"command":`+strconv.Quote(command)+`,"kind":"cli","restart_if_running":true}`); code != 200 {
			t.Fatalf("launch %q -> %d %s", command, code, body)
		}
	}

	launch("ollama")
	launch("bash")
	if !engine.Alive() {
		t.Errorf("the engine that shares the harness's name (pid %d) was stopped — it serves, it is no harness", engine.PID())
	}
	if !shell.Alive() {
		t.Errorf("a shell (pid %d) was stopped by a launch with the restart box checked", shell.PID())
	}
	if !running.Alive() {
		t.Errorf("the harness went away before its own launch (pid %d)", running.PID())
	}

	launch("claude")
	waitForGone(t, running)
	if !engine.Alive() || !shell.Alive() {
		t.Errorf("launching a harness stopped something else: engine alive=%v, shell alive=%v", engine.Alive(), shell.Alive())
	}
}

// A pid is stopped only while it is still the instance the radar reported. An entry whose process
// has gone meanwhile — the pid may belong to something else now — must start without stopping it.
func TestLaunchLeavesAProcessAloneThatIsNotTheReportedInstance(t *testing.T) {
	ln, port := llmPort(t)
	defer ln.Close()
	proj := nodeHarness(t, "@deepseek-ai/dsh", "apps/cli/lib/bin.js")
	decoy := startNode(t, proj, "apps/cli/lib/bin.js", port)
	in, _ := startRadar(t, harness.Options{})

	// The entry describes a harness on another port; the pid is the decoy's.
	body := `{"command":"node apps/cli/lib/bin.js 65001","kind":"cli","restart_pid":` + strconv.Itoa(decoy.PID()) + `}`
	code, resp := in.Post("/api/launch", body)
	if code != 400 {
		t.Errorf("launch with a pid that is not the reported instance -> %d %s, want 400", code, resp)
		killMatching(t, "apps/cli/lib/bin.js 65001")
	}
	if !decoy.Alive() {
		t.Errorf("process %d was stopped although it is not the instance the entry describes", decoy.PID())
	}
}

// A local engine is recognised by what it was started as, not by its port: a harness using Strata
// on 23420 must appear in the radar like one using Ollama on 11434. A listener that is no engine
// does not make its clients harnesses, whatever its port.
func TestRadarSeesAHarnessUsingALocalEngineOnAnyPort(t *testing.T) {
	enginePort := startFakeEngine(t) // "strata": a Python interpreter started under that name
	proj := nodeHarness(t, "@example/with-strata", "app.js")
	child := startNode(t, proj, "app.js", enginePort)

	plainLn, err := net.Listen("tcp", "127.0.0.1:0") // this test's own listener: no engine
	if err != nil {
		t.Fatal(err)
	}
	defer plainLn.Close()
	bystander := startNode(t, nodeHarness(t, "@example/ordinary", "app.js"), "app.js", plainLn.Addr().(*net.TCPAddr).Port)

	_, events := startRadar(t, harness.Options{})
	seen := watchRadar(events, child.PID(), 3*time.Second)
	c := seen[child.PID()]
	if c == nil {
		t.Fatalf("the radar never reported pid %d — a harness using the local engine on port %d", child.PID(), enginePort)
	}
	if int(c["remote_port"].(float64)) != enginePort {
		t.Errorf("remote_port = %v, want the engine's port %d", c["remote_port"], enginePort)
	}
	if seen[bystander.PID()] != nil {
		t.Errorf("process %d was reported: it talks to a listener that is no engine", bystander.PID())
	}
}

// startFakeEngine runs a small HTTP server the way an engine is recognised: a Python interpreter
// started under the name "strata", on a random loopback port that no port list knows.
func startFakeEngine(tb testing.TB) int {
	tb.Helper()
	dir := tb.TempDir()
	bin := filepath.Join(dir, "strata")
	if err := os.Symlink(mustLookPath(tb, "python3"), bin); err != nil {
		tb.Skipf("cannot create %s: %v", bin, err)
	}
	cmd := exec.Command(bin, "-u", "-m", "http.server", "--bind", "127.0.0.1", "0")
	cmd.Dir = dir                   // serves this empty directory, on loopback only
	stdout, err := cmd.StdoutPipe() // Python announces its port on stdout
	if err != nil {
		tb.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		tb.Skipf("python3: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	tb.Cleanup(func() { _ = cmd.Process.Kill(); <-exited })
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case <-deadline:
			tb.Fatal("the fake engine did not announce its port")
		case <-exited:
			tb.Fatal("the fake engine exited at start")
		case l, ok := <-lines:
			if !ok {
				tb.Fatal("the fake engine closed its output without announcing a port")
			}
			if m := servingPort.FindStringSubmatch(l); m != nil {
				port, _ := strconv.Atoi(m[1])
				return port
			}
		}
	}
}

var servingPort = regexp.MustCompile(`Serving HTTP on 127\.0\.0\.1 port (\d+)`)

// findCoupled returns the node process below (or equal to) root that runs the script in dir with
// the hook and the harness name in its environment, else 0. The shell that only wraps the command
// does not count: the harness itself must run.
func findCoupled(root uint32, script, dir string) uint32 {
	stack := []uint32{root}
	for len(stack) > 0 {
		pid := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		env, cmdline := environ(pid), readCmdLine(pid)
		if filepath.Base(readLink(pid, "exe")) == "node" && strings.Contains(cmdline, script) &&
			strings.Contains(env, "COBWEBLLM_HARNESS_NAME=DeepSeek Harness") &&
			strings.Contains(env, "node-preload.cjs") && readLink(pid, "cwd") == dir {
			return pid
		}
		stack = append(stack, children(pid)...)
	}
	return 0
}

// killTree ends a process with its children — only ever one this test started.
func killTree(pid uint32) {
	for stack := []uint32{pid}; len(stack) > 0; {
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		_ = syscall.Kill(int(p), syscall.SIGKILL)
		stack = append(stack, children(p)...)
	}
}

// killMatching ends the node process with exactly this command line — a harness of a launch that
// should not have happened — so that no process is left.
func killMatching(tb testing.TB, command string) {
	tb.Helper()
	entries, _ := os.ReadDir("/proc")
	for _, ent := range entries {
		pid, err := strconv.Atoi(ent.Name())
		if err == nil && readCmdLine(uint32(pid)) == "node "+command+" " && filepath.Base(readLink(uint32(pid), "exe")) == "node" {
			killTree(uint32(pid))
		}
	}
}

func mustLookPath(tb testing.TB, name string) string {
	tb.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		tb.Skipf("%s not on PATH", name)
	}
	return p
}

func children(pid uint32) []uint32 {
	out, _ := exec.Command("pgrep", "-P", strconv.Itoa(int(pid))).Output()
	var res []uint32
	for _, s := range strings.Fields(string(out)) {
		p, _ := strconv.Atoi(s)
		res = append(res, uint32(p))
	}
	return res
}

func environ(pid uint32) string     { return readFile("/proc/" + strconv.Itoa(int(pid)) + "/environ") }
func readCmdLine(pid uint32) string { return readFile("/proc/" + strconv.Itoa(int(pid)) + "/cmdline") }

func readLink(pid uint32, what string) string {
	l, _ := os.Readlink("/proc/" + strconv.Itoa(int(pid)) + "/" + what)
	return l
}

func readFile(path string) string {
	b, _ := os.ReadFile(path)
	return strings.ReplaceAll(string(b), "\x00", " ")
}

func describe(pid uint32) string {
	var b strings.Builder
	b.WriteString("launcher " + strconv.Itoa(int(pid)) + ": " + readCmdLine(pid) + "\n")
	for _, c := range children(pid) {
		b.WriteString("  child " + strconv.Itoa(int(c)) + ": " + readCmdLine(c) + "\n    cwd " + readLink(c, "cwd") + "\n    env " + environ(c) + "\n")
	}
	return b.String()
}
