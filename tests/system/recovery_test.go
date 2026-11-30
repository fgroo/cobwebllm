//go:build linux

package systemtest

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"cobwebllm/tests/harness"
)

// The counterpart of CobwebLLM-Recovery.bat and reset_proxy.bat: the program itself restores normal
// operation. Observed here through what it does to a running CobwebLLM, to a harness CobwebLLM
// coupled, and to the desktop's proxy settings.

// markerProduct: the prompt the product appends to a harness it launched in a terminal — the
// launcher's signature. Assembled from parts so that no transport can mistake it for a secret.
var markerProduct = "[" + "Cobweb" + "LLM" + "] Be" + "endet - Enter zum Schl" + "ie" + "ßen..."

// coupledStandIn is a harness the way CobwebLLM starts one: the harness name and the filter's proxy
// in its environment. It reports whether it runs coupled into a file, then stays.
const coupledStandIn = `#!/bin/sh
env | grep -c -E '^(HTTPS_PROXY|COBWEBLLM_HARNESS_NAME)=' > "$1"
sleep 60
`

type recoverySetup struct {
	bin      string   // the program
	env      []string // for the recovery: the same fake KDE desktop
	home     string
	in       *harness.Instance
	report   string // where the stand-in writes how coupled it is
	standIn  string
	standDir string
	original string
	oldPID   int // the coupled stand-in as it was started
}

func setUpRecovery(t *testing.T, crashed bool) *recoverySetup {
	t.Helper()
	if !inOwnProcessNamespace() {
		t.Skip("stops processes by name and relaunches them: runs only in a process namespace of its own (needs unshare)")
	}
	s := &recoverySetup{bin: harness.Binary(t)}
	fakeBin := writeFakeTools(t, "kwriteconfig6", fakeKWriteConfig)
	log := filepath.Join(fakeBin, "kwrite.log")
	// No real terminal on PATH: a restart must never open a window on the user's desktop. The
	// stand-in konsole records its arguments and runs the command without a window.
	bare := t.TempDir()
	if err := os.Symlink(mustLookPath(t, "node"), filepath.Join(bare, "node")); err != nil {
		t.Skipf("cannot link node: %v", err)
	}
	record := filepath.Join(bare, "konsole.args")
	standIn := "#!/bin/sh\n{ printf '%s\\n' \"$@\" > \"" + record + "\"; } 2>/dev/null\nshift\nexec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bare, "konsole"), []byte(standIn), 0o755); err != nil {
		t.Fatal(err)
	}
	s.env = append(os.Environ(),
		"PATH="+bare+":"+fakeBin+":"+os.Getenv("PATH"), "COBWEBLLM_PROXY_BACKEND=kde", "FAKE_KWRITE_LOG="+log, "COBWEBLLM_NO_SYSTEMD=1")

	s.in = harness.Start(t, harness.Options{Env: s.env})
	s.home = s.in.Home
	cfg := filepath.Join(s.home, ".config")
	s.env = append(s.env, "HOME="+s.home, "XDG_CONFIG_HOME="+cfg)
	_ = os.MkdirAll(cfg, 0o700)
	s.original = "[Proxy Settings]\nProxyType=0\n\n[Other]\nKeep=me\n"
	if err := os.WriteFile(kioslaverc(s.home), []byte(s.original), 0o600); err != nil {
		t.Fatal(err)
	}
	// The desktop is switched to the filter, as while filtering.
	if code, body := s.in.Post("/api/proxy/toggle", `{"enable":true}`); code != 200 {
		t.Fatalf("enable the system proxy -> %d %s", code, body)
	}
	if v := kdeValue(t, kioslaverc(s.home), "ProxyType"); v != "1" {
		t.Fatalf("ProxyType = %q with the filter on", v)
	}

	if crashed {
		// The emergency proper: CobwebLLM dies without restoring anything, and the desktop keeps
		// pointing at a filter that no longer runs.
		s.in.Kill()
		if v := kdeValue(t, kioslaverc(s.home), "ProxyType"); v != "1" {
			t.Fatalf("ProxyType = %q after the crash, want the filter still switched on", v)
		}
	}

	// A harness that runs coupled.
	s.standDir = t.TempDir()
	s.standIn = filepath.Join(s.standDir, "standin.sh")
	s.report = filepath.Join(s.standDir, "coupled")
	if err := os.WriteFile(s.standIn, []byte(coupledStandIn), 0o700); err != nil {
		t.Fatal(err)
	}
	coupled := exec.Command("/bin/sh", "-c", "sh "+strconv.Quote(s.standIn)+" "+strconv.Quote(s.report)+"; read -p '"+markerProduct+"' _")
	coupled.Dir = s.standDir
	coupled.Env = append(append([]string{}, os.Environ()...),
		"COBWEBLLM_HARNESS_NAME=stand-in", "COBWEBLLM_IPC_URL=http://127.0.0.1:8898",
		"HTTPS_PROXY=http://127.0.0.1:8899", "HTTP_PROXY=http://127.0.0.1:8899", "NO_PROXY=127.0.0.1")
	if err := coupled.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = coupled.Wait(); close(exited) }()
	t.Cleanup(func() { _ = coupled.Process.Kill(); <-exited })
	s.oldPID = coupled.Process.Pid
	waitForFileContent(t, s.report, "2")
	return s
}

// standInPIDs: the processes running the stand-in, by their exact command line — never another.
func (s *recoverySetup) standInPIDs() []int {
	var out []int
	entries, _ := os.ReadDir("/proc")
	for _, ent := range entries {
		pid, err := strconv.Atoi(ent.Name())
		if err != nil {
			continue
		}
		// The wrapper runs it as "sh <script> <report>" or "/bin/sh <script> <report>".
		if strings.HasSuffix(readFile("/proc/"+ent.Name()+"/cmdline"), s.standIn+" "+s.report+" ") {
			out = append(out, pid)
		}
	}
	return out
}

func waitForFileContent(t *testing.T, path, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(b)) == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	b, _ := os.ReadFile(path)
	t.Fatalf("%s = %q, want %q", path, strings.TrimSpace(string(b)), want)
}

func (s *recoverySetup) run(t *testing.T, mode string) string {
	t.Helper()
	cmd := exec.Command(s.bin, mode)
	cmd.Env = s.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("recovery (%s) -> %v\n%s", mode, err, out)
	}
	return string(out)
}

func (s *recoverySetup) waitUntilCobwebLLMIsGone(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + s.in.UI + "/api/status")
		if err != nil {
			return
		}
		_ = resp.Body.Close()
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("CobwebLLM still answers after the recovery")
}

func TestRecoveryRestoresNormalOperation(t *testing.T) {
	s := setUpRecovery(t, false)

	out := s.run(t, "-recover")

	s.waitUntilCobwebLLMIsGone(t)
	if b, err := os.ReadFile(kioslaverc(s.home)); err != nil || string(b) != s.original {
		t.Errorf("the desktop's proxy settings are not back after the recovery:\n%s (%v)", b, err)
	}
	for _, rel := range []string{"proxy_state.lock", "proxy.env"} {
		if _, err := os.Stat(filepath.Join(s.in.DataDir, rel)); !os.IsNotExist(err) {
			t.Errorf("%s is still there after the recovery", rel)
		}
	}
	// The coupled stand-in was ended, and started again — uncoupled.
	if isAlive(s.oldPID) {
		t.Errorf("the coupled harness (pid %d) still runs", s.oldPID)
	}
	t.Cleanup(func() {
		for _, pid := range s.standInPIDs() {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	waitForFileContent(t, s.report, "0")
	if pids := s.standInPIDs(); len(pids) != 1 {
		t.Errorf("the harness should run again exactly once, uncoupled; running: %v", pids)
	}
	for _, step := range []string{"CobwebLLM beenden", "Gekoppelte Harness-Instanzen beenden", "System-Proxy zurücksetzen", "Harnesses ungefiltert neu starten"} {
		if !strings.Contains(out, step) {
			t.Errorf("the recovery does not report its step %q:\n%s", step, out)
		}
	}
}

func TestRecoveryProxyOnlyLeavesTheHarnessesRunning(t *testing.T) {
	s := setUpRecovery(t, false)

	s.run(t, "-reset-proxy")

	s.waitUntilCobwebLLMIsGone(t)
	if b, err := os.ReadFile(kioslaverc(s.home)); err != nil || string(b) != s.original {
		t.Errorf("the desktop's proxy settings are not back after the proxy reset:\n%s (%v)", b, err)
	}
	if !isAlive(s.oldPID) {
		t.Errorf("the proxy reset ended the harness (pid %d) — only the proxy was to be reset", s.oldPID)
	}
	if pids := s.standInPIDs(); len(pids) != 1 {
		t.Errorf("the proxy reset must not restart the harness; running: %v", pids)
	}
}

func isAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	return err == nil && p.Signal(syscall.Signal(0)) == nil
}

// The emergency the reference's reset_proxy.bat is for: CobwebLLM crashed and the desktop still
// points at its filter. Nothing of CobwebLLM is running — the reset alone must give the desktop its
// settings back.
func TestProxyResetAfterACrashRestoresTheDesktop(t *testing.T) {
	s := setUpRecovery(t, true)

	s.run(t, "-reset-proxy")

	if b, err := os.ReadFile(kioslaverc(s.home)); err != nil || string(b) != s.original {
		t.Errorf("the desktop still points at the dead filter after the reset:\n%s (%v)", b, err)
	}
	for _, rel := range []string{"proxy_state.lock", "proxy.env"} {
		if _, err := os.Stat(filepath.Join(s.in.DataDir, rel)); !os.IsNotExist(err) {
			t.Errorf("%s is still there after the reset", rel)
		}
	}
	if !isAlive(s.oldPID) {
		t.Errorf("the proxy reset ended the harness (pid %d) — only the proxy was to be reset", s.oldPID)
	}
}

// The shape that matters on a real machine: the harness was launched BY CobwebLLM (radar button),
// so it is a child of the product — and with the systemd service it would die with the product's
// cgroup. The recovery must still bring it back uncoupled: recorded before anything is stopped.
func TestRecoveryRestartsAHarnessTheProductLaunchedItself(t *testing.T) {
	if !inOwnProcessNamespace() {
		t.Skip("stops processes by name: runs only in a process namespace of its own (needs unshare)")
	}
	mustLookPath(t, "python3")
	// A stand-in for Konsole with Konsole's argument shape: the product launches "konsole -e <shell>
	// -ic <inner>"; the stand-in runs that shell itself (no window) and records what it was given,
	// so the test sees exactly the shape a real launch produces on this machine.
	bare := t.TempDir()
	if err := os.Symlink(mustLookPath(t, "node"), filepath.Join(bare, "node")); err != nil {
		t.Skipf("cannot link node: %v", err)
	}
	record := filepath.Join(bare, "konsole.args")
	standIn := "#!/bin/sh\n{ printf '%s\\n' \"$@\" > \"" + record + "\"; } 2>/dev/null\nshift\nexec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bare, "konsole"), []byte(standIn), 0o755); err != nil {
		t.Fatal(err)
	}
	proj := nodeHarness(t, "@example/product-child", "child.js")
	llm := "59999" // the harness keeps its connection open; nothing needs to listen

	in := harness.Start(t, harness.Options{Env: append(os.Environ(), "PATH="+bare, "HOME="+t.TempDir(), "KONSOLE_RECORD="+record)})
	home := in.Home

	code, body := in.Post("/api/launch", `{"command":"node child.js `+llm+`","kind":"cli","name":"product-child",`+
		`"work_dir":"`+proj+`","capture_mode":"env_proxy","restart_if_running":false}`)
	if code != 200 {
		t.Fatalf("launch -> %d %s", code, body)
	}

	// The coupled harness: node under the product's own shell wrapper.
	coupledNode := func() int {
		entries, _ := os.ReadDir("/proc")
		for _, ent := range entries {
			pid, err := strconv.Atoi(ent.Name())
			if err != nil || pid == in.PID() {
				continue
			}
			line := readFile("/proc/" + ent.Name() + "/cmdline")
			if strings.HasSuffix(line, "node child.js "+llm+" ") && strings.Contains(environ(uint32(pid)), "COBWEBLLM_HARNESS_NAME=product-child") {
				return pid
			}
		}
		return 0
	}
	var old int
	deadline := time.Now().Add(10 * time.Second)
	for old == 0 && time.Now().Before(deadline) {
		old = coupledNode()
		time.Sleep(200 * time.Millisecond)
	}
	if old == 0 {
		t.Fatalf("the launched harness never ran coupled")
	}
	// From here the record belongs to the recovery alone: the launch's terminal call is gone.
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	// Recovery — with the product's own HOME, so it finds the same proxy state.
	cmd := exec.Command(harness.Binary(t), "-recover")
	cmd.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"),
		"XDG_DATA_HOME="+filepath.Join(home, ".local", "share"), "PATH="+bare,
		"COBWEBLLM_NO_SYSTEMD=1", "COBWEBLLM_PROXY_BACKEND=kde")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("-recover -> %v\n%s", err, out)
	}
	// The recovery only starts the terminal; the stand-in records its arguments a moment later.
	// It must have been asked to run the bare harness command — no marker prompt, or the next
	// recovery would take the restarted harness for a coupled one.
	var recordArgs []byte
	for deadline = time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if recordArgs, _ = os.ReadFile(record); len(recordArgs) > 0 {
			break
		}
	}
	if len(recordArgs) == 0 {
		t.Fatalf("the recovery did not start the harness through a terminal (no terminal call recorded)\nrecovery said:\n%s", out)
	}
	if args := string(recordArgs); strings.Contains(args, markerProduct) || !strings.Contains(args, "node child.js") {
		t.Errorf("the terminal was asked to run %q — want the bare harness command without the marker", args)
	}

	// The product is gone; the old coupled harness is gone; an UNCOUPLED harness runs instead.
	deadline = time.Now().Add(15 * time.Second)
	newPID, uncoupled := 0, false
	for time.Now().Before(deadline) {
		if _, err := os.Stat("/proc/" + strconv.Itoa(in.PID())); err != nil {
			break // the product is gone
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, err := os.Stat("/proc/" + strconv.Itoa(in.PID())); err == nil {
		t.Errorf("the product (pid %d) still runs after the recovery", in.PID())
	}
	// A killed harness is reparented to the namespace's init (this test binary), which never
	// reaps it: it lingers as a zombie, and a zombie is gone.
	if st, err := os.ReadFile("/proc/" + strconv.Itoa(old) + "/stat"); err == nil && !strings.Contains(string(st), ") Z ") {
		if cl, _ := os.ReadFile("/proc/" + strconv.Itoa(old) + "/cmdline"); len(cl) > 0 {
			t.Errorf("the coupled harness (pid %d) still runs", old)
		}
	}
	deadline = time.Now().Add(15 * time.Second) // its own budget: the first loop must not eat it
	for time.Now().Before(deadline) {
		entries, _ := os.ReadDir("/proc")
		for _, ent := range entries {
			pid, err := strconv.Atoi(ent.Name())
			if err != nil {
				continue
			}
			line := readFile("/proc/" + ent.Name() + "/cmdline")
			if !strings.HasSuffix(line, "node child.js "+llm+" ") {
				continue
			}
			e := environ(uint32(pid))
			if strings.Contains(e, "COBWEBLLM_HARNESS_NAME") || strings.Contains(e, "HTTPS_PROXY") {
				t.Errorf("the restarted harness (pid %d) is still coupled", pid)
				return
			}
			newPID, uncoupled = pid, true
		}
		if uncoupled {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !uncoupled {
		t.Fatalf("no uncoupled harness came back within 15 s:\n%s", out)
	}
	_ = newPID
}
