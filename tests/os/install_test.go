//go:build linux

// Package ostest runs the Linux integration scripts for real (test level L6 of docs/TEST_PLAN.md):
// the installer, the watchdog fallback and the uninstaller, in an isolated prefix without systemd.
package ostest

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"cobwebllm/tests/harness"
)

type installed struct {
	home, prefix, ui, proxy string
	env                     []string
}

func freePort(tb testing.TB) string { return strconv.Itoa(harness.FreePort(tb)) }

// repoRoot is the directory of go.mod: this file is three levels below it.
func repoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

func run(tb testing.TB, env []string, name string, args ...string) string {
	tb.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		tb.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// An update that broke off while it carried the sidecar's environment over must not cost that
// environment: the next install puts it back where the product looks for it.
func must(tb testing.TB, err error) {
	tb.Helper()
	if err != nil {
		tb.Fatal(err)
	}
}

// alive: the process exists and has not exited. A process the uninstaller ended lingers as a
// zombie until init reaps it — inside the namespace that is this test binary, which never does —
// and a zombie is gone for every purpose here.
func alive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil || p.Signal(syscall.Signal(0)) != nil {
		return false
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	return err != nil || !strings.Contains(string(stat), ") Z ")
}

// The installer gives the current user what CobwebLLM-Start.bat, the watchdog and the Start-menu
// entry give a Windows user: a command, a running instance that restarts, a menu entry — and an
// uninstaller that removes all of it but the settings.
// isolate moves the whole test into a temporary home — the installation's prefix, its ports and
// the environment every command runs with — and removes that installation at the end.
func isolate(tb testing.TB) *installed {
	tb.Helper()
	// Tripwire: this test must never touch the real installation. Registered first, so it runs last.
	realHome, _ := os.UserHomeDir()
	var guarded []string
	for _, rel := range []string{".local/lib/cobwebllm", ".local/bin/cobwebllm", ".local/bin/cobwebllm-recovery",
		".local/bin/cobwebllm-reset-proxy", ".local/share/applications/cobwebllm.desktop",
		".local/share/icons/hicolor/scalable/apps/cobwebllm.svg", ".config/autostart/cobwebllm-watchdog.desktop",
		".config/systemd/user/cobwebllm.service"} {
		if p := filepath.Join(realHome, rel); fileExists(p) {
			guarded = append(guarded, p)
		}
	}
	serviceState := func() string {
		active, _ := exec.Command("systemctl", "--user", "is-active", "cobwebllm.service").Output()
		enabled, _ := exec.Command("systemctl", "--user", "is-enabled", "cobwebllm.service").Output()
		return strings.TrimSpace(string(active)) + "/" + strings.TrimSpace(string(enabled))
	}
	serviceBefore := serviceState()
	tb.Cleanup(func() {
		for _, p := range guarded {
			if !fileExists(p) {
				tb.Errorf("the test removed a file of the real installation: %s", p)
			}
		}
		if serviceAfter := serviceState(); serviceAfter != serviceBefore {
			tb.Errorf("the test changed the real service: %s -> %s", serviceBefore, serviceAfter)
		}
	})

	home := tb.TempDir()
	in := &installed{home: home, prefix: filepath.Join(home, ".local"), ui: freePort(tb), proxy: freePort(tb)}
	// The process itself lives in the temporary home too, so a command that forgets its environment
	// lands there and never in the user's real one.
	tb.Setenv("HOME", home)
	tb.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	tb.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	tb.Setenv("XDG_RUNTIME_DIR", tb.TempDir())
	tb.Setenv("COBWEBLLM_PREFIX", in.prefix)
	tb.Setenv("COBWEBLLM_NO_SYSTEMD", "1")
	in.env = append(os.Environ(), "COBWEBLLM_SKIP_SIDECAR=1", "COBWEBLLM_UI=127.0.0.1:"+in.ui, "COBWEBLLM_PROXY=127.0.0.1:"+in.proxy)
	tb.Cleanup(func() {
		cmd := exec.Command("bash", filepath.Join(repoRoot(), "scripts/linux/uninstall.sh"))
		cmd.Env = in.env
		_ = cmd.Run()
	})
	return in
}

func TestInstallAndUninstall(t *testing.T) {
	in := isolate(t)
	root := repoRoot()
	app := filepath.Join(in.prefix, "lib", "cobwebllm")

	out := run(t, in.env, "bash", filepath.Join(root, "scripts/linux/install.sh"))
	if !strings.Contains(out, "installiert") {
		t.Fatalf("installer did not finish:\n%s", out)
	}

	for _, rel := range []string{"cobwebllm", filepath.Join("hooks", "node-preload.cjs"), "VERSION"} {
		if _, err := os.Stat(filepath.Join(app, rel)); err != nil {
			t.Errorf("missing after install: %s", rel)
		}
	}
	for _, rel := range []string{filepath.Join(in.prefix, "bin", "cobwebllm-recovery"), filepath.Join(in.prefix, "bin", "cobwebllm-reset-proxy")} {
		if _, err := os.Stat(rel); err != nil {
			t.Errorf("missing after install: %s", rel)
		}
	}
	if target, err := os.Readlink(filepath.Join(in.prefix, "bin", "cobwebllm")); err != nil || target != filepath.Join(app, "cobwebllm") {
		t.Errorf("bin/cobwebllm -> %q, %v", target, err)
	}
	desktop, err := os.ReadFile(filepath.Join(in.prefix, "share", "applications", "cobwebllm.desktop"))
	if err != nil || !strings.Contains(string(desktop), "Type=Application") || !strings.Contains(string(desktop), "Exec="+filepath.Join(app, "cobwebllm-ui.sh")) {
		t.Errorf("menu entry missing or incomplete: %v\n%s", err, desktop)
	}
	if _, err := os.Stat(filepath.Join(in.prefix, "share", "icons", "hicolor", "scalable", "apps", "cobwebllm.svg")); err != nil {
		t.Errorf("icon not installed: %v", err)
	}

	// the watchdog keeps an instance running
	waitUp(t, in.ui)
	wdPid := readPid(t, filepath.Join(app, "watchdog.pid"))
	if !alive(wdPid) {
		t.Errorf("watchdog pid %d is not running", wdPid)
	}

	// the installed command attaches to the running instance instead of starting a second one
	cmd := exec.Command(filepath.Join(in.prefix, "bin", "cobwebllm"), "-ui", "127.0.0.1:"+in.ui, "-proxy", "127.0.0.1:"+in.proxy, "-no-browser")
	cmd.Env = in.env
	attach, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(attach), "bereits") {
		t.Errorf("second start should attach to the running instance: %v\n%s", err, attach)
	}

	// the menu entry starts the watchdog when nothing runs and then attaches to the instance
	killChild(t, wdPid)
	_ = syscall.Kill(wdPid, syscall.SIGKILL)
	<-time.After(300 * time.Millisecond)
	ui := exec.Command(filepath.Join(app, "cobwebllm-ui.sh"))
	ui.Env = append(in.env, "COBWEBLLM_NO_BROWSER=1")
	if out, err := ui.CombinedOutput(); err != nil || !strings.Contains(string(out), "bereits") {
		t.Errorf("menu entry should start the watchdog and attach: %v\n%s", err, out)
	}
	if newWd := readPid(t, filepath.Join(app, "watchdog.pid")); !alive(newWd) {
		t.Errorf("watchdog not restarted by the menu entry (pid %d)", newWd)
	} else {
		wdPid = newWd
	}
	killChild(t, wdPid)
	waitUp(t, in.ui)

	// settings survive the uninstall; everything else goes
	settings := filepath.Join(in.prefix, "..", ".config", "CobwebLLM")
	_ = os.MkdirAll(settings, 0o700)
	marker := filepath.Join(settings, "marker")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, in.env, "bash", filepath.Join(root, "scripts/linux/uninstall.sh"))
	for _, rel := range []string{filepath.Join("bin", "cobwebllm"), filepath.Join("bin", "cobwebllm-recovery"), filepath.Join("bin", "cobwebllm-reset-proxy"), filepath.Join("lib", "cobwebllm"), filepath.Join("share", "applications", "cobwebllm.desktop")} {
		if _, err := os.Stat(filepath.Join(in.prefix, rel)); !os.IsNotExist(err) {
			t.Errorf("still present after uninstall: %s", rel)
		}
	}
	if alive(wdPid) {
		t.Errorf("watchdog still running after uninstall")
	}
	if conn, err := net.Dial("tcp", "127.0.0.1:"+in.ui); err == nil {
		conn.Close()
		t.Errorf("UI port still answers after uninstall")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("settings were removed by the uninstall: %v", err)
	}
}

func waitUp(tb testing.TB, port string) {
	tb.Helper()
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://127.0.0.1:" + port + "/api/status")
		if err == nil {
			_ = resp.Body.Close()
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	tb.Fatalf("UI did not come up on port %s", port)
}

// killChild SIGKILLs the cobwebllm instance that the given watchdog started — never any other.
func killChild(tb testing.TB, watchdogPID int) {
	tb.Helper()
	out, _ := exec.Command("pgrep", "-P", strconv.Itoa(watchdogPID), "-x", "cobwebllm").Output()
	pids := strings.Fields(string(out))
	if len(pids) == 0 {
		tb.Fatalf("watchdog %d runs no cobwebllm child", watchdogPID)
	}
	for _, s := range pids {
		pid, _ := strconv.Atoi(s)
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

func readPid(tb testing.TB, path string) int {
	tb.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		tb.Fatalf("pid file %s: %v", path, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		tb.Fatalf("pid file %s: %v", path, err)
	}
	return pid
}

// The systemd unit is rendered by its own script, so this runs on every machine — the installer
// itself would only notice a broken rendering on a machine with systemd, after writing the unit.
func TestRenderUnit(t *testing.T) {
	root := repoRoot()
	out := run(t, nil, filepath.Join(root, "scripts", "linux", "render-unit.sh"),
		filepath.Join(root, "scripts", "linux", "cobwebllm.service"), "/home/u/.local/lib/cobwebllm", "127.0.0.1:8898", "127.0.0.1:8899", "9101")
	for _, want := range []string{
		"ExecStart=/home/u/.local/lib/cobwebllm/cobwebllm -ui 127.0.0.1:8898 -proxy 127.0.0.1:8899 -no-browser",
		"-worker http://127.0.0.1:9101/classify",
		"Environment=COBWEBLLM_SIDECAR_PORT=9101",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered unit lacks %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "Environment=COBWEBLLM_SIDECAR_PORT=") != 1 {
		t.Errorf("the sidecar port must be set exactly once:\n%s", out)
	}
}

// A reinstall without systemd must not pile up a second watchdog — and an editor that has the
// watchdog script open must not be taken for one.
func TestReinstallWithoutSystemdStartsOneWatchdog(t *testing.T) {
	in := isolate(t)
	root := repoRoot()
	run(t, in.env, "bash", filepath.Join(root, "scripts/linux/install.sh"))
	app := filepath.Join(in.prefix, "lib", "cobwebllm")
	count := func() int {
		return len(strings.Fields(run(t, in.env, filepath.Join(app, "watchdog-pids.sh"), filepath.Join(app, "cobwebllm-watchdog.sh"))))
	}
	if count() != 1 {
		t.Fatalf("watchdogs after the first install: %d, want 1", count())
	}
	run(t, in.env, "bash", filepath.Join(root, "scripts/linux/install.sh"))
	if count() != 1 {
		t.Errorf("watchdogs after the reinstall: %d, want 1", count())
	}
}

// An editor that has the watchdog script open is not a watchdog.
func TestWatchdogPIDsIgnoreAnEditorWithTheScriptOpen(t *testing.T) {
	root := repoRoot()
	script := filepath.Join(t.TempDir(), "cobwebllm-watchdog.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nsleep 60\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	watchdog := exec.Command("/bin/sh", script)
	if err := watchdog.Start(); err != nil {
		t.Skipf("sh: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = watchdog.Wait(); close(exited) }()
	t.Cleanup(func() { _ = watchdog.Process.Kill(); <-exited })

	editor := exec.Command("/bin/sh", "-c", "exec -a vim sleep 60 "+strconv.Quote(script))
	editor.Args = []string{"vim", script}
	if err := editor.Start(); err != nil {
		t.Skipf("editor stand-in: %v", err)
	}
	editorExited := make(chan struct{})
	go func() { _ = editor.Wait(); close(editorExited) }()
	t.Cleanup(func() { _ = editor.Process.Kill(); <-editorExited })

	pids := strings.Fields(run(t, nil, filepath.Join(root, "scripts", "linux", "watchdog-pids.sh"), script))
	if len(pids) != 1 || pids[0] != strconv.Itoa(watchdog.Process.Pid) {
		var why []string
		for _, p := range pids {
			b, _ := os.ReadFile("/proc/" + p + "/cmdline")
			why = append(why, p+" is "+strings.ReplaceAll(string(b), "\x00", " "))
		}
		t.Errorf("watchdog pids = %v, want exactly the watchdog %d; they are: %s", pids, watchdog.Process.Pid, strings.Join(why, " | "))
	}
}

// An update while the model disk is not mounted must not lose the model link: it is a dangling
// symlink then, and a test for existence alone would treat it as absent.
func TestUpdateKeepsAModelLinkWhoseDiskIsNotMounted(t *testing.T) {
	in := isolate(t)
	root := repoRoot()
	app := filepath.Join(in.prefix, "lib", "cobwebllm")
	sidecar := filepath.Join(app, "sidecar")
	must(t, os.MkdirAll(sidecar, 0o700))
	modelOnDisk := filepath.Join(in.prefix, "Models", "pii-model")
	must(t, os.Symlink(modelOnDisk, filepath.Join(sidecar, "model")))

	run(t, in.env, "bash", filepath.Join(root, "scripts/linux/install.sh"))

	link, err := os.Readlink(filepath.Join(sidecar, "model"))
	if err != nil {
		t.Fatalf("the model link did not survive the update: %v", err)
	}
	if link != modelOnDisk {
		t.Errorf("model link = %q, want %q", link, modelOnDisk)
	}
}
