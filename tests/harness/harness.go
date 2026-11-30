// Package harness runs the real CobwebLLM binary as a black box for tests: its own HOME and
// runtime directory, free ports, and nothing imported from the product's internal packages.
// Tests observe it only through its public surfaces (process, HTTP API, files).
package harness

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var (
	buildOnce sync.Once
	binPath   string
	buildErr  error
)

// moduleRoot is the directory of go.mod: this file is exactly three levels below it.
func moduleRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

// Binary builds the product once per test run into a temporary directory that has no sidecar/
// directory next to it, so no sidecar is started.
func Binary(tb testing.TB) string {
	tb.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "cobwebllm-testbin-")
		if err != nil {
			buildErr = err
			return
		}
		binPath = filepath.Join(dir, "cobwebllm")
		cmd := exec.Command("go", "build", "-o", binPath, ".")
		cmd.Dir = moduleRoot()
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("go build: %v\n%s", err, out)
			return
		}
		// the installed layout: hooks/ next to the binary (no sidecar/, so none is started)
		if out, err := exec.Command("cp", "-r", filepath.Join(moduleRoot(), "hooks"), filepath.Join(dir, "hooks")).CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("copy hooks: %v\n%s", err, out)
		}
	})
	if buildErr != nil {
		tb.Fatal(buildErr)
	}
	return binPath
}

// FreePort returns a loopback TCP port that is free right now.
func FreePort(tb testing.TB) int {
	tb.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

type Options struct {
	// Env is the complete environment of the process. nil means a copy of the test's.
	Env []string
	// Args are extra command-line flags.
	Args []string
	// Home and XDG, when set, are used instead of fresh temporary directories — for tests that
	// restart the product over the same data (crash recovery).
	Home, XDG string
}

type Instance struct {
	Home, XDG, DataDir string
	UI, Proxy, Sock    string
	cmd                *exec.Cmd
	exited             chan struct{} // closed once the process has exited
	logPath            string
	tb                 testing.TB
}

// Start runs the binary with an isolated HOME and runtime directory and waits until the UI
// answers. The process is started directly, so its pid is the one tests can kill.
func Start(tb testing.TB, opts Options) *Instance {
	tb.Helper()
	home, xdg := opts.Home, opts.XDG
	if home == "" {
		home = tb.TempDir()
	}
	if xdg == "" {
		xdg = tb.TempDir()
	}
	in := &Instance{Home: home, XDG: xdg, tb: tb}
	in.UI = net.JoinHostPort("127.0.0.1", strconv.Itoa(FreePort(tb)))
	in.Proxy = net.JoinHostPort("127.0.0.1", strconv.Itoa(FreePort(tb)))
	in.Sock = filepath.Join(xdg, "cobwebllm-test.sock")
	in.DataDir = filepath.Join(home, ".config", "CobwebLLM")

	env := opts.Env
	if env == nil {
		env = os.Environ()
	}
	env = append(append([]string{}, env...),
		"HOME="+home, "XDG_RUNTIME_DIR="+xdg, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"))
	in.logPath = filepath.Join(home, "process.log")
	logFile, err := os.Create(in.logPath)
	if err != nil {
		tb.Fatal(err)
	}

	cmd := exec.Command(Binary(tb), append([]string{
		"-ui", in.UI, "-proxy", in.Proxy, "-sock", in.Sock, "-no-browser",
	}, opts.Args...)...)
	cmd.Env = env
	cmd.Dir = home
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		tb.Fatal(err)
	}
	in.cmd = cmd
	in.exited = make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(in.exited)
	}()
	tb.Cleanup(func() {
		select {
		case <-in.exited: // already gone
		default:
			_ = cmd.Process.Kill() // never read ProcessState here: the Wait goroutine writes it
		}
		<-in.exited
		_ = logFile.Close()
	})
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-in.exited:
			tb.Fatalf("CobwebLLM exited at start\nlog:\n%s", in.Log())
		default:
		}
		resp, err := http.Get("http://" + in.UI + "/api/status")
		if err == nil {
			_ = resp.Body.Close()
			return in
		}
		time.Sleep(50 * time.Millisecond)
	}
	tb.Fatalf("CobwebLLM did not answer within 20s\nlog:\n%s", in.Log())
	return nil
}

// Stop ends the product the way the UI's power button, systemd and an uninstall do: a request to
// shut down, then a wait. Whatever the product does on its way out (restore the proxy, keep a
// backup) is what this exercises; Kill() is the crash.
func (in *Instance) Stop() {
	in.tb.Helper()
	_ = in.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-in.exited:
	case <-time.After(15 * time.Second):
		in.tb.Fatalf("the product did not shut down on SIGTERM within 15s\nlog:\n%s", in.Log())
	}
}

// Log returns what the process has written to stdout/stderr so far.
func (in *Instance) Log() string {
	b, _ := os.ReadFile(in.logPath)
	return string(b)
}

// PID is the product's process id.
func (in *Instance) PID() int { return in.cmd.Process.Pid }

// Kill ends the process abruptly (SIGKILL, like a crash) and waits until it is gone.
func (in *Instance) Kill() {
	in.tb.Helper()
	_ = in.cmd.Process.Kill()
	<-in.exited
}

// Post sends a same-origin UI request and returns the status and body.
func (in *Instance) Post(path, body string) (int, string) {
	in.tb.Helper()
	req, err := http.NewRequest("POST", "http://"+in.UI+path, bytes.NewReader([]byte(body)))
	if err != nil {
		in.tb.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://"+in.UI)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		in.tb.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// Get sends a plain GET and returns the status and body.
func (in *Instance) Get(path string) (int, string) {
	in.tb.Helper()
	resp, err := http.Get("http://" + in.UI + path)
	if err != nil {
		in.tb.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// Events streams the product's SSE event stream until stop is called. Each "data:" line arrives
// as the decoded JSON object with its "type" and "payload".
func (in *Instance) Events() (<-chan map[string]any, func()) {
	in.tb.Helper()
	req, err := http.NewRequest("GET", "http://"+in.UI+"/api/events", nil)
	if err != nil {
		in.tb.Fatal(err)
	}
	req.Header.Set("Origin", "http://"+in.UI)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		in.tb.Fatalf("events: %v", err)
	}
	ch := make(chan map[string]any, 256)
	done := make(chan struct{})
	go func() {
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			select {
			case <-done:
				return
			default:
			}
			line := sc.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			var e map[string]any
			if json.Unmarshal([]byte(line[6:]), &e) == nil {
				ch <- e
			}
		}
	}()
	stop := func() {
		close(done)
		_ = resp.Body.Close()
	}
	return ch, stop
}
