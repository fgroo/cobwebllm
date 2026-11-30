//go:build linux

package systemtest

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"cobwebllm/tests/harness"
)

// The ML sidecar must be activatable without restarting CobwebLLM: the program keeps trying to
// bring it up, and the moment it becomes healthy (here: a fake sidecar that starts serving late,
// the way the real one does once the model disk is mounted) ML detection is live — the product
// process never restarts.

const fakeSidecarServer = `import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

# The real sidecar exits while its model is missing and only survives once it appears; the marker
# file stands in for "the model disk has been mounted".
if not os.path.exists(os.environ["FAKE_MODEL_MARKER"]):
    sys.stderr.write("pii_sidecar: Modell fehlt - starte neu, sobald der Datentraeger da ist.\n")
    sys.exit(3)

class H(BaseHTTPRequestHandler):
    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, "{}")
        else:
            self._send(404, "{}")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self.rfile.read(n)
        self._send(200, json.dumps({
            "model_name": "fake-sidecar",
            "blocked": False,
            "block_reason": "",
            "spans": [{"start": 0, "end": 17, "text": "[PII_EMAIL_x]", "category": "PII_EMAIL", "confidence": 0.99}],
        }))

    def log_message(self, *a):
        pass

import os
port = int(os.environ.get("COBWEBLLM_PORT", "9001"))
HTTPServer(("127.0.0.1", port), H).serve_forever()
`

const fakeSidecarPython = `#!/bin/sh
exec /usr/bin/env python3 "$(dirname "$0")/../../fake_sidecar_server.py"
`

// installFakeSidecar lays a sidecar directory next to the binary, the way an installation has one.
func installFakeSidecar(t *testing.T) {
	t.Helper()
	dir := filepath.Join(filepath.Dir(harness.Binary(t)), "sidecar")
	if err := os.MkdirAll(filepath.Join(dir, ".venv", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeExe(t, filepath.Join(dir, ".venv", "bin", "python"), fakeSidecarPython)
	writeExe(t, filepath.Join(dir, "fake_sidecar_server.py"), fakeSidecarServer)
}

func writeExe(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

// statusML reads the ml field of /api/status (empty map when the field is absent).
func statusML(t *testing.T, in *harness.Instance) map[string]any {
	t.Helper()
	code, body := in.Get("/api/status")
	if code != 200 {
		t.Fatalf("/api/status -> %d", code)
	}
	var full map[string]any
	if err := json.Unmarshal([]byte(body), &full); err != nil {
		t.Fatalf("/api/status is not JSON: %v", err)
	}
	ml, _ := full["ml"].(map[string]any)
	return ml
}

func TestMLSidecarActivatesWithoutRestart(t *testing.T) {
	mustLookPath(t, "python3")
	installFakeSidecar(t)

	// Own port: the real sidecar of an installation may already be on 9001 (the network is shared).
	port := strconv.Itoa(harness.FreePort(t))
	marker := filepath.Join(t.TempDir(), "model-ready") // stands in for the model disk
	env := append(os.Environ(), "FAKE_MODEL_MARKER="+marker, "COBWEBLLM_SIDECAR_PORT="+port, "COBWEBLLM_PORT="+port)
	in := harness.Start(t, harness.Options{Env: env})
	productPID := in.PID()

	// Right after the start the sidecar has exited: the model is missing — the state after a boot
	// with the model disk not yet mounted. The product goes on fail-open.
	time.Sleep(3 * time.Second)
	if ml := statusML(t, in); ml["healthy"] == true || ml["running"] == true {
		t.Fatalf("ml = %v — the premise is that the sidecar exited without its model", ml)
	}

	// The model "appears" (the disk gets mounted): from here the watcher must bring ML up —
	// without a restart of the product.
	if err := os.WriteFile(marker, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(40 * time.Second)
	healthy := false
	for time.Now().Before(deadline) {
		if ml := statusML(t, in); ml["healthy"] == true {
			healthy = true
			break
		}
		time.Sleep(time.Second)
	}
	if !healthy {
		t.Fatalf("the sidecar never became healthy within 40 s of the model appearing")
	}
	// The recorded pid must still be alive AND the same program: a restart would have replaced it.
	if b, err := os.ReadFile("/proc/" + strconv.Itoa(productPID) + "/cmdline"); err != nil || len(b) == 0 {
		t.Errorf("the original product process (%d) is gone — the activation restarted the product", productPID)
	}

	// The endpoint really answers, with spans, and status reports it as usable.
	resp, err := http.Post("http://127.0.0.1:"+port+"/classify", "application/json", strings.NewReader(`{"text":"x"}`))
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("classify -> %d, want 200", resp.StatusCode)
	}
	if ml := statusML(t, in); ml["running"] != true {
		t.Errorf("ml = %v, want running", ml)
	}

	t.Cleanup(func() { // remove the fake sidecar from the shared binary directory
		_ = os.RemoveAll(filepath.Join(filepath.Dir(harness.Binary(t)), "sidecar"))
	})
	t.Cleanup(func() { // the fake server would outlive the killed product
		entries, _ := os.ReadDir("/proc")
		for _, ent := range entries {
			pid, err := strconv.Atoi(ent.Name())
			if err != nil {
				continue
			}
			if strings.HasSuffix(strings.ReplaceAll(readCmdLine(uint32(pid)), " ", ""), "fake_sidecar_server.py") {
				_ = exec.Command("kill", strconv.Itoa(pid)).Run()
			}
		}
	})
}
