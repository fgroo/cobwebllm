// Package systemtest holds black-box tests of the real CobwebLLM binary (test level L2 of
// docs/TEST_PLAN.md). They use only the product's public surfaces: the process, its HTTP API
// and the files it writes. Desktop tools the product talks to (gsettings, kwriteconfig) are
// replaced by fakes, so these tests never change a real desktop setting.
package systemtest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cobwebllm/tests/harness"
)

const fakeGsettings = `#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_GSETTINGS_LOG"], "a") as f:
    f.write(json.dumps(args) + "\n")
data = json.load(open(os.environ["FAKE_GSETTINGS_STORE"]))
if args[0] == "get":
    v = data.get(args[1], {}).get(args[2])
    if v is None:
        print("No such key"); sys.exit(1)
    print(v)
elif args[0] == "set":
    data.setdefault(args[1], {})[args[2]] = " ".join(args[3:])
    json.dump(data, open(os.environ["FAKE_GSETTINGS_STORE"], "w"))
else:
    sys.exit(1)
`

const fakeKWriteConfig = `#!/usr/bin/env python3
import configparser, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_KWRITE_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")
def val(flag):
    return args[args.index(flag) + 1]
path = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.environ["HOME"], ".config"), val("--file"))
cp = configparser.ConfigParser()
cp.optionxform = str
cp.read(path)
group = val("--group")
if not cp.has_section(group):
    cp.add_section(group)
cp.set(group, val("--key"), args[args.index("--key") + 2])
with open(path, "w") as f:
    cp.write(f)
`

func writeFakeTools(tb testing.TB, name, source string) string {
	tb.Helper()
	dir := tb.TempDir()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(source), 0o755); err != nil {
		tb.Fatal(err)
	}
	return dir
}

func gnomeSeed(tb testing.TB, dir string) (store, log string) {
	tb.Helper()
	store, log = filepath.Join(dir, "gsettings.json"), filepath.Join(dir, "gsettings.log")
	seed := map[string]map[string]string{
		"org.gnome.system.proxy":       {"mode": "'none'", "use-same-proxy": "true", "ignore-hosts": "['corp.example']"},
		"org.gnome.system.proxy.http":  {"host": "'proxy.corp.example'", "port": "8080"},
		"org.gnome.system.proxy.https": {"host": "'proxy.corp.example'", "port": "8080"},
	}
	b, _ := json.Marshal(seed)
	if err := os.WriteFile(store, b, 0o600); err != nil {
		tb.Fatal(err)
	}
	return store, log
}

func gnomeState(tb testing.TB, store string) map[string]map[string]string {
	tb.Helper()
	b, err := os.ReadFile(store)
	if err != nil {
		tb.Fatal(err)
	}
	var m map[string]map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		tb.Fatal(err)
	}
	return m
}

func kioslaverc(home string) string { return filepath.Join(home, ".config", "kioslaverc") }

func kdeValue(tb testing.TB, path, key string) string {
	tb.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.Index(line, "="); i > 0 && strings.TrimSpace(line[:i]) == key {
			return strings.TrimSpace(line[i+1:])
		}
	}
	return ""
}

func statusField(tb testing.TB, in *harness.Instance, key string) any {
	tb.Helper()
	code, body := in.Get("/api/status")
	if code != 200 {
		tb.Fatalf("status -> %d", code)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		tb.Fatal(err)
	}
	return m[key]
}

// The "system proxy" is the desktop's proxy setting, with the same guarantees as on Windows:
// the previous setting is backed up, switching on points the desktop at the proxy with loopback
// and the local network bypassed, switching off restores the previous setting exactly, and a
// crash in between is repaired at the next start.
func TestSystemProxyGNOME(t *testing.T) {
	bin := writeFakeTools(t, "gsettings", fakeGsettings)
	store, log := gnomeSeed(t, bin)
	env := append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "COBWEBLLM_PROXY_BACKEND=gnome",
		"FAKE_GSETTINGS_STORE="+store, "FAKE_GSETTINGS_LOG="+log)
	in := harness.Start(t, harness.Options{Env: env})
	if got := statusField(t, in, "system_proxy_mode"); got != "gnome" {
		t.Fatalf("system_proxy_mode = %v, want gnome", got)
	}

	if code, body := in.Post("/api/proxy/toggle", `{"enable":true}`); code != 200 || !strings.Contains(body, `"active":true`) {
		t.Fatalf("enable -> %d %s", code, body)
	}
	st := gnomeState(t, store)
	_, port, _ := strings.Cut(in.Proxy, ":")
	if st["org.gnome.system.proxy"]["mode"] != "'manual'" || st["org.gnome.system.proxy.http"]["host"] != "'127.0.0.1'" ||
		st["org.gnome.system.proxy.http"]["port"] != port || st["org.gnome.system.proxy.https"]["port"] != port {
		t.Errorf("desktop not pointed at the proxy: %v", st)
	}
	ignore := st["org.gnome.system.proxy"]["ignore-hosts"]
	for _, h := range []string{"'localhost'", "'127.0.0.0/8'", "'10.0.0.0/8'", "'192.168.0.0/16'"} {
		if !strings.Contains(ignore, h) {
			t.Errorf("bypass list lacks %s: %s", h, ignore)
		}
	}
	if _, err := os.Stat(filepath.Join(in.DataDir, "proxy_state.lock")); err != nil {
		t.Errorf("no state file for crash recovery: %v", err)
	}
	if statusField(t, in, "system_proxy_active") != true {
		t.Errorf("status does not report the proxy as active")
	}

	if code, body := in.Post("/api/proxy/toggle", `{"enable":false}`); code != 200 {
		t.Fatalf("disable -> %d %s", code, body)
	}
	after := gnomeState(t, store)
	want := map[string]string{"mode": "'none'", "use-same-proxy": "true", "ignore-hosts": "['corp.example']"}
	for k, v := range want {
		if after["org.gnome.system.proxy"][k] != v {
			t.Errorf("%s restored as %q, want %q", k, after["org.gnome.system.proxy"][k], v)
		}
	}
	if after["org.gnome.system.proxy.http"]["host"] != "'proxy.corp.example'" || after["org.gnome.system.proxy.https"]["port"] != "8080" {
		t.Errorf("previous proxy not restored: %v", after)
	}
	if _, err := os.Stat(filepath.Join(in.DataDir, "proxy_state.lock")); !os.IsNotExist(err) {
		t.Errorf("state file still present after disable")
	}
	if statusField(t, in, "system_proxy_active") != false {
		t.Errorf("status still reports active")
	}
}

func TestSystemProxyKDE(t *testing.T) {
	bin := writeFakeTools(t, "kwriteconfig6", fakeKWriteConfig)
	log := filepath.Join(bin, "kwrite.log")
	env := append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "COBWEBLLM_PROXY_BACKEND=kde", "FAKE_KWRITE_LOG="+log)
	in := harness.Start(t, harness.Options{Env: env})
	if got := statusField(t, in, "system_proxy_mode"); got != "kde" {
		t.Fatalf("system_proxy_mode = %v, want kde", got)
	}
	home := in.Home
	_ = os.MkdirAll(filepath.Join(home, ".config"), 0o700)
	original := "[Proxy Settings]\nProxyType=0\nNoProxyFor=localhost\n\n[Other]\nKeep=me\n"
	if err := os.WriteFile(kioslaverc(home), []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	if code, body := in.Post("/api/proxy/toggle", `{"enable":true}`); code != 200 {
		t.Fatalf("enable -> %d %s", code, body)
	}
	_, port, _ := strings.Cut(in.Proxy, ":")
	if v := kdeValue(t, kioslaverc(home), "ProxyType"); v != "1" {
		t.Errorf("ProxyType = %q, want 1", v)
	}
	if v := kdeValue(t, kioslaverc(home), "httpProxy"); v != "http://127.0.0.1:"+port {
		t.Errorf("httpProxy = %q", v)
	}
	if v := kdeValue(t, kioslaverc(home), "NoProxyFor"); !strings.Contains(v, "localhost") || !strings.Contains(v, "192.168.0.0/16") {
		t.Errorf("NoProxyFor = %q", v)
	}
	if v := kdeValue(t, kioslaverc(home), "Keep"); v != "me" {
		t.Errorf("unrelated setting lost: Keep = %q", v)
	}

	if code, body := in.Post("/api/proxy/toggle", `{"enable":false}`); code != 200 {
		t.Fatalf("disable -> %d %s", code, body)
	}
	if b, _ := os.ReadFile(kioslaverc(home)); string(b) != original {
		t.Errorf("kioslaverc not restored byte-identical:\n%s", b)
	}
}

func TestSystemProxyCrashRecoveryKDE(t *testing.T) {
	bin := writeFakeTools(t, "kwriteconfig6", fakeKWriteConfig)
	log := filepath.Join(bin, "kwrite.log")
	env := append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "COBWEBLLM_PROXY_BACKEND=kde", "FAKE_KWRITE_LOG="+log)
	in := harness.Start(t, harness.Options{Env: env})
	home, xdg := in.Home, in.XDG
	_ = os.MkdirAll(filepath.Join(home, ".config"), 0o700)
	original := "[Proxy Settings]\nProxyType=0\n\n[Other]\nKeep=me\n"
	if err := os.WriteFile(kioslaverc(home), []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, body := in.Post("/api/proxy/toggle", `{"enable":true}`); code != 200 {
		t.Fatalf("enable -> %d %s", code, body)
	}
	if v := kdeValue(t, kioslaverc(home), "ProxyType"); v != "1" {
		t.Fatalf("ProxyType = %q before the crash", v)
	}
	in.Kill() // the desktop is now left pointing at a proxy that no longer runs

	again := harness.Start(t, harness.Options{Env: env, Home: home, XDG: xdg})
	if v := kdeValue(t, kioslaverc(home), "ProxyType"); v != "0" {
		t.Errorf("ProxyType = %q after restart, want the previous setting restored", v)
	}
	if b, _ := os.ReadFile(kioslaverc(home)); string(b) != original {
		t.Errorf("kioslaverc not restored after the crash:\n%s", b)
	}
	if _, err := os.Stat(filepath.Join(again.DataDir, "proxy_state.lock")); !os.IsNotExist(err) {
		t.Errorf("state file still present after recovery")
	}
	if !strings.Contains(again.Log(), "zurückgesetzt") {
		t.Errorf("recovery not reported in the log:\n%s", again.Log())
	}
}

func TestSystemProxyEmergencyReset(t *testing.T) {
	bin := writeFakeTools(t, "gsettings", fakeGsettings)
	store, log := gnomeSeed(t, bin)
	env := append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "COBWEBLLM_PROXY_BACKEND=gnome",
		"FAKE_GSETTINGS_STORE="+store, "FAKE_GSETTINGS_LOG="+log)
	in := harness.Start(t, harness.Options{Env: env})
	if code, body := in.Post("/api/proxy/toggle", `{"enable":true}`); code != 200 {
		t.Fatalf("enable -> %d %s", code, body)
	}
	if code, body := in.Post("/api/proxy/reset", `{}`); code != 200 {
		t.Fatalf("reset -> %d %s", code, body)
	}
	if mode := gnomeState(t, store)["org.gnome.system.proxy"]["mode"]; mode != "'none'" {
		t.Errorf("mode after emergency reset = %q, want 'none'", mode)
	}
	if statusField(t, in, "system_proxy_active") != false {
		t.Errorf("status still reports active after the reset")
	}
	if _, err := os.Stat(filepath.Join(in.DataDir, "proxy_state.lock")); !os.IsNotExist(err) {
		t.Errorf("state file still present after the reset")
	}
}

// Without a desktop proxy (no GNOME, no KDE) the toggle still works for the environment file
// that launched harnesses read, and says so.
func TestSystemProxyWithoutDesktop(t *testing.T) {
	env := append(os.Environ(), "COBWEBLLM_PROXY_BACKEND=env")
	in := harness.Start(t, harness.Options{Env: env})
	if got := statusField(t, in, "system_proxy_mode"); got != "env" {
		t.Fatalf("system_proxy_mode = %v, want env", got)
	}
	if code, body := in.Post("/api/proxy/toggle", `{"enable":true}`); code != 200 {
		t.Fatalf("enable -> %d %s", code, body)
	}
	b, err := os.ReadFile(filepath.Join(in.DataDir, "proxy.env"))
	if err != nil || !strings.Contains(string(b), "HTTP_PROXY=http://"+in.Proxy) {
		t.Errorf("proxy.env missing or wrong: %v\n%s", err, b)
	}
	if _, err := os.Stat(filepath.Join(in.DataDir, "proxy_state.lock")); !os.IsNotExist(err) {
		t.Errorf("a state file implies a desktop setting was changed")
	}
}

// Without a session bus (TTY, SSH, a minimal window manager — a real emergency) gsettings does not
// fail: it answers every set with exit 0 and every get with a default value. A restore that trusts
// the exit code reports success, leaves the desktop pointing at the filter and deletes the only
// backup of the user's own settings. It must report the failure instead, and keep the backup.
const gsettingsWithoutBus = `#!/usr/bin/env python3
import sys
# GLib's documented fallback when no session bus is reachable: defaults, exit 0.
args = sys.argv[1:]
if args[0] == "get":
    print({"mode": "'none'", "use-same-proxy": "true", "ignore-hosts": "@as []",
           "host": "''", "port": "0", "auth-host": "''", "auth-port": "0", "auth-user": "''",
           "auth-password": "''", "enabled": "false"}.get(args[2], "''"))
sys.exit(0)
`

func TestSystemProxyRestoreWithoutSessionBusKeepsTheBackup(t *testing.T) {
	bin := writeFakeTools(t, "gsettings", gsettingsWithoutBus)
	dir := t.TempDir()
	store, log := gnomeSeed(t, dir)
	// The product first switches the proxy ON with a working gsettings (that is how the backup
	// comes to exist), then the bus goes away before the restore — the crash/emergency case.
	working := writeFakeTools(t, "gsettings", fakeGsettings)
	envOn := append(os.Environ(), "PATH="+working+":"+os.Getenv("PATH"), "COBWEBLLM_PROXY_BACKEND=gnome",
		"FAKE_GSETTINGS_LOG="+log, "FAKE_GSETTINGS_STORE="+store)
	in := harness.Start(t, harness.Options{Env: envOn})
	if code, body := in.Post("/api/proxy/toggle", `{"enable":true}`); code != 200 {
		t.Fatalf("enable -> %d %s", code, body)
	}
	in.Kill() // no clean shutdown: the backup file is all there is

	// Now without a bus. The restore cannot succeed; the backup must survive and it must say so.
	envOff := append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "COBWEBLLM_PROXY_BACKEND=gnome",
		"FAKE_GSETTINGS_LOG="+log, "FAKE_GSETTINGS_STORE="+store)
	again := harness.Start(t, harness.Options{Env: envOff, Home: in.Home, XDG: in.XDG})
	if _, err := os.Stat(filepath.Join(again.DataDir, "proxy_state.lock")); err != nil {
		t.Fatalf("the backup of the desktop's settings was deleted although the restore could not work: %v", err)
	}
	if !strings.Contains(again.Log(), "konnten nicht zurückgestellt") {
		t.Errorf("the failed restore is not reported in the log:\n%s", again.Log())
	}
}

// The common backup: the user had NO proxy before (GNOME's defaults). Without a session bus
// gsettings answers every get with exactly those defaults, so a comparison would pass and the only
// backup be deleted while the desktop still points at the filter. A restore must not trust
// gsettings without a bus, whatever the backup holds.
func TestSystemProxyDefaultsWithoutSessionBusAreNotReportedRestored(t *testing.T) {
	bin := writeFakeTools(t, "gsettings", gsettingsWithoutBus)
	dir := t.TempDir()
	store, log := gnomeSeed(t, dir)
	// A backup as Enable() writes it for a desktop on defaults.
	defaults := map[string]string{
		"org.gnome.system.proxy mode": "'none'", "org.gnome.system.proxy use-same-proxy": "true",
		"org.gnome.system.proxy ignore-hosts": "@as []",
		"org.gnome.system.proxy.http host":    "''", "org.gnome.system.proxy.http port": "0",
		"org.gnome.system.proxy.https host": "''", "org.gnome.system.proxy.https port": "0",
	}
	lock, _ := json.Marshal(map[string]any{"backend": "gnome", "settings": defaults})
	home := t.TempDir()
	dataDir := filepath.Join(home, ".config", "CobwebLLM")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "proxy_state.lock"), lock, 0o600); err != nil {
		t.Fatal(err)
	}

	env := append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "COBWEBLLM_PROXY_BACKEND=gnome",
		"FAKE_GSETTINGS_LOG="+log, "FAKE_GSETTINGS_STORE="+store, "DBUS_SESSION_BUS_ADDRESS=") // no bus
	in := harness.Start(t, harness.Options{Env: env, Home: home, XDG: t.TempDir()})

	if _, err := os.Stat(filepath.Join(in.DataDir, "proxy_state.lock")); err != nil {
		t.Fatalf("a defaults-valued backup was deleted although nothing was restored: %v", err)
	}
	if strings.Contains(in.Log(), "wurde automatisch zurückgesetzt") {
		t.Errorf("the log claims a restore that did not happen:\n%s", in.Log())
	}
	if !strings.Contains(in.Log(), "konnte NICHT zurückgestellt") && !strings.Contains(in.Log(), "konnten nicht zurückgestellt") {
		t.Errorf("the failed restore is not reported:\n%s", in.Log())
	}
	// And while that backup exists, a new Enable must not overwrite it.
	if code, body := in.Post("/api/proxy/toggle", `{"enable":true}`); code == 200 {
		t.Errorf("enabling overwrote the pending backup: %s", body)
	}
	if _, err := os.Stat(filepath.Join(in.DataDir, "proxy_state.lock")); err != nil {
		t.Errorf("the backup is gone after the enable attempt: %v", err)
	}
}

// The product keeps a backup it could not restore and says so. That promise ends at the next exit:
// a normal shutdown used to delete the state file unconditionally — the user quits, and the only
// copy of their own proxy settings is gone while the desktop still points at the filter.
func TestBackupSurvivesANormalShutdownWhenItCouldNotBeRestored(t *testing.T) {
	bin := writeFakeTools(t, "gsettings", gsettingsWithoutBus)
	dir := t.TempDir()
	store, log := gnomeSeed(t, dir)
	home := t.TempDir()
	dataDir := filepath.Join(home, ".config", "CobwebLLM")
	lock := filepath.Join(dataDir, "proxy_state.lock")
	os.MkdirAll(dataDir, 0o700)
	b, _ := json.Marshal(map[string]any{"backend": "gnome", "settings": map[string]string{"org.gnome.system.proxy mode": "'manual'"}})
	os.WriteFile(lock, b, 0o600)
	env := append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "COBWEBLLM_PROXY_BACKEND=gnome",
		"FAKE_GSETTINGS_LOG="+log, "FAKE_GSETTINGS_STORE="+store, "DBUS_SESSION_BUS_ADDRESS=")
	os.Setenv("XDG_RUNTIME_DIR", "") // no bus socket either
	in := harness.Start(t, harness.Options{Env: env, Home: home, XDG: t.TempDir()})
	if _, err := os.Stat(lock); err != nil {
		t.Fatalf("backup gone after startup: %v", err)
	}
	in.Stop() // the way a user quits
	if _, err := os.Stat(lock); err != nil {
		t.Fatalf("the backup did not survive a normal shutdown: %v", err)
	}
}

// When switching the desktop on fails half-way (the backup was already written, the desktop is
// partly changed), the previous state is put back; only a restore that verified drops the backup.
func TestEnablePutsTheDesktopBackWhenTheChangeFailsHalfWay(t *testing.T) {
	bin := writeFakeTools(t, "gsettings", fakeGsettingsCounting)
	dir := t.TempDir()
	store, log := gnomeSeed(t, dir)
	count := filepath.Join(dir, "sets")
	env := append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "COBWEBLLM_PROXY_BACKEND=gnome",
		"FAKE_GSETTINGS_LOG="+log, "FAKE_GSETTINGS_STORE="+store, "FAKE_GSETTINGS_COUNT="+count, "FAKE_GSETTINGS_FAIL_AFTER=2")
	in := harness.Start(t, harness.Options{Env: env})
	code, body := in.Post("/api/proxy/toggle", `{"enable":true}`)
	if code == 200 {
		t.Fatalf("enabling succeeded although the desktop change failed: %s", body)
	}
	// Every backed-up key is back to the seed, and the backup is gone because that restore verified.
	state := gnomeState(t, store)
	for key, value := range map[string]string{"mode": "'none'", "use-same-proxy": "true", "ignore-hosts": "['corp.example']"} {
		if got := state["org.gnome.system.proxy"][key]; got != value {
			t.Errorf("org.gnome.system.proxy %s after the failed enable = %q, want %q", key, got, value)
		}
	}
	if _, err := os.Stat(filepath.Join(in.DataDir, "proxy_state.lock")); !os.IsNotExist(err) {
		t.Errorf("the backup is still there although the restore verified: %v", err)
	}
	in.Stop()
}

// Same, but the restore cannot work either (every set fails from the third on): then the backup
// must stay — it is the only copy of the user's settings.
func TestEnableKeepsTheBackupWhenTheDesktopCannotBePutBack(t *testing.T) {
	bin := writeFakeTools(t, "gsettings", fakeGsettingsCountingSticky)
	dir := t.TempDir()
	store, log := gnomeSeed(t, dir)
	count := filepath.Join(dir, "sets")
	env := append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "COBWEBLLM_PROXY_BACKEND=gnome",
		"FAKE_GSETTINGS_LOG="+log, "FAKE_GSETTINGS_STORE="+store, "FAKE_GSETTINGS_COUNT="+count, "FAKE_GSETTINGS_FAIL_AFTER=2")
	in := harness.Start(t, harness.Options{Env: env})
	if code, _ := in.Post("/api/proxy/toggle", `{"enable":true}`); code == 200 {
		t.Fatalf("enabling succeeded although the desktop change failed")
	}
	if _, err := os.Stat(filepath.Join(in.DataDir, "proxy_state.lock")); err != nil {
		t.Errorf("the backup was dropped although the desktop could not be put back: %v", err)
	}
	in.Stop()
}

const fakeGsettingsCounting = `#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_GSETTINGS_LOG"], "a") as f:
    f.write(json.dumps(args) + "
")
data = json.load(open(os.environ["FAKE_GSETTINGS_STORE"]))
if args[0] == "get":
    v = data.get(args[1], {}).get(args[2])
    if v is None:
        print("No such key"); sys.exit(1)
    print(v)
elif args[0] == "set":
    with open(os.environ["FAKE_GSETTINGS_COUNT"], "a") as c:
        n = sum(1 for _ in open(os.environ["FAKE_GSETTINGS_COUNT"])) + 1
        c.write("x\n")
    if n > int(os.environ.get("FAKE_GSETTINGS_FAIL_AFTER", "999")):
        sys.exit(1)
    data.setdefault(args[1], {})[args[2]] = " ".join(args[3:])
    json.dump(data, open(os.environ["FAKE_GSETTINGS_STORE"], "w"))
else:
    sys.exit(1)
`

// Like the counting fake, but once it starts failing it never succeeds again.
const fakeGsettingsCountingSticky = `#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
data = json.load(open(os.environ["FAKE_GSETTINGS_STORE"]))
if args[0] == "get":
    v = data.get(args[1], {}).get(args[2])
    if v is None:
        print("No such key"); sys.exit(1)
    print(v)
elif args[0] == "set":
    with open(os.environ["FAKE_GSETTINGS_COUNT"], "a") as c:
        n = sum(1 for _ in open(os.environ["FAKE_GSETTINGS_COUNT"])) + 1
        c.write("x\n")
    if n > int(os.environ.get("FAKE_GSETTINGS_FAIL_AFTER", "999")):
        sys.exit(1)
    data.setdefault(args[1], {})[args[2]] = " ".join(args[3:])
    json.dump(data, open(os.environ["FAKE_GSETTINGS_STORE"], "w"))
else:
    sys.exit(1)
`
