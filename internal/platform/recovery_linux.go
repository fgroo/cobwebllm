//go:build linux

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// coupledInstance is a process CobwebLLM started to couple a harness — a terminal with the harness
// in it, or a program — with what is needed to start it again without the coupling.
type coupledInstance struct {
	pid     uint32
	args    []string
	workDir string
	env     []string
}

// RecoverNormalOperation is the Linux counterpart of CobwebLLM-Recovery.bat: it ends CobwebLLM and
// the harness instances it coupled, gives the desktop its proxy settings back, removes the proxy
// environment, and starts those harnesses again — uncoupled.
// RecoverSupported tells whether this platform has the recovery in the program; elsewhere the
// reference's own tools do the job.
func RecoverSupported() bool { return true }

func RecoverNormalOperation(opts RecoveryOptions) []RecoveryStep {
	var steps []RecoveryStep

	// Recorded FIRST: once CobwebLLM is stopped, the coupled harnesses die with it (systemd's
	// cgroup kill takes the whole tree) — only their record brings them back uncoupled.
	coupled := coupledInstances()

	detail, serviceFailed := stopCobwebLLM(opts.NoSystemd)
	steps = append(steps, RecoveryStep{Title: "CobwebLLM beenden", Detail: detail, Failed: serviceFailed})
	if opts.OnlyProxy {
		steps = append(steps, RecoveryStep{Title: "Gekoppelte Harness-Instanzen", Detail: "bleiben laufen — nur der Proxy wird zurückgesetzt"})
	} else {
		for _, c := range coupled {
			stopTree(c.pid)
		}
		steps = append(steps, RecoveryStep{Title: "Gekoppelte Harness-Instanzen beenden", Detail: countDetail(len(coupled), "gekoppelte Instanz beendet", "gekoppelte Instanzen beendet")})
	}

	proxyDetail, proxyFailed := resetSystemProxy(opts)
	steps = append(steps, RecoveryStep{Title: "System-Proxy zurücksetzen", Detail: proxyDetail, Failed: proxyFailed})

	if !opts.OnlyProxy {
		detail, failed := restartUncoupled(coupled)
		steps = append(steps, RecoveryStep{Title: "Harnesses ungefiltert neu starten", Detail: detail, Failed: failed})
	}
	return steps
}

// countDetail names a count in the report: "1 Instanz beendet", "2 Instanzen beendet".
func countDetail(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", n, plural)
}

// stopCobwebLLM ends the service, the watchdog of an installation without one, and every instance
// of this program — the watchdog first, or it would start the instance again at once.
func stopCobwebLLM(noSystemd bool) (string, bool) {
	var notes []string
	failedService := false
	if !noSystemd {
		if unit := filepath.Join(configHome(), "systemd", "user", "cobwebllm.service"); fileExistsAt(unit) {
			if out, err := runTool(30*time.Second, "systemctl", "--user", "stop", "cobwebllm.service"); err != nil {
				failedService = true
				notes = append(notes, "Dienst nicht angehalten: "+firstLine(err.Error()+" "+out))
			} else {
				notes = append(notes, "Dienst angehalten")
			}
		}
	}
	self, _ := os.Executable()
	// The watchdog belongs to THIS installation only: its script lies next to this program. A match
	// on the bare name would stop an unrelated installation's watchdog — and with it, everything
	// that installation runs.
	var watchdogs, instances []uint32
	var ownWatchdogScript string
	if self != "" {
		ownWatchdogScript = filepath.Join(filepath.Dir(self), "cobwebllm-watchdog.sh")
		if resolved, err := filepath.EvalSymlinks(ownWatchdogScript); err == nil {
			ownWatchdogScript = resolved // the installation may lie behind a symlinked prefix
		}
	}
	myName := ""
	if self != "" {
		myName = filepath.Base(self)
	}
	for _, pid := range processIDs() {
		if pid == uint32(os.Getpid()) {
			continue
		}
		exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		exe = strings.TrimSuffix(exe, " (deleted)") // the running instance of a build an update replaced
		if self != "" && filepath.Base(exe) == myName {
			instances = append(instances, pid)
		} else if ownWatchdogScript != "" && isWatchdogOf(readCmdline(pid), ownWatchdogScript) {
			watchdogs = append(watchdogs, pid)
		}
	}
	for _, pid := range watchdogs {
		stopTree(pid)
	}
	for _, pid := range instances {
		stopTree(pid)
	}
	if n := len(watchdogs); n > 0 {
		notes = append(notes, countDetail(n, "Watchdog beendet", "Watchdogs beendet"))
	}
	if n := len(instances); n > 0 {
		notes = append(notes, countDetail(n, "Instanz beendet", "Instanzen beendet"))
	}
	if len(notes) == 0 {
		return "es lief nichts", failedService
	}
	return strings.Join(notes, ", "), failedService
}

// resetSystemProxy gives the desktop the proxy settings it had before CobwebLLM switched them —
// or, without a backup, switches a proxy off that still points at CobwebLLM's filter — and removes
// the proxy environment file.
func resetSystemProxy(opts RecoveryOptions) (detail string, failed bool) {
	m := NewSystemProxyManager(opts.DataDir, opts.ProxyAddr, opts.UIBypassAddress)
	hadBackup := fileExistsAt(filepath.Join(opts.DataDir, "proxy_state.lock"))
	changed, restoreErr := m.RecoverFromCrashChecked()
	_ = os.Remove(filepath.Join(opts.DataDir, "proxy.env")) // what may remain: the proxy environment file
	if restoreErr != nil {
		return "Proxy-Einstellungen konnten nicht zurückgestellt werden — die Sicherung bleibt für den nächsten Versuch: " + restoreErr.Error(), true
	}
	if !changed {
		return "der Desktop wies nicht auf den Filter; Proxy-Umgebung entfernt", false
	}
	if hadBackup {
		return m.ProxyMode() + "-Proxy-Einstellungen aus der Sicherung zurückgestellt", false
	}
	// No backup, but the desktop pointed at a filter that no longer runs.
	if m.ProxyMode() == proxyBackendEnv {
		return "Proxy-Umgebung entfernt", false
	}
	return "keine Sicherung vorhanden — der Proxy, der noch auf den Filter zeigte, wurde ausgeschaltet", false
}

// coupledInstances: the processes CobwebLLM started to couple a harness. Two safe shapes:
// the launcher wrapper in its terminal (its command line carries the marker CobwebLLM appends),
// and a direct child of this program that carries the harness name in its environment.
// The environment variable ALONE is not a match: every child of the harness inherits it —
// shells, editors, test runners — and none of them is a coupled harness.
func coupledInstances() []coupledInstance {
	self, _ := os.Executable()
	type entry struct {
		instance coupledInstance
		parent   uint32
	}
	all := make(map[uint32]entry)
	for _, pid := range processIDs() {
		env := readEnviron(pid)
		args := readCmdline(pid)
		byLauncher := containsArgument(args, launcherMarker)
		directChild := false
		if !byLauncher && hasEnvPrefix(env, "COBWEBLLM_HARNESS_NAME=") {
			ppid := parentPID(pid)
			pexe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", ppid))
			pexe = strings.TrimSuffix(pexe, " (deleted)") // the running instance of a build an update replaced
			if pexe == self && ppid != uint32(os.Getpid()) {
				directChild = true
			}
		}
		if byLauncher || directChild {
			if len(args) == 0 || isOwnHelper(args) {
				continue // the sidecar and the UI browser are helpers, not coupled harnesses
			}
			workDir, _ := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
			all[pid] = entry{instance: coupledInstance{pid: pid, args: args, workDir: workDir, env: env}, parent: parentPID(pid)}
		}
	}
	skip := ancestorsOf(uint32(os.Getpid()))
	var out []coupledInstance
	for pid, e := range all {
		if _, isChild := all[e.parent]; isChild {
			continue // it runs inside another coupled instance
		}
		if _, isMine := skip[pid]; isMine {
			continue // the terminal this recovery runs in: ending it would end the recovery
		}
		out = append(out, e.instance)
	}
	return out
}

// containsArgument: whether one of the arguments itself contains the marker.
func containsArgument(args []string, marker string) bool {
	for _, a := range args {
		if strings.Contains(a, marker) {
			return true
		}
	}
	return false
}

// restartUncoupled starts what was coupled again. A terminal launch is replayed as its inner
// command — the harness itself — in a fresh terminal, without the marker prompt that would make
// the next recovery see it as coupled again; a window launch replays the recorded program.
func restartUncoupled(coupled []coupledInstance) (string, bool) {
	if len(coupled) == 0 {
		return "nichts neu zu starten", false
	}
	var notes []string
	failedAny := false
	var shell string
	shellReady := false
	for _, c := range coupled {
		// A terminal wrapper records as <terminal|shell> -ic <inner>; the inner command is the
		// harness. The launch decoration goes: the cd (the directory is applied directly), and the
		// marker prompt at the end.
		if inner := innerCommand(c.args); inner != "" {
			if !shellReady {
				sh, err := userShell()
				if err != nil {
					notes = append(notes, err.Error())
					failedAny = true
					continue
				}
				shell, shellReady = sh, true
			}
			// No prompt: a restarted harness that carried the launcher marker again would look
			// coupled to the next recovery — which would end the user's fresh session.
			cmd := terminalCmd(shell, inner, "")
			cmd.Env = uncoupledEnv(c.env)
			cmd.Dir = c.workDir
			if err := cmd.Start(); err != nil {
				notes = append(notes, "nicht gestartet: "+err.Error())
				failedAny = true
				continue
			}
			go func() { _ = cmd.Wait() }()
			notes = append(notes, filepath.Base(strings.Fields(inner)[0]))
			continue
		}
		program, err := programOf(c)
		if err != nil {
			notes = append(notes, "nicht gefunden: "+c.args[0])
			failedAny = true
			continue
		}
		cmd := exec.Command(program, c.args[1:]...)
		cmd.Dir = c.workDir
		cmd.Env = uncoupledEnv(c.env)
		if err := cmd.Start(); err != nil {
			notes = append(notes, c.args[0]+": "+err.Error())
			failedAny = true
			continue
		}
		go func() { _ = cmd.Wait() }()
		notes = append(notes, filepath.Base(c.args[0]))
	}
	return strings.Join(notes, ", "), failedAny
}

// innerCommand: the command a terminal launch runs, without what the launch added — the marker
// prompt at its end and the cd at its start (the directory is applied directly). It reads the
// shapes terminalCmd produces: <terminal> -e|-- <shell> -ic <inner>, <terminal> <shell> -ic <inner>
// (kitty), <shell> -ic <inner> (the fallback), and xfce4-terminal, which carries the shell and the
// inner command as one argument.
func innerCommand(args []string) string {
	inner := ""
	if i := argIndex(args, "-ic"); i >= 0 && i+1 < len(args) {
		inner = args[i+1]
	} else if len(args) > 0 && strings.EqualFold(filepath.Base(args[0]), "xfce4-terminal") {
		inner = xfceInnerCommand(args)
	}
	if inner == "" {
		return ""
	}
	if t := strings.LastIndex(inner, "; echo ''; read -p '"+launcherMarker+"' _"); t >= 0 {
		inner = inner[:t]
	}
	if strings.HasPrefix(inner, "cd '") {
		if and := strings.Index(inner, "' && "); and >= 0 {
			inner = inner[and+len("' && "):]
		}
	}
	return strings.TrimSpace(inner)
}

// xfceInnerCommand reads the inner command out of the one argument xfce4-terminal is given:
// "<shell> -ic '<inner with its quotes escaped>'".
func xfceInnerCommand(args []string) string {
	i := argIndex(args, "-e")
	if i < 0 || i+1 >= len(args) {
		return ""
	}
	joined := args[i+1]
	const sep = " -ic '"
	k := strings.Index(joined, sep)
	if k < 0 || !strings.HasSuffix(joined, "'") {
		return ""
	}
	return strings.ReplaceAll(strings.TrimSuffix(joined[k+len(sep):], "'"), `'\''`, "'")
}

// argIndex: the position of an exact argument.
func argIndex(args []string, want string) int {
	for i, a := range args {
		if a == want {
			return i
		}
	}
	return -1
}

// isWatchdogOf: whether a command line is the watchdog of this installation. The watchdog runs
// as "<shell> <script>": its program is a shell and an argument resolves to the script. An editor
// with the script open ("vim <script>") has the same script in its arguments and must stay alive —
// the same rule scripts/linux/watchdog-pids.sh applies.
func isWatchdogOf(args []string, script string) bool {
	if len(args) == 0 {
		return false
	}
	switch filepath.Base(args[0]) {
	case "sh", "bash", "dash":
	default:
		return false
	}
	for _, a := range args[1:] {
		if a == script {
			return true
		}
		if resolved, err := filepath.EvalSymlinks(a); err == nil && resolved == script {
			return true
		}
	}
	return false
}

// programOf: where the first element of a command line leads — a path as it was given, resolved
// against the directory the process ran in, or looked up in the PATH it had.
func programOf(c coupledInstance) (string, error) {
	name := c.args[0]
	if strings.ContainsRune(name, os.PathSeparator) {
		if !filepath.IsAbs(name) {
			name = filepath.Join(c.workDir, name)
		}
		if fileExistsAt(name) {
			return name, nil
		}
		return "", fmt.Errorf("%s: nicht gefunden", name)
	}
	for _, kv := range c.env {
		if path, ok := strings.CutPrefix(kv, "PATH="); ok {
			for _, dir := range filepath.SplitList(path) {
				if p := filepath.Join(dir, name); fileExistsAt(p) {
					return p, nil
				}
			}
		}
	}
	return "", fmt.Errorf("%s: nicht im PATH", name)
}

// uncoupledEnv: the environment a harness was started with, without what the coupling added.
func uncoupledEnv(env []string) []string {
	drop := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
		"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
		"NODE_USE_ENV_PROXY": true, "NODE_EXTRA_CA_CERTS": true, "SSL_CERT_FILE": true,
		"REQUESTS_CA_BUNDLE": true, "CURL_CA_BUNDLE": true,
		"COBWEBLLM_IPC_SOCK": true, "COBWEBLLM_IPC_URL": true, "COBWEBLLM_HARNESS_NAME": true,
	}
	var out []string
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if drop[k] {
			continue
		}
		switch k {
		case "NODE_OPTIONS":
			v = withoutTokenValue(v, "--require", "node-preload.cjs")
		case "PYTHONPATH":
			v = withoutPathEntries(v, "/python_hook")
		}
		if v == "" && (k == "NODE_OPTIONS" || k == "PYTHONPATH") {
			continue
		}
		out = append(out, k+"="+v)
	}
	return out
}

// withoutTokenValue removes "--flag <value ending in suffix>" pairs from a space-separated option string.
func withoutTokenValue(s, flag, suffix string) string {
	fields := strings.Fields(s)
	var out []string
	for i := 0; i < len(fields); i++ {
		if fields[i] == flag && i+1 < len(fields) && strings.HasSuffix(fields[i+1], suffix) {
			i++
			continue
		}
		out = append(out, fields[i])
	}
	return strings.Join(out, " ")
}

func withoutPathEntries(list, suffix string) string {
	var out []string
	for _, e := range filepath.SplitList(list) {
		if !strings.HasSuffix(e, suffix) {
			out = append(out, e)
		}
	}
	return strings.Join(out, string(os.PathListSeparator))
}

// --- the process table ---

func readEnviron(pid uint32) []string {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return nil // not this user's process
	}
	var out []string
	for _, kv := range strings.Split(string(raw), "\x00") {
		if kv != "" {
			out = append(out, kv)
		}
	}
	return out
}

func hasEnvPrefix(env []string, prefix string) bool {
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return true
		}
	}
	return false
}

func ancestorsOf(pid uint32) map[uint32]bool {
	out := map[uint32]bool{}
	for pid > 1 && !out[pid] {
		out[pid] = true
		pid = parentPID(pid)
	}
	return out
}

func configHome() string {
	if cfg, err := os.UserConfigDir(); err == nil {
		return cfg
	}
	return "."
}

func fileExistsAt(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// isOwnHelper: the process is one of the product's own helpers, not a coupled harness — the ML
// sidecar, or the browser the UI was opened with.
func isOwnHelper(args []string) bool {
	for _, a := range args {
		if strings.HasSuffix(a, "pii_sidecar.py") {
			return true
		}
	}
	if len(args) == 0 {
		return false
	}
	base := strings.ToLower(ExecutableStem(filepath.Base(args[0])))
	if base == "firefox" || base == "llama-server" {
		return true
	}
	for _, b := range uiBrowsers {
		if base == b {
			return true
		}
	}
	return false
}
