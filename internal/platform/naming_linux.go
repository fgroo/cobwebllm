//go:build linux

package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// packageDisplayNames maps the npm package a harness is shipped as to the name users know it by.
var packageDisplayNames = map[string]string{
	"@deepseek-ai/dsh":          "DeepSeek Harness",
	"@anthropic-ai/claude-code": "Claude Code",
	"@openai/codex":             "Codex CLI",
	"@google/gemini-cli":        "Gemini CLI",
}

// nodeProjectName names a Node process after the package it belongs to: the package.json closest
// to its script — that is where the package lives; the working directory may be the user's own
// project — and, failing that, the one closest to the working directory.
func nodeProjectName(args []string, workDir string) string {
	if len(args) >= 2 {
		for _, a := range args[1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			script := a
			if !filepath.IsAbs(script) && workDir != "" {
				script = filepath.Join(workDir, script)
			}
			if real, err := filepath.EvalSymlinks(script); err == nil {
				script = real
			}
			if name := nearestPackageName(filepath.Dir(script)); name != "" {
				return name
			}
			break
		}
	}
	return nearestPackageName(workDir)
}

// nearestPackageName: the package.json closest to dir, at most eight levels up. The answer for
// a directory rarely changes while the program runs, and it is asked for constantly — twice a
// second per Node process by the radar, and for every proxied request — so it is remembered.
// A package.json that appears later is not noticed until a restart; that is accepted.
func nearestPackageName(dir string) string {
	if name, ok := packageNames.get(dir); ok {
		return name
	}
	name := ""
	for d, i := dir, 0; i < 8 && d != "" && d != "/" && d != "."; i++ {
		if name = packageNameOf(filepath.Join(d, "package.json")); name != "" {
			break
		}
		d = filepath.Dir(d)
	}
	packageNames.put(dir, name)
	return name
}

// packageMemo remembers directory → package name. It is read and written from several goroutines
// at once (the radar loop, proxied requests, the harness list): a plain map would be a data race,
// and concurrent map writes crash the process.
type packageMemo struct {
	mu    sync.Mutex
	byDir map[string]string
}

var packageNames = packageMemo{byDir: make(map[string]string)}

func (c *packageMemo) get(dir string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	name, ok := c.byDir[dir]
	return name, ok
}

// put: remembers the answer for a directory; never more than a bounded number of them.
func (c *packageMemo) put(dir, name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.byDir) < 4096 {
		c.byDir[dir] = name
	}
}
func packageNameOf(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var p struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(b, &p) != nil || p.Name == "" {
		return ""
	}
	if d, ok := packageDisplayNames[p.Name]; ok {
		return d
	}
	return p.Name[strings.LastIndex(p.Name, "/")+1:]
}
