package infer

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// PluginFactory constructs an inference Engine instance from runtime Config.
type PluginFactory func(cfg Config) (Engine, error)

// PluginInfo describes a compiled-in inference plugin registered via init().
type PluginInfo struct {
	ID                  string        `json:"id"`
	Name                string        `json:"name"`
	Description         string        `json:"description"`
	SupportsLongContext bool          `json:"supports_long_context"`
	CompiledIn          bool          `json:"compiled_in"`
	Factory             PluginFactory `json:"-"`
}

var (
	registryMu sync.RWMutex
	registry   = make(map[string]PluginInfo)
)

// RegisterPlugin registers a compile-time inference plugin from any file's init() inside plugins/.
// Just drop a .go file into plugins/, call infer.RegisterPlugin(...) in init(), and run `go build .`!
func RegisterPlugin(info PluginInfo) {
	id := strings.TrimSpace(strings.ToLower(info.ID))
	if id == "" || info.Factory == nil {
		return
	}
	info.ID = id
	info.CompiledIn = true
	registryMu.Lock()
	registry[id] = info
	registryMu.Unlock()
}

// ListPlugins returns all built-in + drop-in compiled plugins sorted by ID for the UI selector & CLI.
func ListPlugins() []PluginInfo {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]PluginInfo, 0, len(registry))
	for _, info := range registry {
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// HasPlugin checks whether a plugin ID is compiled into the binary.
func HasPlugin(id string) bool {
	registryMu.RLock()
	defer registryMu.RUnlock()
	_, ok := registry[strings.TrimSpace(strings.ToLower(id))]
	return ok
}

// BuildPlugin instantiates a registered compile-time plugin using the active Config.
func BuildPlugin(id string, cfg Config) (Engine, error) {
	key := strings.TrimSpace(strings.ToLower(id))
	registryMu.RLock()
	info, ok := registry[key]
	registryMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("Plugin %q ist nicht einkompiliert", id)
	}
	return info.Factory(cfg)
}
