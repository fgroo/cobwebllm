package profiles

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type HarnessProfile struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	ProcessName        string `json:"process_name"`
	Command            string `json:"command"`
	Kind               string `json:"kind"`         // "gui" or "cli"
	CaptureMode        string `json:"capture_mode"` // "env_proxy" or "runtime_hook"
	Runtime            string `json:"runtime"`      // "auto", "node", "python"
	InterceptLocalhost bool   `json:"intercept_localhost"`
	LastUsed           string `json:"last_used"`
}

type Store struct {
	mu       sync.RWMutex
	filePath string
	items    map[string]HarnessProfile
}

func NewStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		filePath: filepath.Join(dataDir, "profiles_v3.json"),
		items:    make(map[string]HarnessProfile),
	}
	s.load()
	return s, nil
}

func (s *Store) load() {
	b, err := os.ReadFile(s.filePath)
	if err != nil {
		return
	}
	var list []HarnessProfile
	if err := json.Unmarshal(b, &list); err == nil {
		for _, p := range list {
			if p.ID != "" {
				s.items[p.ID] = p
			}
		}
	}
}

func (s *Store) saveLocked() {
	list := make([]HarnessProfile, 0, len(s.items))
	for _, p := range s.items {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].LastUsed > list[j].LastUsed })
	if b, err := json.MarshalIndent(list, "", "  "); err == nil {
		_ = os.WriteFile(s.filePath, b, 0o600)
	}
}

func (s *Store) Upsert(p HarnessProfile) HarnessProfile {
	s.mu.Lock()
	defer s.mu.Unlock()

	if p.ID == "" {
		base := strings.ToLower(strings.TrimSpace(p.ProcessName))
		if base == "" {
			base = strings.ToLower(strings.TrimSpace(p.Name))
		}
		p.ID = strings.ReplaceAll(base, " ", "_")
	}
	if p.Name == "" {
		p.Name = p.ProcessName
	}
	if p.Kind == "" {
		p.Kind = "gui"
	}
	if p.CaptureMode == "" {
		p.CaptureMode = "env_proxy"
	}
	p.LastUsed = time.Now().UTC().Format(time.RFC3339)
	s.items[p.ID] = p
	s.saveLocked()
	return p
}

func (s *Store) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, id)
	s.saveLocked()
}

func (s *Store) List() []HarnessProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := make([]HarnessProfile, 0, len(s.items))
	for _, p := range s.items {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].LastUsed > list[j].LastUsed })
	return list
}
