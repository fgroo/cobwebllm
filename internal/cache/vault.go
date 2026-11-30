package cache

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

type Finding struct {
	Category    string  `json:"category"`
	Original    string  `json:"original"`    // Strictly volatile RAM only (NEVER persisted)
	Placeholder string  `json:"placeholder"` // Deterministic HMAC ID, e.g. "[WIN_PATH_a3f9]"
	Confidence  float64 `json:"confidence"`
	Source      string  `json:"source"`
	Restored    bool    `json:"restored,omitempty"`
}

type TokenVault struct {
	mu                sync.RWMutex
	salt              []byte
	placeholderToOrig map[string]Finding
	origToPlaceholder map[string]string
}

func NewTokenVault(salt []byte) *TokenVault {
	s := make([]byte, len(salt))
	copy(s, salt)
	return &TokenVault{
		salt:              s,
		placeholderToOrig: make(map[string]Finding),
		origToPlaceholder: make(map[string]string),
	}
}

func (v *TokenVault) Register(category, original string, confidence float64, source string) Finding {
	v.mu.Lock()
	defer v.mu.Unlock()

	if existingPH, ok := v.origToPlaceholder[original]; ok {
		return v.placeholderToOrig[existingPH]
	}

	cat := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(category), " ", "_"))
	if cat == "" {
		cat = "REDACTED"
	}

	mac := hmac.New(sha256.New, v.salt)
	mac.Write([]byte(cat))
	mac.Write([]byte{0})
	mac.Write([]byte(original))
	sum := mac.Sum(nil)

	shortID := hex.EncodeToString(sum[:2])
	ph := fmt.Sprintf("[%s_%s]", cat, shortID)

	if prev, exists := v.placeholderToOrig[ph]; exists && prev.Original != original {
		ph = fmt.Sprintf("[%s_%s]", cat, hex.EncodeToString(sum[:3]))
	}

	f := Finding{
		Category:    cat,
		Original:    original,
		Placeholder: ph,
		Confidence:  confidence,
		Source:      source,
	}
	v.placeholderToOrig[ph] = f
	v.origToPlaceholder[original] = ph
	return f
}

func (v *TokenVault) MaskKnownOriginals(text string) (string, []Finding) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if len(v.origToPlaceholder) == 0 || text == "" {
		return text, nil
	}

	origs := make([]string, 0, len(v.origToPlaceholder))
	for orig := range v.origToPlaceholder {
		origs = append(origs, orig)
	}
	sort.Slice(origs, func(i, j int) bool { return len(origs[i]) > len(origs[j]) })

	out := text
	var matched []Finding
	for _, orig := range origs {
		if strings.Contains(out, orig) {
			ph := v.origToPlaceholder[orig]
			out = strings.ReplaceAll(out, orig, ph)
			matched = append(matched, v.placeholderToOrig[ph])
		}
	}
	return out, matched
}

func (v *TokenVault) RehydrateString(text string) (string, []Finding) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if len(v.placeholderToOrig) == 0 || !strings.Contains(text, "[") {
		return text, nil
	}

	keys := make([]string, 0, len(v.placeholderToOrig))
	for k := range v.placeholderToOrig {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })

	out := text
	var restored []Finding
	for _, ph := range keys {
		if strings.Contains(out, ph) {
			f := v.placeholderToOrig[ph]
			out = strings.ReplaceAll(out, ph, f.Original)
			f.Restored = true
			restored = append(restored, f)
		}
	}
	return out, restored
}

func (v *TokenVault) RehydrateJSONSafe(rawJSON string) (string, []Finding) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if len(v.placeholderToOrig) == 0 || !strings.Contains(rawJSON, "[") {
		return rawJSON, nil
	}
	keys := make([]string, 0, len(v.placeholderToOrig))
	for k := range v.placeholderToOrig {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })

	out := rawJSON
	var restored []Finding
	for _, ph := range keys {
		if strings.Contains(out, ph) {
			f := v.placeholderToOrig[ph]
			b, err := json.Marshal(f.Original)
			if err == nil && len(b) >= 2 {
				escaped := string(b[1 : len(b)-1])
				out = strings.ReplaceAll(out, ph, escaped)
			} else {
				out = strings.ReplaceAll(out, ph, f.Original)
			}
			f.Restored = true
			restored = append(restored, f)
		}
	}
	return out, restored
}

func (v *TokenVault) Snapshot() []Finding {
	v.mu.RLock()
	defer v.mu.RUnlock()
	out := make([]Finding, 0, len(v.placeholderToOrig))
	for _, f := range v.placeholderToOrig {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Placeholder < out[j].Placeholder })
	return out
}

type VaultStore struct {
	mu     sync.RWMutex
	salt   []byte
	vaults map[string]*TokenVault
}

func NewVaultStore(dataDir string) *VaultStore {
	salt := loadOrCreateSalt(dataDir)
	return &VaultStore{
		salt:   salt,
		vaults: make(map[string]*TokenVault),
	}
}

func loadOrCreateSalt(dataDir string) []byte {
	_ = os.MkdirAll(dataDir, 0o700)
	fp := filepath.Join(dataDir, "vault_salt.bin")
	if b, err := os.ReadFile(fp); err == nil && len(b) >= 16 {
		return b
	}
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	_ = os.WriteFile(fp, salt, 0o600)
	return salt
}

func (s *VaultStore) Get(sessionID string) *TokenVault {
	if sessionID == "" {
		sessionID = "default"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.vaults[sessionID]; ok {
		return v
	}
	v := NewTokenVault(s.salt)
	s.vaults[sessionID] = v
	return v
}

func (s *VaultStore) ClearAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vaults = make(map[string]*TokenVault)
}
