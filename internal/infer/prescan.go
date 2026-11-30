package infer

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"cobwebllm/internal/cache"
)

type PreScanEngine struct {
	rules        []preScanRule
	passwordRule *regexp.Regexp
}

type preScanRule struct {
	category   string
	re         *regexp.Regexp
	confidence float64
}

type spanMatch struct {
	start      int
	end        int
	category   string
	confidence float64
	source     string
}

type toolRiskRule struct {
	name     string
	category string
	score    float64
	re       *regexp.Regexp
	note     string
}

var highRiskToolRules = []toolRiskRule{
	{
		name:     "destructive_delete",
		category: "destructive_filesystem",
		score:    0.92,
		re:       regexp.MustCompile(`(?i)\b(?:rm\s+(?:--?[a-z-]+\s+)*(?:-[a-z]*[rf][a-z]*[rf][a-z]*|-[a-z]*r[a-z]*\s+(?:-[a-z]+\s+)*-[a-z]*f[a-z]*|-[a-z]*f[a-z]*\s+(?:-[a-z]+\s+)*-[a-z]*r[a-z]*)\b|rm\s+(?:--recursive\s+--force|--force\s+--recursive)\b|remove-item\b.*-recurse|del\s+/[fsq]\b|rmdir\s+/s\b|mkfs\.[a-z0-9]+|dd\s+if=|format\s+[a-z]:|diskpart\b)`), //lint:allow-platform-token
		note:     "Rekursives Löschen oder destruktiver Dateisystem-Befehl erkannt",
	},
	{
		name:     "remote_exfiltration",
		category: "data_exfiltration",
		score:    0.88,
		re:       regexp.MustCompile(`(?i)\b(curl|wget|nc|ncat|socat|invoke-webrequest|invoke-restmethod|iwr|irm)\b.*(\b(-d|--data|--upload-file|-F|-Method\s+Post|\|\s*(ba)?sh|http://|https://)\b)`),
		note:     "Ausgehender Netzwerk-Transfer / Remote-Pipe im Shell-Befehl",
	},
	{
		name:     "encoded_or_bypass_exec",
		category: "shell_obfuscation",
		score:    0.90,
		re:       regexp.MustCompile(`(?i)(-encodedcommand|-enc\b|-executionpolicy\s+bypass|iex\s*\(|invoke-expression|certutil\s+-urlcache|base64\s+-d\s*\|\s*(ba)?sh)`), //lint:allow-platform-token
		note:     "Verschleierte Shell-Ausführung oder Policy-Bypass erkannt",
	},
	{
		name:     "credential_or_system_access",
		category: "sensitive_system_path",
		score:    0.85,
		re:       regexp.MustCompile(`(?i)(/etc/shadow|/etc/sudoers|\.ssh/|\.aws/|id_rsa|id_ed25519|\.ssh\\|\.aws\\|\.env\b|HKLM\\|reg\s+save|net\s+user)`),
		note:     "Zugriff auf Schlüssel, Zugangsdaten oder kritische Systembereiche",
	},
}

func NewPreScanEngine() *PreScanEngine {
	return &PreScanEngine{
		rules: []preScanRule{
			{
				category:   "SECRET_KEY",
				re:         regexp.MustCompile(`(?i)\b(sk-[a-zA-Z0-9_\-]{16,}|ghp_[a-zA-Z0-9]{20,}|gho_[a-zA-Z0-9]{20,}|glpat-[a-zA-Z0-9_\-]{18,}|AIza[0-9A-Za-z\-_]{25,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9a-zA-Z\-]{10,})\b`),
				confidence: 0.99,
			},
			{
				category:   "PII_EMAIL",
				re:         regexp.MustCompile(`\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b`),
				confidence: 0.97,
			},
			{
				category:   "PII_IBAN",
				re:         regexp.MustCompile(`\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}\b`),
				confidence: 0.96,
			},
			{
				category:   "WIN_PATH",
				re:         regexp.MustCompile(`[A-Za-z]:\\(?:Users|Benutzer|Work|Projects|Projekte|Documents|Desktop)[^\s"',;<>|` + "`" + `]*`),
				confidence: 0.94,
			},
			{
				category:   "LINUX_PATH",
				re:         regexp.MustCompile(`(?:/home/[a-zA-Z0-9._\-]+|/root|/etc/(?:ssh|wireguard|shadow|ssl|nginx|systemd)|/opt/[a-zA-Z0-9._\-]+)/[^\s"',;<>|)` + "`" + `]+`),
				confidence: 0.94,
			},
			{
				category:   "IPV4_PRIVATE",
				re:         regexp.MustCompile(`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`),
				confidence: 0.92,
			},
		},
		// Password context rule: captures ONLY the secret value in group 1, NOT the trigger phrase!
		passwordRule: regexp.MustCompile(`(?i)(?:mein\s+passwort\s+(?:ist|lautet)\s*[:=]?\s*|my\s+password\s+is\s*[:=]?\s*|(?:passwort|password|passphrase|kennwort)\s*[:=]\s*)["']?([^\s"',;\n\r]{4,64})["']?`),
	}
}

func (p *PreScanEngine) Name() string              { return "go-prescan-v3" }
func (p *PreScanEngine) SupportsLongContext() bool { return true }

// applyPositionalSpans replaces non-overlapping byte spans cleanly (longest-first priority)
// so a nested entity (e.g. PERSON inside a LINUX_PATH/WIN_PATH) can NEVER corrupt a placeholder!
func applyPositionalSpans(rawText string, spans []spanMatch, vault *cache.TokenVault) (string, []cache.Finding) {
	if len(spans) == 0 || rawText == "" {
		return rawText, nil
	}

	// Sort by start ASC, then longest span FIRST
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return (spans[i].end - spans[i].start) > (spans[j].end - spans[j].start)
	})

	// Select strictly non-overlapping spans, skipping existing placeholders like [WIN_PATH_a3f9]
	var selected []spanMatch
	lastEnd := 0
	for _, sp := range spans {
		if sp.start < 0 || sp.end > len(rawText) || sp.start >= sp.end {
			continue
		}
		if sp.start < lastEnd {
			continue
		}
		sub := rawText[sp.start:sp.end]
		if strings.HasPrefix(sub, "[") && strings.HasSuffix(sub, "]") {
			continue
		}
		selected = append(selected, sp)
		lastEnd = sp.end
	}

	if len(selected) == 0 {
		return rawText, nil
	}

	var sb strings.Builder
	sb.Grow(len(rawText) + 64)
	var findings []cache.Finding
	seen := make(map[string]bool)
	cursor := 0

	for _, sp := range selected {
		sb.WriteString(rawText[cursor:sp.start])
		orig := rawText[sp.start:sp.end]
		f := vault.Register(sp.category, orig, sp.confidence, sp.source)
		sb.WriteString(f.Placeholder)
		if !seen[f.Placeholder] {
			seen[f.Placeholder] = true
			findings = append(findings, f)
		}
		cursor = sp.end
	}
	sb.WriteString(rawText[cursor:])
	return sb.String(), findings
}

func (p *PreScanEngine) FilterRequest(ctx context.Context, input RequestInput, vault *cache.TokenVault) (*FilterResult, error) {
	text := input.Text
	var matches []spanMatch

	for _, r := range p.rules {
		locs := r.re.FindAllStringIndex(text, -1)
		for _, loc := range locs {
			matches = append(matches, spanMatch{
				start: loc[0], end: loc[1], category: r.category, confidence: r.confidence, source: p.Name(),
			})
		}
	}

	// Password context rule: capture group 1 ONLY (the secret value itself)
	if p.passwordRule != nil {
		subLocs := p.passwordRule.FindAllStringSubmatchIndex(text, -1)
		for _, loc := range subLocs {
			if len(loc) >= 4 && loc[2] >= 0 && loc[3] > loc[2] {
				val := text[loc[2]:loc[3]]
				if !strings.HasPrefix(val, "[") {
					matches = append(matches, spanMatch{
						start: loc[2], end: loc[3], category: "PII_PASSWORD", confidence: 0.95, source: p.Name(),
					})
				}
			}
		}
	}

	filtered, findings := applyPositionalSpans(text, matches, vault)
	action := "allow"
	if len(findings) > 0 {
		action = "mask"
	}
	return &FilterResult{
		FilteredText: filtered,
		Findings:     findings,
		Action:       action,
		EngineName:   p.Name(),
		PreScanHits:  len(findings),
	}, nil
}

func (p *PreScanEngine) FilterBatch(ctx context.Context, inputs []RequestInput, vault *cache.TokenVault) ([]*FilterResult, error) {
	out := make([]*FilterResult, len(inputs))
	for i, in := range inputs {
		res, err := p.FilterRequest(ctx, in, vault)
		if err != nil {
			return nil, err
		}
		out[i] = res
	}
	return out, nil
}

func (p *PreScanEngine) RehydrateResponse(ctx context.Context, text string, vault *cache.TokenVault) (*RehydrateResult, error) {
	restored, findings := vault.RehydrateString(text)
	return &RehydrateResult{RestoredText: restored, RestoredFindings: findings}, nil
}

func (p *PreScanEngine) InspectToolCall(ctx context.Context, tc ToolCallInput, vault *cache.TokenVault) (*ToolDecision, error) {
	var restoredArgs string
	var restored []cache.Finding
	if tc.RawFormat == "json" {
		restoredArgs, restored = vault.RehydrateJSONSafe(tc.Arguments)
	} else {
		restoredArgs, restored = vault.RehydrateString(tc.Arguments)
	}

	dec := &ToolDecision{
		Allow:            true,
		Action:           "allow",
		RehydratedArgs:   restoredArgs,
		RestoredFindings: restored,
		PolicyNote:       "Go Pre-Scan bestanden",
	}

	inspectTarget := tc.ToolName + " " + tc.Arguments
	for _, rr := range highRiskToolRules {
		if rr.re.MatchString(inspectTarget) {
			if rr.score > dec.RiskScore {
				dec.RiskScore = rr.score
				dec.RiskCategory = rr.category
				dec.PolicyNote = rr.note
				dec.Action = "confirm"
				dec.RequiresConfirm = true
			}
		}
	}
	return dec, nil
}
