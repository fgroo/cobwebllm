package infer

import (
	"strings"
	"testing"
)

// Characterisation of convertSingleResp: a worker's offsets are used only when it sends no text;
// otherwise every occurrence of the text is replaced. This is what makes the trunk immune to
// code-point offsets and to first-occurrence-only masking (plan §1.4, measured on the Linux fork).

func TestConvertSingleRespTrustsTextNotOffsets(t *testing.T) {
	cases := []struct {
		name, raw string
		span      ipcSpan
		want      func(placeholder string) string
	}{
		{
			name: "offsets off by three",
			raw:  "Contact Anna at the office.",
			span: ipcSpan{Text: "Anna", Start: 11, End: 15, Category: "CUSTOM", Confidence: 0.99},
			want: func(p string) string { return "Contact " + p + " at the office." },
		},
		{
			name: "code point offsets on non-ascii text",
			raw:  "Café Müller ist der Ansprechpartner.",
			span: ipcSpan{Text: "Müller", Start: 5, End: 11, Category: "CUSTOM", Confidence: 0.99},
			want: func(p string) string { return "Café " + p + " ist der Ansprechpartner." },
		},
		{
			name: "no offsets, entity twice",
			raw:  "Anna will call Anna tomorrow.",
			span: ipcSpan{Text: "Anna", Start: -1, End: -1, Category: "CUSTOM", Confidence: 0.99},
			want: func(p string) string { return p + " will call " + p + " tomorrow." },
		},
		{
			name: "offsets only",
			raw:  "Contact Anna at the office.",
			span: ipcSpan{Text: "", Start: 8, End: 12, Category: "CUSTOM", Confidence: 0.99},
			want: func(p string) string { return "Contact " + p + " at the office." },
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := convertSingleResp(c.raw, &ipcSingleResp{Spans: []ipcSpan{c.span}}, "", newTestVault(), nil)
			if len(res.Findings) != 1 {
				t.Fatalf("findings = %v, want exactly one", res.Findings)
			}
			if got, want := res.FilteredText, c.want(res.Findings[0].Placeholder); got != want {
				t.Errorf("filtered = %q, want %q", got, want)
			}
			if c.span.Text != "" && res.Findings[0].Original != c.span.Text {
				t.Errorf("vault original = %q, want %q", res.Findings[0].Original, c.span.Text)
			}
		})
	}
}

func TestConvertSingleRespSkipsPlaceholdersAndBelowThreshold(t *testing.T) {
	raw := "Anna and [CUSTOM_0055]"
	res := convertSingleResp(raw, &ipcSingleResp{Spans: []ipcSpan{
		{Text: "[CUSTOM_0055]", Category: "CUSTOM", Confidence: 0.99},
		{Text: "Anna", Category: "PERSON", Confidence: 0.50},
	}}, "", newTestVault(), map[string]float64{"PERSON": 0.60})
	if len(res.Findings) != 0 || res.FilteredText != raw || res.Action != "allow" {
		t.Errorf("expected nothing masked, got %q %v action=%q", res.FilteredText, res.Findings, res.Action)
	}
}

func TestConvertSingleRespActionMapping(t *testing.T) {
	cases := []struct {
		name     string
		parsed   ipcSingleResp
		blocked  bool
		action   string
		findings int
	}{
		{"blocked", ipcSingleResp{Blocked: true, BlockReason: "policy"}, true, "block", 0},
		{"explicit block action", ipcSingleResp{Action: "block"}, true, "block", 0},
		{"masked", ipcSingleResp{Spans: []ipcSpan{{Text: "Anna", Category: "PERSON", Confidence: 0.9}}}, false, "mask", 1},
		{"allowed", ipcSingleResp{}, false, "allow", 0},
		{"action passes through", ipcSingleResp{Action: "allow", Spans: []ipcSpan{{Text: "Anna", Category: "PERSON", Confidence: 0.9}}}, false, "allow", 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := convertSingleResp("Anna is here.", &c.parsed, "", newTestVault(), nil)
			if res.Blocked != c.blocked || res.Action != c.action || len(res.Findings) != c.findings {
				t.Errorf("blocked=%v action=%q findings=%d, want %v %q %d", res.Blocked, res.Action, len(res.Findings), c.blocked, c.action, c.findings)
			}
			if strings.Contains(res.FilteredText, "Anna") != (c.findings == 0) {
				t.Errorf("filtered = %q inconsistent with %d findings", res.FilteredText, c.findings)
			}
		})
	}
}

func TestPassesCategoryThreshold(t *testing.T) {
	th := map[string]float64{"PERSON": 0.60}
	cases := []struct {
		name string
		cat  string
		conf float64
		want bool
	}{
		{"no thresholds", "PERSON", 0.1, true},
		{"unknown confidence", "PERSON", 0, true},
		{"above", "PERSON", 0.70, true},
		{"equal", "PERSON", 0.60, true},
		{"below", "PERSON", 0.59, false},
		{"category absent is masked at any confidence", "ORG", 0.01, true},
		{"case-insensitive", "person", 0.70, true},
	}
	for _, c := range cases {
		var m map[string]float64
		if c.name != "no thresholds" {
			m = th
		}
		if got := passesCategoryThreshold(c.cat, c.conf, m); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// Target behaviour for worker spans (plan §1.4).

func TestConvertSingleRespUsesOffsetsOnlyWhenTheyAgreeWithTheText(t *testing.T) {
	// Offsets that match the text name the place: exactly that range is replaced, and another
	// occurrence of the same text stays (the worker did not claim it).
	res := convertSingleResp("Anna meets Anna.", &ipcSingleResp{Spans: []ipcSpan{
		{Text: "Anna", Start: 0, End: 4, Category: "PERSON", Confidence: 0.9},
	}}, "", newTestVault(), nil)
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %v, want one", res.Findings)
	}
	if want := res.Findings[0].Placeholder + " meets Anna."; res.FilteredText != want {
		t.Errorf("filtered = %q, want %q", res.FilteredText, want)
	}

	// Offsets pointing at the wrong bytes are ignored in favour of the text: every occurrence goes.
	res = convertSingleResp("Anna meets Anna.", &ipcSingleResp{Spans: []ipcSpan{
		{Text: "Anna", Start: 2, End: 6, Category: "PERSON", Confidence: 0.9},
	}}, "", newTestVault(), nil)
	if want := res.Findings[0].Placeholder + " meets " + res.Findings[0].Placeholder + "."; res.FilteredText != want {
		t.Errorf("filtered = %q, want %q", res.FilteredText, want)
	}
}

func TestConvertSingleRespRegistersNoPhantomFinding(t *testing.T) {
	// The positional span already removed every occurrence; the text-only span must not add an
	// audit entry for text that is no longer there.
	res := convertSingleResp("Anna.", &ipcSingleResp{Spans: []ipcSpan{
		{Text: "Anna", Start: 0, End: 4, Category: "PERSON", Confidence: 0.9},
		{Text: "Anna", Start: -1, End: -1, Category: "PERSON", Confidence: 0.9},
	}}, "", newTestVault(), nil)
	if len(res.Findings) != 1 || res.FilteredText != res.Findings[0].Placeholder+"." {
		t.Errorf("findings = %v, filtered = %q; want one finding", res.Findings, res.FilteredText)
	}
}

func TestParseWorkerBatch(t *testing.T) {
	cases := map[string]int{"": 24, "5": 5, "200": 200, "201": 200, "5000": 200, "0": 24, "-3": 24, "abc": 24, " 12 ": 12}
	for raw, want := range cases {
		if got := parseWorkerBatch(raw); got != want {
			t.Errorf("parseWorkerBatch(%q) = %d, want %d", raw, got, want)
		}
	}
}

func TestBudgetStartKeepsTheNewestBlocks(t *testing.T) {
	saved := workerBatchSize
	defer func() { workerBatchSize = saved }()
	workerBatchSize = 24
	for n, want := range map[int]int{5: 0, 24: 0, 25: 1, 30: 6, 100: 76} {
		if got := budgetStart(n); got != want {
			t.Errorf("budgetStart(%d) = %d, want %d", n, got, want)
		}
	}
}

func TestNoiseGuardIsOffUnlessSwitchedOn(t *testing.T) {
	if noiseGuardOn {
		t.Skip("COBWEBLLM_NOISE_GUARD is set in this environment")
	}
	if !passesNoiseAndThreshold("PERSON", "Anna", 0.70, map[string]float64{"PERSON": 0.60}) {
		t.Errorf("guard off: a single-word name above its threshold must be masked")
	}
	cases := []struct {
		cat, target string
		conf, bar   float64
		want        bool
	}{
		{"PERSON", "Anna", 0.70, 0.88, true},
		{"person", "Anna", 0.70, 0.88, true},
		{"PERSON", "Anna Weber", 0.70, 0.88, false},
		{"PERSON", "Anna", 0.90, 0.88, false},
		{"PERSON", "Anna", 0, 0.88, false},
		{"PII_EMAIL", "Anna", 0.10, 0.88, false},
		{"ORG", "Acme", 0.50, 0.60, true},
	}
	for _, c := range cases {
		if got := dropsNoise(c.cat, c.target, c.conf, c.bar); got != c.want {
			t.Errorf("dropsNoise(%q, %q, %.2f, %.2f) = %v, want %v", c.cat, c.target, c.conf, c.bar, got, c.want)
		}
	}
}

// A worker that re-detects the inside of a placeholder the deterministic layer already made
// (seen with a real sidecar: "[SECRET_KEY_6ba4]" produced "[[PII_PASSWORD_6ba4]]").
func TestWorkerSpanInsideExistingPlaceholderIsIgnored(t *testing.T) {
	raw := "the key [SECRET_KEY_6ba4]."
	for _, sp := range []ipcSpan{
		{Text: "SECRET_KEY_6ba4", Category: "PII_PASSWORD", Confidence: 0.95},
		{Text: "SECRET_KEY_6ba4]", Start: 8, End: 24, Category: "PII_PASSWORD", Confidence: 0.95},
		{Text: "[SECRET_KEY_6ba4]", Start: -1, End: -1, Category: "PII_PASSWORD", Confidence: 0.95},
		{Text: "KEY_6ba4", Category: "PII_PASSWORD", Confidence: 0.95},
	} {
		res := convertSingleResp(raw, &ipcSingleResp{Spans: []ipcSpan{sp}}, "", newTestVault(), nil)
		if res.FilteredText != raw || len(res.Findings) != 0 {
			t.Errorf("span %+v changed the text: %q %v", sp, res.FilteredText, res.Findings)
		}
	}
	// A real finding next to a placeholder is still applied.
	res := convertSingleResp(raw, &ipcSingleResp{Spans: []ipcSpan{{Text: "the key", Start: 0, End: 7, Category: "PERSON", Confidence: 0.95}}}, "", newTestVault(), nil)
	if len(res.Findings) != 1 || !strings.HasPrefix(res.FilteredText, res.Findings[0].Placeholder) {
		t.Errorf("legitimate span lost: %q %v", res.FilteredText, res.Findings)
	}
}
