package parser

import (
	"testing"
)

func msg(role, text string) map[string]interface{} {
	return map[string]interface{}{"role": role, "content": text}
}

// Turn tail: the user's own message after the last assistant turn wins over tool output that the
// harness injected later (commit 18748d1). The Linux fork lacks this; this pins it for the trunk.
func TestExtractLatestMessageTextPrefersUserInTurnTail(t *testing.T) {
	cases := []struct {
		name     string
		proto    Protocol
		messages []interface{}
		wantRole string
		wantText string
	}{
		{
			name:     "user message followed by injected tool output",
			proto:    ProtoOpenAIChat,
			messages: []interface{}{msg("system", "sys"), msg("user", "first question"), msg("assistant", "answer"), msg("user", "real question"), msg("tool", "2026-11-24 10:00 harness timestamp")},
			wantRole: "user", wantText: "real question",
		},
		{
			name:     "only tool output after the assistant turn",
			proto:    ProtoOpenAIChat,
			messages: []interface{}{msg("user", "q"), msg("assistant", "a"), msg("tool", "tool output")},
			wantRole: "tool", wantText: "tool output",
		},
		{
			name:     "no assistant turn yet",
			proto:    ProtoOpenAIChat,
			messages: []interface{}{msg("system", "sys"), msg("user", "only")},
			wantRole: "user", wantText: "only",
		},
		{
			name:     "content given as parts",
			proto:    ProtoOpenAIChat,
			messages: []interface{}{msg("user", "x"), map[string]interface{}{"role": "user", "content": []interface{}{map[string]interface{}{"type": "text", "text": "part text"}}}},
			wantRole: "user", wantText: "part text",
		},
		{
			name:     "empty last message falls back to the one before",
			proto:    ProtoAnthropic,
			messages: []interface{}{msg("user", "earlier"), msg("assistant", ""), msg("user", "  ")},
			wantRole: "user", wantText: "earlier",
		},
		{
			name:     "anthropic same structure",
			proto:    ProtoAnthropic,
			messages: []interface{}{msg("user", "q"), msg("assistant", "a"), msg("user", "follow-up"), msg("tool", "injected")},
			wantRole: "user", wantText: "follow-up",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			role, text := extractLatestMessageText(c.proto, map[string]interface{}{"messages": c.messages})
			if role != c.wantRole || text != c.wantText {
				t.Errorf("got (%q, %q), want (%q, %q)", role, text, c.wantRole, c.wantText)
			}
		})
	}
}

// A UTF-8 BOM in front of the JSON used to make ParseRequest classify the body as "not an LLM
// request", so it passed unfiltered (pinned as a known gap until the import of the Linux fix).
func TestParseRequestStripsBOM(t *testing.T) {
	body := []byte(`{"model":"gpt-4","messages":[{"role":"user","content":"hello"}]}`)
	bom := append([]byte("\xEF\xBB\xBF"), body...)
	res, err := ParseRequest("api.openai.com", "/v1/chat/completions", bom)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsLLM || res.Protocol != ProtoOpenAIChat || res.RawInputText != "hello" {
		t.Errorf("BOM-prefixed body: isLLM=%v proto=%q text=%q", res.IsLLM, res.Protocol, res.RawInputText)
	}
	if control, _ := ParseRequest("api.openai.com", "/v1/chat/completions", body); control.RawInputText != res.RawInputText {
		t.Errorf("with and without BOM differ: %q vs %q", res.RawInputText, control.RawInputText)
	}
	// A body that is not JSON is still not an LLM request.
	if res, _ := ParseRequest("api.openai.com", "/v1/chat/completions", []byte("\xEF\xBB\xBFnot json")); res.IsLLM {
		t.Errorf("non-JSON body classified as LLM request")
	}
}
