package parser

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"cobwebllm/internal/cache"
	"cobwebllm/internal/infer"
)

type Protocol string

const (
	ProtoOpenAIChat      Protocol = "OpenAI Chat Completions"
	ProtoOpenAIResponses Protocol = "OpenAI Responses"
	ProtoAnthropic       Protocol = "Anthropic Messages"
	ProtoGemini          Protocol = "Google Gemini"
	ProtoGenericLLM      Protocol = "Custom LLM JSON"
	ProtoUnknown         Protocol = "Unknown"
)

type ToolSchema struct {
	Name        string   `json:"name"`
	Source      string   `json:"source"`
	ParamKeys   []string `json:"param_keys,omitempty"`
	Description string   `json:"description,omitempty"`
}

type TagPattern struct {
	OpenTag  string `json:"open_tag"`
	CloseTag string `json:"close_tag"`
	Kind     string `json:"kind"`
}

type SchemaProfile struct {
	SignatureHash      string       `json:"signature_hash"`
	SystemPromptSHA256 string       `json:"system_prompt_sha256,omitempty"`
	Protocol           Protocol     `json:"protocol"`
	ModelID            string       `json:"model_id"`
	Endpoint           string       `json:"endpoint"`
	Tools              []ToolSchema `json:"tools"`
	DetectedTags       []TagPattern `json:"detected_tags"`
	HasSystem          bool         `json:"has_system"`
	SystemSnippet      string       `json:"system_snippet"`
	ParserMode         string       `json:"parser_mode"`
}

type ParsedRequest struct {
	IsLLM              bool
	Protocol           Protocol
	ModelID            string
	Endpoint           string
	Stream             bool
	LatestRole         string
	UntrustedToolInput bool
	RawInputText       string
	Schema             SchemaProfile
	RawJSONMap         map[string]interface{}
}

type FilterOutcome struct {
	RewrittenBody   []byte
	FilteredPreview string
	Findings        []cache.Finding
	CacheStats      cache.Stats
	Blocked         bool
	BlockReason     string
	UsedFallback    bool
	FallbackError   string
	EngineName      string
}

var (
	reXMLTagCandidate = regexp.MustCompile(`<([a-zA-Z][a-zA-Z0-9_:-]{1,32})(?:\s[^>]*)?>`)
	reGeminiModelPath = regexp.MustCompile(`/models/([^/:]+):`)
)

var toolTagKeywords = []string{
	"tool_call", "tool_use", "function_call", "function_calls", "invoke",
	"call", "bash", "execute", "execute_command", "use_mcp_tool", "mcp_tool",
	"write_to_file", "read_file", "replace_in_file", "run_command", "shell",
	"python", "code", "action", "tool", "zsh", "sh", "pwsh", //lint:allow-platform-token
}

func ParseRequest(host, path string, body []byte) (*ParsedRequest, error) {
	// A UTF-8 BOM in front of the JSON must not turn an LLM request into "not an LLM request".
	if len(body) >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF {
		body = body[3:]
	}
	trimmed := strings.TrimSpace(string(body))
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return &ParsedRequest{IsLLM: false, Protocol: ProtoUnknown}, nil
	}

	var obj map[string]interface{}
	if err := json.Unmarshal(body, &obj); err != nil {
		return &ParsedRequest{IsLLM: false, Protocol: ProtoUnknown}, nil
	}

	proto := detectProtocol(host, path, obj)
	if proto == ProtoUnknown {
		return &ParsedRequest{IsLLM: false, Protocol: ProtoUnknown}, nil
	}

	endpoint := host + path
	modelID := extractModelID(proto, path, obj)
	stream := extractStreamFlag(proto, path, obj)
	systemPrompt := extractSystemPrompt(proto, obj)
	tools := extractDeclaredTools(proto, obj)
	tags := detectDynamicTags(systemPrompt, tools)
	latestRole, rawInput := extractLatestMessageText(proto, obj)
	schema := buildSchemaProfile(proto, modelID, endpoint, systemPrompt, tools, tags)
	untrusted := strings.EqualFold(latestRole, "tool") || strings.EqualFold(latestRole, "function")

	return &ParsedRequest{
		IsLLM:              true,
		Protocol:           proto,
		ModelID:            modelID,
		Endpoint:           endpoint,
		Stream:             stream,
		LatestRole:         latestRole,
		UntrustedToolInput: untrusted,
		RawInputText:       rawInput,
		Schema:             schema,
		RawJSONMap:         obj,
	}, nil
}

func (s SchemaProfile) ToolNames() []string {
	out := make([]string, 0, len(s.Tools))
	for _, t := range s.Tools {
		out = append(out, t.Name)
	}
	return out
}

func detectProtocol(host, path string, obj map[string]interface{}) Protocol {
	lp := strings.ToLower(path)
	lh := strings.ToLower(host)

	if strings.Contains(lp, ":generatecontent") || strings.Contains(lp, ":streamgeneratecontent") ||
		(strings.Contains(lh, "generativelanguage.googleapis.com") && obj["contents"] != nil) {
		return ProtoGemini
	}
	if _, hasContents := obj["contents"]; hasContents {
		if _, ok := obj["generationConfig"]; ok {
			return ProtoGemini
		}
		if _, ok := obj["systemInstruction"]; ok {
			return ProtoGemini
		}
		if _, ok := obj["tools"]; ok {
			return ProtoGemini
		}
	}

	if strings.Contains(lp, "/v1/messages") || strings.Contains(lh, "anthropic.com") {
		if obj["messages"] != nil {
			return ProtoAnthropic
		}
	}
	if obj["anthropic_version"] != nil || (obj["messages"] != nil && obj["max_tokens"] != nil && obj["system"] != nil) {
		return ProtoAnthropic
	}

	if strings.Contains(lp, "/v1/responses") || strings.HasSuffix(lp, "/responses") {
		if obj["input"] != nil || obj["model"] != nil {
			return ProtoOpenAIResponses
		}
	}
	if obj["input"] != nil && obj["model"] != nil {
		if obj["instructions"] != nil || obj["previous_response_id"] != nil || obj["tools"] != nil {
			return ProtoOpenAIResponses
		}
	}

	if strings.Contains(lp, "/chat/completions") || strings.Contains(lp, "/api/chat") {
		if obj["messages"] != nil {
			return ProtoOpenAIChat
		}
	}
	if obj["messages"] != nil && obj["model"] != nil {
		return ProtoOpenAIChat
	}

	if obj["model"] != nil && (obj["messages"] != nil || obj["prompt"] != nil || obj["input"] != nil || obj["contents"] != nil) {
		return ProtoGenericLLM
	}
	return ProtoUnknown
}

func extractModelID(proto Protocol, path string, obj map[string]interface{}) string {
	if m, ok := obj["model"].(string); ok && m != "" {
		return m
	}
	if proto == ProtoGemini {
		if match := reGeminiModelPath.FindStringSubmatch(path); len(match) > 1 {
			return match[1]
		}
	}
	return "unbekanntes-modell"
}

func extractStreamFlag(proto Protocol, path string, obj map[string]interface{}) bool {
	if proto == ProtoGemini && strings.Contains(strings.ToLower(path), "streamgeneratecontent") {
		return true
	}
	if b, ok := obj["stream"].(bool); ok {
		return b
	}
	return false
}

func extractSystemPrompt(proto Protocol, obj map[string]interface{}) string {
	var parts []string
	if sys, ok := obj["system"]; ok {
		parts = append(parts, flattenContent(sys))
	}
	if inst, ok := obj["instructions"].(string); ok && inst != "" {
		parts = append(parts, inst)
	}
	if si, ok := obj["systemInstruction"]; ok {
		parts = append(parts, flattenContent(si))
	}
	if si, ok := obj["system_instruction"]; ok {
		parts = append(parts, flattenContent(si))
	}
	if msgs, ok := obj["messages"].([]interface{}); ok {
		for _, m := range msgs {
			if mm, ok := m.(map[string]interface{}); ok {
				role, _ := mm["role"].(string)
				if role == "system" || role == "developer" {
					parts = append(parts, flattenContent(mm["content"]))
				}
			}
		}
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func extractDeclaredTools(proto Protocol, obj map[string]interface{}) []ToolSchema {
	var tools []ToolSchema
	seen := make(map[string]bool)

	addTool := func(name, desc string, params []string, source string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		sort.Strings(params)
		tools = append(tools, ToolSchema{
			Name:        name,
			Source:      source,
			ParamKeys:   params,
			Description: trimSnippet(desc, 120),
		})
	}

	rawTools, ok := obj["tools"].([]interface{})
	if !ok {
		rawTools, ok = obj["functions"].([]interface{})
	}
	if ok {
		for _, item := range rawTools {
			tm, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			if fn, ok := tm["function"].(map[string]interface{}); ok {
				name, _ := fn["name"].(string)
				desc, _ := fn["description"].(string)
				addTool(name, desc, extractParamKeys(fn["parameters"]), "json_schema")
				continue
			}
			if name, ok := tm["name"].(string); ok && name != "" {
				desc, _ := tm["description"].(string)
				params := extractParamKeys(tm["input_schema"])
				if len(params) == 0 {
					params = extractParamKeys(tm["parameters"])
				}
				addTool(name, desc, params, "json_schema")
				continue
			}
			if fds, ok := tm["functionDeclarations"].([]interface{}); ok {
				for _, fd := range fds {
					if fm, ok := fd.(map[string]interface{}); ok {
						name, _ := fm["name"].(string)
						desc, _ := fm["description"].(string)
						addTool(name, desc, extractParamKeys(fm["parameters"]), "json_schema")
					}
				}
			}
			if fds, ok := tm["function_declarations"].([]interface{}); ok {
				for _, fd := range fds {
					if fm, ok := fd.(map[string]interface{}); ok {
						name, _ := fm["name"].(string)
						desc, _ := fm["description"].(string)
						addTool(name, desc, extractParamKeys(fm["parameters"]), "json_schema")
					}
				}
			}
		}
	}
	return tools
}

func extractParamKeys(schema interface{}) []string {
	m, ok := schema.(map[string]interface{})
	if !ok {
		return nil
	}
	props, ok := m["properties"].(map[string]interface{})
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	return keys
}

func detectDynamicTags(systemPrompt string, tools []ToolSchema) []TagPattern {
	if systemPrompt == "" {
		return nil
	}
	lowerPrompt := strings.ToLower(systemPrompt)
	allowedNames := make(map[string]bool)
	for _, kw := range toolTagKeywords {
		allowedNames[kw] = true
	}
	for _, t := range tools {
		allowedNames[strings.ToLower(t.Name)] = true
	}

	seen := make(map[string]bool)
	var patterns []TagPattern

	matches := reXMLTagCandidate.FindAllStringSubmatch(systemPrompt, -1)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		tag := m[1]
		ltag := strings.ToLower(tag)
		if seen[ltag] {
			continue
		}
		hasClose := strings.Contains(lowerPrompt, "</"+ltag+">")
		if allowedNames[ltag] || (hasClose && (strings.Contains(ltag, "tool") || strings.Contains(ltag, "call") || strings.Contains(ltag, "cmd") || strings.Contains(ltag, "mcp") || strings.Contains(ltag, "func"))) {
			seen[ltag] = true
			patterns = append(patterns, TagPattern{
				OpenTag:  "<" + tag,
				CloseTag: "</" + tag + ">",
				Kind:     "xml_tag",
			})
		}
	}
	sort.Slice(patterns, func(i, j int) bool { return patterns[i].OpenTag < patterns[j].OpenTag })
	return patterns
}

func buildSchemaProfile(proto Protocol, modelID, endpoint, sysPrompt string, tools []ToolSchema, tags []TagPattern) SchemaProfile {
	h := sha256.New()
	h.Write([]byte(string(proto) + "|" + modelID + "|" + sysPrompt))
	for _, t := range tools {
		h.Write([]byte("|" + t.Name))
	}
	sig := hex.EncodeToString(h.Sum(nil))[:16]

	sysHash := ""
	if sysPrompt != "" {
		sum := sha256.Sum256([]byte(sysPrompt))
		sysHash = "sha256:" + hex.EncodeToString(sum[:])
	}

	modeParts := []string{"JSON-Stream"}
	if len(tools) > 0 {
		modeParts = append(modeParts, "Tool-Schema aktiv")
	}
	if len(tags) > 0 {
		modeParts = append(modeParts, "XML-Tag-Buffer aktiv")
	}

	return SchemaProfile{
		SignatureHash:      sig,
		SystemPromptSHA256: sysHash,
		Protocol:           proto,
		ModelID:            modelID,
		Endpoint:           endpoint,
		Tools:              tools,
		DetectedTags:       tags,
		HasSystem:          sysPrompt != "",
		SystemSnippet:      trimSnippet(sysPrompt, 220),
		ParserMode:         strings.Join(modeParts, " · "),
	}
}

func extractLatestMessageText(proto Protocol, obj map[string]interface{}) (string, string) {
	switch proto {
	case ProtoOpenAIChat, ProtoAnthropic:
		if msgs, ok := obj["messages"].([]interface{}); ok && len(msgs) > 0 {
			// Turn-Schwanz = alles nach der LETZTEN assistant-Nachricht.
			// Bevorzugt die letzte USER-Nachricht im Schwanz, damit injectierte
			// Harness-Tool-Outputs (z.B. Zeitstempel NACH der User-Nachricht)
			// die eigentliche Nachricht im Verlauf nicht verdraengen.
			// Tool-Ausgaben gewinnen nur, wenn keine User-Nachricht im Schwanz
			// steht (Agenten-Tool-Schritte).
			tailStart := 0
			for i := len(msgs) - 1; i >= 0; i-- {
				if mm, ok := msgs[i].(map[string]interface{}); ok {
					if r, _ := mm["role"].(string); r == "assistant" {
						tailStart = i + 1
						break
					}
				}
			}
			var toolRole, toolTxt string
			for i := len(msgs) - 1; i >= tailStart; i-- {
				if mm, ok := msgs[i].(map[string]interface{}); ok {
					role, _ := mm["role"].(string)
					if role == "system" || role == "developer" || role == "assistant" {
						continue
					}
					txt := strings.TrimSpace(flattenContent(mm["content"]))
					if txt == "" {
						continue
					}
					if role == "" {
						role = "user"
					}
					if role == "user" {
						return role, txt // letzte User-Nachricht im Schwanz gewinnt
					}
					if toolTxt == "" {
						toolRole, toolTxt = role, txt // merken als Fallback
					}
				}
			}
			if toolTxt != "" {
				return toolRole, toolTxt
			}
			// Fallback: bisheriges Verhalten (globale Rueckwaerts-Suche)
			for i := len(msgs) - 1; i >= 0; i-- {
				if mm, ok := msgs[i].(map[string]interface{}); ok {
					role, _ := mm["role"].(string)
					if role == "system" || role == "developer" {
						continue
					}
					txt := strings.TrimSpace(flattenContent(mm["content"]))
					if txt != "" {
						if role == "" {
							role = "user"
						}
						return role, txt
					}
				}
			}
		}
	case ProtoOpenAIResponses:
		if inp, ok := obj["input"]; ok {
			return "user", strings.TrimSpace(flattenContent(inp))
		}
	case ProtoGemini:
		if contents, ok := obj["contents"].([]interface{}); ok && len(contents) > 0 {
			for i := len(contents) - 1; i >= 0; i-- {
				if cm, ok := contents[i].(map[string]interface{}); ok {
					role, _ := cm["role"].(string)
					txt := strings.TrimSpace(flattenContent(cm["parts"]))
					if txt != "" {
						if role == "" {
							role = "user"
						}
						return role, txt
					}
				}
			}
		}
	default:
		if p, ok := obj["prompt"].(string); ok {
			return "user", p
		}
		if msgs, ok := obj["messages"]; ok {
			return "user", strings.TrimSpace(flattenContent(msgs))
		}
	}
	return "user", ""
}

type textSlot struct {
	role      string
	text      string
	untrusted bool
	assign    func(filtered string)
}

func ApplyCachedFilter(
	ctx context.Context,
	parsed *ParsedRequest,
	cacheMgr *cache.Manager,
	engine infer.Engine,
	vault *cache.TokenVault,
	sessionID string,
) (*FilterOutcome, error) {

	var slots []textSlot
	addSlot := func(role, text string, untrusted bool, assign func(string)) {
		if strings.TrimSpace(text) == "" {
			return
		}
		slots = append(slots, textSlot{role: role, text: text, untrusted: untrusted, assign: assign})
	}

	obj := parsed.RawJSONMap
	switch parsed.Protocol {
	case ProtoOpenAIChat, ProtoAnthropic:
		if msgs, ok := obj["messages"].([]interface{}); ok {
			for _, m := range msgs {
				mm, ok := m.(map[string]interface{})
				if !ok {
					continue
				}
				role, _ := mm["role"].(string)
				if role == "system" || role == "developer" {
					continue
				}
				collectContentSlots(mm, "content", role, addSlot)
			}
		}
	case ProtoOpenAIResponses:
		if _, ok := obj["input"]; ok {
			collectContentSlots(obj, "input", "user", addSlot)
		}
	case ProtoGemini:
		if contents, ok := obj["contents"].([]interface{}); ok {
			for _, c := range contents {
				cm, ok := c.(map[string]interface{})
				if !ok {
					continue
				}
				role, _ := cm["role"].(string)
				if parts, ok := cm["parts"].([]interface{}); ok {
					for _, p := range parts {
						if pm, ok := p.(map[string]interface{}); ok {
							if txt, ok := pm["text"].(string); ok {
								pmRef := pm
								addSlot(role, txt, role == "function" || role == "tool", func(ft string) { pmRef["text"] = ft })
							}
						}
					}
				}
			}
		}
	default:
		if p, ok := obj["prompt"].(string); ok {
			addSlot("user", p, false, func(ft string) { obj["prompt"] = ft })
		}
	}

	blockInputs := make([]cache.BlockInput, len(slots))
	for i, sl := range slots {
		blockInputs[i] = cache.BlockInput{
			SessionID:          sessionID,
			KVCacheKey:         sessionID,
			Role:               sl.role,
			Text:               sl.text,
			UntrustedToolInput: sl.untrusted,
		}
	}

	evalFn := func(evalCtx context.Context, uncached []cache.BlockInput, v *cache.TokenVault) ([]*cache.BlockOutput, error) {
		reqIn := make([]infer.RequestInput, len(uncached))
		for i, u := range uncached {
			reqIn[i] = infer.RequestInput{
				SessionID:          u.SessionID,
				KVCacheKey:         u.KVCacheKey,
				ModelID:            parsed.ModelID,
				Endpoint:           parsed.Endpoint,
				Protocol:           string(parsed.Protocol),
				Text:               u.Text,
				Role:               u.Role,
				UntrustedToolInput: u.UntrustedToolInput,
			}
		}
		resList, err := engine.FilterBatch(evalCtx, reqIn, v)
		if err != nil {
			return nil, err
		}
		out := make([]*cache.BlockOutput, len(resList))
		for i, r := range resList {
			if r == nil {
				continue
			}
			out[i] = &cache.BlockOutput{
				FilteredText:  r.FilteredText,
				Findings:      r.Findings,
				Blocked:       r.Blocked,
				BlockReason:   r.BlockReason,
				Action:        r.Action,
				RiskScore:     r.RiskScore,
				RiskCategory:  r.RiskCategory,
				EngineName:    r.EngineName,
				PreScanHits:   r.PreScanHits,
				UsedFallback:  r.UsedFallback,
				FallbackError: r.FallbackError,
			}
		}
		return out, nil
	}

	results, stats, err := cacheMgr.ProcessBatch(ctx, engine.Name(), engine.SupportsLongContext(), blockInputs, vault, evalFn)
	if err != nil {
		return &FilterOutcome{CacheStats: stats, EngineName: engine.Name()}, err
	}

	outcome := &FilterOutcome{
		CacheStats: stats,
		EngineName: engine.Name(),
	}
	seenPH := make(map[string]bool)

	for i, res := range results {
		if res == nil {
			continue
		}
		slots[i].assign(res.FilteredText)
		if res.Blocked {
			outcome.Blocked = true
			if outcome.BlockReason == "" {
				outcome.BlockReason = res.BlockReason
			}
		}
		if res.UsedFallback {
			outcome.UsedFallback = true
			if outcome.FallbackError == "" {
				outcome.FallbackError = res.FallbackError
			}
		}
		if res.EngineName != "" && !strings.HasSuffix(res.EngineName, "(cache)") && res.EngineName != "vault-fast-path" {
			outcome.EngineName = res.EngineName
		}
		for _, f := range res.Findings {
			if !seenPH[f.Placeholder] {
				seenPH[f.Placeholder] = true
				outcome.Findings = append(outcome.Findings, f)
			}
		}
	}

	_, outcome.FilteredPreview = extractLatestMessageText(parsed.Protocol, obj)
	rewritten, merr := json.Marshal(obj)
	if merr != nil {
		return outcome, merr
	}
	outcome.RewrittenBody = rewritten
	return outcome, nil
}

func collectContentSlots(parent map[string]interface{}, key, role string, add func(role, text string, untrusted bool, assign func(string))) {
	val, ok := parent[key]
	if !ok {
		return
	}
	isTool := strings.EqualFold(role, "tool") || strings.EqualFold(role, "function")
	switch v := val.(type) {
	case string:
		pRef := parent
		kRef := key
		add(role, v, isTool, func(ft string) { pRef[kRef] = ft })
	case []interface{}:
		arrRef := v
		for i, item := range arrRef {
			idx := i
			switch it := item.(type) {
			case string:
				add(role, it, isTool, func(ft string) { arrRef[idx] = ft })
			case map[string]interface{}:
				itRef := it
				if txt, ok := itRef["text"].(string); ok {
					add(role, txt, isTool, func(ft string) { itRef["text"] = ft })
				}
				if _, ok := itRef["content"]; ok {
					subRole := role
					if t, _ := itRef["type"].(string); t == "tool_result" {
						subRole = "tool"
					}
					collectContentSlots(itRef, "content", subRole, add)
				}
				if out, ok := itRef["output"].(string); ok {
					add("tool", out, true, func(ft string) { itRef["output"] = ft })
				}
			}
		}
	}
}

func flattenContent(val interface{}) string {
	switch v := val.(type) {
	case string:
		return v
	case []interface{}:
		var sb strings.Builder
		for _, item := range v {
			s := flattenContent(item)
			if s != "" {
				if sb.Len() > 0 {
					sb.WriteString("\n")
				}
				sb.WriteString(s)
			}
		}
		return sb.String()
	case map[string]interface{}:
		if t, ok := v["text"].(string); ok {
			return t
		}
		if c, ok := v["content"]; ok {
			return flattenContent(c)
		}
		if p, ok := v["parts"]; ok {
			return flattenContent(p)
		}
		if o, ok := v["output"].(string); ok {
			return o
		}
	}
	return ""
}

func trimSnippet(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "…"
}
