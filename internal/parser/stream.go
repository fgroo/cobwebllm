package parser

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"cobwebllm/internal/audit"
	"cobwebllm/internal/cache"
	"cobwebllm/internal/events"
	"cobwebllm/internal/infer"
)

type ToolGateCallback func(ctx context.Context, tc infer.ToolCallInput, dec *infer.ToolDecision) (bool, string, string)

type ResponseSummary struct {
	FilteredOutputText string
	RestoredOutputText string
	ToolCalls          []audit.ToolAuditRecord
	RestoredFindings   []cache.Finding
	OversightOverride  string
}

type StreamProcessor struct {
	Protocol  Protocol
	Schema    SchemaProfile
	SessionID string
	ModelID   string
	Engine    infer.Engine
	Vault     *cache.TokenVault
	Bus       *events.Bus
	ToolGate  ToolGateCallback
}

type bufferedTool struct {
	Active   bool
	Format   string
	Name     string
	CloseTag string
	ArgBuf   strings.Builder
	RawLines []string
}

type bracketHoldBuffer struct {
	pendingText strings.Builder
	rawEvents   [][]string
}

func (b *bracketHoldBuffer) HasPending() bool {
	return len(b.rawEvents) > 0
}

func (b *bracketHoldBuffer) ShouldHold(delta string) bool {
	if !b.HasPending() {
		idx := strings.LastIndex(delta, "[")
		if idx < 0 {
			return false
		}
		tail := delta[idx:]
		if strings.Contains(tail, "]") || strings.ContainsAny(tail, " \t\n\r") || len(tail) > 28 {
			return false
		}
		return true
	}
	combined := b.pendingText.String() + delta
	if strings.Contains(combined, "]") || strings.ContainsAny(delta, " \t\n\r") || len(combined) > 32 {
		return false
	}
	return true
}

func (sp *StreamProcessor) ProcessSSE(ctx context.Context, src io.Reader, dst http.ResponseWriter) (*ResponseSummary, error) {
	flusher, _ := dst.(http.Flusher)
	reader := bufio.NewReaderSize(src, 32*1024)

	summary := &ResponseSummary{ToolCalls: []audit.ToolAuditRecord{}}
	var filteredTextBuf strings.Builder
	var restoredTextBuf strings.Builder
	seenRestored := make(map[string]bool)

	addRestored := func(fs []cache.Finding) {
		for _, f := range fs {
			if !seenRestored[f.Placeholder] {
				seenRestored[f.Placeholder] = true
				summary.RestoredFindings = append(summary.RestoredFindings, f)
			}
		}
	}

	var curTool bufferedTool
	var hold bracketHoldBuffer
	var eventLines []string

	writeLines := func(lines []string) {
		for _, l := range lines {
			_, _ = io.WriteString(dst, l)
		}
		if flusher != nil {
			flusher.Flush()
		}
	}

	flushBracketHold := func() {
		if !hold.HasPending() {
			return
		}
		combined := hold.pendingText.String()
		rehyd, _ := sp.Engine.RehydrateResponse(ctx, combined, sp.Vault)

		if rehyd != nil && len(rehyd.RestoredFindings) > 0 {
			addRestored(rehyd.RestoredFindings)
			restoredTextBuf.WriteString(rehyd.RestoredText)
			sp.Bus.Publish("response_rehydrated_chunk", map[string]interface{}{
				"restored_delta":    rehyd.RestoredText,
				"restored_findings": rehyd.RestoredFindings,
			})
			if synth := buildSyntheticTextSSE(sp.Protocol, rehyd.RestoredText); synth != "" {
				writeLines([]string{synth})
			} else {
				for _, ev := range hold.rawEvents {
					writeLines(ev)
				}
			}
		} else {
			restoredTextBuf.WriteString(combined)
			for _, ev := range hold.rawEvents {
				writeLines(ev)
			}
		}
		hold.pendingText.Reset()
		hold.rawEvents = nil
	}

	flushToolBuffer := func() {
		if !curTool.Active {
			return
		}
		maskedArgs := curTool.ArgBuf.String()
		tcIn := infer.ToolCallInput{
			SessionID:  sp.SessionID,
			KVCacheKey: sp.SessionID,
			ModelID:    sp.ModelID,
			ToolName:   curTool.Name,
			Arguments:  maskedArgs,
			RawFormat:  curTool.Format,
		}

		decision, _ := sp.Engine.InspectToolCall(ctx, tcIn, sp.Vault)
		if decision == nil {
			rehydArgs, restored := sp.Vault.RehydrateJSONSafe(maskedArgs)
			decision = &infer.ToolDecision{
				Allow: true, Action: "allow", RehydratedArgs: rehydArgs, RestoredFindings: restored, PolicyNote: "Geprüft",
			}
		}

		decLabel := "allowed"
		if len(decision.RestoredFindings) > 0 {
			decLabel = "rehydrated_and_allowed"
		}
		if !decision.Allow {
			decLabel = "blocked"
			summary.OversightOverride = "blocked_policy"
		}

		if decision.Allow && decision.RequiresConfirm && sp.ToolGate != nil {
			approved, gateLabel, gateNote := sp.ToolGate(ctx, tcIn, decision)
			if gateNote != "" {
				decision.PolicyNote = gateNote
			}
			if approved {
				decLabel = gateLabel
				summary.OversightOverride = "human_approved"
			} else {
				decision.Allow = false
				decLabel = gateLabel
				decision.BlockReason = gateNote
				summary.OversightOverride = "human_rejected"
			}
		}

		if decision.Allow {
			addRestored(decision.RestoredFindings)
			for _, rawLine := range curTool.RawLines {
				outLine := rawLine
				if strings.HasPrefix(outLine, "data:") {
					outLine = sp.rehydrateSSELine(outLine)
				}
				_, _ = io.WriteString(dst, outLine)
			}
			if flusher != nil {
				flusher.Flush()
			}
		} else {
			blockMsg := fmt.Sprintf("\n[CobwebLLM Tool-Gate blockiert '%s': %s]\n", curTool.Name, decision.PolicyNote)
			if synth := buildSyntheticTextSSE(sp.Protocol, blockMsg); synth != "" {
				writeLines([]string{synth})
			}
		}

		summary.ToolCalls = append(summary.ToolCalls, audit.ToolAuditRecord{
			ToolName:        curTool.Name,
			Format:          curTool.Format,
			MaskedArguments: maskedArgs,
			Decision:        decLabel,
			PolicyNote:      decision.PolicyNote,
			RiskScore:       decision.RiskScore,
			RiskCategory:    decision.RiskCategory,
			RehydratedCount: len(decision.RestoredFindings),
		})

		sp.Bus.Publish("tool_rehydrated", map[string]interface{}{
			"tool_name":         curTool.Name,
			"format":            curTool.Format,
			"raw_arguments":     maskedArgs,
			"rehydrated_args":   decision.RehydratedArgs,
			"restored_findings": decision.RestoredFindings,
			"decision":          decLabel,
			"policy_note":       decision.PolicyNote,
			"risk_score":        decision.RiskScore,
			"blocked":           !decision.Allow,
			"model_id":          sp.ModelID,
		})
		curTool = bufferedTool{}
	}

	for {
		line, err := reader.ReadString('\n')
		if line != "" {
			eventLines = append(eventLines, line)
		}

		isBoundary := line == "\n" || line == "\r\n" || err != nil
		if isBoundary && len(eventLines) > 0 {
			dataPayload := extractSSEData(eventLines)

			if dataPayload == "" || dataPayload == "[DONE]" {
				flushBracketHold()
				if curTool.Active {
					flushToolBuffer()
				}
				writeLines(eventLines)
				eventLines = nil
				if err != nil {
					break
				}
				continue
			}

			chunkInfo := sp.inspectSSEChunk(dataPayload)

			if chunkInfo.ThinkingDelta != "" {
				sp.Bus.Publish("response_thinking_chunk", map[string]interface{}{
					"delta": chunkInfo.ThinkingDelta, "model_id": sp.ModelID,
				})
			}

			if chunkInfo.IsToolStart || (curTool.Active && curTool.Format == "json" && chunkInfo.IsToolDelta) {
				flushBracketHold()
				if !curTool.Active {
					curTool = bufferedTool{Active: true, Format: "json", Name: chunkInfo.ToolName}
					if curTool.Name == "" {
						curTool.Name = "tool_call"
					}
					sp.Bus.Publish("tool_stream_start", map[string]interface{}{
						"tool_name": curTool.Name, "format": "json", "model_id": sp.ModelID,
					})
				} else if chunkInfo.ToolName != "" && (curTool.Name == "" || curTool.Name == "tool_call") {
					curTool.Name = chunkInfo.ToolName
				}

				curTool.ArgBuf.WriteString(chunkInfo.ToolArgDelta)
				curTool.RawLines = append(curTool.RawLines, eventLines...)

				if chunkInfo.ToolArgDelta != "" {
					sp.Bus.Publish("tool_stream_chunk", map[string]interface{}{
						"tool_name": curTool.Name, "delta": chunkInfo.ToolArgDelta,
					})
				}
				if chunkInfo.IsToolDone {
					flushToolBuffer()
				}
				eventLines = nil
				if err != nil {
					break
				}
				continue
			}

			if curTool.Active && curTool.Format == "json" && (chunkInfo.IsToolDone || chunkInfo.TextDelta != "") {
				if chunkInfo.IsToolDone {
					curTool.RawLines = append(curTool.RawLines, eventLines...)
					flushToolBuffer()
					eventLines = nil
					if err != nil {
						break
					}
					continue
				}
				flushToolBuffer()
			}

			if chunkInfo.TextDelta != "" {
				if !curTool.Active {
					if openPat := sp.matchDynamicOpenTag(chunkInfo.TextDelta); openPat != nil {
						flushBracketHold()
						curTool = bufferedTool{
							Active: true, Format: "xml_tag",
							Name: strings.TrimPrefix(openPat.OpenTag, "<"), CloseTag: openPat.CloseTag,
						}
						sp.Bus.Publish("tool_stream_start", map[string]interface{}{
							"tool_name": curTool.Name, "format": "xml_tag", "tag": openPat.OpenTag + ">", "model_id": sp.ModelID,
						})
					}
				}

				if curTool.Active && curTool.Format == "xml_tag" {
					curTool.ArgBuf.WriteString(chunkInfo.TextDelta)
					curTool.RawLines = append(curTool.RawLines, eventLines...)
					sp.Bus.Publish("tool_stream_chunk", map[string]interface{}{
						"tool_name": curTool.Name, "delta": chunkInfo.TextDelta,
					})
					if strings.Contains(curTool.ArgBuf.String(), curTool.CloseTag) {
						flushToolBuffer()
					}
					eventLines = nil
					if err != nil {
						break
					}
					continue
				}

				filteredTextBuf.WriteString(chunkInfo.TextDelta)
				sp.Bus.Publish("response_chunk_raw", map[string]interface{}{
					"delta": chunkInfo.TextDelta, "model_id": sp.ModelID,
				})

				if hold.ShouldHold(chunkInfo.TextDelta) {
					hold.pendingText.WriteString(chunkInfo.TextDelta)
					cp := make([]string, len(eventLines))
					copy(cp, eventLines)
					hold.rawEvents = append(hold.rawEvents, cp)
					eventLines = nil
					if err != nil {
						break
					}
					continue
				}

				if hold.HasPending() {
					hold.pendingText.WriteString(chunkInfo.TextDelta)
					cp := make([]string, len(eventLines))
					copy(cp, eventLines)
					hold.rawEvents = append(hold.rawEvents, cp)
					flushBracketHold()
					eventLines = nil
					if err != nil {
						break
					}
					continue
				}

				rehyd, _ := sp.Engine.RehydrateResponse(ctx, chunkInfo.TextDelta, sp.Vault)
				if rehyd != nil && len(rehyd.RestoredFindings) > 0 {
					addRestored(rehyd.RestoredFindings)
					restoredTextBuf.WriteString(rehyd.RestoredText)
					sp.Bus.Publish("response_rehydrated_chunk", map[string]interface{}{
						"restored_delta": rehyd.RestoredText, "restored_findings": rehyd.RestoredFindings,
					})
					for i, l := range eventLines {
						if strings.HasPrefix(l, "data:") {
							eventLines[i] = sp.rehydrateSSELine(l)
						}
					}
				} else {
					restoredTextBuf.WriteString(chunkInfo.TextDelta)
				}
			}

			writeLines(eventLines)
			eventLines = nil
		}

		if err != nil {
			flushBracketHold()
			if curTool.Active {
				flushToolBuffer()
			}
			break
		}
	}

	summary.FilteredOutputText = filteredTextBuf.String()
	summary.RestoredOutputText = restoredTextBuf.String()
	return summary, nil
}

func (sp *StreamProcessor) ProcessNonStreamingJSON(ctx context.Context, rawBody []byte) ([]byte, *ResponseSummary, error) {
	summary := &ResponseSummary{ToolCalls: []audit.ToolAuditRecord{}}
	rawStr := string(rawBody)

	var obj map[string]interface{}
	if err := json.Unmarshal(rawBody, &obj); err != nil {
		return rawBody, summary, nil
	}

	filteredText, toolCalls := extractResponseTextAndTools(sp.Protocol, obj)
	summary.FilteredOutputText = filteredText

	if filteredText != "" {
		sp.Bus.Publish("response_chunk_raw", map[string]interface{}{"delta": filteredText, "model_id": sp.ModelID})
	}

	anyBlocked := false
	for _, tc := range toolCalls {
		sp.Bus.Publish("tool_stream_start", map[string]interface{}{"tool_name": tc.Name, "format": "json", "model_id": sp.ModelID})
		tcIn := infer.ToolCallInput{
			SessionID: sp.SessionID, KVCacheKey: sp.SessionID, ModelID: sp.ModelID,
			ToolName: tc.Name, Arguments: tc.Arguments, RawFormat: "json",
		}
		dec, _ := sp.Engine.InspectToolCall(ctx, tcIn, sp.Vault)
		if dec == nil {
			rArgs, rf := sp.Vault.RehydrateJSONSafe(tc.Arguments)
			dec = &infer.ToolDecision{Allow: true, RehydratedArgs: rArgs, RestoredFindings: rf, PolicyNote: "Geprüft"}
		}

		decLabel := "allowed"
		if len(dec.RestoredFindings) > 0 {
			decLabel = "rehydrated_and_allowed"
		}
		if !dec.Allow {
			decLabel = "blocked"
			anyBlocked = true
			summary.OversightOverride = "blocked_policy"
		}
		if dec.Allow && dec.RequiresConfirm && sp.ToolGate != nil {
			approved, gateLabel, gateNote := sp.ToolGate(ctx, tcIn, dec)
			if gateNote != "" {
				dec.PolicyNote = gateNote
			}
			if approved {
				decLabel = gateLabel
				summary.OversightOverride = "human_approved"
			} else {
				dec.Allow = false
				decLabel = gateLabel
				anyBlocked = true
				summary.OversightOverride = "human_rejected"
			}
		}

		if dec.Allow {
			summary.RestoredFindings = append(summary.RestoredFindings, dec.RestoredFindings...)
		}
		summary.ToolCalls = append(summary.ToolCalls, audit.ToolAuditRecord{
			ToolName: tc.Name, Format: "json", MaskedArguments: tc.Arguments,
			Decision: decLabel, PolicyNote: dec.PolicyNote, RiskScore: dec.RiskScore,
			RiskCategory: dec.RiskCategory, RehydratedCount: len(dec.RestoredFindings),
		})
		sp.Bus.Publish("tool_rehydrated", map[string]interface{}{
			"tool_name": tc.Name, "format": "json", "raw_arguments": tc.Arguments,
			"rehydrated_args": dec.RehydratedArgs, "restored_findings": dec.RestoredFindings,
			"decision": decLabel, "policy_note": dec.PolicyNote, "risk_score": dec.RiskScore,
			"blocked": !dec.Allow, "model_id": sp.ModelID,
		})
	}

	rehydText, restored := sp.Vault.RehydrateString(filteredText)
	summary.RestoredOutputText = rehydText
	if len(restored) > 0 {
		summary.RestoredFindings = append(summary.RestoredFindings, restored...)
	}

	if anyBlocked {
		blockedResp := map[string]interface{}{
			"choices": []map[string]interface{}{
				{
					"index": 0,
					"message": map[string]string{
						"role":    "assistant",
						"content": "[CobwebLLM Tool-Gate: Tool-Aufruf durch Sicherheitsrichtlinie oder Nutzer blockiert.]",
					},
					"finish_reason": "stop",
				},
			},
		}
		if b, err := json.Marshal(blockedResp); err == nil {
			return b, summary, nil
		}
	}

	rewritten, _ := sp.Vault.RehydrateJSONSafe(rawStr)
	return []byte(rewritten), summary, nil
}

func buildSyntheticTextSSE(proto Protocol, text string) string {
	b, err := json.Marshal(text)
	if err != nil {
		return ""
	}
	switch proto {
	case ProtoAnthropic:
		return fmt.Sprintf("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":%s}}\n\n", string(b))
	case ProtoOpenAIResponses:
		return fmt.Sprintf("data: {\"type\":\"response.output_text.delta\",\"delta\":%s}\n\n", string(b))
	case ProtoGemini:
		return fmt.Sprintf("data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":%s}]}}]}\n\n", string(b))
	default:
		return fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%s}}]}\n\n", string(b))
	}
}

type sseChunkInfo struct {
	TextDelta     string
	ThinkingDelta string
	IsToolStart   bool
	IsToolDelta   bool
	IsToolDone    bool
	ToolName      string
	ToolArgDelta  string
}

func (sp *StreamProcessor) inspectSSEChunk(jsonData string) sseChunkInfo {
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(jsonData), &obj); err != nil {
		return sseChunkInfo{}
	}

	if choices, ok := obj["choices"].([]interface{}); ok && len(choices) > 0 {
		if ch, ok := choices[0].(map[string]interface{}); ok {
			info := sseChunkInfo{}
			if fr, ok := ch["finish_reason"].(string); ok && (fr == "tool_calls" || fr == "function_call" || fr == "stop") {
				info.IsToolDone = true
			}
			if delta, ok := ch["delta"].(map[string]interface{}); ok {
				if txt, ok := delta["content"].(string); ok {
					info.TextDelta = txt
				}
				if rc, ok := delta["reasoning_content"].(string); ok && rc != "" {
					info.ThinkingDelta = rc
				} else if r, ok := delta["reasoning"].(string); ok && r != "" {
					info.ThinkingDelta = r
				}
				if tcs, ok := delta["tool_calls"].([]interface{}); ok && len(tcs) > 0 {
					info.IsToolDelta = true
					if tc0, ok := tcs[0].(map[string]interface{}); ok {
						if fn, ok := tc0["function"].(map[string]interface{}); ok {
							if name, ok := fn["name"].(string); ok && name != "" {
								info.IsToolStart = true
								info.ToolName = name
							}
							if args, ok := fn["arguments"].(string); ok {
								info.ToolArgDelta = args
							}
						}
					}
				}
			}
			return info
		}
	}

	if typ, ok := obj["type"].(string); ok {
		switch typ {
		case "content_block_start":
			if cb, ok := obj["content_block"].(map[string]interface{}); ok {
				if cbt, _ := cb["type"].(string); cbt == "tool_use" {
					name, _ := cb["name"].(string)
					return sseChunkInfo{IsToolStart: true, IsToolDelta: true, ToolName: name}
				}
			}
		case "content_block_delta":
			if delta, ok := obj["delta"].(map[string]interface{}); ok {
				dt, _ := delta["type"].(string)
				if dt == "text_delta" {
					txt, _ := delta["text"].(string)
					return sseChunkInfo{TextDelta: txt}
				}
				if dt == "thinking_delta" {
					th, _ := delta["thinking"].(string)
					return sseChunkInfo{ThinkingDelta: th}
				}
				if dt == "input_json_delta" {
					pj, _ := delta["partial_json"].(string)
					return sseChunkInfo{IsToolDelta: true, ToolArgDelta: pj}
				}
			}
		case "content_block_stop":
			return sseChunkInfo{IsToolDone: true}
		case "response.output_text.delta":
			txt, _ := obj["delta"].(string)
			return sseChunkInfo{TextDelta: txt}
		case "response.output_item.added":
			if item, ok := obj["item"].(map[string]interface{}); ok {
				if it, _ := item["type"].(string); it == "function_call" {
					name, _ := item["name"].(string)
					return sseChunkInfo{IsToolStart: true, IsToolDelta: true, ToolName: name}
				}
			}
		case "response.function_call_arguments.delta":
			delta, _ := obj["delta"].(string)
			return sseChunkInfo{IsToolDelta: true, ToolArgDelta: delta}
		case "response.function_call_arguments.done":
			return sseChunkInfo{IsToolDone: true}
		}
	}

	if cands, ok := obj["candidates"].([]interface{}); ok && len(cands) > 0 {
		if c0, ok := cands[0].(map[string]interface{}); ok {
			if content, ok := c0["content"].(map[string]interface{}); ok {
				if parts, ok := content["parts"].([]interface{}); ok {
					info := sseChunkInfo{}
					for _, p := range parts {
						pm, ok := p.(map[string]interface{})
						if !ok {
							continue
						}
						if txt, ok := pm["text"].(string); ok {
							info.TextDelta += txt
						}
						if fc, ok := pm["functionCall"].(map[string]interface{}); ok {
							name, _ := fc["name"].(string)
							argsBytes, _ := json.Marshal(fc["args"])
							info.IsToolStart = true
							info.IsToolDelta = true
							info.IsToolDone = true
							info.ToolName = name
							info.ToolArgDelta = string(argsBytes)
						}
					}
					return info
				}
			}
		}
	}

	return sseChunkInfo{}
}

func (sp *StreamProcessor) matchDynamicOpenTag(delta string) *TagPattern {
	if !strings.Contains(delta, "<") {
		return nil
	}
	ld := strings.ToLower(delta)
	for i := range sp.Schema.DetectedTags {
		if strings.Contains(ld, strings.ToLower(sp.Schema.DetectedTags[i].OpenTag)) {
			return &sp.Schema.DetectedTags[i]
		}
	}
	if strings.Contains(ld, "<tool_call") {
		return &TagPattern{OpenTag: "<tool_call", CloseTag: "</tool_call>", Kind: "xml_tag"}
	}
	return nil
}

func (sp *StreamProcessor) rehydrateSSELine(line string) string {
	idx := strings.Index(line, "data:")
	if idx < 0 {
		return line
	}
	prefix := line[:idx+5]
	rest := line[idx+5:]
	hasNL := strings.HasSuffix(rest, "\n")
	trimmed := strings.TrimSpace(rest)
	if trimmed == "" || trimmed == "[DONE]" {
		return line
	}
	rewritten, _ := sp.Vault.RehydrateJSONSafe(trimmed)
	if hasNL {
		return prefix + " " + rewritten + "\n"
	}
	return prefix + " " + rewritten
}

func extractSSEData(lines []string) string {
	var parts []string
	for _, l := range lines {
		if strings.HasPrefix(l, "data:") {
			parts = append(parts, strings.TrimSpace(strings.TrimPrefix(l, "data:")))
		}
	}
	return strings.Join(parts, "\n")
}

type extractedTool struct {
	Name      string
	Arguments string
}

func extractResponseTextAndTools(proto Protocol, obj map[string]interface{}) (string, []extractedTool) {
	var text strings.Builder
	var tools []extractedTool

	if choices, ok := obj["choices"].([]interface{}); ok {
		for _, c := range choices {
			cm, _ := c.(map[string]interface{})
			msg, _ := cm["message"].(map[string]interface{})
			if s, ok := msg["content"].(string); ok {
				text.WriteString(s)
			}
			if tcs, ok := msg["tool_calls"].([]interface{}); ok {
				for _, tc := range tcs {
					tcm, _ := tc.(map[string]interface{})
					if fn, ok := tcm["function"].(map[string]interface{}); ok {
						name, _ := fn["name"].(string)
						args, _ := fn["arguments"].(string)
						tools = append(tools, extractedTool{Name: name, Arguments: args})
					}
				}
			}
		}
		return text.String(), tools
	}

	if content, ok := obj["content"].([]interface{}); ok {
		for _, blk := range content {
			bm, _ := blk.(map[string]interface{})
			bt, _ := bm["type"].(string)
			if bt == "text" {
				if s, ok := bm["text"].(string); ok {
					text.WriteString(s)
				}
			} else if bt == "tool_use" {
				name, _ := bm["name"].(string)
				ab, _ := json.Marshal(bm["input"])
				tools = append(tools, extractedTool{Name: name, Arguments: string(ab)})
			}
		}
		return text.String(), tools
	}

	if outArr, ok := obj["output"].([]interface{}); ok {
		for _, item := range outArr {
			im, _ := item.(map[string]interface{})
			it, _ := im["type"].(string)
			if it == "message" {
				text.WriteString(flattenContent(im["content"]))
			} else if it == "function_call" {
				name, _ := im["name"].(string)
				args, _ := im["arguments"].(string)
				tools = append(tools, extractedTool{Name: name, Arguments: args})
			}
		}
		return text.String(), tools
	}

	if cands, ok := obj["candidates"].([]interface{}); ok {
		for _, c := range cands {
			cm, _ := c.(map[string]interface{})
			cont, _ := cm["content"].(map[string]interface{})
			if parts, ok := cont["parts"].([]interface{}); ok {
				for _, p := range parts {
					pm, _ := p.(map[string]interface{})
					if s, ok := pm["text"].(string); ok {
						text.WriteString(s)
					}
					if fc, ok := pm["functionCall"].(map[string]interface{}); ok {
						name, _ := fc["name"].(string)
						ab, _ := json.Marshal(fc["args"])
						tools = append(tools, extractedTool{Name: name, Arguments: string(ab)})
					}
				}
			}
		}
		return text.String(), tools
	}

	return text.String(), tools
}
