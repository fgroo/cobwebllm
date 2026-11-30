package cache

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

type Stats struct {
	RawParagraphs   int   `json:"raw_paragraphs"`
	TotalBlocks     int   `json:"total_blocks"`
	CachedBlocks    int   `json:"cached_blocks"`
	FastPathBlocks  int   `json:"fast_path_blocks"`
	EvaluatedBlocks int   `json:"evaluated_blocks"`
	PreScanHits     int   `json:"prescan_hits"`
	FilterMs        int64 `json:"filter_ms"`
}

type BlockInput struct {
	SessionID          string
	KVCacheKey         string
	Role               string
	Text               string
	UntrustedToolInput bool
}

type BlockOutput struct {
	FilteredText  string
	Findings      []Finding
	Blocked       bool
	BlockReason   string
	Action        string
	RiskScore     float64
	RiskCategory  string
	EngineName    string
	PreScanHits   int
	UsedFallback  bool
	FallbackError string
}

type BatchEvaluator func(ctx context.Context, uncached []BlockInput, vault *TokenVault) ([]*BlockOutput, error)

type cacheValue struct {
	FilteredText string
	Findings     []Finding
	EngineName   string
}

type lruItem struct {
	key string
	val cacheValue
}

type ramLRU struct {
	mu      sync.Mutex
	maxSize int
	ll      *list.List
	items   map[string]*list.Element
}

func newRAMLRU(maxSize int) *ramLRU {
	if maxSize <= 0 {
		maxSize = 3072
	}
	return &ramLRU{
		maxSize: maxSize,
		ll:      list.New(),
		items:   make(map[string]*list.Element, maxSize),
	}
}

func (c *ramLRU) Get(key string) (cacheValue, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*lruItem).val, true
	}
	return cacheValue{}, false
}

func (c *ramLRU) Put(key string, val cacheValue) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		el.Value.(*lruItem).val = val
		c.ll.MoveToFront(el)
		return
	}
	el := c.ll.PushFront(&lruItem{key: key, val: val})
	c.items[key] = el
	if c.ll.Len() > c.maxSize {
		oldest := c.ll.Back()
		if oldest != nil {
			c.ll.Remove(oldest)
			delete(c.items, oldest.Value.(*lruItem).key)
		}
	}
}

func (c *ramLRU) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ll.Init()
	c.items = make(map[string]*list.Element, c.maxSize)
}

func (c *ramLRU) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

type Manager struct {
	lru                 *ramLRU
	coalesceTargetChars int
	encoderMaxChars     int
	decoderMaxChars     int
}

func NewManager(maxEntries int) *Manager {
	return &Manager{
		lru:                 newRAMLRU(maxEntries),
		coalesceTargetChars: 700,
		encoderMaxChars:     1000,
		decoderMaxChars:     4000,
	}
}

func (m *Manager) Clear()   { m.lru.Clear() }
func (m *Manager) Len() int { return m.lru.Len() }

type pendingBlock struct {
	msgIdx   int
	segIdx   int
	cacheKey string
	input    BlockInput
}

func (m *Manager) ProcessBatch(
	ctx context.Context,
	policyVer string,
	supportsLongCtx bool,
	inputs []BlockInput,
	vault *TokenVault,
	eval BatchEvaluator,
) ([]*BlockOutput, Stats, error) {

	start := time.Now()
	stats := Stats{}

	type msgPlan struct {
		done      bool
		result    *BlockOutput
		msgKey    string
		segments  []textSegment
		segResult []*BlockOutput
	}

	plans := make([]msgPlan, len(inputs))
	var pending []pendingBlock

	for i, in := range inputs {
		if strings.TrimSpace(in.Text) == "" {
			plans[i] = msgPlan{
				done:   true,
				result: &BlockOutput{FilteredText: in.Text, Action: "allow", EngineName: policyVer},
			}
			continue
		}

		roleLow := strings.ToLower(strings.TrimSpace(in.Role))
		if roleLow == "assistant" || roleLow == "model" {
			stats.TotalBlocks++
			stats.FastPathBlocks++
			masked, found := vault.MaskKnownOriginals(in.Text)
			plans[i] = msgPlan{
				done: true,
				result: &BlockOutput{
					FilteredText: masked,
					Findings:     found,
					Action:       "allow",
					EngineName:   "vault-fast-path",
				},
			}
			continue
		}

		msgKey := makeCacheKey(in.SessionID, policyVer, roleLow, in.Text)
		if hit, ok := m.lru.Get(msgKey); ok {
			stats.TotalBlocks++
			stats.CachedBlocks++
			plans[i] = msgPlan{
				done: true,
				result: &BlockOutput{
					FilteredText: hit.FilteredText,
					Findings:     hit.Findings,
					Action:       "allow",
					EngineName:   hit.EngineName + " (cache)",
				},
			}
			continue
		}

		segs, rawParaCount := coalesceSegments(in.Text, m.coalesceTargetChars, m.encoderMaxChars, m.decoderMaxChars, supportsLongCtx)
		stats.RawParagraphs += rawParaCount

		p := msgPlan{
			msgKey:    msgKey,
			segments:  segs,
			segResult: make([]*BlockOutput, len(segs)),
		}
		for j, seg := range segs {
			if strings.TrimSpace(seg.text) == "" {
				p.segResult[j] = &BlockOutput{FilteredText: seg.text, Action: "allow", EngineName: policyVer}
				continue
			}
			stats.TotalBlocks++
			segKey := makeCacheKey(in.SessionID, policyVer, roleLow+":blk", seg.text)
			if hit, ok := m.lru.Get(segKey); ok {
				stats.CachedBlocks++
				p.segResult[j] = &BlockOutput{
					FilteredText: hit.FilteredText,
					Findings:     hit.Findings,
					Action:       "allow",
					EngineName:   hit.EngineName + " (cache)",
				}
				continue
			}
			stats.EvaluatedBlocks++
			sub := in
			sub.Text = seg.text
			pending = append(pending, pendingBlock{
				msgIdx:   i,
				segIdx:   j,
				cacheKey: segKey,
				input:    sub,
			})
		}
		plans[i] = p
	}

	if len(pending) > 0 {
		batchIn := make([]BlockInput, len(pending))
		for k, pb := range pending {
			batchIn[k] = pb.input
		}
		batchOut, err := eval(ctx, batchIn, vault)
		if err != nil {
			stats.FilterMs = time.Since(start).Milliseconds()
			return nil, stats, err
		}
		for k, pb := range pending {
			res := batchOut[k]
			plans[pb.msgIdx].segResult[pb.segIdx] = res
			if res != nil {
				stats.PreScanHits += res.PreScanHits
				if !res.Blocked && !res.UsedFallback {
					m.lru.Put(pb.cacheKey, cacheValue{
						FilteredText: res.FilteredText,
						Findings:     res.Findings,
						EngineName:   res.EngineName,
					})
				}
			}
		}
	}

	out := make([]*BlockOutput, len(inputs))
	for i := range plans {
		if plans[i].done {
			out[i] = plans[i].result
			continue
		}
		var sb strings.Builder
		var findings []Finding
		seenPH := make(map[string]bool)
		blocked := false
		blockReason := ""
		usedFallback := false
		fallbackErr := ""
		engineName := policyVer
		maxRisk := 0.0
		riskCat := ""
		preHits := 0

		for j, seg := range plans[i].segments {
			sr := plans[i].segResult[j]
			if sr != nil {
				sb.WriteString(sr.FilteredText)
				preHits += sr.PreScanHits
				if sr.Blocked {
					blocked = true
					if blockReason == "" {
						blockReason = sr.BlockReason
					}
				}
				if sr.UsedFallback {
					usedFallback = true
					if fallbackErr == "" {
						fallbackErr = sr.FallbackError
					}
				}
				if sr.RiskScore > maxRisk {
					maxRisk = sr.RiskScore
					riskCat = sr.RiskCategory
				}
				if sr.EngineName != "" && !strings.HasSuffix(sr.EngineName, "(cache)") {
					engineName = sr.EngineName
				}
				for _, f := range sr.Findings {
					if !seenPH[f.Placeholder] {
						seenPH[f.Placeholder] = true
						findings = append(findings, f)
					}
				}
			} else {
				sb.WriteString(seg.text)
			}
			sb.WriteString(seg.sepAfter)
		}

		finalText := sb.String()
		action := "allow"
		if blocked {
			action = "block"
		} else if len(findings) > 0 {
			action = "mask"
		}

		res := &BlockOutput{
			FilteredText:  finalText,
			Findings:      findings,
			Blocked:       blocked,
			BlockReason:   blockReason,
			Action:        action,
			RiskScore:     maxRisk,
			RiskCategory:  riskCat,
			EngineName:    engineName,
			PreScanHits:   preHits,
			UsedFallback:  usedFallback,
			FallbackError: fallbackErr,
		}
		out[i] = res

		if !blocked && !usedFallback {
			m.lru.Put(plans[i].msgKey, cacheValue{
				FilteredText: finalText,
				Findings:     findings,
				EngineName:   engineName,
			})
		}
	}

	stats.FilterMs = time.Since(start).Milliseconds()
	return out, stats, nil
}

type textSegment struct {
	text     string
	sepAfter string
}

func coalesceSegments(text string, targetChars, encoderMax, decoderMax int, longCtx bool) ([]textSegment, int) {
	maxLimit := encoderMax
	if longCtx {
		maxLimit = decoderMax
		if targetChars < 1800 {
			targetChars = 1800
		}
	}

	if len(text) <= maxLimit && !strings.Contains(text, "\n\n") {
		return []textSegment{{text: text}}, 1
	}

	rawParas := strings.Split(text, "\n\n")
	rawCount := len(rawParas)

	var coalesced []textSegment
	var cur strings.Builder

	flushCur := func(sep string) {
		if cur.Len() == 0 {
			return
		}
		block := cur.String()
		cur.Reset()
		if len(block) <= maxLimit {
			coalesced = append(coalesced, textSegment{text: block, sepAfter: sep})
			return
		}
		subChunks := splitOversizedLossless(block, maxLimit)
		for k, sc := range subChunks {
			s := ""
			if k == len(subChunks)-1 {
				s = sep
			}
			coalesced = append(coalesced, textSegment{text: sc, sepAfter: s})
		}
	}

	for i, para := range rawParas {
		isLast := i == len(rawParas)-1
		if cur.Len() == 0 {
			cur.WriteString(para)
		} else if cur.Len()+2+len(para) <= targetChars {
			cur.WriteString("\n\n")
			cur.WriteString(para)
		} else {
			flushCur("\n\n")
			cur.WriteString(para)
		}
		if isLast {
			flushCur("")
		}
	}

	return coalesced, rawCount
}

func splitOversizedLossless(s string, maxLen int) []string {
	if maxLen < 200 {
		maxLen = 200
	}
	var chunks []string
	rem := s
	for len(rem) > maxLen {
		cut := maxLen
		minSearch := int(float64(maxLen) * 0.65)
		if idx := strings.LastIndex(rem[:cut], "\n"); idx >= minSearch {
			cut = idx + 1
		} else if idx := strings.LastIndex(rem[:cut], " "); idx >= minSearch {
			cut = idx + 1
		}
		for cut > 0 && cut < len(rem) && (rem[cut]&0xC0) == 0x80 {
			cut--
		}
		if cut == 0 {
			cut = maxLen
		}
		chunks = append(chunks, rem[:cut])
		rem = rem[cut:]
	}
	if len(rem) > 0 {
		chunks = append(chunks, rem)
	}
	return chunks
}

func makeCacheKey(sessionID, policyVer, role, text string) string {
	h := sha256.New()
	h.Write([]byte(sessionID))
	h.Write([]byte{0})
	h.Write([]byte(policyVer))
	h.Write([]byte{0})
	h.Write([]byte(role))
	h.Write([]byte{0})
	h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))
}
