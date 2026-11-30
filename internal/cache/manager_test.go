package cache

import (
	"context"
	"strings"
	"testing"
)

// The cache must serve an identical request from the LRU instead of evaluating it again: same
// filtered result, engine name marked as a cache hit, and the evaluator called only once.
func TestProcessBatchServesIdenticalRequestsFromCache(t *testing.T) {
	mgr := NewManager(64)
	calls := 0
	eval := func(ctx context.Context, uncached []BlockInput, vault *TokenVault) ([]*BlockOutput, error) {
		calls++
		out := make([]*BlockOutput, len(uncached))
		for i, b := range uncached {
			out[i] = &BlockOutput{
				FilteredText: strings.ReplaceAll(b.Text, "anna@beispiel.de", "[PII_EMAIL_x]"),
				Findings:     []Finding{{Category: "PII_EMAIL", Placeholder: "[PII_EMAIL_x]"}},
				Action:       "allow",
				EngineName:   "test-engine",
			}
		}
		return out, nil
	}
	in := []BlockInput{{SessionID: "s1", Role: "user", Text: "Schreib an anna@beispiel.de zurueck"}}

	r1, s1, err := mgr.ProcessBatch(context.Background(), "policy1", false, in, nil, eval)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if calls != 1 {
		t.Fatalf("evaluator called %d times on the first run, want 1", calls)
	}
	if s1.CachedBlocks != 0 || s1.EvaluatedBlocks != 1 {
		t.Errorf("first stats = %+v, want one evaluated block, none cached", s1)
	}

	r2, s2, err := mgr.ProcessBatch(context.Background(), "policy1", false, in, nil, eval)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if calls != 1 {
		t.Errorf("evaluator called %d times after the identical second run — the cache did not hit", calls)
	}
	if s2.CachedBlocks != 1 {
		t.Errorf("second stats = %+v, want the block served from cache", s2)
	}
	if !strings.HasSuffix(r2[0].EngineName, "(cache)") {
		t.Errorf("second engine name = %q, want the cache marker", r2[0].EngineName)
	}
	if r2[0].FilteredText != r1[0].FilteredText || len(r2[0].Findings) != len(r1[0].Findings) {
		t.Errorf("cached result differs: %q vs %q", r2[0].FilteredText, r1[0].FilteredText)
	}

	// A different text is a miss again; and Clear() forgets everything.
	if _, s3, _ := mgr.ProcessBatch(context.Background(), "policy1", false, []BlockInput{{SessionID: "s1", Role: "user", Text: "anders"}}, nil, eval); s3.CachedBlocks != 0 {
		t.Errorf("a different request was served from cache: %+v", s3)
	}
	mgr.Clear()
	callsBefore := calls
	if _, s4, _ := mgr.ProcessBatch(context.Background(), "policy1", false, in, nil, eval); s4.CachedBlocks != 0 || calls != callsBefore+1 {
		t.Errorf("after Clear() the cache still served: %+v, evaluator calls %d -> %d", s4, callsBefore, calls)
	}
}

// The cache key is (session, policy version, role, text): a different policy version or session
// must miss, because the result was produced under different rules.
func TestProcessBatchDistinguishesPolicyAndSession(t *testing.T) {
	mgr := NewManager(64)
	calls := 0
	eval := func(ctx context.Context, uncached []BlockInput, vault *TokenVault) ([]*BlockOutput, error) {
		calls++
		out := make([]*BlockOutput, len(uncached))
		for i, b := range uncached {
			out[i] = &BlockOutput{FilteredText: b.Text, Action: "allow", EngineName: "test-engine"}
		}
		return out, nil
	}
	in := []BlockInput{{SessionID: "s1", Role: "user", Text: "gleich"}}
	if _, stats, _ := mgr.ProcessBatch(context.Background(), "pol1", false, in, nil, eval); stats.CachedBlocks != 0 {
		t.Fatalf("first run cached: %+v", stats)
	}
	if _, stats, _ := mgr.ProcessBatch(context.Background(), "pol1", false, in, nil, eval); stats.CachedBlocks == 0 {
		t.Fatalf("identical run did not hit the cache")
	}
	if _, stats, _ := mgr.ProcessBatch(context.Background(), "pol2", false, in, nil, eval); stats.CachedBlocks != 0 {
		t.Errorf("a different policy version hit the cache: %+v", stats)
	}
	other := []BlockInput{{SessionID: "s2", Role: "user", Text: "gleich"}}
	if _, stats, _ := mgr.ProcessBatch(context.Background(), "pol1", false, other, nil, eval); stats.CachedBlocks != 0 {
		t.Errorf("a different session hit the cache: %+v", stats)
	}
	if calls != 3 {
		t.Errorf("evaluator called %d times, want 3 (the first run, then two misses)", calls)
	}
}
