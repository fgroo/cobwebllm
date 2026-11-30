package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"cobwebllm/internal/events"
	"cobwebllm/internal/infer"
)

type gateDecision struct {
	Approved bool
	Note     string
}

type pendingGate struct {
	ID         string
	ToolName   string
	MaskedArgs string
	RiskScore  float64
	Reason     string
	Ch         chan gateDecision
}

type ToolGate struct {
	mu      sync.Mutex
	pending map[string]*pendingGate
	bus     *events.Bus
	timeout time.Duration
}

func NewToolGate(bus *events.Bus, timeout time.Duration) *ToolGate {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return &ToolGate{
		pending: make(map[string]*pendingGate),
		bus:     bus,
		timeout: timeout,
	}
}

func (g *ToolGate) RequestApproval(ctx context.Context, tc infer.ToolCallInput, dec *infer.ToolDecision) (bool, string, string) {
	id := newGateID()
	pg := &pendingGate{
		ID: id, ToolName: tc.ToolName, MaskedArgs: tc.Arguments,
		RiskScore: dec.RiskScore, Reason: dec.PolicyNote,
		Ch: make(chan gateDecision, 1),
	}

	g.mu.Lock()
	g.pending[id] = pg
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		delete(g.pending, id)
		g.mu.Unlock()
	}()

	g.bus.Publish("tool_gate_pending", map[string]interface{}{
		"gate_id":       id,
		"tool_name":     tc.ToolName,
		"masked_args":   tc.Arguments,
		"risk_score":    dec.RiskScore,
		"risk_category": dec.RiskCategory,
		"reason":        dec.PolicyNote,
		"timeout_sec":   int(g.timeout.Seconds()),
		"model_id":      tc.ModelID,
	})

	timer := time.NewTimer(g.timeout)
	defer timer.Stop()

	select {
	case res := <-pg.Ch:
		if res.Approved {
			note := res.Note
			if note == "" {
				note = "Vom Nutzer freigegeben (EU AI Act Art. 14)"
			}
			g.bus.Publish("tool_gate_resolved", map[string]interface{}{"gate_id": id, "approved": true, "note": note})
			return true, "human_approved", note
		}
		note := res.Note
		if note == "" {
			note = "Vom Nutzer blockiert (EU AI Act Art. 14)"
		}
		g.bus.Publish("tool_gate_resolved", map[string]interface{}{"gate_id": id, "approved": false, "note": note})
		return false, "human_rejected", note

	case <-timer.C:
		note := fmt.Sprintf("Keine Nutzer-Freigabe innerhalb %ds — sicher blockiert", int(g.timeout.Seconds()))
		g.bus.Publish("tool_gate_resolved", map[string]interface{}{"gate_id": id, "approved": false, "note": note})
		return false, "human_rejected", note

	case <-ctx.Done():
		return false, "human_rejected", "Verbindung abgebrochen"
	}
}

func (g *ToolGate) Decide(gateID string, approved bool, note string) bool {
	g.mu.Lock()
	pg, ok := g.pending[gateID]
	g.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case pg.Ch <- gateDecision{Approved: approved, Note: note}:
		return true
	default:
		return false
	}
}

func newGateID() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return "gate-" + hex.EncodeToString(b)
}
