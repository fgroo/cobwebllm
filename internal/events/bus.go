package events

import (
	"encoding/json"
	"sync"
	"time"
)

type Event struct {
	Type      string      `json:"type"`
	Timestamp string      `json:"timestamp"`
	Payload   interface{} `json:"payload"`
}

type Bus struct {
	mu          sync.RWMutex
	subscribers map[chan []byte]struct{}
	history     []Event
	maxHistory  int
}

func NewBus() *Bus {
	return &Bus{
		subscribers: make(map[chan []byte]struct{}),
		history:     make([]Event, 0, 64),
		maxHistory:  64,
	}
}

func (b *Bus) Publish(eventType string, payload interface{}) {
	ev := Event{
		Type:      eventType,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Payload:   payload,
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}

	b.mu.Lock()
	if eventType != "response_chunk_raw" && eventType != "tool_stream_chunk" {
		b.history = append(b.history, ev)
		if len(b.history) > b.maxHistory {
			b.history = b.history[len(b.history)-b.maxHistory:]
		}
	}
	for ch := range b.subscribers {
		select {
		case ch <- data:
		default:
		}
	}
	b.mu.Unlock()
}

func (b *Bus) Subscribe() (chan []byte, func()) {
	ch := make(chan []byte, 128)
	b.mu.Lock()
	b.subscribers[ch] = struct{}{}
	b.mu.Unlock()

	unsubscribe := func() {
		b.mu.Lock()
		if _, ok := b.subscribers[ch]; ok {
			delete(b.subscribers, ch)
			close(ch)
		}
		b.mu.Unlock()
	}
	return ch, unsubscribe
}

func (b *Bus) Recent() []Event {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]Event, len(b.history))
	copy(out, b.history)
	return out
}
