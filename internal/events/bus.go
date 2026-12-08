// Package events is an in-process pub/sub bus used to push live updates to the UI over SSE.
package events

import "sync"

type Message struct {
	Type string `json:"type"` // device | alert | event | discovery
	Data any    `json:"data"`
}

type Bus struct {
	mu   sync.Mutex
	subs map[chan Message]struct{}
}

func NewBus() *Bus { return &Bus{subs: map[chan Message]struct{}{}} }

func (b *Bus) Subscribe() chan Message {
	ch := make(chan Message, 64)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

func (b *Bus) Unsubscribe(ch chan Message) {
	b.mu.Lock()
	if _, ok := b.subs[ch]; ok {
		delete(b.subs, ch)
		close(ch)
	}
	b.mu.Unlock()
}

// Publish never blocks; slow subscribers miss messages.
func (b *Bus) Publish(m Message) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- m:
		default:
		}
	}
}
