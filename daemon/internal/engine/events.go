// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"sync"
)

// eventHub broadcasts connectivity events to long-polling clients.
type eventHub struct {
	mu      sync.Mutex
	waiters []chan string
}

func newEventHub() *eventHub { return &eventHub{} }

func (h *eventHub) publish(event string) {
	h.mu.Lock()
	waiters := h.waiters
	h.waiters = nil
	h.mu.Unlock()
	for _, w := range waiters {
		w <- event
	}
}

// wait returns the next event, or "none" when ctx ends first.
func (h *eventHub) wait(ctx context.Context) string {
	ch := make(chan string, 1)
	h.mu.Lock()
	h.waiters = append(h.waiters, ch)
	h.mu.Unlock()
	select {
	case event := <-ch:
		return event
	case <-ctx.Done():
		h.mu.Lock()
		for i, w := range h.waiters {
			if w == ch {
				h.waiters = append(h.waiters[:i], h.waiters[i+1:]...)
				break
			}
		}
		h.mu.Unlock()
		select {
		case event := <-ch:
			return event
		default:
			return "none"
		}
	}
}
