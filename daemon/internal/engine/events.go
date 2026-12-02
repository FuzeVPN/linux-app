// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"sync"
	"time"
)

// eventBacklog is the number of recent events kept for clients that come
// back to waitEvent after handling the previous one.
const eventBacklog = 32

// event is one published event and its sequence number.
type event struct {
	Name string
	Seq  int64
}

// eventHub broadcasts connectivity events to long-polling clients.
//
// Events are numbered from 1 and the last eventBacklog are kept, so a client
// that passes the number of the last event it saw gets the ones published
// while it was busy, instead of losing them. epoch changes with every start
// of the service: numbers from another run mean nothing here.
type eventHub struct {
	epoch string

	mu      sync.Mutex
	seq     int64
	recent  []event // oldest first, at most eventBacklog
	waiters []chan event

	// beforeSend, when set by a test, runs in publish between taking the
	// waiters and sending to them.
	beforeSend func()
}

func newEventHub() *eventHub { return &eventHub{epoch: newEpoch()} }

func newEpoch() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b[:])
}

func (h *eventHub) publish(name string) {
	h.mu.Lock()
	h.seq++
	ev := event{Name: name, Seq: h.seq}
	if len(h.recent) == eventBacklog {
		copy(h.recent, h.recent[1:])
		h.recent = h.recent[:eventBacklog-1]
	}
	h.recent = append(h.recent, ev)
	waiters := h.waiters
	h.waiters = nil
	beforeSend := h.beforeSend
	h.mu.Unlock()
	if beforeSend != nil {
		beforeSend()
	}
	// Each channel has room for one event and leaves the list here, so
	// these sends never block.
	for _, w := range waiters {
		w <- ev
	}
}

// wait returns the next event, or "none" with the current sequence number
// when ctx ends first.
//
// When after is set and epoch is the hub's, an event already published
// after that number is returned at once: the oldest one still kept, which
// is the oldest kept event if after is older than all of them. Otherwise
// wait returns the next event published from now on. Clients that send
// neither (the earlier protocol) get exactly that.
func (h *eventHub) wait(ctx context.Context, after *int64, epoch string) event {
	ch := make(chan event, 1)
	h.mu.Lock()
	if after != nil && epoch == h.epoch {
		for _, ev := range h.recent {
			if ev.Seq > *after {
				h.mu.Unlock()
				return ev
			}
		}
	}
	h.waiters = append(h.waiters, ch)
	h.mu.Unlock()
	select {
	case ev := <-ch:
		return ev
	case <-ctx.Done():
		h.mu.Lock()
		taken := true
		for i, w := range h.waiters {
			if w == ch {
				h.waiters = append(h.waiters[:i], h.waiters[i+1:]...)
				taken = false
				break
			}
		}
		seq := h.seq
		h.mu.Unlock()
		if taken {
			// A publish took the channel and is about to send on it; that
			// send does not block. seq already counts its event, so
			// answering "none" with it would make the client skip that
			// event for good.
			return <-ch
		}
		return event{Name: "none", Seq: seq}
	}
}

// waitEventArgs are the optional arguments of system.waitEvent.
type waitEventArgs struct {
	After *int64 `json:"after"`
	Epoch string `json:"epoch"`
}

// waitEventResult is the answer of system.waitEvent.
type waitEventResult struct {
	Event string `json:"event"`
	Seq   int64  `json:"seq"`
	Epoch string `json:"epoch"`
}

// waitEvent answers system.waitEvent: the next event, or "none" after
// timeout.
func (h *eventHub) waitEvent(ctx context.Context, args waitEventArgs, timeout time.Duration) waitEventResult {
	wait, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ev := h.wait(wait, args.After, args.Epoch)
	return waitEventResult{Event: ev.Name, Seq: ev.Seq, Epoch: h.epoch}
}
