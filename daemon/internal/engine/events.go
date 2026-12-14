// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"sync"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// eventBacklog is the number of recent events kept for clients that come
// back to waitEvent after handling the previous one.
const eventBacklog = 32

// event is one published event and its sequence number.
type event struct {
	Name string
	Seq  int64
}

// publication keeps only the two numbers needed to identify an echo to a
// waiting client. Neither the numbers nor a reference to the peer process
// belongs in the response.
type publication struct {
	event
	uid uint32
	pid int32
	// private events concern the account uid alone and are not handed to
	// the clients of another one (waitEvent).
	private bool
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
	recent  []publication // oldest first, at most eventBacklog
	waiters []chan publication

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
	h.publishFor(name, ipc.Caller{})
}

func (h *eventHub) publishFor(name string, caller ipc.Caller) {
	h.send(name, caller, false)
}

// publishPrivate publishes an event that only the clients of the account of
// caller receive.
func (h *eventHub) publishPrivate(name string, caller ipc.Caller) {
	h.send(name, caller, true)
}

func (h *eventHub) send(name string, caller ipc.Caller, private bool) {
	h.mu.Lock()
	h.seq++
	ev := publication{event: event{Name: name, Seq: h.seq}, uid: caller.UID, pid: caller.PID, private: private}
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
	return h.next(ctx, waitEventArgs{After: after, Epoch: epoch}).event
}

// next also supports a client synchronizing its view of the service. When
// that client has no usable cursor, return the current position immediately
// so it can read the state and then pick up changes made during the read.
// As before, a gap in the backlog is visible in the first sequence returned.
func (h *eventHub) next(ctx context.Context, args waitEventArgs) publication {
	h.mu.Lock()
	if args.Sync && (args.After == nil || args.Epoch != h.epoch || *args.After > h.seq) {
		seq := h.seq
		h.mu.Unlock()
		return publication{event: event{Name: "none", Seq: seq}}
	}
	if args.After != nil && args.Epoch == h.epoch {
		for _, ev := range h.recent {
			if ev.Seq > *args.After {
				h.mu.Unlock()
				return ev
			}
		}
	}
	ch := make(chan publication, 1)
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
		return publication{event: event{Name: "none", Seq: seq}}
	}
}

// waitEventArgs are the optional arguments of system.waitEvent.
type waitEventArgs struct {
	After *int64 `json:"after"`
	Epoch string `json:"epoch"`
	Sync  bool   `json:"sync"`
}

// waitEventResult is the answer of system.waitEvent.
type waitEventResult struct {
	Event string `json:"event"`
	Seq   int64  `json:"seq"`
	Epoch string `json:"epoch"`
	Own   *bool  `json:"own,omitempty"`
}

// waitEvent answers system.waitEvent. Only clients opting into sync receive
// the echo indicator. Service events and timeouts never belong to a client.
func (h *eventHub) waitEvent(ctx context.Context, caller ipc.Caller, args waitEventArgs, timeout time.Duration) waitEventResult {
	wait, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ev := h.next(wait, args)
	// An event of another account alone is skipped: the wait goes on after
	// it, within the same delay.
	for ev.private && ev.uid != caller.UID {
		seq := ev.Seq
		args.After, args.Epoch = &seq, h.epoch
		ev = h.next(wait, args)
	}
	result := waitEventResult{Event: ev.Name, Seq: ev.Seq, Epoch: h.epoch}
	if args.Sync {
		own := caller.PID > 0 && ev.pid == caller.PID && ev.uid == caller.UID
		result.Own = &own
	}
	return result
}
