// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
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
}

// eventView is the events one reader may see, numbered from 1 without a gap,
// and the last eventBacklog of them.
type eventView struct {
	seq    int64
	recent []publication // oldest first, at most eventBacklog
}

// add numbers ev as the next event of the view and keeps it.
func (v *eventView) add(ev publication) {
	v.seq++
	ev.Seq = v.seq
	if len(v.recent) == eventBacklog {
		copy(v.recent, v.recent[1:])
		v.recent = v.recent[:eventBacklog-1]
	}
	v.recent = append(v.recent, ev)
}

// eventWaiter is a reader waiting for its next event: the account reader, or
// the service itself when it is nil.
type eventWaiter struct {
	ch     chan publication
	reader *uint32
}

// eventHub broadcasts connectivity events to long-polling clients.
//
// Events are numbered from 1 and the last eventBacklog are kept, so a client
// that passes the number of the last event it saw gets the ones published
// while it was busy, instead of losing them. epoch changes with every start
// of the service: numbers from another run mean nothing here.
//
// The numbers and the events kept are those of each account: an event that
// concerns another account alone leaves no trace, neither a jump that would
// look like events lost nor a sign that this account did something.
type eventHub struct {
	epoch string

	mu sync.Mutex
	// eventView holds the public events: what the service itself sees, and
	// every account without an event of its own.
	eventView
	// own holds what an account sees from its first private event on.
	own     map[uint32]*eventView
	waiters []eventWaiter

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
	ev := publication{event: event{Name: name}, uid: caller.UID, pid: caller.PID}
	if private {
		own := h.own[caller.UID]
		if own == nil {
			own = &eventView{seq: h.seq, recent: slices.Clone(h.recent)}
			if h.own == nil {
				h.own = make(map[uint32]*eventView)
			}
			h.own[caller.UID] = own
		}
		own.add(ev)
	} else {
		h.eventView.add(ev)
		for _, own := range h.own {
			own.add(ev)
		}
	}
	var waiters, others []eventWaiter
	var news []publication // of each of waiters, numbered as it sees it
	for _, w := range h.waiters {
		if private && (w.reader == nil || *w.reader != caller.UID) {
			others = append(others, w)
			continue
		}
		view := h.view(w.reader)
		waiters, news = append(waiters, w), append(news, view.recent[len(view.recent)-1])
	}
	h.waiters = others
	beforeSend := h.beforeSend
	h.mu.Unlock()
	if beforeSend != nil {
		beforeSend()
	}
	// Each channel has room for one event and leaves the list here, so
	// these sends never block.
	for i, w := range waiters {
		w.ch <- news[i]
	}
}

// view returns the events reader sees (eventWaiter). h.mu must be held.
func (h *eventHub) view(reader *uint32) *eventView {
	if reader != nil {
		if own := h.own[*reader]; own != nil {
			return own
		}
	}
	return &h.eventView
}

// wait returns the next public event to the service itself, or "none" with
// the current sequence number when ctx ends first.
//
// When after is set and epoch is the hub's, an event already published
// after that number is returned at once: the oldest one still kept, which
// is the oldest kept event if after is older than all of them. Otherwise
// wait returns the next event published from now on. Clients that send
// neither (the earlier protocol) get exactly that.
func (h *eventHub) wait(ctx context.Context, after *int64, epoch string) event {
	return h.next(ctx, nil, waitEventArgs{After: after, Epoch: epoch}).event
}

// next is wait for reader (eventWaiter). It also supports a client synchronizing its view of the service. When
// that client has no usable cursor, return the current position immediately
// so it can read the state and then pick up changes made during the read.
// As before, a gap in the backlog is visible in the first sequence returned.
func (h *eventHub) next(ctx context.Context, reader *uint32, args waitEventArgs) publication {
	h.mu.Lock()
	view := h.view(reader)
	if args.Sync && (args.After == nil || args.Epoch != h.epoch || *args.After > view.seq) {
		seq := view.seq
		h.mu.Unlock()
		return publication{event: event{Name: "none", Seq: seq}}
	}
	if args.After != nil && args.Epoch == h.epoch {
		for _, ev := range view.recent {
			if ev.Seq > *args.After {
				h.mu.Unlock()
				return ev
			}
		}
	}
	ch := make(chan publication, 1)
	h.waiters = append(h.waiters, eventWaiter{ch, reader})
	h.mu.Unlock()
	select {
	case ev := <-ch:
		return ev
	case <-ctx.Done():
		h.mu.Lock()
		taken := true
		for i, w := range h.waiters {
			if w.ch == ch {
				h.waiters = append(h.waiters[:i], h.waiters[i+1:]...)
				taken = false
				break
			}
		}
		seq := h.view(reader).seq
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
	ev := h.next(wait, &caller.UID, args)
	result := waitEventResult{Event: ev.Name, Seq: ev.Seq, Epoch: h.epoch}
	if args.Sync {
		own := caller.PID > 0 && ev.pid == caller.PID && ev.uid == caller.UID
		result.Own = &own
	}
	return result
}
