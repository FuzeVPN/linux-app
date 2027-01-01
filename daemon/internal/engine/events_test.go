// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

func eventsTestAfter(seq int64) *int64 { return &seq }

// eventsTestWait waits at most timeout; "none" means that nothing came.
func eventsTestWait(h *eventHub, after *int64, epoch string, timeout time.Duration) event {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return h.wait(ctx, after, epoch)
}

// eventsTestPublished counts the events published so far, those private to
// an account included.
func eventsTestPublished(e *Engine) int64 {
	e.events.mu.Lock()
	defer e.events.mu.Unlock()
	total := e.events.seq
	for _, own := range e.events.own {
		total += own.seq - e.events.seq
	}
	return total
}

// A client busy with the previous event (the interface awaits its handler
// before it waits again) must still get the events published meanwhile.
func TestEventHubReturnsEventsPublishedBetweenWaits(t *testing.T) {
	h := newEventHub()
	h.publish("systemResumed")
	first := eventsTestWait(h, eventsTestAfter(0), h.epoch, time.Second)
	if first.Name != "systemResumed" || first.Seq != 1 {
		t.Fatalf("first = %+v, want systemResumed #1", first)
	}
	// Published while nobody waits.
	h.publish("networkAvailable")
	h.publish("tunnelConnected")
	for _, want := range []event{{"networkAvailable", 2}, {"tunnelConnected", 3}} {
		got := eventsTestWait(h, eventsTestAfter(want.Seq-1), h.epoch, time.Second)
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
	// Up to date: wait for the next one.
	if got := eventsTestWait(h, eventsTestAfter(3), h.epoch, 50*time.Millisecond); got != (event{"none", 3}) {
		t.Fatalf("up to date: got %+v, want none #3", got)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		h.publish("networkAvailable")
	}()
	if got := eventsTestWait(h, eventsTestAfter(3), h.epoch, 5*time.Second); got != (event{"networkAvailable", 4}) {
		t.Fatalf("next: got %+v, want networkAvailable #4", got)
	}
}

// Numbers from another run of the service, or no number at all (clients of
// the earlier protocol), mean "wait for the next event".
func TestEventHubWaitsForTheNextEventWithoutAKnownPosition(t *testing.T) {
	h := newEventHub()
	h.publish("networkAvailable")
	if got := eventsTestWait(h, eventsTestAfter(0), "another-run", 50*time.Millisecond); got != (event{"none", 1}) {
		t.Fatalf("other epoch: got %+v, want none #1", got)
	}
	if got := eventsTestWait(h, nil, "", 50*time.Millisecond); got != (event{"none", 1}) {
		t.Fatalf("no position: got %+v, want none #1", got)
	}
	if got := eventsTestWait(h, nil, h.epoch, 50*time.Millisecond); got != (event{"none", 1}) {
		t.Fatalf("epoch without position: got %+v, want none #1", got)
	}
	go func() {
		// Without a position, only an event published during the wait counts.
		for waiting := 0; waiting == 0; time.Sleep(time.Millisecond) {
			h.mu.Lock()
			waiting = len(h.waiters)
			h.mu.Unlock()
		}
		h.publish("systemResumed")
	}()
	if got := eventsTestWait(h, nil, "", 5*time.Second); got != (event{"systemResumed", 2}) {
		t.Fatalf("got %+v, want systemResumed #2", got)
	}
}

// Only the last eventBacklog events are kept; a client further behind gets
// the oldest one kept.
func TestEventHubKeepsTheLastEvents(t *testing.T) {
	h := newEventHub()
	total := eventBacklog + 8
	for range total {
		h.publish("networkAvailable")
	}
	oldest := int64(total - eventBacklog + 1)
	for _, after := range []int64{-5, 0, oldest - 1} {
		if got := eventsTestWait(h, eventsTestAfter(after), h.epoch, time.Second); got.Seq != oldest {
			t.Fatalf("after %d: got %+v, want #%d", after, got, oldest)
		}
	}
	if got := eventsTestWait(h, eventsTestAfter(int64(total-1)), h.epoch, time.Second); got.Seq != int64(total) {
		t.Fatalf("got %+v, want #%d", got, total)
	}
	if len(h.recent) != eventBacklog {
		t.Fatalf("%d events kept, want %d", len(h.recent), eventBacklog)
	}
}

// A client that follows the numbers sees every event once and in order,
// however the publications fall between its waits.
func TestEventHubLosesNothingForAClientThatFollows(t *testing.T) {
	h := newEventHub()
	const total = eventBacklog - 2
	done := make(chan []int64)
	go func() {
		var seen []int64
		after := int64(0)
		for len(seen) < total {
			ev := eventsTestWait(h, &after, h.epoch, 5*time.Second)
			if ev.Name == "none" {
				break
			}
			seen = append(seen, ev.Seq)
			after = ev.Seq
		}
		done <- seen
	}()
	for range total {
		h.publish("networkAvailable")
	}
	seen := <-done
	if len(seen) != total {
		t.Fatalf("saw %d events, want %d: %v", len(seen), total, seen)
	}
	for i, seq := range seen {
		if seq != int64(i+1) {
			t.Fatalf("events out of order: %v", seen)
		}
	}
}

// A wait that times out while a publish has taken its channel but not yet
// sent on it must return that event: answering "none" with a seq that
// already counts it would make a client that follows the numbers skip it.
func TestEventHubTimeoutDuringAPublishKeepsTheEvent(t *testing.T) {
	h := newEventHub()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.beforeSend = func() {
		cancel()
		// Leave the waiter time to go through its timeout branch.
		time.Sleep(50 * time.Millisecond)
	}
	got := make(chan event, 1)
	go func() { got <- h.wait(ctx, nil, "") }()
	for {
		h.mu.Lock()
		n := len(h.waiters)
		h.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	h.publish("networkAvailable")
	select {
	case ev := <-got:
		if ev != (event{"networkAvailable", 1}) {
			t.Fatalf("got %+v, want networkAvailable #1", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("wait did not return")
	}
}

// Whatever the timing of timeouts and publishes, the seq a wait returns
// never runs ahead of the events a following client has received.
func TestEventHubSeqNeverSkipsAnEvent(t *testing.T) {
	h := newEventHub()
	var seen atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2000; i++ {
			// Stay well inside the backlog: overflowing it is another case.
			for int64(i)-seen.Load() > eventBacklog/2 {
				time.Sleep(10 * time.Microsecond)
			}
			h.publish("networkAvailable")
			if i%8 == 0 {
				time.Sleep(10 * time.Microsecond)
			}
		}
	}()
	var after int64
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(after%3)*time.Microsecond)
		ev := h.wait(ctx, eventsTestAfter(after), h.epoch)
		cancel()
		if ev.Name != "none" && ev.Seq != after+1 {
			t.Fatalf("after %d: got event #%d", after, ev.Seq)
		}
		if ev.Name == "none" {
			// Nothing kept after the client's number when it registered,
			// and no publish since: anything else means a lost event.
			if ev.Seq != after {
				t.Fatalf("none #%d after %d: events lost", ev.Seq, after)
			}
			continue
		}
		after = ev.Seq
		seen.Store(after)
		if after == 2000 {
			break
		}
	}
	<-done
}

func TestEventHubEpochsDiffer(t *testing.T) {
	a, b := newEventHub(), newEventHub()
	if a.epoch == "" || a.epoch == b.epoch {
		t.Fatalf("epochs %q and %q", a.epoch, b.epoch)
	}
}

// system.waitEvent as the clients call it: the answer carries the number and
// the epoch, the arguments are optional, and unreadable ones are ignored.
func TestWaitEventRequest(t *testing.T) {
	e := &Engine{events: newEventHub()}
	e.events.publish("networkAvailable")
	call := func(args string) waitEventResult {
		t.Helper()
		req := ipc.Request{Version: ipc.ProtocolVersion, Channel: "system", Method: "waitEvent"}
		if args != "" {
			req.Args = json.RawMessage(args)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		value, ipcErr := e.handleSystem(ctx, ipc.Caller{UID: 1000}, req)
		if ipcErr != nil {
			t.Fatalf("waitEvent(%s): %+v", args, ipcErr)
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var result waitEventResult
		if err := json.Unmarshal(encoded, &result); err != nil {
			t.Fatalf("answer %s: %v", encoded, err)
		}
		var keys map[string]any
		_ = json.Unmarshal(encoded, &keys)
		if len(keys) != 3 {
			t.Fatalf("unexpected fields in legacy response %s", encoded)
		}
		for _, key := range []string{"event", "seq", "epoch"} {
			if _, ok := keys[key]; !ok {
				t.Fatalf("answer %s has no %q", encoded, key)
			}
		}
		return result
	}
	epoch := e.events.epoch
	if got := call(`{"after":0,"epoch":"` + epoch + `"}`); got != (waitEventResult{Event: "networkAvailable", Seq: 1, Epoch: epoch}) {
		t.Fatalf("missed event: got %+v", got)
	}
	for _, args := range []string{"", "null", `{}`, `{"after":"x"}`, `{"after":0,"epoch":"other"}`, `{"after":1,"epoch":"` + epoch + `"}`} {
		if got := call(args); got != (waitEventResult{Event: "none", Seq: 1, Epoch: epoch}) {
			t.Fatalf("waitEvent(%s) = %+v, want none #1", args, got)
		}
	}
}

// An initial sync or a cursor from another run must not wait for a new
// event. Only a client already caught up waits for the full timeout.
func TestWaitEventSynchronizesCursor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &Engine{events: &eventHub{epoch: "current"}}
		caller := ipc.Caller{UID: 1000, PID: 123}
		e.events.publishFor("tunnelConnected", caller)
		for _, raw := range []string{
			`{"sync":true}`,
			`{"sync":true,"epoch":"current"}`,
			`{"sync":true,"after":0,"epoch":"old"}`,
			`{"sync":true,"after":2,"epoch":"current"}`,
		} {
			start := time.Now()
			value, err := e.handleSystem(context.Background(), caller, ipc.Request{
				Channel: "system", Method: "waitEvent", Args: json.RawMessage(raw),
			})
			if err != nil || time.Since(start) != 0 {
				t.Fatalf("sync %s took %v, error %v", raw, time.Since(start), err)
			}
			checkSyncReply(t, value, "none", 1, false)
		}
		start := time.Now()
		args := waitEventArgs{Sync: true, After: eventsTestAfter(1), Epoch: "current"}
		reply := e.events.waitEvent(context.Background(), caller, args, time.Minute)
		checkSyncReply(t, reply, "none", 1, false)
		if elapsed := time.Since(start); elapsed != time.Minute {
			t.Fatalf("up-to-date cursor waited %v", elapsed)
		}
	})
}

func checkSyncReply(t *testing.T, value any, name string, seq int64, own bool) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 4 || fields["event"] != name || fields["seq"] != float64(seq) || fields["epoch"] != "current" || fields["own"] != own {
		t.Fatalf("got %s, want only event %s, seq %d, epoch current and own %v", data, name, seq, own)
	}
}

// Two windows waiting for the same publication must receive distinct own
// values. The same rule applies to replayed events.
func TestWaitEventEchoDependsOnTheWaitingProcess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &Engine{events: &eventHub{epoch: "current"}}
		origin := ipc.Caller{UID: 1000, PID: 123}
		other := ipc.Caller{UID: 1000, PID: 456}
		wait := func(caller ipc.Caller) <-chan any {
			done := make(chan any, 1)
			go func() {
				value, err := e.handleSystem(context.Background(), caller, ipc.Request{
					Channel: "system", Method: "waitEvent",
					Args: json.RawMessage(`{"sync":true,"after":0,"epoch":"current"}`),
				})
				if err != nil {
					t.Errorf("waitEvent: %v", err)
				}
				done <- value
			}()
			return done
		}
		first, second := wait(origin), wait(other)
		synctest.Wait()
		e.events.publishFor("tunnelDisconnected", origin)
		checkSyncReply(t, <-first, "tunnelDisconnected", 1, true)
		checkSyncReply(t, <-second, "tunnelDisconnected", 1, false)
		checkSyncReply(t, <-wait(origin), "tunnelDisconnected", 1, true)
		checkSyncReply(t, <-wait(ipc.Caller{UID: 1001, PID: origin.PID}), "tunnelDisconnected", 1, false)
	})
}

func TestWaitEventSyncKeepsTheOldestAvailableAfterOverflow(t *testing.T) {
	h := &eventHub{epoch: "current"}
	caller := ipc.Caller{UID: 1000, PID: 123}
	h.publish("networkAvailable")
	h.publishFor("statusChanged", caller)
	h.publishFor("tunnelConnected", ipc.Caller{UID: caller.UID})
	for range eventBacklog - 2 {
		h.publish("systemResumed")
	}
	args := waitEventArgs{Sync: true, After: eventsTestAfter(0), Epoch: h.epoch}
	checkSyncReply(t, h.waitEvent(context.Background(), caller, args, time.Second), "statusChanged", 2, true)
	args.After = eventsTestAfter(2)
	checkSyncReply(t, h.waitEvent(context.Background(), ipc.Caller{UID: caller.UID}, args, time.Second), "tunnelConnected", 3, false)
	args.After = eventsTestAfter(3)
	checkSyncReply(t, h.waitEvent(context.Background(), ipc.Caller{}, args, time.Second), "systemResumed", 4, false)
}

// The events private to one account leave no trace for another: neither its
// numbers nor the events kept for it change, whether it waits or comes back.
// The account they concern sees them in the order they were published.
func TestEventsAreNumberedForEachAccount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newEventHub()
		alice, bob := ipc.Caller{UID: 1000, PID: 10}, ipc.Caller{UID: 1001, PID: 11}
		after := func(caller ipc.Caller, seq int64, limit time.Duration) event {
			got := h.waitEvent(context.Background(), caller, waitEventArgs{After: &seq, Epoch: h.epoch, Sync: true}, limit)
			return event{got.Event, got.Seq}
		}
		h.publish("networkAvailable")
		h.publishPrivate("preferencesChanged", bob)

		// Alice and the service itself wait while bob writes again, until
		// their delay ends.
		waiting := make(chan event, 2)
		start := time.Now()
		go func() { waiting <- after(alice, 1, time.Minute) }()
		go func() { waiting <- eventsTestWait(h, eventsTestAfter(1), h.epoch, time.Minute) }()
		synctest.Wait()
		h.publishPrivate("preferencesChanged", bob)
		for range 2 {
			if got := <-waiting; got != (event{"none", 1}) || time.Since(start) != time.Minute {
				t.Fatalf("after the writes of bob: %+v in %v, want none #1 in a minute", got, time.Since(start))
			}
		}
		if got := after(bob, 3, time.Minute); got != (event{"none", 3}) {
			t.Fatalf("bob, up to date: %+v, want none #3", got)
		}
		// Nor does her position show anything when she comes back.
		if got := h.waitEvent(context.Background(), alice, waitEventArgs{Sync: true}, time.Minute); got.Event != "none" || got.Seq != 1 {
			t.Fatalf("alice synchronizes at %+v, want 1", got)
		}

		// Both wait for the next public event, as the service itself does,
		// which each of them sees as the next one.
		type answer struct {
			reader string
			event
		}
		answers := make(chan answer, 3)
		go func() { answers <- answer{"alice", after(alice, 1, time.Minute)} }()
		go func() { answers <- answer{"bob", after(bob, 3, time.Minute)} }()
		go func() { answers <- answer{"service", eventsTestWait(h, eventsTestAfter(1), h.epoch, time.Minute)} }()
		synctest.Wait()
		h.publish("systemResumed")
		want := map[string]int64{"alice": 2, "bob": 4, "service": 2}
		for range want {
			if got := <-answers; got.event != (event{"systemResumed", want[got.reader]}) {
				t.Fatalf("%s got %+v, want systemResumed #%d", got.reader, got.event, want[got.reader])
			}
		}
		for i, name := range []string{"networkAvailable", "preferencesChanged", "preferencesChanged", "systemResumed"} {
			if got := after(bob, int64(i), time.Minute); got != (event{name, int64(i + 1)}) {
				t.Fatalf("bob, event %d: %+v, want %s", i+1, got, name)
			}
		}

		// The events of bob do not push out those kept for alice.
		for range 2 * eventBacklog {
			h.publishPrivate("preferencesChanged", bob)
		}
		if got := after(alice, 0, time.Minute); got != (event{"networkAvailable", 1}) {
			t.Fatalf("alice, first event: %+v, want networkAvailable #1", got)
		}
		// Those she really missed leave a gap.
		for range eventBacklog {
			h.publish("networkAvailable")
		}
		if got := after(alice, 1, time.Minute); got != (event{"networkAvailable", 3}) {
			t.Fatalf("alice, 33 events behind: %+v, want #3 after a gap", got)
		}
	})
	// However many public events came before the first private one.
	for before := range int64(eventBacklog) {
		h := newEventHub()
		bob := ipc.Caller{UID: 1001}
		for range before {
			h.publish("networkAvailable")
		}
		h.publishPrivate("preferencesChanged", bob)
		h.publish("systemResumed")
		for i, name := range []string{"preferencesChanged", "systemResumed"} {
			seq := before + int64(i)
			if got := h.waitEvent(context.Background(), bob, waitEventArgs{After: &seq, Epoch: h.epoch, Sync: true}, time.Second); got.Event != name || got.Seq != seq+1 {
				t.Fatalf("after %d public events: %+v, want %s #%d", before, got, name, seq+1)
			}
		}
	}
}

func TestLogPanicStopsAPanic(t *testing.T) {
	ran := false
	func() {
		defer logPanic("test")
		ran = true
		panic("boom")
	}()
	if !ran {
		t.Fatal("guarded function did not run")
	}
}
