// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// The context of a long operation, as connectWireGuard and connectOpenVPN
// derive it: the request context, through operationContext, then
// beginOperation.
func startOperation(t *testing.T, e *Engine, req ipc.Request) (context.Context, context.CancelFunc, func()) {
	t.Helper()
	reqCtx, closeSocket := context.WithCancel(context.Background())
	ctx, done, ipcErr := e.beginOperation(operationContext(reqCtx, req), ipc.Caller{UID: 1000})
	if ipcErr != nil {
		t.Fatalf("beginOperation: %v", ipcErr)
	}
	return ctx, closeSocket, done
}

func TestDetachedConnectionOutlivesItsRequest(t *testing.T) {
	for _, req := range []ipc.Request{
		{Channel: "wireguard", Method: "connect", Args: json.RawMessage(`{"endpoint":"x","detach":true}`)},
		{Channel: "wireguard", Method: "reconnect", Args: json.RawMessage(`{"detach":true}`)},
		{Channel: "openvpn", Method: "importAndConnect", Args: json.RawMessage(`{"detach":true}`)},
		{Channel: "openvpn", Method: "reconnect", Args: json.RawMessage(`{"detach":true}`)},
	} {
		e := &Engine{}
		ctx, closeSocket, done := startOperation(t, e, req)
		// The interface quits: its socket closes.
		closeSocket()
		if ctx.Err() != nil {
			t.Fatalf("%s.%s: a detached operation was cancelled with its request", req.Channel, req.Method)
		}
		// An explicit disconnect of the same account still cancels it.
		e.cancelOperation(ipc.Caller{UID: 1000})
		if ctx.Err() == nil {
			t.Fatalf("%s.%s: cancelOperation no longer cancels a detached operation", req.Channel, req.Method)
		}
		done()
	}
}

func TestDetachedConnectionStopsAtShutdown(t *testing.T) {
	e := &Engine{}
	ctx, closeSocket, done := startOperation(t, e, ipc.Request{
		Channel: "wireguard", Method: "connect", Args: json.RawMessage(`{"detach":true}`),
	})
	defer closeSocket()
	// What Shutdown does first, before it waits for the engine lock.
	e.beginShutdown()
	if ctx.Err() == nil {
		t.Fatal("root's cancellation (Shutdown) no longer cancels a detached operation")
	}
	done()
}

// SIGTERM ends a detached connection: the server context does not reach it,
// and Serve waits for the requests in progress before it returns. fuzevpnd
// begins the shutdown of the engine as soon as that context ends; without
// it, Serve (and so Shutdown) waited for the whole connection, until systemd
// killed the service.
func TestServeReturnsAtShutdownDespiteADetachedConnection(t *testing.T) {
	e := &Engine{}
	begun := make(chan struct{})
	handler := func(ctx context.Context, caller ipc.Caller, req ipc.Request) (any, *ipc.Error) {
		opCtx, done, ipcErr := e.beginOperation(operationContext(ctx, req), caller)
		if ipcErr != nil {
			return nil, ipcErr
		}
		defer done()
		close(begun)
		// A connection that only ends when its operation is cancelled.
		<-opCtx.Done()
		return nil, errTunnel
	}
	path := filepath.Join(t.TempDir(), "fuzevpnd.sock")
	server, err := ipc.Listen(path, handler)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	// As main does.
	go func() {
		<-ctx.Done()
		e.BeginShutdown()
	}()
	served := make(chan error, 1)
	go func() { served <- server.Serve(ctx) }()
	answered := make(chan error, 1)
	go func() {
		answered <- ipc.Client{Path: path}.Call(context.Background(), "wireguard", "connect", map[string]any{"detach": true}, nil)
	}()
	select {
	case <-begun:
	case <-time.After(5 * time.Second):
		t.Fatal("the detached connection did not start")
	}
	stop()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve still waits for the detached connection after the service was asked to stop")
	}
	select {
	case err := <-answered:
		if err == nil {
			t.Fatal("the cancelled connection reported success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the client got no answer")
	}
}

// BeginShutdown may run before Shutdown (on the signal) and the cancelled
// boot connection then clears itself: Shutdown must still get it, to record
// a resume that had not connected yet.
func TestBeginShutdownKeepsTheBootConnectionForShutdown(t *testing.T) {
	e := &Engine{}
	run := &bootRun{kind: bootResume}
	run.ctx, run.cancel = context.WithCancel(context.Background())
	e.boot = run
	e.BeginShutdown()
	if run.ctx.Err() == nil {
		t.Fatal("the boot connection was not stopped")
	}
	// runBoot ends.
	e.clearBoot(run)
	if got := e.beginShutdown(); got != run {
		t.Fatalf("Shutdown got boot connection %p, want %p", got, run)
	}
	if !e.closing.Load() {
		t.Fatal("not closing")
	}
}

// testPeerKey is a well-formed WireGuard public key.
const testPeerKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="

// An operation still waiting for the engine lock when Shutdown begins has
// not registered its cancellation yet; a detached one no longer has the
// server's either. It must be refused, or start cancelled, rather than run
// a whole connection before Shutdown's turn.
func TestOperationWaitingForTheLockStopsAtShutdown(t *testing.T) {
	e := &Engine{}
	// Another operation holds the lock.
	e.mu.Lock()
	reqCtx, closeSocket := context.WithCancel(context.Background())
	defer closeSocket()
	type started struct {
		ctx  context.Context
		done func()
		err  *ipc.Error
	}
	result := make(chan started, 1)
	go func() {
		ctx, done, err := e.beginOperation(operationContext(reqCtx, ipc.Request{
			Channel: "wireguard", Method: "connect", Args: json.RawMessage(`{"detach":true}`),
		}), ipc.Caller{UID: 1000})
		result <- started{ctx, done, err}
	}()
	e.beginShutdown()
	e.mu.Unlock()
	got := <-result
	if got.err != nil {
		if got.err.Code != errShuttingDown.Code {
			t.Fatalf("beginOperation: %v", got.err)
		}
		return
	}
	if got.ctx.Err() == nil {
		t.Fatal("an operation that took the lock after Shutdown began runs uncancelled")
	}
	got.done()
}

// Handle itself detaches the connections the interface flags, and only
// those: the request context is already cancelled (the interface quit)
// when the operation derives its own.
func TestHandleDetachesFlaggedConnections(t *testing.T) {
	v, err := vault.New(t.TempDir(), vaultOptions...)
	if err != nil {
		t.Fatal(err)
	}
	var observed []error
	hook := func(ctx context.Context) { observed = append(observed, ctx.Err()) }
	operationBegunHook.Store(&hook)
	defer operationBegunHook.Store(nil)
	const connect = `"endpoint":"vpn.example.com:51820","addresses":["10.64.0.2/32"],` +
		`"dns":["10.64.0.1"],"serverPublicKey":"` + testPeerKey + `"`
	for _, tc := range []struct {
		args     string
		detached bool
	}{
		{`{` + connect + `,"detach":true}`, true},
		{`{` + connect + `}`, false},
	} {
		observed = nil
		// No identity is stored: the connection stops right after
		// beginOperation, with key_unavailable.
		e := &Engine{wgIDs: identity.WireGuardStore{Vault: v}, events: newEventHub()}
		reqCtx, closeSocket := context.WithCancel(context.Background())
		closeSocket()
		_, ipcErr := e.Handle(reqCtx, ipc.Caller{UID: 0}, ipc.Request{
			Channel: "wireguard", Method: "connect", Args: json.RawMessage(tc.args),
		})
		if !tc.detached {
			// F-19: its client is gone, it does not begin at all.
			if len(observed) != 0 || ipcErr == nil || ipcErr.Code != errCancelled.Code {
				t.Fatalf("%s: %d operations began for a client that left, answer %+v, want none and %s",
					tc.args, len(observed), ipcErr, errCancelled.Code)
			}
			continue
		}
		if len(observed) != 1 || observed[0] != nil {
			t.Fatalf("%s: operations began with %v, want one that is not cancelled", tc.args, observed)
		}
	}
}

func TestOperationsStayBoundToTheirRequestOtherwise(t *testing.T) {
	for _, req := range []ipc.Request{
		// The fuzevpn command sends no flag: Ctrl+C cancels.
		{Channel: "wireguard", Method: "connect", Args: json.RawMessage(`{"endpoint":"x"}`)},
		{Channel: "wireguard", Method: "reconnect"},
		{Channel: "openvpn", Method: "importAndConnect", Args: json.RawMessage(`{"detach":false}`)},
		// Malformed arguments never detach.
		{Channel: "wireguard", Method: "connect", Args: json.RawMessage(`{"detach":"yes"}`)},
		// Only the connection operations can be detached.
		{Channel: "wireguard", Method: "prepareConnection", Args: json.RawMessage(`{"detach":true}`)},
		{Channel: "wireguard", Method: "disconnect", Args: json.RawMessage(`{"detach":true}`)},
		{Channel: "store", Method: "connect", Args: json.RawMessage(`{"detach":true}`)},
		{Channel: "system", Method: "waitEvent", Args: json.RawMessage(`{"detach":true}`)},
	} {
		e := &Engine{}
		ctx, closeSocket, done := startOperation(t, e, req)
		closeSocket()
		if ctx.Err() == nil {
			t.Fatalf("%s.%s %s: the operation outlived its request", req.Channel, req.Method, req.Args)
		}
		done()
	}
}

type queuedTestResult struct {
	cancelled bool // the operation began with a cancelled context
	err       *ipc.Error
}

// queueTestOperation starts an operation of uid and returns once it is queued
// for the engine lock, which the test holds.
func queueTestOperation(t *testing.T, e *Engine, parent context.Context, uid uint32) <-chan queuedTestResult {
	t.Helper()
	queued := func() int {
		e.opMu.Lock()
		defer e.opMu.Unlock()
		return len(e.opQueue)
	}
	before := queued()
	result := make(chan queuedTestResult, 1)
	go func() {
		ctx, done, err := e.beginOperation(parent, ipc.Caller{UID: uid})
		if err != nil {
			result <- queuedTestResult{err: err}
			return
		}
		// Ends by itself: the operations take the lock in any order.
		cancelled := ctx.Err() != nil
		done()
		result <- queuedTestResult{cancelled: cancelled}
	}()
	for deadline := time.Now().Add(10 * time.Second); queued() != before+1; {
		if time.Now().After(deadline) {
			t.Fatal("the operation never waited for the engine lock")
		}
		time.Sleep(time.Millisecond)
	}
	return result
}

// queuedTestOutcome waits for the end of the operation. It reports whether it
// began, and fails when it began cancelled.
func queuedTestOutcome(t *testing.T, name string, result <-chan queuedTestResult) (began bool, err *ipc.Error) {
	t.Helper()
	select {
	case got := <-result:
		if got.err != nil {
			return false, got.err
		}
		if got.cancelled {
			t.Errorf("%s: began with a cancelled context", name)
		}
		return true, nil
	case <-time.After(30 * time.Second):
		t.Fatalf("%s: still waiting for the engine lock", name)
	}
	return false, nil
}

// F-19: a disconnect cancels the operation holding the engine lock. The
// connections of the same account already waiting for that lock are
// cancelled too: each would otherwise run whole, stopping the tunnels first,
// before the turn of the disconnect. Those of another account stay, and so
// does one asked for after the disconnect.
func TestCancellationReachesTheOperationsWaitingForTheLock(t *testing.T) {
	detached := operationContext(context.Background(), ipc.Request{
		Channel: "wireguard", Method: "connect", Args: json.RawMessage(`{"detach":true}`),
	})
	for _, c := range []struct {
		name            string
		canceller       uint32
		own, other, new bool // whether each operation still begins
	}{
		{"the same account", 1000, false, true, true},
		{"root", 0, false, false, true},
		{"another account", 1002, true, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var began int
			hook := func(context.Context) { began++ }
			operationBegunHook.Store(&hook)
			defer operationBegunHook.Store(nil)
			access, directory := newTestAccess(t)
			directory.states = map[uint32]string{1000: "active", 1001: "active"}
			e := &Engine{access: access}
			// Another operation holds the lock.
			e.mu.Lock()
			own := queueTestOperation(t, e, detached, 1000)
			other := queueTestOperation(t, e, detached, 1001)
			e.cancelOperation(ipc.Caller{UID: c.canceller})
			later := queueTestOperation(t, e, detached, 1000)
			e.mu.Unlock()
			want := 0
			for _, op := range []struct {
				name   string
				result <-chan queuedTestResult
				begins bool
			}{{"operation of the account", own, c.own}, {"operation of another account", other, c.other}, {"operation asked for afterwards", later, c.new}} {
				began, err := queuedTestOutcome(t, op.name, op.result)
				if began != op.begins || (!began && err != errCancelled) {
					t.Errorf("%s: began %v, answer %+v, want began %v", op.name, began, err, op.begins)
				}
				if op.begins {
					want++
				}
			}
			if began != want {
				t.Errorf("%d operations ran, want %d", began, want)
			}
			if !e.mu.TryLock() {
				t.Fatal("the engine lock is still held")
			}
			e.mu.Unlock()
			e.opMu.Lock()
			defer e.opMu.Unlock()
			if len(e.opQueue) != 0 || e.opCancel != nil {
				t.Fatalf("%d operations left in the queue, cancellation registered: %v", len(e.opQueue), e.opCancel != nil)
			}
		})
	}
}

// F-19: the client of an operation that is not detached (the fuzevpn
// command, Ctrl+C) went away while the operation waited for the engine
// lock. It does not begin: a connection would stop the tunnel that came up
// meanwhile, for an answer nobody reads.
func TestOperationWhoseClientLeftWhileItWaitedDoesNotBegin(t *testing.T) {
	var began int
	hook := func(context.Context) { began++ }
	operationBegunHook.Store(&hook)
	defer operationBegunHook.Store(nil)
	e := &Engine{}
	e.mu.Lock()
	reqCtx, closeSocket := context.WithCancel(context.Background())
	defer closeSocket()
	result := queueTestOperation(t, e, operationContext(reqCtx, ipc.Request{Channel: "wireguard", Method: "connect"}), 1000)
	closeSocket()
	e.mu.Unlock()
	if ran, err := queuedTestOutcome(t, "operation of a client that left", result); ran || err != errCancelled || began != 0 {
		t.Fatalf("began %v (%d operations), answer %+v, want %s", ran, began, err, errCancelled.Code)
	}
	if !e.mu.TryLock() {
		t.Fatal("the engine lock is still held")
	}
	e.mu.Unlock()
}
