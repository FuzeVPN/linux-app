// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

func stopTestEngine(t *testing.T) *Engine {
	t.Helper()
	saved := applyTable
	applyTable = func(context.Context, firewall.Policy) error { return nil }
	t.Cleanup(func() { applyTable = saved })
	stubTableRemoval(t, true, new(error))
	return apiTestEngine(t)
}

func TestPrepareConnectionTracksExplicitStops(t *testing.T) {
	// As in TestIncompleteDisconnectAnnouncesTheStop, release also asks
	// for old routes to be removed. Never do so as root on the host.
	if os.Geteuid() == 0 {
		disconnectTestRequireRoot(t)
	}
	e := stopTestEngine(t)
	ctx := context.Background()
	caller := ipc.Caller{PID: 42}
	prepare := func(protocol Protocol, args string) any {
		t.Helper()
		result, err := e.Handle(ctx, caller, ipc.Request{
			Channel: string(protocol), Method: "prepareConnection", Args: json.RawMessage(args),
		})
		if err != nil {
			t.Fatalf("preparing %s: %v", protocol, err)
		}
		return result
	}
	if result := prepare(WireGuard, "{}"); result != nil {
		t.Fatalf("legacy response = %v, want nil", result)
	}
	status, err := e.Handle(ctx, caller, ipc.Request{
		Channel: "system", Method: "status", Args: json.RawMessage(`{"trackStop":true}`),
	})
	if err != nil || status.(map[string]any)["stopGeneration"] != e.stopGeneration(0) || status.(map[string]any)["trackedDisconnect"] != true {
		t.Fatalf("passive generation: %v, %v", status, err)
	}
	generation, err := e.Handle(ctx, caller, ipc.Request{
		Channel: "system", Method: "status", Args: json.RawMessage(`{"trackStop":true,"generationOnly":true}`),
	})
	if err != nil || generation.(map[string]any)["stopGeneration"] != e.stopGeneration(0) || len(generation.(map[string]any)) != 1 {
		t.Fatalf("generation only: %v, %v", generation, err)
	}
	first := prepare(WireGuard, `{"trackStop":true}`).(map[string]any)["stopGeneration"].(string)
	if first == "" {
		t.Fatal("empty generation")
	}
	continuation := `{"trackStop":true,"stopGeneration":"` + first + `"}`
	if got := prepare(OpenVPN, continuation).(map[string]any)["stopGeneration"]; got != first {
		t.Fatalf("fallback got a different generation %v, want %s", got, first)
	}
	if len(e.events.recent) == 0 {
		t.Fatal("no preparation event")
	}
	if got := e.events.recent[len(e.events.recent)-1]; got.Name != "statusChanged" || got.pid != caller.PID {
		t.Fatalf("preparation not announced to the desktop: %+v", got)
	}

	// The user stops between preparation and the response from the API.
	_, err = e.Handle(ctx, caller, ipc.Request{Channel: "openvpn", Method: "disconnect"})
	if err != nil && err.Code != "network_protection_failed" {
		t.Fatalf("disconnect: %v", err)
	}
	for _, req := range []ipc.Request{
		{Channel: "wireguard", Method: "connect"},
		{Channel: "wireguard", Method: "reconnect"},
		{Channel: "openvpn", Method: "reconnect"},
		{Channel: "wireguard", Method: "prepareConnection"},
		{Channel: "openvpn", Method: "prepareConnection"},
		{Channel: "openvpn", Method: "importAndConnect"},
	} {
		req.Args = json.RawMessage(continuation)
		if _, err := e.Handle(ctx, caller, req); err != errCancelled {
			t.Errorf("%s.%s after stop: got %v, want operation_cancelled", req.Channel, req.Method, err)
		}
	}
	if e.prot != nil {
		t.Fatalf("protection armed after the stop: %+v", e.prot)
	}
	if got := prepare(OpenVPN, `{"trackStop":true}`).(map[string]any)["stopGeneration"]; got == first {
		t.Fatal("a fresh attempt got the old generation")
	}
}

func TestContinuationRechecksStopUnderTheEngineLock(t *testing.T) {
	e := stopTestEngine(t)
	raw := json.RawMessage(`{"stopGeneration":"` + e.stopGeneration(0) + `"}`)
	ctx, err := e.guardContinuation(context.Background(), ipc.Caller{}, raw)
	if err != nil {
		t.Fatal(err)
	}
	// The disconnect won the lock after dispatch and before activation.
	e.mu.Lock()
	e.stops.Add(1)
	e.mu.Unlock()
	if _, done, err := e.beginOperation(ctx, ipc.Caller{}); err != errCancelled {
		if done != nil {
			done()
		}
		t.Fatalf("starting an obsolete activation: %v", err)
	}
	if _, err := e.prepareConnection(ctx, ipc.Caller{}, OpenVPN, raw); err != errCancelled {
		t.Fatalf("starting an obsolete fallback: %v", err)
	}
}

func TestOldPreparationCannotSupersedeTheNextService(t *testing.T) {
	old := apiTestEngine(t)
	e := apiTestEngine(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.boot = &bootRun{ctx: ctx, cancel: cancel}
	_, err := e.Handle(ctx, ipc.Caller{}, ipc.Request{
		Channel: "wireguard", Method: "connect",
		Args: json.RawMessage(`{"stopGeneration":"` + old.stopGeneration(0) + `"}`),
	})
	if err != errCancelled || ctx.Err() != nil {
		t.Fatalf("obsolete activation got %v, boot connection got %v", err, ctx.Err())
	}
}

func prepareAttempt(t *testing.T, e *Engine, caller ipc.Caller, protocol Protocol, expected string) string {
	t.Helper()
	raw := json.RawMessage(`{"killSwitch":true,"trackStop":true,"newAttempt":true,"stopGeneration":"` + expected + `"}`)
	result, err := e.Handle(context.Background(), caller, ipc.Request{Channel: string(protocol), Method: "prepareConnection", Args: raw})
	if err != nil {
		t.Fatal(err)
	}
	generation := result.(map[string]any)["stopGeneration"].(string)
	if generation == "" || generation == expected {
		t.Fatalf("new preparation did not renew generation %q", expected)
	}
	return generation
}

// A client may release a protection its own preparation armed when the
// account then refuses the device. Only the service knows whether the
// preparation found a protection or a tunnel already in place.
func TestPrepareConnectionSaysWhetherItArmedTheProtection(t *testing.T) {
	e := stopTestEngine(t)
	caller := ipc.Caller{PID: 41}
	armed := func(protocol Protocol) any {
		t.Helper()
		result, err := e.Handle(context.Background(), caller, ipc.Request{
			Channel: string(protocol), Method: "prepareConnection",
			Args: json.RawMessage(`{"killSwitch":true,"trackStop":true}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		return result.(map[string]any)["armed"]
	}
	if got := armed(WireGuard); got != true {
		t.Fatalf("first preparation: armed = %v, want true", got)
	}
	for _, protocol := range []Protocol{WireGuard, OpenVPN} {
		if got := armed(protocol); got != false {
			t.Fatalf("%s over an existing protection: armed = %v, want false", protocol, got)
		}
	}
	e.mu.Lock()
	e.state.Lock()
	e.prot = nil
	e.wgTunnel = &wg.Tunnel{}
	e.state.Unlock()
	e.mu.Unlock()
	if got := armed(WireGuard); got != false {
		t.Fatalf("preparation beside a tunnel: armed = %v, want false", got)
	}
}

func TestNewAttemptSupersedesEnrollmentAndFallback(t *testing.T) {
	first, next := ipc.Caller{PID: 41}, ipc.Caller{PID: 42}
	e := stopTestEngine(t)
	passive := e.stopGeneration(0)
	old := prepareAttempt(t, e, first, WireGuard, passive)
	latest := prepareAttempt(t, e, next, WireGuard, old)
	if latest == old {
		t.Fatal("two commands received the same generation")
	}
	ctx := context.Background()
	stale := func(token string) {
		t.Helper()
		for _, req := range []ipc.Request{
			{Channel: "wireguard", Method: "connect"},
			{Channel: "openvpn", Method: "importAndConnect"},
			{Channel: "openvpn", Method: "prepareConnection"},
			{Channel: "wireguard", Method: "disconnectAll"},
			{Channel: "openvpn", Method: "disconnect"},
		} {
			req.Args = json.RawMessage(`{"trackStop":true,"stopGeneration":"` + token + `"}`)
			if _, err := e.Handle(ctx, first, req); err != errCancelled {
				t.Fatalf("obsolete %s.%s returned %v", req.Channel, req.Method, err)
			}
		}
	}
	stale(passive)
	stale(old)
	if e.stopGeneration(0) != latest || e.prot.Protocol != WireGuard || e.events.seq != 2 {
		t.Fatal("a stale request changed the latest preparation")
	}
	e.mu.Lock()
	e.wgTunnel = &wg.Tunnel{}
	e.wireGuardConnectedLocked(&wgReconnectCache{})
	e.clientConnectedLocked()
	e.mu.Unlock()
	stale(old)
	stale(latest)
	if e.wgTunnel == nil || e.wgReconnect == nil || e.prot.Protocol != WireGuard || e.events.seq != 2 {
		t.Fatal("the latest connection did not survive the stale requests")
	}
}

func TestSuspensionRechecksItsSourceBeforeChangingEitherTunnel(t *testing.T) {
	for _, protocol := range []Protocol{WireGuard, OpenVPN} {
		t.Run(string(protocol), func(t *testing.T) {
			ctx := context.Background()
			e := stopTestEngine(t)
			caller := ipc.Caller{PID: 41}
			old := prepareAttempt(t, e, caller, protocol, "")
			raw := json.RawMessage(`{"stopGeneration":"` + old + `"}`)
			guarded, err := e.guardContinuation(ctx, caller, raw)
			if err != nil {
				t.Fatal(err)
			}
			guarded, err = e.guardSuspension(guarded, caller, protocol)
			if err != nil {
				t.Fatal(err)
			}
			// A replacement committed after dispatch but before suspend took mu.
			e.mu.Lock()
			if protocol == WireGuard {
				e.wgTunnel = &wg.Tunnel{}
				e.wireGuardConnectedLocked(&wgReconnectCache{})
			} else {
				e.openVPNConnectedLocked(&ovpnReconnectCache{}, false)
			}
			e.clientConnectedLocked()
			e.mu.Unlock()
			if err := e.suspend(guarded, caller, protocol); err != errCancelled {
				t.Fatalf("late suspension: %v", err)
			}
			for _, args := range []json.RawMessage{nil, raw} {
				req := ipc.Request{Channel: string(protocol), Method: "suspendForMigration", Args: args}
				if _, err := e.Handle(ctx, caller, req); err != errCancelled {
					t.Fatalf("suspension dispatched after replacement: %v", err)
				}
			}
			if e.events.seq != 1 || (protocol == WireGuard && (e.wgTunnel == nil || e.wgReconnect == nil)) ||
				(protocol == OpenVPN && e.ovpnReconnect == nil) {
				t.Fatal("a stale suspension changed the replacement")
			}
		})
	}
}

func TestSuspensionAnnouncedOnceAndDoesNotEndMigration(t *testing.T) {
	// As for disconnect, never perform routing cleanup as root on the host.
	if os.Geteuid() == 0 {
		disconnectTestRequireRoot(t)
	}
	for _, protocol := range []Protocol{WireGuard, OpenVPN} {
		t.Run(string(protocol), func(t *testing.T) {
			e := stopTestEngine(t)
			caller := ipc.Caller{PID: 41}
			token := prepareAttempt(t, e, caller, protocol, "")
			raw := json.RawMessage(`{"stopGeneration":"` + token + `"}`)
			req := ipc.Request{Channel: string(protocol), Method: "suspendForMigration", Args: raw}
			if _, err := e.Handle(context.Background(), ipc.Caller{PID: 42}, req); err != errCancelled {
				t.Fatalf("suspension from another process: %v", err)
			}
			// A policy transfer alone did not transfer the tunnel.
			if protocol == OpenVPN {
				e.iface = wg.InterfaceName
				if _, err := e.Handle(context.Background(), caller, req); err != errCancelled || e.iface != wg.InterfaceName {
					t.Fatalf("suspension of another source: %v", err)
				}
				e.iface = ""
			}
			if _, err := e.Handle(context.Background(), caller, req); err != nil {
				t.Fatal(err)
			}
			if _, err := e.Handle(context.Background(), caller, req); err != errCancelled {
				t.Fatalf("repeated suspension: %v", err)
			}
			if e.events.seq != 2 || e.events.recent[1].Name != "statusChanged" || e.stopGeneration(0) != token {
				t.Fatal("wrong suspension event or migration generation")
			}
		})
	}
}

func TestAbandonedQueuedPreparationLeavesNoState(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		e := stopTestEngine(t)
		ctx, cancel := context.WithCancel(context.Background())
		run := bootTestFakeRun(e, bootAutoConnect, 0)
		generation := e.stopGeneration(0)
		e.mu.Lock()
		done := make(chan *ipc.Error, 1)
		go func() {
			_, err := e.Handle(ctx, ipc.Caller{PID: 41}, ipc.Request{
				Channel: "wireguard", Method: "prepareConnection",
				Args: json.RawMessage(`{"trackStop":true,"killSwitch":true}`),
			})
			done <- err
		}()
		select {
		case <-run.ctx.Done():
		case <-time.After(5 * time.Second):
			cancel()
			e.mu.Unlock()
			t.Fatal("preparation never dispatched")
		}
		want := errCancelled
		if shutdown {
			e.BeginShutdown()
			want = errShuttingDown
		}
		cancel()
		e.mu.Unlock()
		if got := <-done; got != want {
			t.Fatalf("shutdown=%t got %v, want %v", shutdown, got, want)
		}
		if saved, err := e.savedProtection(); saved != nil || err != nil || e.prot != nil ||
			e.stopGeneration(0) != generation || e.events.seq != 0 {
			t.Fatalf("abandoned preparation changed state, saved=%v, err=%v", saved, err)
		}
	}
}

func TestGlobalDisconnectStopsOnceAndPreservesTheFollowingPreparation(t *testing.T) {
	if os.Geteuid() == 0 {
		disconnectTestRequireRoot(t)
	}
	for _, protocol := range []Protocol{WireGuard, OpenVPN} {
		t.Run(string(protocol), func(t *testing.T) {
			e := stopTestEngine(t)
			caller := ipc.Caller{PID: 41}
			old := prepareAttempt(t, e, caller, protocol, "")
			req := ipc.Request{Channel: "wireguard", Method: "disconnectAll",
				Args: json.RawMessage(`{"trackStop":true,"stopGeneration":"` + old + `"}`)}
			result, err := e.Handle(context.Background(), caller, req)
			if err != nil && err.Code != "network_protection_failed" {
				t.Fatal(err)
			}
			if err == nil && result.(map[string]any)["stopGeneration"] != e.stopGeneration(0) {
				t.Fatalf("wrong post-stop generation %v", result)
			}
			if e.stops.Load() != 1 || e.prot != nil || e.events.seq != 2 || e.events.recent[1].Name != "tunnelDisconnected" {
				t.Fatal("one explicit stop must release all protocols and announce it once")
			}
			other := disconnectTestOther(protocol)
			token := prepareAttempt(t, e, ipc.Caller{PID: 42}, other, "")
			if _, err := e.Handle(context.Background(), caller, req); err != errCancelled {
				t.Fatalf("replayed stop: %v", err)
			}
			if e.stops.Load() != 1 || e.prot == nil || e.prot.Protocol != other || e.stopGeneration(0) != token {
				t.Fatal("new preparation did not survive")
			}
		})
	}
}

// The GUI sends the global stop when the user clicks, even during a POST.
// The old command can return after the CLI has connected. Its remaining
// steps must not tear down that newer tunnel.
func TestImmediateGUIStopAllowsLaterCLIConnection(t *testing.T) {
	if os.Geteuid() == 0 {
		disconnectTestRequireRoot(t)
	}
	for _, stage := range []string{"enrollment", "activation"} {
		t.Run(stage, func(t *testing.T) {
			e := stopTestEngine(t)
			ctx := context.Background()
			gui, cli := ipc.Caller{PID: 41}, ipc.Caller{PID: 42}
			old := prepareAttempt(t, e, gui, OpenVPN, "")
			raw := json.RawMessage(`{"stopGeneration":"` + old + `"}`)
			var running context.Context
			var release func()
			if stage == "activation" {
				var err *ipc.Error
				running, release, err = e.beginOperation(ctx, gui)
				if err != nil {
					t.Fatal(err)
				}
			}
			stop := make(chan *ipc.Error, 1)
			go func() {
				_, err := e.Handle(ctx, gui, ipc.Request{Channel: "wireguard", Method: "disconnectAll"})
				stop <- err
			}()
			if running != nil {
				select {
				case <-running.Done():
					release()
				case <-time.After(5 * time.Second):
					release()
					t.Fatal("the GUI stop did not interrupt the active operation")
				}
			}
			if err := <-stop; err != nil && err.Code != "network_protection_failed" {
				t.Fatal(err)
			}
			if e.stopGeneration(0) == old || e.prot != nil || e.stops.Load() != 1 {
				t.Fatal("the stop did not invalidate the GUI enrollment immediately")
			}
			prepareAttempt(t, e, cli, WireGuard, e.stopGeneration(0))
			e.mu.Lock()
			e.wgTunnel = &wg.Tunnel{}
			e.iface = wg.InterfaceName
			e.prot.Phase = firewall.PhaseTunnel
			e.wireGuardConnectedLocked(&wgReconnectCache{})
			e.events.publishFor("tunnelConnected", cli)
			e.mu.Unlock()
			for _, req := range []ipc.Request{
				{Channel: "openvpn", Method: "importAndConnect", Args: raw},
				{Channel: "wireguard", Method: "disconnectAll", Args: raw},
			} {
				if _, err := e.Handle(ctx, gui, req); err != errCancelled {
					t.Fatalf("late GUI %s: %v", req.Method, err)
				}
			}
			if e.wgTunnel == nil || e.wgReconnect == nil || e.stops.Load() != 1 ||
				e.events.seq != 4 || e.events.recent[3].Name != "tunnelConnected" {
				t.Fatal("late GUI response undid the CLI connection")
			}
		})
	}
}

// A guard runs under the engine lock, and the request handler recovers its
// panic: the engine must not stay locked.
func TestPanicOfAGuardReleasesTheEngine(t *testing.T) {
	e := stopTestEngine(t)
	ctx := withOperationGuard(context.Background(), func() *ipc.Error { panic("boom") })
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the guard did not run")
			}
		}()
		_, _, _ = e.beginOperation(ctx, ipc.Caller{})
	}()
	if !e.mu.TryLock() {
		t.Fatal("the engine is still locked")
	}
	e.mu.Unlock()
}
