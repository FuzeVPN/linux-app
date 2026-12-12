// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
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
	if err != nil || status.(map[string]any)["stopGeneration"] != e.stopGeneration() {
		t.Fatalf("passive generation: %v, %v", status, err)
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
	raw := json.RawMessage(`{"stopGeneration":"` + e.stopGeneration() + `"}`)
	ctx, err := e.guardContinuation(context.Background(), raw)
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
		Args: json.RawMessage(`{"stopGeneration":"` + old.stopGeneration() + `"}`),
	})
	if err != errCancelled || ctx.Err() != nil {
		t.Fatalf("obsolete activation got %v, boot connection got %v", err, ctx.Err())
	}
}
