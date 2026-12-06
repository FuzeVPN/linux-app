// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
)

// TestMain keeps every test off the network: the connectivity check sends
// probes to the Internet, and under unshare -n its kernel check would say
// offline and change the codes the other tests expect. Tests of the check
// stub it with stubConnectivity.
func TestMain(m *testing.M) {
	checkConnectivity = func(context.Context, uint32) netconf.Connectivity { return netconf.ConnectivityUnknown }
	os.Exit(m.Run())
}

// stubConnectivity makes the connectivity check answer state until the end
// of the test, counting the checks in calls when it is not nil.
func stubConnectivity(t *testing.T, state netconf.Connectivity, calls *int) {
	t.Helper()
	saved := checkConnectivity
	checkConnectivity = func(context.Context, uint32) netconf.Connectivity {
		if calls != nil {
			*calls++
		}
		return state
	}
	t.Cleanup(func() { checkConnectivity = saved })
}

// After a handshake timeout: a sign-in page, then a wrong clock, then an
// offline computer, else tunnel_handshake_timeout. Only offline changes the
// code: online, a portal the protection does not hide and unknown keep it.
func TestHandshakeFailureReportsOffline(t *testing.T) {
	e := clockTestEngine(t)
	ctx := context.Background()
	fine := time.Now()
	stubClock(t, fine, false, true)
	portalCalls, checks := 0, 0
	stubPortal(t, false, &portalCalls)

	for _, state := range []netconf.Connectivity{netconf.ConnectivityOnline, netconf.ConnectivityCaptivePortal, netconf.ConnectivityUnknown} {
		stubConnectivity(t, state, &checks)
		if got := e.handshakeFailure(ctx, clockTestUID, errHandshake); got != errHandshake {
			t.Errorf("%s: %+v", state, got)
		}
	}
	stubConnectivity(t, netconf.ConnectivityOffline, &checks)
	if got := e.handshakeFailure(ctx, clockTestUID, errHandshake); got != errNetworkUnavailable {
		t.Fatalf("offline: %+v, want %s", got, errNetworkUnavailable.Code)
	}
	if checks != 4 {
		t.Fatalf("%d checks, want 4", checks)
	}

	// The clock comes first.
	stubClock(t, fine, true, false)
	if got := e.handshakeFailure(ctx, clockTestUID, errHandshake); got != errClockUnsynchronized {
		t.Fatalf("clock: %+v", got)
	}
	// Then the portal, under a blocking protection.
	e.prot = preparedProtection(clockTestUID)
	stubPortal(t, true, &portalCalls)
	if got := e.handshakeFailure(ctx, clockTestUID, errHandshake); got != errCaptivePortal {
		t.Fatalf("portal: %+v", got)
	}
	if checks != 4 {
		t.Fatalf("checked the connectivity after an earlier answer (%d checks)", checks)
	}
	// A cancelled connection keeps its own error without checking.
	e.prot = nil
	stubClock(t, fine, false, true)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got := e.handshakeFailure(cancelled, clockTestUID, errTunnel); got != errTunnel || checks != 4 {
		t.Fatalf("cancelled: %+v after %d checks", got, checks)
	}
}

// resolveApiAddresses: a marked resolution that fails on an offline
// computer gives network_unavailable; a sign-in page still comes first, and
// refusals that are not a failed resolution keep their code.
func TestResolveAPIReportsOffline(t *testing.T) {
	e := apiTestEngine(t)
	e.prot = preparedProtection(1000)
	caller := ipc.Caller{UID: 1000}
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
		return nil, errors.New("network is unreachable")
	})
	portalCalls, checks := 0, 0
	stubPortal(t, false, &portalCalls)

	stubConnectivity(t, netconf.ConnectivityOffline, &checks)
	if _, ipcErr := e.resolveAPI(context.Background(), caller, false); ipcErr != errNetworkUnavailable {
		t.Fatalf("offline: %+v", ipcErr)
	}
	for _, state := range []netconf.Connectivity{netconf.ConnectivityOnline, netconf.ConnectivityUnknown} {
		stubConnectivity(t, state, &checks)
		if _, ipcErr := e.resolveAPI(context.Background(), caller, false); ipcErr == nil || ipcErr.Code != "api_bootstrap_unavailable" {
			t.Fatalf("%s: %+v", state, ipcErr)
		}
	}
	// Whatever the protection blocks.
	e.prot.Options = Options{WebRTCProtection: true}
	stubConnectivity(t, netconf.ConnectivityOffline, &checks)
	if _, ipcErr := e.resolveAPI(context.Background(), caller, true); ipcErr != errNetworkUnavailable {
		t.Fatalf("offline without blocking: %+v", ipcErr)
	}
	e.prot = preparedProtection(1000)
	stubPortal(t, true, &portalCalls)
	if _, ipcErr := e.resolveAPI(context.Background(), caller, false); ipcErr != errCaptivePortal {
		t.Fatalf("portal: %+v", ipcErr)
	}
	if checks != 4 {
		t.Fatalf("%d checks, want 4", checks)
	}

	// Without a protection nothing is resolved nor checked.
	e.prot = nil
	if result, ipcErr := e.resolveAPI(context.Background(), caller, false); ipcErr != nil || len(result) != 0 {
		t.Fatalf("unprotected: %v %+v", result, ipcErr)
	}
	if checks != 4 {
		t.Fatalf("checked without a failed resolution (%d checks)", checks)
	}
}

// system.connectivity answers any account, without authorization and
// without the engine lock, with the mark of the service.
func TestSystemConnectivity(t *testing.T) {
	if !readOnlyMethods["system"]["connectivity"] {
		t.Fatal("system.connectivity needs an authorization")
	}
	e := wgTestEngine(t)
	var mark atomic.Uint32
	saved := checkConnectivity
	checkConnectivity = func(_ context.Context, m uint32) netconf.Connectivity {
		mark.Store(m)
		return netconf.ConnectivityCaptivePortal
	}
	t.Cleanup(func() { checkConnectivity = saved })

	e.mu.Lock()
	defer e.mu.Unlock()
	type answer struct {
		result any
		err    *ipc.Error
	}
	answers := make(chan answer, 1)
	go func() {
		result, ipcErr := e.Handle(context.Background(), ipc.Caller{UID: 1234, GID: 1234}, ipc.Request{Version: 1, Channel: "system", Method: "connectivity"})
		answers <- answer{result, ipcErr}
	}()
	select {
	case got := <-answers:
		if got.err != nil {
			t.Fatalf("connectivity: %+v", got.err)
		}
		if state, _ := got.result.(map[string]any); len(state) != 1 || state["state"] != "captivePortal" {
			t.Fatalf("connectivity = %v", got.result)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("system.connectivity waits for the engine lock")
	}
	if mark.Load() != e.cfg.Mark || e.cfg.Mark == 0 {
		t.Fatalf("checked with mark %#x, want %#x", mark.Load(), e.cfg.Mark)
	}
}

// The boot connection and the resume keep trying after
// network_unavailable: the network may come back (networkAvailable wakes
// them up).
func TestBootKeepsRetryingWhenOffline(t *testing.T) {
	for _, kind := range []bootKind{bootAutoConnect, bootResume} {
		t.Run(string(kind), func(t *testing.T) {
			attempts := bootTestDelays(t, time.Millisecond, time.Millisecond)
			var calls atomic.Int32
			saved := bootConnect
			bootConnect = func(*Engine, context.Context, ipc.Caller, wgConnectArgs, Options) *ipc.Error {
				if calls.Add(1) <= 2 {
					return errNetworkUnavailable
				}
				return nil
			}
			// Restored after the engine's cleanup, which waits for the run.
			t.Cleanup(func() { bootConnect = saved })
			e := bootTestEngine(t)
			run := &bootRun{kind: kind, uid: 1000, args: bootTestArgs(t), opts: bootTestOptions}
			e.launchBoot(context.Background(), run)
			for i, want := range []string{"network_unavailable", "network_unavailable", ""} {
				select {
				case err := <-attempts:
					got := ""
					if err != nil {
						got = err.Code
					}
					if got != want {
						t.Fatalf("attempt %d: %q, want %q", i+1, got, want)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("attempt %d never made", i+1)
				}
			}
			select {
			case <-run.ctx.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("boot connection still running after it connected")
			}
		})
	}
}

// An endpoint name that does not resolve on an offline computer gives
// network_unavailable, after the portal probe; online, the old code.
func TestEndpointResolutionReportsOffline(t *testing.T) {
	e := disconnectTestEngine(t)
	ctx := context.Background()
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return nil, errors.New("no answer") })
	opts := Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true}
	portalCalls, checks := 0, 0
	stubPortal(t, false, &portalCalls)
	stubConnectivity(t, netconf.ConnectivityOffline, &checks)
	if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, wgRootTestArgs(t), opts); ipcErr != errNetworkUnavailable {
		t.Fatalf("connect offline = %+v, want %s", ipcErr, errNetworkUnavailable.Code)
	}
	disconnectTestAssertProtected(t, e, WireGuard)
	stubConnectivity(t, netconf.ConnectivityOnline, &checks)
	if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, wgRootTestArgs(t), opts); ipcErr == nil || ipcErr.Code != errEndpoint.Code {
		t.Fatalf("connect online = %+v, want %s", ipcErr, errEndpoint.Code)
	}
	stubPortal(t, true, &portalCalls)
	stubConnectivity(t, netconf.ConnectivityOffline, &checks)
	if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, wgRootTestArgs(t), opts); ipcErr != errCaptivePortal {
		t.Fatalf("connect behind a portal = %+v", ipcErr)
	}
	if portalCalls != 3 || checks != 2 {
		t.Fatalf("%d probes and %d checks, want 3 and 2", portalCalls, checks)
	}
}
