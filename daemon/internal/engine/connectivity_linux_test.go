// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// TestMain keeps every test off the network: the connectivity check sends
// probes to the Internet, and under unshare -n its kernel check would say
// offline and change the codes the other tests expect. Tests of the check
// stub it with stubConnectivity.
//
// Every uid is an account: the vault refuses the ones that do not resolve,
// and those of the tests exist on no computer in particular.
func TestMain(m *testing.M) {
	checkConnectivity = func(context.Context, uint32) netconf.Connectivity { return netconf.ConnectivityUnknown }
	vaultOptions = []vault.Option{vault.WithAccountLookup(func(uid uint32) (vault.Account, error) {
		return vault.Account{Name: fmt.Sprintf("user%d", uid)}, nil
	})}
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
// code: online, a portal the protection does not hide and unknown keep it,
// and so does a network on which nothing answered (F-27): its silence may
// be meant to end the attempts before the protocol that would get through.
func TestHandshakeFailureReportsOffline(t *testing.T) {
	e := clockTestEngine(t)
	ctx := context.Background()
	fine := time.Now()
	stubClock(t, fine, false, true)
	portalCalls, checks := 0, 0
	stubPortal(t, false, &portalCalls)

	for _, state := range []netconf.Connectivity{netconf.ConnectivityOnline, netconf.ConnectivityCaptivePortal, netconf.ConnectivityUnknown, netconf.ConnectivityNoAnswer} {
		stubConnectivity(t, state, &checks)
		if got := e.handshakeFailure(ctx, clockTestUID, errHandshake); got != errHandshake {
			t.Errorf("%s: %+v", state, got)
		}
	}
	stubConnectivity(t, netconf.ConnectivityOffline, &checks)
	if got := e.handshakeFailure(ctx, clockTestUID, errHandshake); got != errNetworkUnavailable {
		t.Fatalf("offline: %+v, want %s", got, errNetworkUnavailable.Code)
	}
	if checks != 5 {
		t.Fatalf("%d checks, want 5", checks)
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
	if checks != 5 {
		t.Fatalf("checked the connectivity after an earlier answer (%d checks)", checks)
	}
	// A cancelled connection keeps its own error without checking.
	e.prot = nil
	stubClock(t, fine, false, true)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got := e.handshakeFailure(cancelled, clockTestUID, errTunnel); got != errTunnel || checks != 5 {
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
	for _, state := range []netconf.Connectivity{netconf.ConnectivityOnline, netconf.ConnectivityUnknown, netconf.ConnectivityNoAnswer} {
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
	if checks != 5 {
		t.Fatalf("%d checks, want 5", checks)
	}

	// Without a protection nothing is resolved nor checked.
	e.prot = nil
	if result, ipcErr := e.resolveAPI(context.Background(), caller, false); ipcErr != nil || len(result) != 0 {
		t.Fatalf("unprotected: %v %+v", result, ipcErr)
	}
	if checks != 5 {
		t.Fatalf("checked without a failed resolution (%d checks)", checks)
	}
}

// F-27: the connectivity probe authenticates the API of this service. The
// answers of the plain HTTP checks alone would leave the verdicts "sign-in
// page" and "nothing answers" to whoever holds the network.
func TestEngineNamesTheAPIToTheConnectivityProbe(t *testing.T) {
	netconf.SetConnectivityAnchor(nil)
	e := wgTestEngine(t)
	if e.cfg.APIHost == "" || netconf.ConnectivityAnchor() != e.cfg.APIHost {
		t.Fatalf("the probe authenticates %q, want the API host %q", netconf.ConnectivityAnchor(), e.cfg.APIHost)
	}
}

// The decision taken on F-27: while a tunnel is up, the probe authenticates
// nothing. Its handshake with the API would leave by the physical interface
// and name FuzeVPN to the local network (DNS query and SNI), Stealth
// included, while the requests to the API travel inside the tunnel. The
// answer follows the state at each probe: whatever brings the protection
// back to its prepared phase, or releases it, gives the API back.
func TestTunnelUpTakesTheAPIFromTheConnectivityProbe(t *testing.T) {
	e := wgTestEngine(t)
	api := e.cfg.APIHost
	if api == "" {
		t.Fatal("the test engine has no API host")
	}
	armed := func(protocol Protocol, phase firewall.Phase) *protection {
		return &protection{Owner: 1000, Protocol: protocol, Options: Options{KillSwitch: true}, Phase: phase}
	}
	for _, c := range []struct {
		name  string
		prot  *protection
		iface string
		want  string
	}{
		{"no protection, no tunnel", nil, "", api},
		{"WireGuard prepared", armed(WireGuard, firewall.PhasePrepared), "", api},
		{"OpenVPN prepared", armed(OpenVPN, firewall.PhasePrepared), "", api},
		{"WireGuard, AmneziaWG or Stealth tunnel", armed(WireGuard, firewall.PhaseTunnel), wg.InterfaceName, ""},
		{"OpenVPN tunnel", armed(OpenVPN, firewall.PhaseTunnel), ovpn.InterfaceName, ""},
		{"tunnel phase, interface being recreated", armed(OpenVPN, firewall.PhaseTunnel), "", ""},
		{"tunnel still up under the protection of the other protocol", armed(OpenVPN, firewall.PhasePrepared), wg.InterfaceName, ""},
		{"tunnel without a protection", nil, wg.InterfaceName, ""},
	} {
		e.state.Lock()
		e.prot, e.iface = c.prot, c.iface
		e.state.Unlock()
		if got := netconf.ConnectivityAnchor(); got != c.want {
			t.Errorf("%s: the probe authenticates %q, want %q", c.name, got, c.want)
		}
	}
}

// The same through the changes of phase themselves: the promotion takes
// the API away and stops the probe in flight, once the state says "tunnel"
// (a probe stopped before would only be replaced by another with the API);
// the return to the prepared phase and the release give it back.
func TestPhaseChangesMoveTheAnchorOfTheConnectivityProbe(t *testing.T) {
	if os.Geteuid() == 0 {
		disconnectTestRequireRoot(t)
	}
	e := wgTestEngine(t)
	api := e.cfg.APIHost
	ctx := context.Background()
	savedApply, savedChanged := applyTable, anchorChanged
	applyTable = func(context.Context, firewall.Policy) error { return nil }
	var told []string
	anchorChanged = func() { told = append(told, netconf.ConnectivityAnchor()) }
	t.Cleanup(func() { applyTable, anchorChanged = savedApply, savedChanged })
	var removed error
	stubTableRemoval(t, true, &removed)
	stubTablePresent(t, false, nil)
	anchor := func(step, want string) {
		t.Helper()
		if got := netconf.ConnectivityAnchor(); got != want {
			t.Fatalf("%s: the probe authenticates %q, want %q", step, got, want)
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	e.state.Lock()
	e.prot = &protection{Owner: 1000, Protocol: WireGuard, Options: Options{KillSwitch: true}, Phase: firewall.PhasePrepared}
	e.state.Unlock()
	anchor("prepared", api)
	if err := e.promoteLocked(ctx, wg.InterfaceName, nil, false); err != nil {
		t.Fatalf("tunnel phase: %v", err)
	}
	anchor("tunnel up", "")
	if len(told) != 1 || told[0] != "" {
		t.Fatalf("the probe in flight was told %q at the promotion, want once, with no host left", told)
	}
	e.lowerToPreparedLocked(ctx)
	anchor("back in the prepared phase", api)
	if err := e.promoteLocked(ctx, wg.InterfaceName, nil, false); err != nil {
		t.Fatalf("tunnel phase again: %v", err)
	}
	anchor("tunnel up again", "")
	_ = e.releaseLocked(ctx)
	anchor("released", api)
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
	for _, state := range []netconf.Connectivity{netconf.ConnectivityOnline, netconf.ConnectivityNoAnswer} {
		stubConnectivity(t, state, &checks)
		if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, wgRootTestArgs(t), opts); ipcErr == nil || ipcErr.Code != errEndpoint.Code {
			t.Fatalf("connect %s = %+v, want %s", state, ipcErr, errEndpoint.Code)
		}
	}
	stubPortal(t, true, &portalCalls)
	stubConnectivity(t, netconf.ConnectivityOffline, &checks)
	if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, wgRootTestArgs(t), opts); ipcErr != errCaptivePortal {
		t.Fatalf("connect behind a portal = %+v", ipcErr)
	}
	if portalCalls != 4 || checks != 3 {
		t.Fatalf("%d probes and %d checks, want 4 and 3", portalCalls, checks)
	}
}
