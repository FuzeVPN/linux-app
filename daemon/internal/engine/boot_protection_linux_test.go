// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
)

// F-33: a refusal that depends on the network of the moment does not end the
// boot connection, and the protection an earlier attempt armed stays. A
// network announcing a subnet that covers a tunnel address could otherwise
// lift the kill switch.
func TestBootKeepsRetryingOnANetworkConflict(t *testing.T) {
	for _, kind := range []bootKind{bootAutoConnect, bootResume} {
		t.Run(string(kind), func(t *testing.T) {
			attempts := bootTestDelays(t, time.Millisecond, time.Millisecond)
			var removed error
			removals := stubTableRemoval(t, true, &removed)
			var calls atomic.Int32
			var armedOptions atomic.Bool
			saved := bootConnect
			bootConnect = func(e *Engine, ctx context.Context, caller ipc.Caller, _ wgConnectArgs, _ Options) *ipc.Error {
				armedOptions.Store(keepsArmedOptions(ctx))
				switch calls.Add(1) {
				case 1:
					// Offline: the attempt arms the protection, then fails.
					e.state.Lock()
					e.prot = preparedProtection(caller.UID)
					e.state.Unlock()
					return errNetworkUnavailable
				case 2, 3:
					return errNetworkConflict
				}
				return nil
			}
			// Restored after the engine's cleanup, which waits for the run.
			t.Cleanup(func() { bootConnect = saved })
			e := bootTestEngine(t)
			run := &bootRun{kind: kind, uid: 1000, args: bootTestArgs(t), opts: bootTestOptions}
			e.launchBoot(context.Background(), run)
			for i, want := range []*ipc.Error{errNetworkUnavailable, errNetworkConflict, errNetworkConflict, nil} {
				select {
				case err := <-attempts:
					if err != want {
						t.Fatalf("attempt %d: %+v, want %+v", i+1, err, want)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("attempt %d never made: the boot connection was abandoned", i+1)
				}
			}
			select {
			case <-run.ctx.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("boot connection still running after it connected")
			}
			e.state.RLock()
			armed := e.prot != nil
			e.state.RUnlock()
			if !armed || *removals != 0 {
				t.Fatalf("protection armed=%v, table removals=%d: the conflict released the protection", armed, *removals)
			}
			if !armedOptions.Load() {
				t.Fatal("the attempts do not ask to keep the options of the protection in place")
			}
		})
	}
}

// The clients read one code; only the service tells the two refusals apart.
func TestNetworkConflictKeepsTheClientCode(t *testing.T) {
	if errNetworkConflict == errInvalidConfig || errNetworkConflict.Code != errInvalidConfig.Code ||
		errNetworkConflict.Message != errInvalidConfig.Message {
		t.Fatalf("network conflict = %+v, invalid configuration = %+v", errNetworkConflict, errInvalidConfig)
	}
}

// bootProtectionTestOffline makes every connection attempt fail once the
// protection is armed: the name of the server does not resolve.
func bootProtectionTestOffline(t *testing.T) {
	t.Helper()
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return nil, errors.New("no answer") })
	portalCalls, checks := 0, 0
	stubPortal(t, false, &portalCalls)
	stubConnectivity(t, netconf.ConnectivityOffline, &checks)
}

// F-32: the connection at startup must never replace the options of a
// protection in place (the kill switch restored from the previous run) by
// the older ones recorded with the last WireGuard connection.
func TestBootConnectionKeepsTheOptionsOfAProtectionInPlace(t *testing.T) {
	strict := Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true}
	recorded := Options{SplitMode: firewall.SplitExclude, SplitRanges: []string{"198.51.100.0/24"}, SplitLAN: true}
	for _, protocol := range []Protocol{WireGuard, OpenVPN} {
		t.Run(string(protocol), func(t *testing.T) {
			e := disconnectTestEngine(t)
			ctx := context.Background()
			wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
			bootProtectionTestOffline(t)
			// What Restore leaves: the kill switch of the previous run.
			e.mu.Lock()
			ipcErr := e.prepareLocked(ctx, disconnectTestUser, protocol, strict)
			e.mu.Unlock()
			if ipcErr != nil {
				t.Fatalf("prepare: %+v", ipcErr)
			}

			ipcErr = e.connectWireGuard(withArmedOptions(ctx), disconnectTestUser, wgRootTestArgs(t), recorded)
			if ipcErr != errNetworkUnavailable {
				t.Fatalf("boot attempt = %+v, want %s", ipcErr, errNetworkUnavailable.Code)
			}
			e.state.RLock()
			prot := *e.prot
			e.state.RUnlock()
			if prot.Protocol != WireGuard || !prot.Options.KillSwitch || !prot.Options.DNSProtection ||
				prot.Options.splitMode() != firewall.SplitOff || prot.Options.SplitLAN {
				t.Fatalf("protection after the boot attempt = %+v: the recorded options replaced those in place", prot)
			}
			saved, err := e.savedProtection()
			if err != nil || saved == nil || !saved.Options.KillSwitch {
				t.Fatalf("record after the boot attempt = %+v (%v): the next start would not block", saved, err)
			}
			table := nftTable(t)
			blocks := false
			for _, rule := range strings.Split(nftChain(table, "output"), "\n") {
				blocks = blocks || strings.TrimSpace(rule) == "drop"
			}
			if strings.Contains(table, "198.51.100.0/24") || !blocks {
				t.Fatalf("table after the boot attempt:\n%s", table)
			}

			// A connection of a client does not lower them either.
			ipcErr = e.connectWireGuard(ctx, disconnectTestUser, wgRootTestArgs(t), recorded)
			if ipcErr != errNetworkUnavailable {
				t.Fatalf("client attempt = %+v, want %s", ipcErr, errNetworkUnavailable.Code)
			}
			e.state.RLock()
			prot = *e.prot
			e.state.RUnlock()
			if !prot.Options.KillSwitch || prot.Options.splitMode() != firewall.SplitOff {
				t.Fatalf("protection after the client attempt = %+v", prot)
			}
		})
	}
}

// Without a protection in place, the boot connection uses its record.
func TestBootConnectionUsesItsRecordWithoutAProtection(t *testing.T) {
	e := disconnectTestEngine(t)
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	bootProtectionTestOffline(t)
	recorded := Options{DNSProtection: true}
	ipcErr := e.connectWireGuard(withArmedOptions(context.Background()), disconnectTestUser, wgRootTestArgs(t), recorded)
	if ipcErr != errNetworkUnavailable {
		t.Fatalf("boot attempt = %+v, want %s", ipcErr, errNetworkUnavailable.Code)
	}
	e.state.RLock()
	prot := *e.prot
	e.state.RUnlock()
	if prot.Options.KillSwitch || !prot.Options.DNSProtection {
		t.Fatalf("protection = %+v, want the recorded options", prot)
	}
}

// F-33: a tunnel address inside a local network is refused because of the
// network (errNetworkConflict), before anything is armed; one inside an
// excluded range, or a DNS server at the literal address of the server,
// because of the configuration.
func TestAddressConflictsToldApart(t *testing.T) {
	e := disconnectTestEngine(t)
	ctx := context.Background()
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	strict := Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true}

	excluded := strict
	excluded.SplitMode, excluded.SplitRanges = firewall.SplitExclude, []string{"10.66.0.0/24"}
	if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, wgRootTestArgs(t), excluded); ipcErr != errExcludedRange {
		t.Fatalf("tunnel address in an excluded range = %+v, want the invalid configuration with its reason", ipcErr)
	}

	const lanLink = "fz-test-lan"
	routeTestLink(t, lanLink, netip.MustParsePrefix("10.66.0.9/16"))
	if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, wgRootTestArgs(t), strict); ipcErr != errNetworkConflict {
		t.Fatalf("tunnel address in a local network = %+v, want the network conflict", ipcErr)
	}
	e.state.RLock()
	armed := e.prot != nil
	e.state.RUnlock()
	if armed || disconnectTestTablePresent(t) {
		t.Fatal("a refused configuration armed the protection")
	}
	if err := netconf.DeleteLink(lanLink); err != nil {
		t.Fatal(err)
	}

	// The name of the server resolves to its DNS server: the answer of a
	// resolver, which another network may not give.
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.66.0.1")}, nil
	})
	if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, wgRootTestArgs(t), strict); ipcErr != errNetworkConflict {
		t.Fatalf("DNS server at the resolved address = %+v, want the network conflict", ipcErr)
	}
	literal := wgRootTestArgs(t)
	literal.DNS = []string{"9.9.9.9"}
	literal.Endpoint = "9.9.9.9:51820"
	if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, literal, strict); ipcErr != errInvalidConfig {
		t.Fatalf("DNS server at the literal address = %+v, want the invalid configuration", ipcErr)
	}
}

// F-12: the exception of the OpenVPN server is open to every process (its
// packets do not all carry the mark). It must not outlive the tunnel or a
// failed connection, which both return to the prepared phase.
func TestLoweringToPreparedRemovesTheServerException(t *testing.T) {
	e := disconnectTestEngine(t)
	ctx := context.Background()
	disconnectTestPrepare(t, e, OpenVPN)
	const server = "203.0.113.9"
	e.mu.Lock()
	defer e.mu.Unlock()
	e.state.Lock()
	e.endpoints = []firewall.Endpoint{{Addr: netip.MustParseAddr(server), Port: 1194, Protocol: "udp"}}
	e.state.Unlock()
	if err := e.applyFirewall(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nftChain(nftTable(t), "output"), server) {
		t.Fatal("server exception not installed")
	}
	e.lowerToPreparedLocked(ctx)
	e.state.RLock()
	left := len(e.endpoints)
	e.state.RUnlock()
	if left != 0 || strings.Contains(nftTable(t), server) {
		t.Fatalf("server exception left in the prepared phase (%d endpoints):\n%s", left, nftTable(t))
	}
	disconnectTestAssertProtected(t, e, OpenVPN)
}

// F-57: a kill switch to restore that was not installed when the service
// started (fuzevpnd-early-boot did not run) is installed first, and reported.
func TestRestoreReportsAKillSwitchThatWasNotInPlace(t *testing.T) {
	gap := func(e *Engine) bool {
		reported, _ := e.status(context.Background(), disconnectTestUser)["killSwitchGapAtStart"].(bool)
		return reported
	}
	record := &protection{Owner: disconnectTestUser.UID, Protocol: WireGuard, Options: bootTestOptions}

	e := bootTestRootEngine(t)
	if err := e.persistProtection(record); err != nil {
		t.Fatal(err)
	}
	e.Restore(context.Background())
	if !gap(e) {
		t.Fatal("kill switch absent at the start of the service, and not reported")
	}
	disconnectTestAssertProtected(t, e, WireGuard)

	// The next start finds the table the first one left.
	next, err := New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(next.Shutdown)
	next.Restore(context.Background())
	if gap(next) {
		t.Fatal("kill switch in place at the start of the service, reported as absent")
	}
	disconnectTestAssertProtected(t, next, WireGuard)

	// Nothing to restore: nothing to report.
	idle := bootTestRootEngine(t)
	idle.Restore(context.Background())
	if gap(idle) {
		t.Fatal("no kill switch to restore, and a gap reported")
	}
}
