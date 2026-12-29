// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// These tests install the nftables table, links and policy routing of the
// service. They need root and a network namespace of their own:
//
//	sudo unshare -n ./engine.test -test.v -test.run TestDisconnect
//
// They are skipped otherwise, and never touch the resolver configuration
// (shared with the host) nor send traffic outside the namespace.

var disconnectTestUser = ipc.Caller{UID: 1000, GID: 1000}

var disconnectTestOptions = map[string]any{"killSwitch": true, "dnsProtection": true, "webRtcProtection": true}

func disconnectTestRequireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root, in a network namespace of its own (unshare -n)")
	}
	self, selfErr := os.Readlink("/proc/self/ns/net")
	host, hostErr := os.Readlink("/proc/1/ns/net")
	if selfErr != nil || hostErr != nil || self == host {
		t.Skip("refusing to change the host network: run in a network namespace of its own (unshare -n)")
	}
	if !firewall.Available() {
		t.Skip("nft is not installed")
	}
}

func disconnectTestEngine(t *testing.T) *Engine {
	t.Helper()
	disconnectTestRequireRoot(t)
	dir := t.TempDir()
	// The test has a network namespace of its own but the system bus of the
	// computer, whose systemd-resolved would take the number of an interface
	// of the test for one of its own.
	const busVariable = "DBUS_SYSTEM_BUS_ADDRESS"
	if os.Getenv(busVariable) == "" {
		t.Setenv(busVariable, "unix:path="+filepath.Join(dir, "no-bus"))
		sysbus.Close()
	}
	cfg := DefaultConfig("test")
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.RunDir = filepath.Join(dir, "run")
	// Never resolvable: arming the protection sends nothing outside.
	cfg.APIHost = "fuzevpn-disconnect-test.invalid"
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Every account is at the computer, whatever logind says of these uids
	// on the host running the tests (a CI runner has no session for them):
	// an owner is never away, so another account cannot release its
	// protection unless a test says otherwise.
	e.access.userState = func(context.Context, uint32) (string, error) { return "active", nil }
	if err := firewall.Remove(context.Background()); err != nil {
		t.Fatalf("nftables cleanup: %v", err)
	}
	t.Cleanup(func() {
		e.mu.Lock()
		e.stopWireGuardLocked()
		e.mu.Unlock()
		_ = e.routing.Remove()
		_ = firewall.Remove(context.Background())
	})
	return e
}

// disconnectTestCall sends one request as the clients do, after the access
// check.
func disconnectTestCall(t *testing.T, e *Engine, protocol Protocol, method string, args any) *ipc.Error {
	t.Helper()
	var raw json.RawMessage
	if args != nil {
		var err error
		if raw, err = json.Marshal(args); err != nil {
			t.Fatal(err)
		}
	}
	req := ipc.Request{Version: 1, Channel: string(protocol), Method: method, Args: raw}
	var ipcErr *ipc.Error
	switch protocol {
	case WireGuard:
		_, ipcErr = e.handleWireGuard(context.Background(), disconnectTestUser, req)
	case OpenVPN:
		_, ipcErr = e.handleOpenVPN(context.Background(), disconnectTestUser, req)
	default:
		t.Fatalf("unknown protocol %q", protocol)
	}
	return ipcErr
}

func disconnectTestPrepare(t *testing.T, e *Engine, protocol Protocol) {
	t.Helper()
	if ipcErr := disconnectTestCall(t, e, protocol, "prepareConnection", disconnectTestOptions); ipcErr != nil {
		t.Fatalf("prepareConnection(%s): %+v", protocol, ipcErr)
	}
}

func disconnectTestStop(t *testing.T, e *Engine, protocol Protocol) {
	t.Helper()
	if ipcErr := disconnectTestCall(t, e, protocol, "disconnect", nil); ipcErr != nil {
		t.Fatalf("disconnect(%s): %+v", protocol, ipcErr)
	}
}

func disconnectTestOther(protocol Protocol) Protocol {
	if protocol == WireGuard {
		return OpenVPN
	}
	return WireGuard
}

func disconnectTestTablePresent(t *testing.T) bool {
	t.Helper()
	present, err := firewall.Present(context.Background())
	if err != nil {
		t.Fatalf("nft list tables: %v", err)
	}
	return present
}

// disconnectTestRoutingPresent reports whether a FuzeVPN policy rule or a route of
// the FuzeVPN table remains.
func disconnectTestRoutingPresent(t *testing.T, e *Engine) bool {
	t.Helper()
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := netlink.RuleList(family)
		if err != nil {
			t.Fatalf("rule list: %v", err)
		}
		for _, rule := range rules {
			if rule.Priority >= e.cfg.RulePriority && rule.Priority <= e.cfg.RulePriority+9 {
				return true
			}
		}
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: e.cfg.Table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			t.Fatalf("route list: %v", err)
		}
		if len(routes) > 0 {
			return true
		}
	}
	return false
}

// disconnectTestAssertProtected checks that the kill switch is still armed for owner:
// engine state, status seen by the clients, nftables table and persisted
// intent.
func disconnectTestAssertProtected(t *testing.T, e *Engine, owner Protocol) {
	t.Helper()
	e.state.RLock()
	var current protection
	armed := e.prot != nil
	if armed {
		current = *e.prot
	}
	e.state.RUnlock()
	if !armed {
		t.Fatalf("protection released, want it kept for %s", owner)
	}
	if current.Protocol != owner || current.Phase != firewall.PhasePrepared || !current.Options.KillSwitch {
		t.Fatalf("protection = %+v, want the prepared kill switch of %s", current, owner)
	}
	if !disconnectTestTablePresent(t) {
		t.Fatal("nftables table removed while the protection is armed")
	}
	data, err := os.ReadFile(e.protectionPath())
	if err != nil {
		t.Fatalf("protection.json: %v", err)
	}
	var saved protection
	if err := json.Unmarshal(data, &saved); err != nil || saved.Protocol != owner || !saved.Options.KillSwitch {
		t.Fatalf("protection.json = %s (%v), want the kill switch of %s", data, err, owner)
	}
	// The clients find the remaining owner through these reads.
	ctx := context.Background()
	if active, _ := e.statusFor(ctx, disconnectTestUser, owner)["active"].(bool); !active {
		t.Fatalf("%s protection reported inactive", owner)
	}
	if active, _ := e.statusFor(ctx, disconnectTestUser, disconnectTestOther(owner))["active"].(bool); active {
		t.Fatalf("%s protection reported active", disconnectTestOther(owner))
	}
}

// disconnectTestAssertReleased checks that nothing of the protection remains.
func disconnectTestAssertReleased(t *testing.T, e *Engine) {
	t.Helper()
	e.state.RLock()
	p, iface, tunnel := e.prot, e.iface, e.wgTunnel
	e.state.RUnlock()
	if p != nil {
		t.Fatalf("protection still armed: %+v", *p)
	}
	if iface != "" || tunnel != nil {
		t.Fatalf("tunnel state left: iface=%q tunnel=%v", iface, tunnel != nil)
	}
	if disconnectTestTablePresent(t) {
		t.Fatal("nftables table still installed")
	}
	if _, err := os.Stat(e.protectionPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("protection.json still present (%v)", err)
	}
	if disconnectTestRoutingPresent(t, e) {
		t.Fatal("FuzeVPN routing left")
	}
	if netconf.LinkExists(wg.InterfaceName) {
		t.Fatal("WireGuard interface left")
	}
}

// disconnectTestStartWireGuard leaves the engine as connectWireGuard does once
// connected: WireGuard protection in the tunnel phase, interface up, routes
// installed. DNS is not applied (the resolver configuration is shared with
// the host), and the peer is a documentation address the namespace has no
// route to.
func disconnectTestStartWireGuard(t *testing.T, e *Engine) {
	t.Helper()
	ctx := context.Background()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := netip.MustParseAddrPort("192.0.2.1:51820")
	disconnectTestPrepare(t, e, WireGuard)

	e.mu.Lock()
	defer e.mu.Unlock()
	e.state.Lock()
	e.endpoints = []firewall.Endpoint{{Addr: endpoint.Addr(), Port: endpoint.Port(), Protocol: "udp"}}
	e.state.Unlock()
	tunnel, err := wg.Up(wg.Config{
		PrivateKey:    key,
		PeerPublicKey: peer.PublicKey(),
		Endpoint:      endpoint,
		Addresses:     []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32")},
		AllowedIPs:    []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		Mark:          e.cfg.Mark,
	})
	if err != nil {
		t.Skipf("no WireGuard implementation usable here: %v", err)
	}
	e.state.Lock()
	e.wgTunnel = tunnel
	e.wgOwner = disconnectTestUser.UID
	e.state.Unlock()
	spec := netconf.RouteSpec{
		Interface: wg.InterfaceName,
		Endpoints: []netip.AddrPort{endpoint},
		DNS:       []netip.Addr{netip.MustParseAddr("10.66.0.1")},
		Split:     firewall.SplitOff,
	}
	if err := e.applyRoutesLocked(spec); err != nil {
		t.Fatalf("routes: %v", err)
	}
	if err := e.promoteLocked(ctx, wg.InterfaceName, []netip.Addr{netip.MustParseAddr("10.66.0.2")}, false); err != nil {
		t.Fatalf("tunnel phase: %v", err)
	}
	if !disconnectTestRoutingPresent(t, e) || !netconf.LinkExists(wg.InterfaceName) {
		t.Fatal("WireGuard tunnel not in place")
	}
}

// A switch prepared for one protocol (Dart: prepare WireGuard, then stop
// OpenVPN to free the location; OpenVPN renewal from WireGuard) must keep
// its kill switch when the previous protocol is stopped, even before the
// new tunnel exists.
func TestDisconnectOtherProtocolKeepsProtection(t *testing.T) {
	for _, owner := range []Protocol{OpenVPN, WireGuard} {
		t.Run(string(owner), func(t *testing.T) {
			e := disconnectTestEngine(t)
			disconnectTestPrepare(t, e, owner)
			disconnectTestAssertProtected(t, e, owner)

			disconnectTestStop(t, e, disconnectTestOther(owner))
			disconnectTestAssertProtected(t, e, owner)
			// Repeated, as the clients may do after a lost response.
			disconnectTestStop(t, e, disconnectTestOther(owner))
			disconnectTestAssertProtected(t, e, owner)
		})
	}
}

func TestDisconnectOwnerReleasesProtection(t *testing.T) {
	for _, owner := range []Protocol{WireGuard, OpenVPN} {
		t.Run(string(owner), func(t *testing.T) {
			e := disconnectTestEngine(t)
			disconnectTestPrepare(t, e, owner)
			disconnectTestStop(t, e, owner)
			disconnectTestAssertReleased(t, e)
		})
	}
}

// The explicit disconnects that address both protocols (fuzevpn disconnect,
// fuzevpn logout, the Dart disconnect after a cancelled command) release
// the protection whatever its owner and the order of the requests.
func TestDisconnectBothProtocolsReleasesProtection(t *testing.T) {
	for _, owner := range []Protocol{WireGuard, OpenVPN} {
		for _, first := range []Protocol{WireGuard, OpenVPN} {
			t.Run(string(owner)+"/"+string(first)+"_first", func(t *testing.T) {
				e := disconnectTestEngine(t)
				disconnectTestPrepare(t, e, owner)
				disconnectTestStop(t, e, first)
				disconnectTestStop(t, e, disconnectTestOther(first))
				disconnectTestAssertReleased(t, e)
			})
		}
	}
}

// An unreadable record restores a WireGuard kill switch any account may
// release: stopping OpenVPN keeps it, the WireGuard disconnect (which the
// clients send once they see the WireGuard protection) releases it.
func TestDisconnectUnreadableRecordStaysReleasable(t *testing.T) {
	e := disconnectTestEngine(t)
	if err := os.WriteFile(e.protectionPath(), []byte("{damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.RestoreEarlyBoot(context.Background()); err != nil {
		t.Fatalf("restore: %v", err)
	}
	e.state.RLock()
	owner := e.prot.Owner
	e.state.RUnlock()
	if owner != ownerAnyone {
		t.Fatalf("owner = %d, want anyone", owner)
	}
	if !disconnectTestTablePresent(t) {
		t.Fatal("kill switch not restored")
	}
	disconnectTestStop(t, e, OpenVPN)
	if e.prot == nil || !disconnectTestTablePresent(t) {
		t.Fatal("stopping OpenVPN released the restored WireGuard kill switch")
	}
	if active, _ := e.statusFor(context.Background(), disconnectTestUser, WireGuard)["active"].(bool); !active {
		t.Fatal("restored protection not reported as WireGuard")
	}
	disconnectTestStop(t, e, WireGuard)
	disconnectTestAssertReleased(t, e)
}

// OpenVPN renewal from a connected WireGuard tunnel (Dart
// _suspendForOpenVpnRenewal): prepare OpenVPN, then stop WireGuard. The
// WireGuard tunnel, its routes and the tunnel phase go away; the OpenVPN
// kill switch stays. The explicit disconnect then still releases it.
func TestDisconnectStoppedTunnelLowersOtherProtection(t *testing.T) {
	e := disconnectTestEngine(t)
	disconnectTestStartWireGuard(t, e)
	disconnectTestPrepare(t, e, OpenVPN)
	if e.wgTunnel == nil || e.iface != wg.InterfaceName {
		t.Fatal("prepareConnection changed the running tunnel")
	}

	disconnectTestStop(t, e, WireGuard)
	disconnectTestAssertProtected(t, e, OpenVPN)
	if e.wgTunnel != nil || netconf.LinkExists(wg.InterfaceName) {
		t.Fatal("WireGuard tunnel still running")
	}
	if e.iface != "" || e.route != nil || disconnectTestRoutingPresent(t, e) {
		t.Fatalf("stale routing kept: iface=%q route=%v", e.iface, e.route != nil)
	}

	disconnectTestStop(t, e, OpenVPN)
	disconnectTestAssertReleased(t, e)
}

// Disconnecting the other protocol leaves the owner's connected tunnel, its
// routes and the tunnel phase alone (`fuzevpn disconnect` always sends both
// requests, the other protocol first in one of the two cases).
func TestDisconnectOtherProtocolLeavesOwnerTunnel(t *testing.T) {
	e := disconnectTestEngine(t)
	disconnectTestStartWireGuard(t, e)
	disconnectTestStop(t, e, OpenVPN)
	e.state.RLock()
	p, iface, route, tunnel := e.prot, e.iface, e.route, e.wgTunnel
	e.state.RUnlock()
	if p == nil || p.Protocol != WireGuard || p.Phase != firewall.PhaseTunnel {
		t.Fatalf("protection changed: %+v", p)
	}
	if tunnel == nil || iface != wg.InterfaceName || route == nil || !netconf.LinkExists(wg.InterfaceName) || !disconnectTestRoutingPresent(t, e) {
		t.Fatalf("owner tunnel touched: iface=%q route=%v tunnel=%v", iface, route != nil, tunnel != nil)
	}
	if !disconnectTestTablePresent(t) {
		t.Fatal("table removed")
	}
	disconnectTestStop(t, e, WireGuard)
	disconnectTestAssertReleased(t, e)
}

// A switch to OpenVPN prepared while WireGuard is still up, then abandoned:
// the explicit disconnect of the owner releases everything, including the
// leftover tunnel, so the order of the clients' requests does not matter.
func TestDisconnectOwnerReleasesLeftoverTunnel(t *testing.T) {
	for _, second := range []bool{false, true} {
		name := "owner_only"
		if second {
			name = "owner_then_other"
		}
		t.Run(name, func(t *testing.T) {
			e := disconnectTestEngine(t)
			disconnectTestStartWireGuard(t, e)
			disconnectTestPrepare(t, e, OpenVPN)

			disconnectTestStop(t, e, OpenVPN)
			disconnectTestAssertReleased(t, e)
			if second {
				disconnectTestStop(t, e, WireGuard)
				disconnectTestAssertReleased(t, e)
			}
		})
	}
}
