// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// Like the disconnect tests, these need root and a network namespace of
// their own, and are skipped otherwise. The endpoint names below never
// resolve: the namespace has no route, so the marked resolver of the service
// fails at once without sending anything outside.

// wgRootTestArgs is a valid configuration whose endpoint cannot be resolved.
func wgRootTestArgs(t *testing.T) wgConnectArgs {
	t.Helper()
	args := wgTestArgs(t)
	args.Addresses = []string{"10.66.0.2/32"}
	args.Address = "10.66.0.2/32"
	args.DNS = []string{"10.66.0.1"}
	args.AllowedIPs = []string{"0.0.0.0/0"}
	args.Endpoint = "fuzevpn-wireguard-test.invalid:51820"
	return args
}

func wgRootTestIdentity(t *testing.T, e *Engine, uid uint32, account string) {
	t.Helper()
	if _, err := e.wgIDs.Create(uid, account); err != nil {
		t.Fatal(err)
	}
}

// F018: a connection that fails before its tunnel exists must not leave the
// previous tunnel up without its routes, still reporting fresh handshakes.
func TestConnectFailureStopsPreviousTunnel(t *testing.T) {
	e := disconnectTestEngine(t)
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	disconnectTestStartWireGuard(t, e)

	opts := Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true}
	ipcErr := e.connectWireGuard(context.Background(), disconnectTestUser, wgRootTestArgs(t), opts)
	if ipcErr == nil || ipcErr.Code != errEndpoint.Code {
		t.Fatalf("connect = %+v, want %s", ipcErr, errEndpoint.Code)
	}
	e.state.RLock()
	tunnel, endpoints, iface, route := e.wgTunnel, len(e.endpoints), e.iface, e.route
	e.state.RUnlock()
	if tunnel != nil || netconf.LinkExists(wg.InterfaceName) {
		t.Fatal("previous WireGuard tunnel left up after the failure")
	}
	if endpoints != 0 {
		t.Fatal("endpoint exception kept after the failure")
	}
	if iface != "" || route != nil || disconnectTestRoutingPresent(t, e) {
		t.Fatalf("routing left: iface=%q route=%v", iface, route != nil)
	}
	if e.wireGuardConnected() {
		t.Fatal("isConnected true after the failure")
	}
	disconnectTestAssertProtected(t, e, WireGuard)
}

// A resolver that refuses the DNS servers of the VPN is a fault of this
// computer: it has its own code, so that no client goes on to other servers
// and protocols, which would fail the same way.
func TestConnectReportsARefusedDNSConfiguration(t *testing.T) {
	e := disconnectTestEngine(t)
	stealthRootNamespace(t)
	applyWireGuardDNS = func(d *netconf.DNS, iface string, _ []netip.Addr) error {
		if !netconf.LinkExists(iface) {
			t.Errorf("DNS given to %s before it exists", iface)
		}
		return &os.PathError{Op: "rename", Path: "/etc/resolv.conf", Err: unix.EPERM}
	}
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	args := stealthRootArgs(t, stealthRootDeadPeer(t))
	args.Stealth = nil
	ipcErr := e.connectWireGuard(context.Background(), disconnectTestUser, args, bootTestOptions)
	if ipcErr == nil || ipcErr.Code != "wireguard_dns_configuration_failed" {
		t.Fatalf("connect = %+v", ipcErr)
	}
	if netconf.LinkExists(wg.InterfaceName) || disconnectTestRoutingPresent(t, e) {
		t.Fatal("tunnel or routing left after the failure")
	}
	disconnectTestAssertProtected(t, e, WireGuard)
}

// F053: root connecting with its own identity owns the protection, the
// tunnel and the cache together, instead of splitting them with the owner.
func TestRootConnectTakesProtectionOver(t *testing.T) {
	e := disconnectTestEngine(t)
	root := ipc.Caller{UID: 0, GID: 0}
	wgRootTestIdentity(t, e, root.UID, "account-root")
	disconnectTestPrepare(t, e, WireGuard)

	opts := Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true}
	if ipcErr := e.connectWireGuard(context.Background(), root, wgRootTestArgs(t), opts); ipcErr == nil || ipcErr.Code != errEndpoint.Code {
		t.Fatalf("connect = %+v, want %s", ipcErr, errEndpoint.Code)
	}
	e.state.RLock()
	owner := e.prot.Owner
	e.state.RUnlock()
	if owner != root.UID {
		t.Fatalf("protection owner = %d, want root", owner)
	}
	data, err := os.ReadFile(e.protectionPath())
	if err != nil {
		t.Fatal(err)
	}
	var saved protection
	if err := json.Unmarshal(data, &saved); err != nil || saved.Owner != root.UID {
		t.Fatalf("protection.json = %s (%v), want root as owner", data, err)
	}
	// A prepareConnection of root alone still acts for the owner.
	e2 := disconnectTestEngine(t)
	disconnectTestPrepare(t, e2, WireGuard)
	e2.mu.Lock()
	ipcErr := e2.prepareLocked(context.Background(), root, WireGuard, opts)
	e2.mu.Unlock()
	if ipcErr != nil || e2.prot.Owner != disconnectTestUser.UID {
		t.Fatalf("prepare of root: %+v, owner %d", ipcErr, e2.prot.Owner)
	}
}

// F037: the explicit disconnect forgets the reconnection caches and the
// resumption of wireguard-last.json, so a later reconnect never brings back
// an older configuration or its options, even under a protection prepared
// again by the client.
func TestDisconnectForgetsReconnectCaches(t *testing.T) {
	for _, protocol := range []Protocol{WireGuard, OpenVPN} {
		t.Run(string(protocol), func(t *testing.T) {
			e := disconnectTestEngine(t)
			wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
			if err := e.saveLastWireGuard(disconnectTestUser.UID, wgRootTestArgs(t), Options{DNSProtection: true}); err != nil {
				t.Fatal(err)
			}
			disconnectTestPrepare(t, e, protocol)
			e.state.Lock()
			e.wgReconnect = &wgReconnectCache{uid: disconnectTestUser.UID}
			e.ovpnReconnect = &ovpnReconnectCache{uid: disconnectTestUser.UID}
			e.wgResumeLast = true
			e.state.Unlock()
			disconnectTestStop(t, e, protocol)
			disconnectTestAssertReleased(t, e)
			if e.wgReconnect != nil || e.ovpnReconnect != nil || e.wgResumeLast {
				t.Fatal("reconnection state kept after the explicit disconnect")
			}
			if ok, ipcErr := e.reconnectWireGuard(context.Background(), disconnectTestUser); ipcErr != nil || ok != false {
				t.Fatalf("reconnect after disconnect = %v, %+v", ok, ipcErr)
			}
			// The record stays for the boot connection, but the protection the
			// client prepares again never resumes it.
			var last lastWireGuard
			if err := e.vault.ReadJSON(disconnectTestUser.UID, lastWireGuardRecord, &last); err != nil {
				t.Fatalf("wireguard-last.json: %v", err)
			}
			disconnectTestPrepare(t, e, WireGuard)
			if ok, ipcErr := e.reconnectWireGuard(context.Background(), disconnectTestUser); ipcErr != nil || ok != false {
				t.Fatalf("reconnect under a prepared protection = %v, %+v, want false", ok, ipcErr)
			}
			disconnectTestAssertProtected(t, e, WireGuard)
		})
	}
}

// F037 and F048: once a client asks for a new connection, a reconnect no
// longer resumes the configuration restored with the protection, even when
// that connection failed and left the protection prepared.
func TestReconnectNeverResumesReplacedRecord(t *testing.T) {
	e := disconnectTestEngine(t)
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	if err := e.saveLastWireGuard(disconnectTestUser.UID, wgRootTestArgs(t), Options{KillSwitch: true}); err != nil {
		t.Fatal(err)
	}
	disconnectTestPrepare(t, e, WireGuard)
	e.state.Lock()
	e.wgResumeLast = true // as Restore sets it
	e.state.Unlock()
	if _, ok := e.lastWireGuardFor(disconnectTestUser); !ok {
		t.Fatal("restored protection does not resume its record")
	}

	raw, err := json.Marshal(wgRootTestArgs(t))
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{}
	if err := json.Unmarshal(raw, &args); err != nil {
		t.Fatal(err)
	}
	args["endpoint"] = "fuzevpn-wireguard-other.invalid:51820"
	for key, value := range disconnectTestOptions {
		args[key] = value
	}
	if ipcErr := disconnectTestCall(t, e, WireGuard, "connect", args); ipcErr == nil || ipcErr.Code != errEndpoint.Code {
		t.Fatalf("connect = %+v, want %s", ipcErr, errEndpoint.Code)
	}
	disconnectTestAssertProtected(t, e, WireGuard)
	if ok, ipcErr := e.reconnectWireGuard(context.Background(), disconnectTestUser); ipcErr != nil || ok != false {
		t.Fatalf("reconnect after a new connection = %v, %+v, want false", ok, ipcErr)
	}
}

// The same for the caches in memory: a new connection that stopped the
// previous tunnel and then failed leaves nothing to reconnect to, for either
// protocol, and neither does a tunnel suspended for a migration. A
// reconnection that fails keeps its cache for its next attempt.
func TestReconnectNeverResumesReplacedCache(t *testing.T) {
	e := disconnectTestEngine(t)
	ctx := context.Background()
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	disconnectTestPrepare(t, e, WireGuard)
	id, err := e.wgIDs.Load(disconnectTestUser.UID)
	if err != nil {
		t.Fatal(err)
	}
	public, err := id.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true}
	cache := func() *wgReconnectCache {
		return &wgReconnectCache{uid: disconnectTestUser.UID, account: id.AccountID, publicKey: public, args: wgRootTestArgs(t), opts: opts}
	}
	caches := func() (*wgReconnectCache, *ovpnReconnectCache) {
		e.state.RLock()
		defer e.state.RUnlock()
		return e.wgReconnect, e.ovpnReconnect
	}
	nothingToReconnect := func(after string) {
		t.Helper()
		if ok, ipcErr := e.reconnectWireGuard(ctx, disconnectTestUser); ipcErr != nil || ok != false {
			t.Fatalf("reconnect after %s = %v, %+v, want false", after, ok, ipcErr)
		}
		disconnectTestAssertProtected(t, e, WireGuard)
	}

	e.state.Lock()
	e.wgReconnect = cache()
	e.ovpnReconnect = &ovpnReconnectCache{uid: disconnectTestUser.UID}
	e.state.Unlock()
	other := wgRootTestArgs(t)
	other.Endpoint = "fuzevpn-wireguard-other.invalid:51820"
	if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, other, opts); ipcErr == nil || ipcErr.Code != errEndpoint.Code {
		t.Fatalf("connect = %+v, want %s", ipcErr, errEndpoint.Code)
	}
	if wgCache, ovpnCache := caches(); wgCache != nil || ovpnCache != nil {
		t.Fatal("reconnection caches kept by a new connection that failed")
	}
	nothingToReconnect("a new connection that failed")

	kept := cache()
	e.state.Lock()
	e.wgReconnect = kept
	e.state.Unlock()
	if ok, ipcErr := e.reconnectWireGuard(ctx, disconnectTestUser); ipcErr == nil || ipcErr.Code != errEndpoint.Code {
		t.Fatalf("reconnect = %v, %+v, want %s", ok, ipcErr, errEndpoint.Code)
	}
	if wgCache, _ := caches(); wgCache != kept {
		t.Fatal("a reconnection that failed dropped its own cache")
	}

	e.state.Lock()
	e.ovpnReconnect = &ovpnReconnectCache{uid: disconnectTestUser.UID}
	e.state.Unlock()
	if ipcErr := e.suspend(ctx, disconnectTestUser, WireGuard); ipcErr != nil {
		t.Fatal(ipcErr)
	}
	if wgCache, ovpnCache := caches(); wgCache != nil || ovpnCache == nil {
		t.Fatalf("after a WireGuard suspension: WireGuard cache kept %v, OpenVPN cache kept %v, want false and true", wgCache != nil, ovpnCache != nil)
	}
	nothingToReconnect("a suspension for a migration")
}

// F037: both reconnect paths (the cache in memory and the record restored
// with the protection) connect with the options of the protection prepared
// by the client, never the cached ones, and persist those.
func TestReconnectKeepsPreparedOptions(t *testing.T) {
	stale := Options{DNSProtection: true} // kill switch off
	for _, source := range []string{"cache", "record"} {
		t.Run(source, func(t *testing.T) {
			e := disconnectTestEngine(t)
			wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
			disconnectTestPrepare(t, e, WireGuard)
			switch source {
			case "cache":
				id, err := e.wgIDs.Load(disconnectTestUser.UID)
				if err != nil {
					t.Fatal(err)
				}
				public, err := id.PublicKey()
				if err != nil {
					t.Fatal(err)
				}
				e.state.Lock()
				e.wgReconnect = &wgReconnectCache{uid: disconnectTestUser.UID, account: id.AccountID, publicKey: public, args: wgRootTestArgs(t), opts: stale}
				e.state.Unlock()
			case "record":
				if err := e.saveLastWireGuard(disconnectTestUser.UID, wgRootTestArgs(t), stale); err != nil {
					t.Fatal(err)
				}
				e.state.Lock()
				e.wgResumeLast = true // as Restore sets it
				e.state.Unlock()
			}
			ok, ipcErr := e.reconnectWireGuard(context.Background(), disconnectTestUser)
			if ipcErr == nil || ipcErr.Code != errEndpoint.Code {
				t.Fatalf("reconnect = %v, %+v, want %s", ok, ipcErr, errEndpoint.Code)
			}
			// Kill switch still on, in memory and in protection.json.
			disconnectTestAssertProtected(t, e, WireGuard)
			e.state.RLock()
			opts := e.prot.Options
			e.state.RUnlock()
			if !opts.WebRTCProtection {
				t.Fatalf("protection options = %+v, want the prepared ones", opts)
			}
		})
	}
}

// F018 and F045: isConnected needs a connection that succeeded, a fresh
// handshake, dated on the monotonic clock, and a tunnel that carries the
// routes. A peer interface in the same namespace answers the handshakes over
// loopback.
func TestConnectedNeedsRoutedTunnel(t *testing.T) {
	e := disconnectTestEngine(t)
	ctx := context.Background()
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	ours, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	const peerName = "fzvtest-peer"
	attrs := netlink.NewLinkAttrs()
	attrs.Name = peerName
	if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs}); err != nil {
		t.Skipf("no kernel WireGuard for the test peer: %v", err)
	}
	t.Cleanup(func() { _ = netconf.DeleteLink(peerName) })
	client, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	port := 51999
	if err := client.ConfigureDevice(peerName, wgtypes.Config{
		PrivateKey: &theirs,
		ListenPort: &port,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:  ours.PublicKey(),
			AllowedIPs: ipNetsForTest(t, "10.66.0.2/32"),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	peerLink, err := netlink.LinkByName(peerName)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(peerLink); err != nil {
		t.Fatal(err)
	}

	disconnectTestPrepare(t, e, WireGuard)
	e.mu.Lock()
	defer e.mu.Unlock()
	endpoint := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	tunnel, err := wg.Up(wg.Config{
		PrivateKey:          ours,
		PeerPublicKey:       theirs.PublicKey(),
		Endpoint:            endpoint,
		Addresses:           []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32")},
		AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		Mark:                e.cfg.Mark,
		PersistentKeepalive: 25 * time.Second,
	})
	if err != nil {
		t.Skipf("no WireGuard implementation usable here: %v", err)
	}
	e.state.Lock()
	e.wgTunnel = tunnel
	e.wgOwner = disconnectTestUser.UID
	e.endpoints = []firewall.Endpoint{{Addr: endpoint.Addr(), Port: endpoint.Port(), Protocol: "udp"}}
	e.state.Unlock()
	dns := netip.MustParseAddr("10.66.0.1")
	if err := e.applyRoutesLocked(netconf.RouteSpec{Interface: wg.InterfaceName, Endpoints: []netip.AddrPort{endpoint}, DNS: []netip.Addr{dns}, Split: firewall.SplitOff}); err != nil {
		t.Fatalf("routes: %v", err)
	}
	if e.wireGuardConnected() {
		t.Fatal("connected before any handshake")
	}
	if err := e.promoteLocked(ctx, wg.InterfaceName, nil, false); err != nil {
		t.Fatalf("tunnel phase: %v", err)
	}
	if !e.waitHandshake(ctx, tunnel, dns) {
		t.Fatal("no handshake with the local peer")
	}
	if e.wireGuardConnected() {
		t.Fatal("connected before the connection succeeded")
	}
	e.wireGuardConnectedLocked(&wgReconnectCache{uid: disconnectTestUser.UID})
	if !e.wireGuardConnected() {
		t.Fatal("routed tunnel with a fresh handshake reported disconnected")
	}
	stats, err := tunnel.Stats()
	if err != nil || !stats.HasHandshake || stats.HandshakeAge > handshakeTimeout {
		t.Fatalf("handshake %v, %v old (%v)", stats.HasHandshake, stats.HandshakeAge, err)
	}

	// The state a failed connection used to leave: interface and handshakes
	// still there, routes and DNS gone, protection prepared.
	e.lowerToPreparedLocked(ctx)
	if e.wireGuardConnected() {
		t.Fatal("tunnel without routes reported connected")
	}
}

// F124: an endpoint name that does not resolve under a blocking protection
// may be a sign-in page holding the network, and the reconnections the
// service makes on its own reach no API that could tell: the portal probe
// runs there too.
func TestEndpointResolutionReportsCaptivePortal(t *testing.T) {
	e := disconnectTestEngine(t)
	ctx := context.Background()
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return nil, errors.New("no answer") })
	opts := Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true}
	calls := 0
	stubPortal(t, true, &calls)
	if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, wgRootTestArgs(t), opts); ipcErr == nil || ipcErr.Code != "captive_portal_suspected" {
		t.Fatalf("connect behind a portal = %+v, want captive_portal_suspected", ipcErr)
	}
	disconnectTestAssertProtected(t, e, WireGuard)
	stubPortal(t, false, &calls)
	if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, wgRootTestArgs(t), opts); ipcErr == nil || ipcErr.Code != errEndpoint.Code {
		t.Fatalf("connect without a portal = %+v, want %s", ipcErr, errEndpoint.Code)
	}
	if calls != 2 {
		t.Fatalf("%d probes, want 2", calls)
	}
	// A protection that blocks nothing a portal needs is not probed. A
	// connection never lowers the one in place: it is released first.
	if ipcErr := e.disconnect(ctx, disconnectTestUser, WireGuard); ipcErr != nil {
		t.Fatal(ipcErr)
	}
	if ipcErr := e.connectWireGuard(ctx, disconnectTestUser, wgRootTestArgs(t), Options{}); ipcErr == nil || ipcErr.Code != errEndpoint.Code {
		t.Fatalf("connect without blocking = %+v, want %s", ipcErr, errEndpoint.Code)
	}
	if calls != 2 {
		t.Fatalf("probed without a blocking protection (%d probes)", calls)
	}
}

// routeTestLink adds a dummy interface, with address when it is valid,
// removed at the end of the test.
func routeTestLink(t *testing.T, name string, address netip.Prefix) {
	t.Helper()
	attrs := netlink.NewLinkAttrs()
	attrs.Name = name
	link := &netlink.Dummy{LinkAttrs: attrs}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatalf("add %s: %v", name, err)
	}
	t.Cleanup(func() { _ = netconf.DeleteLink(name) })
	if address.IsValid() {
		addr := &netlink.Addr{IPNet: &net.IPNet{IP: address.Addr().AsSlice(), Mask: net.CIDRMask(address.Bits(), address.Addr().BitLen())}}
		if err := netlink.AddrAdd(link, addr); err != nil {
			t.Fatalf("address of %s: %v", name, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatalf("%s up: %v", name, err)
	}
}

// routeTestRuleTo reports whether a policy rule sends network to the
// FuzeVPN table.
func routeTestRuleTo(t *testing.T, e *Engine, network netip.Prefix) bool {
	t.Helper()
	rules, err := netlink.RuleList(unix.AF_INET)
	if err != nil {
		t.Fatalf("rule list: %v", err)
	}
	for _, rule := range rules {
		if rule.Table == e.cfg.Table && rule.Dst != nil && rule.Dst.String() == network.String() {
			return true
		}
	}
	return false
}

// F015: the networks announced with the tunnel addresses are checked again
// whenever the local networks change. A LAN that appears after the
// connection (a roam, a second interface) is never taken into the tunnel,
// and the announced network is routed again once that LAN is gone.
func TestAnnouncedNetworkFollowsLocalNetworks(t *testing.T) {
	e := disconnectTestEngine(t)
	ctx := context.Background()
	disconnectTestPrepare(t, e, WireGuard)
	const tunnelLink, lanLink = "fzvtest-tun", "fzvtest-lan"
	routeTestLink(t, tunnelLink, netip.Prefix{})
	announced := netip.MustParsePrefix("10.10.0.0/24")
	e.refreshLocalNetworks()
	e.mu.Lock()
	e.state.Lock()
	e.tunnelAddrs = []netip.Addr{netip.MustParseAddr("10.10.0.2")}
	e.state.Unlock()
	err := e.applyRoutesLocked(netconf.RouteSpec{
		Interface: tunnelLink,
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:51820")},
		DNS:       []netip.Addr{netip.MustParseAddr("10.10.0.1")},
		Networks:  []netip.Prefix{announced},
		Split:     firewall.SplitOff,
	})
	e.mu.Unlock()
	if err != nil {
		t.Fatalf("routes: %v", err)
	}
	if !routeTestRuleTo(t, e, announced) {
		t.Fatal("announced network not routed into the tunnel")
	}

	routeTestLink(t, lanLink, netip.MustParsePrefix("10.10.0.5/24"))
	e.onLocalNetworksChanged(ctx)
	if !e.waitBackground(10 * time.Second) {
		t.Fatal("routes not refreshed")
	}
	if routeTestRuleTo(t, e, announced) {
		t.Fatal("a LAN that appeared after the connection is taken into the tunnel")
	}
	e.state.RLock()
	routed := len(e.route.Networks)
	e.state.RUnlock()
	if routed != 0 {
		t.Fatalf("%d networks in the route the watchdog verifies, want none", routed)
	}

	if err := netconf.DeleteLink(lanLink); err != nil {
		t.Fatal(err)
	}
	e.onLocalNetworksChanged(ctx)
	if !e.waitBackground(10 * time.Second) {
		t.Fatal("routes not refreshed")
	}
	if !routeTestRuleTo(t, e, announced) {
		t.Fatal("announced network not routed again once the LAN is gone")
	}
}

// The VPN subnet of an OpenVPN activation stays in the tunnel with local
// network access, whose rule sends the private ranges to the main table:
// the kernel adds no route for it, so it would otherwise leave in clear
// through the default route.
func TestOpenVPNSubnetStaysInTheTunnel(t *testing.T) {
	e := disconnectTestEngine(t)
	disconnectTestPrepare(t, e, OpenVPN)
	const tunnelLink = "fzvtest-ovpn"
	routeTestLink(t, tunnelLink, netip.Prefix{})
	// A default route of the physical network, as the main table has.
	routeTestLink(t, "fzvtest-wan", netip.MustParsePrefix("192.0.2.2/24"))
	wan, err := netlink.LinkByName("fzvtest-wan")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: wan.Attrs().Index, Gw: net.ParseIP("192.0.2.1")}); err != nil {
		t.Fatalf("default route: %v", err)
	}
	opts := Options{SplitMode: firewall.SplitExclude, SplitRanges: []string{"203.0.113.0/24"}, SplitLAN: true}
	spec := openVPNRoutes(netip.MustParseAddr("198.51.100.20"), netip.MustParsePrefix("10.8.0.2/24"),
		[]netip.Addr{netip.MustParseAddr("10.8.0.1")}, false, opts)
	spec.Interface = tunnelLink
	e.mu.Lock()
	err = e.applyRoutesLocked(spec)
	e.mu.Unlock()
	if err != nil {
		t.Fatalf("routes: %v", err)
	}
	routes, err := netlink.RouteGet(net.ParseIP("10.8.0.77"))
	if err != nil || len(routes) == 0 {
		t.Fatalf("route to 10.8.0.77: %v %v", routes, err)
	}
	tunnel, err := netlink.LinkByName(tunnelLink)
	if err != nil {
		t.Fatal(err)
	}
	if routes[0].LinkIndex != tunnel.Attrs().Index {
		t.Fatalf("10.8.0.77 leaves through interface %d, want the tunnel (%d)", routes[0].LinkIndex, tunnel.Attrs().Index)
	}
}

func ipNetsForTest(t *testing.T, prefixes ...string) []net.IPNet {
	t.Helper()
	var result []net.IPNet
	for _, text := range prefixes {
		_, n, err := net.ParseCIDR(text)
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, *n)
	}
	return result
}

// On a network with IPv6 alone, the endpoint given by name is reached at its
// IPv6 address, through the physical network, and the excluded ranges of the
// connection stay outside the tunnel. Without any network the IPv4 address
// stays, for when one comes.
func TestRootEndpointFollowsTheFamilyOfTheNetwork(t *testing.T) {
	ipv4, ipv6 := netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("2606:4700::10")
	for name, want := range map[string]netip.Addr{"IPv6 alone": ipv6, "no network": ipv4} {
		t.Run(name, func(t *testing.T) {
			e := disconnectTestEngine(t)
			wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
			stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return []netip.Addr{ipv4, ipv6}, nil })
			calls := 0
			stubPortal(t, false, &calls)
			savedDNS := applyWireGuardDNS
			applyWireGuardDNS = func(*netconf.DNS, string, []netip.Addr) error { return nil }
			t.Cleanup(func() { applyWireGuardDNS = savedDNS })
			const wan = "fzvtest-wan6"
			if want == ipv6 {
				routeTestLink(t, wan, netip.MustParsePrefix("2606:4700:1::2/64"))
				link, err := netlink.LinkByName(wan)
				if err != nil {
					t.Fatal(err)
				}
				if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: &ipNetsForTest(t, "::/0")[0]}); err != nil {
					t.Fatal(err)
				}
			}
			args := wgRootTestArgs(t)
			args.Addresses = []string{"10.66.0.2/32", "fd00:66::2/128"}
			args.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
			opts := Options{KillSwitch: true, SplitMode: firewall.SplitExclude, SplitRanges: []string{"2606:4700:99::/48"}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ended := make(chan *ipc.Error, 1)
			go func() { ended <- e.connectWireGuard(ctx, disconnectTestUser, args, opts) }()
			// The tunnel waits for a handshake that never comes.
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				e.state.RLock()
				up, endpoints := e.iface == wg.InterfaceName, e.endpoints
				e.state.RUnlock()
				if up {
					if len(endpoints) != 1 || endpoints[0].Addr != want {
						t.Errorf("endpoint of the protection %v, want %s", endpoints, want)
					}
					break
				}
				select {
				case ipcErr := <-ended:
					t.Fatalf("connection ended before its tunnel: %+v", ipcErr)
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("no tunnel")
				}
			}
			client, err := wgctrl.New()
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			device, err := client.Device(wg.InterfaceName)
			if err != nil {
				t.Fatal(err)
			}
			if len(device.Peers) != 1 || device.Peers[0].Endpoint == nil || device.Peers[0].Endpoint.AddrPort() != netip.AddrPortFrom(want, 51820) {
				t.Errorf("peers %+v, want the endpoint %s", device.Peers, want)
			}
			if want == ipv6 {
				if _, ok := stealthRouteSource(netip.AddrPortFrom(ipv6, 51820), e.cfg.Mark); !ok {
					t.Error("the transport of the tunnel has no route any more")
				}
				for address, iface := range map[string]string{"2606:4700:99::1": wan, "2606:4700:98::1": wg.InterfaceName} {
					routes, err := netlink.RouteGet(net.ParseIP(address))
					if err != nil || len(routes) != 1 {
						t.Fatalf("route to %s: %v %v", address, routes, err)
					}
					if link, err := netlink.LinkByIndex(routes[0].LinkIndex); err != nil || link.Attrs().Name != iface {
						t.Errorf("%s leaves by %v (%v), want %s", address, link, err, iface)
					}
				}
			}
			cancel()
			if ipcErr := <-ended; ipcErr == nil {
				t.Error("connected without a server")
			}
		})
	}
}
