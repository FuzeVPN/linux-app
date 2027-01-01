// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// These tests use the root harness of disconnect_linux_test.go: they need
// root and a network namespace of their own, and are skipped otherwise. The
// firewall, the interface, its addresses and the routing are real. OpenVPN is
// a fakeOpenVPN, whose interface is a dummy one, and the handshake of
// WireGuard has the age the test gives it.

// fakeOpenVPN stands for a running OpenVPN client.
type fakeOpenVPN struct {
	mu      sync.Mutex
	status  ovpn.Status
	changed chan struct{}
	done    chan struct{}
	exited  bool
	// onStop, when set, runs in Stop before the interface goes.
	onStop func()
	// followed, when set, receives once the supervision waits for a change:
	// it calls Done only then.
	followed chan struct{}
}

func (f *fakeOpenVPN) Snapshot() ovpn.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	status := f.status
	status.Connected = status.Connected && !f.exited
	status.Changed = f.changed
	return status
}

// set changes the status, as a line of the management interface does.
func (f *fakeOpenVPN) set(change func(*ovpn.Status)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(&f.status)
	close(f.changed)
	f.changed = make(chan struct{})
}

// exit ends the process, whose interface goes with it.
func (f *fakeOpenVPN) exit() {
	_ = netconf.DeleteLink(ovpn.InterfaceName)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.exited {
		f.exited = true
		close(f.done)
	}
}

func (f *fakeOpenVPN) WaitConnected(context.Context, time.Duration) (ovpn.Status, error) {
	return f.Snapshot(), nil
}
func (f *fakeOpenVPN) Connected() bool { return f.Snapshot().Connected }
func (f *fakeOpenVPN) Alive() bool {
	select {
	case <-f.done:
		return false
	default:
		return true
	}
}
func (f *fakeOpenVPN) Done() <-chan struct{} {
	select {
	case f.followed <- struct{}{}:
	default:
	}
	return f.done
}
func (f *fakeOpenVPN) State() string                              { return "CONNECTED" }
func (f *fakeOpenVPN) Counters() (received, sent uint64, ok bool) { return 2048, 1024, true }
func (f *fakeOpenVPN) ConnectedAt() time.Time                     { return time.Unix(1_700_000_000, 0) }
func (f *fakeOpenVPN) RecentLog() []string                        { return nil }
func (f *fakeOpenVPN) Stop(time.Duration) error {
	if f.onStop != nil {
		f.onStop()
	}
	f.exit()
	return nil
}

var _ openVPNProcess = (*ovpn.Process)(nil)

// openVPNStateTestAddress is the address openVPNFailureTestArgs activates.
var openVPNStateTestAddress = netip.MustParseAddr("10.8.0.2")

// openVPNStateTest replaces OpenVPN by the process returned, connected with
// address, and the resolver by dns, which records the servers given. It
// returns the activation to connect with.
func openVPNStateTest(t *testing.T, e *Engine, address netip.Addr) (f *fakeOpenVPN, args ovpnActivationArgs, dns *[]string) {
	t.Helper()
	f = &fakeOpenVPN{changed: make(chan struct{}), done: make(chan struct{}), followed: make(chan struct{}, 1),
		status: ovpn.Status{Connected: true, Connections: 1, Addresses: ovpn.TunnelAddresses{IPv4: address}}}
	args = openVPNFailureTestArgs(t, e, "203.0.113.10")
	// The profile only accepts a management socket under /run, where nothing
	// is created.
	e.cfg.RunDir = "/run/fuzevpn-test-state"
	savedSupported, savedStart, savedModule, savedDNS := ovpnSupported, ovpnStart, ovpnLoadModule, applyOpenVPNDNS
	t.Cleanup(func() {
		e.mu.Lock()
		e.stopOpenVPNLocked()
		e.mu.Unlock()
		ovpnSupported, ovpnStart, ovpnLoadModule, applyOpenVPNDNS = savedSupported, savedStart, savedModule, savedDNS
	})
	ovpnSupported = func() bool { return true }
	ovpnLoadModule = func(context.Context) string { return "" }
	ovpnStart = func(context.Context, string, string, string) (openVPNProcess, error) {
		openVPNStateTestLink(t)
		return f, nil
	}
	var mu sync.Mutex
	dns = new([]string)
	applyOpenVPNDNS = func(_ *netconf.DNS, name string, servers []netip.Addr) error {
		mu.Lock()
		defer mu.Unlock()
		*dns = append(*dns, fmt.Sprint(name, servers))
		return nil
	}
	return f, args, dns
}

// openVPNStateTestLink creates the interface of OpenVPN, down and without an
// address, as OpenVPN does with ifconfig-noexec.
func openVPNStateTestLink(t *testing.T) {
	t.Helper()
	attrs := netlink.NewLinkAttrs()
	attrs.Name = ovpn.InterfaceName
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
		t.Errorf("add %s: %v", ovpn.InterfaceName, err)
	}
}

// tunnelStateTest is a connected tunnel of protocol.
type tunnelStateTest struct {
	e        *Engine
	protocol Protocol
	iface    string
	address  netip.Addr
	openVPN  *fakeOpenVPN
	// runs receives the protocol of each attempt of the service to bring a
	// connection back. The attempt goes on until the run is stopped.
	runs chan Protocol
}

func newTunnelStateTest(t *testing.T, protocol Protocol, opts Options) *tunnelStateTest {
	t.Helper()
	disconnectTestRequireRoot(t)
	s := &tunnelStateTest{protocol: protocol, iface: wg.InterfaceName, address: netip.MustParseAddr("10.66.0.2"), runs: make(chan Protocol, 16)}
	savedConnect, savedRecover := bootConnect, recoverOpenVPN
	bootConnect = func(_ *Engine, ctx context.Context, _ ipc.Caller, _ wgConnectArgs, _ Options) *ipc.Error {
		s.runs <- WireGuard
		<-ctx.Done()
		return errCancelled
	}
	recoverOpenVPN = func(_ *Engine, ctx context.Context, _ ipc.Caller, _ *ovpnReconnectCache) *ipc.Error {
		s.runs <- OpenVPN
		<-ctx.Done()
		return errCancelled
	}
	t.Cleanup(func() { bootConnect, recoverOpenVPN = savedConnect, savedRecover })
	s.e = disconnectTestEngine(t)
	recoveryTestSettle(t, s.e)
	if protocol == OpenVPN {
		s.iface, s.address = ovpn.InterfaceName, openVPNStateTestAddress
		f, args, _ := openVPNStateTest(t, s.e, s.address)
		s.openVPN = f
		if err := s.e.connectOpenVPN(context.Background(), disconnectTestUser, args, opts); err != nil {
			t.Fatalf("OpenVPN connection: %+v", err)
		}
	} else {
		s.handshake(t, 0)
		disconnectTestStartWireGuard(t, s.e)
		s.e.state.Lock()
		s.e.prot.Options = opts
		s.e.state.Unlock()
		if err := s.e.applyFirewall(context.Background()); err != nil {
			t.Fatal(err)
		}
		s.e.mu.Lock()
		s.e.wireGuardConnectedLocked(&wgReconnectCache{uid: disconnectTestUser.UID, args: bootTestArgs(t), opts: opts})
		s.e.mu.Unlock()
	}
	s.assertState(t, true, "")
	return s
}

// handshake gives the tunnel a handshake of that age: its peer is an address
// nothing answers at.
func (s *tunnelStateTest) handshake(t *testing.T, age time.Duration) {
	t.Helper()
	saved := tunnelStats
	t.Cleanup(func() { tunnelStats = saved })
	tunnelStats = func(tunnel *wg.Tunnel) (wg.Stats, error) {
		stats, err := tunnel.Stats()
		stats.HasHandshake, stats.HandshakeAge = true, age
		return stats, err
	}
}

// pass runs one turn of the watchdog.
func (s *tunnelStateTest) pass(w *watchdogState) {
	w.tick++
	s.e.watchdogPass(context.Background(), w)
}

// assertState checks the state every client reads, the owner of the tunnel or
// not.
func (s *tunnelStateTest) assertState(t *testing.T, connected bool, reason string) {
	t.Helper()
	ctx := context.Background()
	for _, caller := range []ipc.Caller{disconnectTestUser, {UID: 1001, GID: 1001}} {
		tunnel, _ := s.e.status(ctx, caller)["tunnel"].(map[string]any)
		if tunnel == nil || tunnel["protocol"] != string(s.protocol) || tunnel["interface"] != s.iface {
			t.Fatalf("uid %d: tunnel = %v, want the one of %s", caller.UID, tunnel, s.protocol)
		}
		got, present := tunnel["reason"]
		if tunnel["connected"] != connected || present != (reason != "") || present && got != reason {
			t.Fatalf("uid %d: tunnel = %v, want connected=%v reason=%q", caller.UID, tunnel, connected, reason)
		}
		answer, err := s.e.Handle(ctx, caller, ipc.Request{Version: 1, Channel: string(s.protocol), Method: "isConnected"})
		if err != nil || answer != connected {
			t.Fatalf("uid %d: isConnected = %v, %v, want %v", caller.UID, answer, err, connected)
		}
	}
}

// assertDetoured checks whether the status tells every client that another
// program takes the traffic. The member is absent otherwise.
func (s *tunnelStateTest) assertDetoured(t *testing.T, detoured bool) {
	t.Helper()
	for _, caller := range []ipc.Caller{disconnectTestUser, {UID: 1001, GID: 1001}} {
		tunnel, _ := s.e.status(context.Background(), caller)["tunnel"].(map[string]any)
		if got, present := tunnel["detoured"]; present != detoured || present && got != true {
			t.Fatalf("uid %d: tunnel = %v, want detoured=%v", caller.UID, tunnel, detoured)
		}
	}
}

// assertKept checks that the tunnel is still there and nothing is being
// reconnected.
func (s *tunnelStateTest) assertKept(t *testing.T) {
	t.Helper()
	s.e.state.RLock()
	kept := s.e.wgTunnel != nil || s.e.ovpnProc != nil
	lost := s.e.tunnelLost
	s.e.state.RUnlock()
	if !kept || lost || bootTestCurrentRun(s.e) != nil || len(s.runs) != 0 {
		t.Fatalf("tunnel kept=%v lost=%v, %d attempts to reconnect it", kept, lost, len(s.runs))
	}
}

// assertCarries checks that a packet to the Internet takes the tunnel, with
// the address of the tunnel.
func (s *tunnelStateTest) assertCarries(t *testing.T) {
	t.Helper()
	link, err := netlink.LinkByName(s.iface)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := netlink.RouteGet(net.ParseIP("198.51.100.99"))
	if err != nil || len(routes) != 1 || routes[0].LinkIndex != link.Attrs().Index || !routes[0].Src.Equal(s.address.AsSlice()) {
		t.Fatalf("route to the Internet: %v (%v), want %s from %s", routes, err, s.iface, s.address)
	}
}

// published returns the names of the events after seq, and the last number.
func tunnelStateTestEvents(e *Engine, seq int64) ([]string, int64) {
	e.events.mu.Lock()
	defer e.events.mu.Unlock()
	var names []string
	for _, ev := range e.events.recent {
		if ev.Seq > seq {
			names = append(names, ev.Name)
		}
	}
	return names, e.events.seq
}

// waitEvent waits for an event after seq and checks it is a statusChanged.
func (s *tunnelStateTest) waitEvent(t *testing.T, seq int64) int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if ev := s.e.events.wait(ctx, &seq, s.e.events.epoch); ev.Name != "statusChanged" {
		t.Fatalf("event %+v, want statusChanged", ev)
	}
	_, last := tunnelStateTestEvents(s.e, 0)
	return last
}

// waitSupervision waits for the end of the first pass of the supervision of
// OpenVPN. When late, that pass announces the end of the connection by itself,
// before the service acts on it.
func (s *tunnelStateTest) waitSupervision(t *testing.T) {
	t.Helper()
	select {
	case <-s.openVPN.followed:
	case <-time.After(10 * time.Second):
		t.Fatal("OpenVPN is not supervised")
	}
}

// tunnelStateTestBreak breaks the interface of a tunnel behind the service.
func tunnelStateTestBreak(t *testing.T, s *tunnelStateTest, how string) {
	t.Helper()
	link, err := netlink.LinkByName(s.iface)
	if err != nil {
		t.Fatal(err)
	}
	switch how {
	case "link deleted":
		err = netlink.LinkDel(link)
	case "link down":
		err = netlink.LinkSetDown(link)
	case "addresses flushed":
		var addrs []netlink.Addr
		if addrs, err = netlink.AddrList(link, unix.AF_INET); err == nil {
			for i := range addrs {
				err = errors.Join(err, netlink.AddrDel(link, &addrs[i]))
			}
		}
	case "routes deleted":
		err = s.e.routing.Remove()
	case "peer removed":
		var client *wgctrl.Client
		if client, err = wgctrl.New(); err == nil {
			defer client.Close()
			err = client.ConfigureDevice(s.iface, wgtypes.Config{ReplacePeers: true})
		}
	case "process killed":
		s.waitSupervision(t)
		s.openVPN.exit()
	default:
		t.Fatalf("unknown failure %q", how)
	}
	if err != nil {
		t.Fatalf("%s: %v", how, err)
	}
}

// tunnelStateTestCases runs test for both protocols, with and without the
// kill switch.
func tunnelStateTestCases(t *testing.T, test func(t *testing.T, protocol Protocol, opts Options)) {
	for _, protocol := range []Protocol{WireGuard, OpenVPN} {
		for name, opts := range map[string]Options{"kill switch": bootTestOptions, "no kill switch": {}} {
			t.Run(string(protocol)+"/"+name, func(t *testing.T) { test(t, protocol, opts) })
		}
	}
}

// Another program takes the interface of the tunnel down, or strips its
// addresses or its routes. The watchdog puts everything back in one pass, and
// the clients are not disturbed.
func TestWatchdogRepairsTheTunnelInterface(t *testing.T) {
	tunnelStateTestCases(t, func(t *testing.T, protocol Protocol, opts Options) {
		s := newTunnelStateTest(t, protocol, opts)
		s.assertCarries(t)
		_, seq := tunnelStateTestEvents(s.e, 0)
		w := &watchdogState{}
		for _, how := range []string{"link down", "addresses flushed", "routes deleted"} {
			tunnelStateTestBreak(t, s, how)
			s.pass(w)
			if err := netconf.CheckLink(s.iface, []netip.Addr{s.address}); err != nil {
				t.Fatalf("%s: %v", how, err)
			}
			s.assertCarries(t)
			s.assertState(t, true, "")
			s.assertKept(t)
		}
		if names, _ := tunnelStateTestEvents(s.e, seq); len(names) != 0 {
			t.Fatalf("events %v for a tunnel repaired at once", names)
		}
	})
}

// What cannot be repaired is a loss, declared in two passes at most: at once
// when the process or the interface of WireGuard is gone, after a second pass
// when OpenVPN may still create its interface again. The service then brings
// the connection back once. Meanwhile no status shows the tunnel gone without
// the loss, and the kill switch, if any, stays.
func TestWatchdogDeclaresABrokenTunnelLost(t *testing.T) {
	tunnelStateTestCases(t, func(t *testing.T, protocol Protocol, opts Options) {
		failures := map[string]int{"link deleted": 1, "peer removed": 2}
		if protocol == OpenVPN {
			failures = map[string]int{"link deleted": 2, "process killed": 1}
		}
		for how, passes := range failures {
			t.Run(how, func(t *testing.T) {
				s := newTunnelStateTest(t, protocol, opts)
				var between map[string]any
				if protocol == OpenVPN {
					// The engine has let go of its tunnel by then.
					s.openVPN.onStop = func() { between = s.e.status(context.Background(), disconnectTestUser) }
				}
				_, seq := tunnelStateTestEvents(s.e, 0)
				tunnelStateTestBreak(t, s, how)
				w := &watchdogState{}
				if passes == 2 {
					s.pass(w)
					s.assertState(t, false, "interfaceLost")
					s.assertKept(t)
					seq = s.waitEvent(t, seq)
				}
				s.pass(w)

				status := s.e.status(context.Background(), disconnectTestUser)
				if status["tunnel"] != nil || status["connectionLost"] != true || status["reconnecting"] != true {
					t.Fatalf("status after the loss: %v", status)
				}
				if protocol == OpenVPN && (between["tunnel"] != nil || between["connectionLost"] != true || between["reconnecting"] != true) {
					t.Fatalf("status while the tunnel goes: %v", between)
				}
				if names, _ := tunnelStateTestEvents(s.e, seq); !slices.Equal(names, []string{"statusChanged"}) {
					t.Fatalf("events %v, want one statusChanged", names)
				}
				if netconf.LinkExists(s.iface) || disconnectTestRoutingPresent(t, s.e) {
					t.Fatal("interface or routing of the lost tunnel left")
				}
				s.e.state.RLock()
				kept := *s.e.prot
				s.e.state.RUnlock()
				if kept.Protocol != protocol || kept.Phase != firewall.PhasePrepared || kept.Options.KillSwitch != opts.KillSwitch || !disconnectTestTablePresent(t) {
					t.Fatalf("protection after the loss: %+v", kept)
				}
				select {
				case got := <-s.runs:
					if got != protocol {
						t.Fatalf("%s reconnected, want %s", got, protocol)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("the lost tunnel is not reconnected")
				}
				s.pass(w)
				s.pass(w)
				if len(s.runs) != 0 {
					t.Fatal("more than one recovery of the same loss")
				}
			})
		}
	})
}

// dualStack gives the tunnel an IPv6 address and its routes as well.
func (s *tunnelStateTest) dualStack(t *testing.T, opts Options) {
	t.Helper()
	if !ipv6Enabled() {
		t.Skip("no IPv6 here")
	}
	ipv6 := netip.MustParseAddr("fd00:66::2")
	if s.protocol == OpenVPN {
		f, args, _ := openVPNStateTest(t, s.e, s.address)
		f.status.Addresses.IPv6 = ipv6
		args.IPv6Enabled = true
		args.Addresses = append(args.Addresses, "fd00:66::2/128")
		args.AllowedIPs = append(args.AllowedIPs, "::/0")
		s.openVPN = f
		if err := s.e.connectOpenVPN(context.Background(), disconnectTestUser, args, opts); err != nil {
			t.Fatalf("OpenVPN connection: %+v", err)
		}
	} else {
		if err := netconf.AddAddresses(s.iface, []netip.Prefix{netip.PrefixFrom(ipv6, 128)}); err != nil {
			t.Fatal(err)
		}
		s.e.mu.Lock()
		spec := *s.e.route
		spec.TunnelIPv6 = true
		spec.Networks = []netip.Prefix{netip.MustParsePrefix("fd00:66::/64")}
		err := s.e.applyRoutesLocked(spec)
		if err == nil {
			err = s.e.promoteLocked(context.Background(), s.iface, []netip.Addr{s.address, ipv6}, true)
		}
		s.e.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	if routes, err := netlink.RouteGet(net.ParseIP("2001:db8::99")); err != nil || len(routes) != 1 || !routes[0].Src.Equal(ipv6.AsSlice()) {
		t.Fatalf("IPv6 route: %v (%v), want the tunnel", routes, err)
	}
}

// IPv6 is turned off on the computer, or on the interface of the tunnel
// alone, while a dual-stack tunnel is connected. IPv4 still passes: the
// tunnel stays, without IPv6, which no other interface may carry either.
// OpenVPN connects again under this setting as well.
func TestTunnelGoesOnWithoutIPv6(t *testing.T) {
	tunnelStateTestCases(t, func(t *testing.T, protocol Protocol, opts Options) {
		for _, scope := range []string{"all", "interface"} {
			t.Run(scope, func(t *testing.T) {
				s := newTunnelStateTest(t, protocol, opts)
				s.dualStack(t, opts)
				w := &watchdogState{}
				s.pass(w)
				s.assertState(t, true, "")
				if scope == "interface" {
					scope = s.iface
				}
				setting := "/proc/sys/net/ipv6/conf/" + scope + "/disable_ipv6"
				if err := os.WriteFile(setting, []byte("1"), 0); err != nil {
					t.Skipf("the setting cannot be changed here: %v", err)
				}
				t.Cleanup(func() { _ = os.WriteFile(setting, []byte("0"), 0) })
				for range 3 {
					s.pass(w)
					s.assertState(t, true, "")
					s.assertKept(t)
					s.assertCarries(t)
				}
				if _, err := netlink.RouteGet(net.ParseIP("2001:db8::99")); err == nil {
					t.Fatal("IPv6 still has a route")
				}
				if table := nftTable(t); !strings.Contains(nftChain(table, "output"), "ip6 daddr != { fe80::/10, ff00::/8 } drop") {
					t.Fatalf("IPv6 is not blocked outside the tunnel:\n%s", table)
				}
				if protocol == OpenVPN {
					_, seq := tunnelStateTestEvents(s.e, 0)
					s.openVPN.set(func(status *ovpn.Status) { status.Connected = false })
					seq = s.waitEvent(t, seq)
					s.openVPN.set(func(status *ovpn.Status) { status.Connected, status.Connections = true, 2 })
					s.waitEvent(t, seq)
				}
				tunnelStateTestBreak(t, s, "addresses flushed")
				s.pass(w)
				s.assertState(t, true, "")
				s.assertKept(t)
				s.assertCarries(t)
			})
		}
	})
}

// A state of the kernel that cannot be read is not something missing: the
// tunnel stays connected however long that lasts, and a fault found before is
// neither counted again nor forgotten.
func TestUnreadStateIsNotAFault(t *testing.T) {
	interrupted := fmt.Errorf("addresses: %w: %w", netconf.ErrUnread, netlink.ErrDumpInterrupted)
	savedLink, savedRoutes := checkLink, verifyRoutes
	t.Cleanup(func() { checkLink, verifyRoutes = savedLink, savedRoutes })
	for name, fail := range map[string]func(){
		"interface": func() { checkLink = func(string, []netip.Addr) error { return interrupted } },
		"routes": func() {
			verifyRoutes = func(netconf.Routing, netconf.RouteSpec) ([]string, error) { return nil, interrupted }
		},
	} {
		t.Run(name, func(t *testing.T) {
			tunnelStateTestCases(t, func(t *testing.T, protocol Protocol, opts Options) {
				checkLink, verifyRoutes = savedLink, savedRoutes
				s := newTunnelStateTest(t, protocol, opts)
				w := &watchdogState{}
				fail()
				for range localFaultLimit + 1 {
					s.pass(w)
					s.assertState(t, true, "")
					s.assertKept(t)
				}
				s.e.state.Lock()
				s.e.localFaults = localFaultLimit - 1
				s.e.state.Unlock()
				for range localFaultLimit + 1 {
					s.pass(w)
					s.assertState(t, false, "interfaceLost")
					s.assertKept(t)
				}
				checkLink, verifyRoutes = savedLink, savedRoutes
				s.pass(w)
				s.assertState(t, true, "")
			})
		})
	}
}

// Another VPN places a rule before those of the tunnel, whose interface and
// routes are all in place. The tunnel is not connected any more, but it is not
// lost either: a new connection would be refused as long as the rule is there.
// The tunnel carries the traffic again as soon as it is gone.
func TestForeignRuleThatComesFirstKeepsTheTunnel(t *testing.T) {
	tunnelStateTestCases(t, func(t *testing.T, protocol Protocol, opts Options) {
		s := newTunnelStateTest(t, protocol, opts)
		w := &watchdogState{}
		attrs := netlink.NewLinkAttrs()
		attrs.Name = "ipsec0"
		other := &netlink.Dummy{LinkAttrs: attrs}
		if err := netlink.LinkAdd(other); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = netlink.LinkDel(other) })
		if err := netlink.LinkSetUp(other); err != nil {
			t.Fatal(err)
		}
		everything := &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: other.Attrs().Index, Dst: everything, Table: 220, Scope: netlink.SCOPE_LINK}); err != nil {
			t.Fatal(err)
		}
		rule := netlink.NewRule()
		rule.Priority, rule.Table, rule.Family = 220, 220, unix.AF_INET
		_, seq := tunnelStateTestEvents(s.e, 0)
		if err := netlink.RuleAdd(rule); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = netlink.RuleDel(rule) })
		for pass := range localFaultLimit + 1 {
			s.pass(w)
			s.assertState(t, false, "interfaceLost")
			s.assertDetoured(t, true)
			s.assertKept(t)
			if pass == 0 {
				seq = s.waitEvent(t, seq)
			}
		}
		// The network changes meanwhile: the routes follow at once, and
		// nothing is left to try again.
		s.e.reapplyLocalNetworks(context.Background())
		if s.e.routesDirty {
			t.Fatal("the refresh of the routes counts as failed")
		}
		// The kernel does not answer: the state stays.
		savedRoutes := verifyRoutes
		verifyRoutes = func(netconf.Routing, netconf.RouteSpec) ([]string, error) { return nil, netconf.ErrUnread }
		s.pass(w)
		verifyRoutes = savedRoutes
		s.assertState(t, false, "interfaceLost")
		s.assertDetoured(t, true)
		if names, _ := tunnelStateTestEvents(s.e, seq); len(names) != 0 {
			t.Fatalf("events %v while the rule stays", names)
		}
		// Something is missing as well, for one pass: that is repaired, and
		// the clients are told each time what they show changes.
		savedLink := checkLink
		checkLink = func(string, []netip.Addr) error { return errors.New("address missing") }
		s.pass(w)
		checkLink = savedLink
		s.assertState(t, false, "interfaceLost")
		s.assertDetoured(t, false)
		seq = s.waitEvent(t, seq)
		s.pass(w)
		s.assertState(t, false, "interfaceLost")
		s.assertDetoured(t, true)
		seq = s.waitEvent(t, seq)
		if err := netlink.RuleDel(rule); err != nil {
			t.Fatal(err)
		}
		s.pass(w)
		s.waitEvent(t, seq)
		s.assertState(t, true, "")
		s.assertDetoured(t, false)
		s.assertKept(t)
		s.assertCarries(t)

		// What is really missing is still a loss.
		if err := netlink.RuleAdd(rule); err != nil {
			t.Fatal(err)
		}
		s.pass(w)
		tunnelStateTestBreak(t, s, "link deleted")
		for range localFaultLimit {
			s.pass(w)
		}
		if status := s.e.status(context.Background(), disconnectTestUser); status["tunnel"] != nil || status["connectionLost"] != true {
			t.Fatalf("status after the loss: %v", status)
		}
	})
}

// A silent server is not a loss: the tunnel stays, nothing is reconnected,
// and the clients see it connected again as soon as the server answers.
func TestSilentServerKeepsTheTunnel(t *testing.T) {
	tunnelStateTestCases(t, func(t *testing.T, protocol Protocol, opts Options) {
		s := newTunnelStateTest(t, protocol, opts)
		w := &watchdogState{}
		_, seq := tunnelStateTestEvents(s.e, 0)
		s.pass(w)
		if names, _ := tunnelStateTestEvents(s.e, seq); len(names) != 0 {
			t.Fatalf("events %v for a tunnel that did not change", names)
		}
		if protocol == OpenVPN {
			s.openVPN.set(func(status *ovpn.Status) { status.Connected = false })
		} else {
			s.handshake(t, handshakeFreshness)
			s.pass(w)
		}
		seq = s.waitEvent(t, seq)
		for range 3 {
			s.pass(w)
			s.assertState(t, false, "serverSilent")
			s.assertKept(t)
		}
		if names, _ := tunnelStateTestEvents(s.e, seq); len(names) != 0 {
			t.Fatalf("events %v while the server stays silent", names)
		}
		if protocol == OpenVPN {
			s.openVPN.set(func(status *ovpn.Status) { status.Connected, status.Connections = true, status.Connections+1 })
		} else {
			s.handshake(t, 0)
			s.pass(w)
		}
		s.waitEvent(t, seq)
		s.assertState(t, true, "")
		s.assertKept(t)
		s.assertCarries(t)
	})
}

// A client prepares a connection of the other protocol and leaves it there:
// the firewall no longer lets the traffic of the running tunnel through. The
// tunnel is not connected any more, but it is kept, and nothing is
// reconnected. Once its interface or its process goes, it is cleaned up
// without a loss, and what was prepared is untouched.
func TestPreparationReplacesTheRunningTunnel(t *testing.T) {
	tunnelStateTestCases(t, func(t *testing.T, protocol Protocol, opts Options) {
		failures := []string{"link deleted"}
		if protocol == OpenVPN {
			failures = append(failures, "process killed")
		}
		for _, how := range failures {
			t.Run(how, func(t *testing.T) {
				s := newTunnelStateTest(t, protocol, opts)
				other := disconnectTestOther(protocol)
				ctx := context.Background()
				args := fmt.Appendf(nil, `{"killSwitch":%v,"dnsProtection":%v,"webRtcProtection":%v}`, opts.KillSwitch, opts.DNSProtection, opts.WebRTCProtection)
				if _, err := s.e.prepareConnection(ctx, disconnectTestUser, other, args); err != nil {
					t.Fatalf("preparation: %+v", err)
				}
				w := &watchdogState{}
				for range 3 {
					s.assertState(t, false, "replaced")
					s.assertKept(t)
					s.pass(w)
				}
				if protocol == OpenVPN && !s.openVPN.Alive() {
					t.Fatal("OpenVPN stopped by a preparation")
				}
				generation, attempts, prepared := s.e.stopGeneration(0), s.e.attempts.Load(), s.e.prepared.Load()
				_, seq := tunnelStateTestEvents(s.e, 0)
				tunnelStateTestBreak(t, s, how)
				s.pass(w)

				status := s.e.status(ctx, disconnectTestUser)
				if status["tunnel"] != nil || status["connectionLost"] != false || status["reconnecting"] != false {
					t.Fatalf("status after the replaced tunnel went: %v", status)
				}
				if names, _ := tunnelStateTestEvents(s.e, seq); !slices.Equal(names, []string{"statusChanged"}) {
					t.Fatalf("events %v, want one statusChanged", names)
				}
				if bootTestCurrentRun(s.e) != nil || len(s.runs) != 0 {
					t.Fatal("the service reconnects a tunnel a client replaced")
				}
				if s.e.stopGeneration(0) != generation || s.e.attempts.Load() != attempts || s.e.prepared.Load() != prepared {
					t.Fatal("the preparation did not survive the end of the replaced tunnel")
				}
				if disconnectTestRoutingPresent(t, s.e) || netconf.LinkExists(s.iface) {
					t.Fatal("interface or routing of the replaced tunnel left")
				}
				s.e.state.RLock()
				kept := *s.e.prot
				s.e.state.RUnlock()
				if kept.Protocol != other || kept.Phase != firewall.PhasePrepared || !disconnectTestTablePresent(t) {
					t.Fatalf("protection after the replaced tunnel went: %+v", kept)
				}
			})
		}
	})
}

// An OpenVPN connection that succeeds: the addresses and the routes are in
// place, the resolver has the servers of the VPN, the firewall is in its
// tunnel phase, and the key that connected becomes the active one. The status
// carries the tunnel, and its traffic for the owner only.
func TestOpenVPNConnectionInstallsTheTunnel(t *testing.T) {
	e := disconnectTestEngine(t)
	f, args, dns := openVPNStateTest(t, e, openVPNStateTestAddress)
	// The certificate was issued for the key of a renewal in progress.
	id, err := e.ovpnIDs.Load(disconnectTestUser.UID)
	if err != nil {
		t.Fatal(err)
	}
	renewed := id.Active
	id.Pending = &renewed
	if id.Active, err = identity.NewOpenVPNKey(); err != nil {
		t.Fatal(err)
	}
	if err := e.ovpnIDs.Save(disconnectTestUser.UID, id); err != nil {
		t.Fatal(err)
	}
	if err := e.connectOpenVPN(context.Background(), disconnectTestUser, args, bootTestOptions); err != nil {
		t.Fatalf("connection: %+v", err)
	}
	s := &tunnelStateTest{e: e, protocol: OpenVPN, iface: ovpn.InterfaceName, address: openVPNStateTestAddress, openVPN: f}
	s.assertState(t, true, "")
	s.assertCarries(t)
	if want := []string{fmt.Sprint(ovpn.InterfaceName, []string{"10.8.0.1"})}; !slices.Equal(*dns, want) {
		t.Fatalf("resolver given %v, want %v", *dns, want)
	}
	if table := nftTable(t); !strings.Contains(nftChain(table, "tunnel_addresses"), "10.8.0.2") {
		t.Fatalf("firewall not in the tunnel phase:\n%s", table)
	}
	id, err = e.ovpnIDs.Load(disconnectTestUser.UID)
	if err != nil || id.Pending != nil || id.Active.KeyPEM != renewed.KeyPEM || id.Active.CertificatePEM != args.CertificatePEM {
		t.Fatalf("identity after the connection: pending=%v, renewed key active=%v (%v)", id.Pending != nil, id.Active.KeyPEM == renewed.KeyPEM, err)
	}
	if names, _ := tunnelStateTestEvents(e, 0); !slices.Contains(names, "tunnelConnected") {
		t.Fatalf("events %v, want tunnelConnected", names)
	}
	for uid, want := range map[uint32]bool{disconnectTestUser.UID: true, 1001: false} {
		tunnel := e.status(context.Background(), ipc.Caller{UID: uid, GID: uid})["tunnel"].(map[string]any)
		traffic, _ := tunnel["traffic"].(map[string]any)
		if (traffic != nil) != want || want && (traffic["received"] != uint64(2048) || traffic["sent"] != uint64(1024)) || tunnel["connectedSince"] == nil {
			t.Fatalf("uid %d: tunnel = %v", uid, tunnel)
		}
	}
}

// An OpenVPN connection that fails once the server has answered leaves
// nothing of the tunnel, and the kill switch in place.
func TestOpenVPNConnectionThatCannotBeInstalled(t *testing.T) {
	for _, c := range []struct{ name, code string }{
		{"unexpected address", "openvpn_network_configuration_failed"},
		{"no interface", "openvpn_network_configuration_failed"},
		{"resolver", "openvpn_dns_configuration_failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := disconnectTestEngine(t)
			address := openVPNStateTestAddress
			if c.name == "unexpected address" {
				address = netip.MustParseAddr("10.8.0.3")
			}
			f, args, _ := openVPNStateTest(t, e, address)
			switch c.name {
			case "no interface":
				ovpnStart = func(context.Context, string, string, string) (openVPNProcess, error) { return f, nil }
			case "resolver":
				applyOpenVPNDNS = func(*netconf.DNS, string, []netip.Addr) error { return errors.New("read-only file system") }
			}
			err := e.connectOpenVPN(context.Background(), disconnectTestUser, args, bootTestOptions)
			if err == nil || err.Code != c.code {
				t.Fatalf("connection: %+v, want %s", err, c.code)
			}
			status := e.status(context.Background(), disconnectTestUser)
			if status["tunnel"] != nil || status["connectionLost"] != false || f.Alive() || netconf.LinkExists(ovpn.InterfaceName) || disconnectTestRoutingPresent(t, e) {
				t.Fatalf("left after the failure: %v, OpenVPN alive=%v", status, f.Alive())
			}
			disconnectTestAssertProtected(t, e, OpenVPN)
		})
	}
}

// OpenVPN connects again by itself and, when the server pushes other options,
// on a new interface. The service configures it again and says so.
func TestOpenVPNReconnectionIsConfiguredAgain(t *testing.T) {
	s := newTunnelStateTest(t, OpenVPN, bootTestOptions)
	dns := make(chan string, 4)
	applyOpenVPNDNS = func(_ *netconf.DNS, name string, servers []netip.Addr) error {
		dns <- fmt.Sprint(name, servers)
		return nil
	}
	s.waitSupervision(t)
	_, seq := tunnelStateTestEvents(s.e, 0)
	s.openVPN.set(func(status *ovpn.Status) { status.Connected = false })
	seq = s.waitEvent(t, seq)
	tunnelStateTestBreak(t, s, "link deleted")
	openVPNStateTestLink(t)
	s.openVPN.set(func(status *ovpn.Status) { status.Connected, status.Connections = true, 2 })
	s.waitEvent(t, seq)
	s.assertState(t, true, "")
	s.assertCarries(t)
	s.assertKept(t)
	if len(dns) != 1 {
		t.Fatalf("resolver configured %d times again, want once", len(dns))
	}
}

// What the supervision of OpenVPN makes of a connection it cannot keep. An
// interface that it or OpenVPN cannot configure is a failure of this computer,
// and the same activation is replayed. A server that refuses the client, or gives it
// another address, would do it again: the loss is only told. Neither is a
// loss for a tunnel a client already replaced.
func TestOpenVPNSupervisionRemovesTheTunnel(t *testing.T) {
	for _, c := range []struct {
		name    string
		replay  bool
		failure func(t *testing.T, s *tunnelStateTest)
	}{
		{"interface that cannot be configured", true, func(t *testing.T, s *tunnelStateTest) {
			tunnelStateTestBreak(t, s, "link deleted")
			s.openVPN.set(func(status *ovpn.Status) { status.Connections++ })
		}},
		{"unexpected address", false, func(t *testing.T, s *tunnelStateTest) {
			s.openVPN.set(func(status *ovpn.Status) {
				status.Connections++
				status.Addresses.IPv4 = netip.MustParseAddr("10.8.0.77")
			})
		}},
		{"certificate refused", false, func(t *testing.T, s *tunnelStateTest) {
			s.waitSupervision(t)
			s.openVPN.set(func(status *ovpn.Status) {
				status.Connected, status.Failure = false, "openvpn_client_certificate_rejected"
			})
		}},
		{"profile refused by the module of the kernel", false, func(t *testing.T, s *tunnelStateTest) {
			s.waitSupervision(t)
			s.openVPN.set(func(status *ovpn.Status) {
				status.Connected, status.Failure = false, "openvpn_dco_profile_incompatible"
			})
		}},
		{"interface that OpenVPN cannot create again", true, func(t *testing.T, s *tunnelStateTest) {
			s.waitSupervision(t)
			s.openVPN.set(func(status *ovpn.Status) {
				status.Connected, status.Failure = false, "openvpn_adapter_failed"
			})
		}},
		{"interface that OpenVPN cannot configure", true, func(t *testing.T, s *tunnelStateTest) {
			s.waitSupervision(t)
			s.openVPN.set(func(status *ovpn.Status) {
				status.Connected, status.Failure = false, "openvpn_network_configuration_failed"
			})
		}},
	} {
		for _, replaced := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/replaced=%v", c.name, replaced), func(t *testing.T) {
				s := newTunnelStateTest(t, OpenVPN, bootTestOptions)
				holder := OpenVPN
				if replaced {
					holder = WireGuard
					disconnectTestPrepare(t, s.e, WireGuard)
				}
				_, seq := tunnelStateTestEvents(s.e, 0)
				c.failure(t, s)
				s.waitEvent(t, seq)
				replay := c.replay && !replaced
				status := s.e.status(context.Background(), disconnectTestUser)
				if status["tunnel"] != nil || status["connectionLost"] != !replaced || status["reconnecting"] != replay {
					t.Fatalf("status %v, want the tunnel gone, connectionLost=%v, reconnecting=%v", status, !replaced, replay)
				}
				if s.openVPN.Alive() || disconnectTestRoutingPresent(t, s.e) {
					t.Fatal("OpenVPN or its routing left")
				}
				disconnectTestAssertProtected(t, s.e, holder)
				if !replay {
					return
				}
				select {
				case <-s.runs:
				case <-time.After(10 * time.Second):
					t.Fatal("the lost tunnel is not reconnected")
				}
			})
		}
	}
}

// slowOpenVPN is a fakeOpenVPN whose first reading waits for release before it
// returns what it read.
type slowOpenVPN struct {
	*fakeOpenVPN
	late          atomic.Bool
	read, release chan struct{}
}

func (f *slowOpenVPN) Connected() bool {
	connected := f.fakeOpenVPN.Connected()
	if f.late.CompareAndSwap(false, true) {
		close(f.read)
		<-f.release
	}
	return connected
}

// The watchdog and the supervision of OpenVPN announce the changes at the same
// time. The one that read the tunnel first must not have the last word: the
// next silence of the server would then not be announced.
func TestLateReadingDoesNotHideTheNextChange(t *testing.T) {
	e := stopTestEngine(t)
	f := &slowOpenVPN{
		fakeOpenVPN: &fakeOpenVPN{changed: make(chan struct{}), done: make(chan struct{})},
		read:        make(chan struct{}), release: make(chan struct{}),
	}
	e.prot = &protection{Protocol: OpenVPN, Phase: firewall.PhaseTunnel}
	e.ovpnProc, e.ovpnConfirmed, e.iface, e.route = f, true, ovpn.InterfaceName, &netconf.RouteSpec{}
	late, other := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(late)
		e.announceTunnelChange() // reads a silent server
	}()
	<-f.read
	f.set(func(s *ovpn.Status) { s.Connected = true })
	go func() {
		defer close(other)
		e.announceTunnelChange()
	}()
	select {
	case <-other:
	case <-time.After(200 * time.Millisecond): // it waits for the first one
	}
	close(f.release)
	<-late
	<-other
	_, seq := tunnelStateTestEvents(e, 0)
	f.set(func(s *ovpn.Status) { s.Connected = false })
	e.announceTunnelChange()
	if names, _ := tunnelStateTestEvents(e, seq); len(names) != 1 || names[0] != "statusChanged" {
		t.Fatalf("events %v once the server is silent again, want one statusChanged", names)
	}
}
