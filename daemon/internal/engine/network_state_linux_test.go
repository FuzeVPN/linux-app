// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus"
)

// fakeNetwork is what the kernel answers to the engine.
type fakeNetwork struct {
	mu     sync.Mutex
	links  []netlink.Link
	addrs  []netlink.Addr
	routes []netlink.Route
	// interrupted is how many of the next readings a concurrent change
	// interrupts: the kernel then gives a part of the list.
	interrupted int
	// reads counts the readings of the links, and onRead runs at each one.
	reads  int
	onRead func(reads int)
}

func installFakeNetwork(t *testing.T) *fakeNetwork {
	t.Helper()
	f := &fakeNetwork{}
	savedLinks, savedAddrs, savedRoutes := listLinks, listAddrs, listRoutes
	t.Cleanup(func() { listLinks, listAddrs, listRoutes = savedLinks, savedAddrs, savedRoutes })
	listLinks = func() ([]netlink.Link, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.reads++
		if f.onRead != nil {
			f.onRead(f.reads)
		}
		return fakeDump(f, f.links)
	}
	listAddrs = func(netlink.Link, int) ([]netlink.Addr, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return fakeDump(f, f.addrs)
	}
	listRoutes = func(int, *netlink.Route, uint64) ([]netlink.Route, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return fakeDump(f, f.routes)
	}
	return f
}

func fakeDump[T any](f *fakeNetwork, items []T) ([]T, error) {
	if f.interrupted > 0 {
		f.interrupted--
		return nil, netlink.ErrDumpInterrupted
	}
	return slices.Clone(items), nil
}

func fakeAttrs(index int, name string) netlink.LinkAttrs {
	return netlink.LinkAttrs{Index: index, Name: name, Flags: net.FlagUp, OperState: netlink.OperUp}
}

func fakeCard(index int, name string) netlink.Link {
	attrs := fakeAttrs(index, name)
	attrs.ParentDev = "0000:00:1f.6"
	return &netlink.Device{LinkAttrs: attrs}
}

func fakeAddr(index int, prefix string) netlink.Addr {
	p := netip.MustParsePrefix(prefix)
	return netlink.Addr{LinkIndex: index, IPNet: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}}
}

func fakeDefault(index, metric int) netlink.Route {
	return netlink.Route{LinkIndex: index, Priority: metric, Family: unix.AF_INET, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST}
}

func readTestState(t *testing.T, previous networkState) networkState {
	t.Helper()
	state, err := readNetworkState(previous)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func networkAvailableCount(e *Engine) int {
	e.events.mu.Lock()
	defer e.events.mu.Unlock()
	count := 0
	for _, published := range e.events.recent {
		if published.Name == "networkAvailable" {
			count++
		}
	}
	return count
}

// A link that comes beside the physical network is not a change of network,
// whatever its kind, one unknown to the service included. The link that takes
// the default route is one, unless it is a tunnel.
func TestLinksBesideThePhysicalNetworkDoNotCount(t *testing.T) {
	tunnels := []string{"dummy", "ifb", "tun", "tuntap", "wireguard", "amneziawg", "ovpn", "ovpn-dco", "xfrm", "vti", "vti6",
		"ipip", "ip6tnl", "sit", "gre", "ip6gre", "gretap", "ip6gretap", "vxlan", "geneve"}
	// "device" without a parent: the adapters of VirtualBox and VMware.
	others := []string{"device", "bridge", "veth", "vlan", "macvlan", "ipvlan", "macvtap", "netkit", "bond", "ppp", "wwan", "not-known-yet"}
	for _, kind := range slices.Concat(tunnels, others) {
		t.Run(kind, func(t *testing.T) {
			f := installFakeNetwork(t)
			f.links = []netlink.Link{fakeCard(2, "eth0")}
			f.addrs = []netlink.Addr{fakeAddr(2, "192.0.2.10/24")}
			f.routes = []netlink.Route{fakeDefault(2, 100)}
			before := readTestState(t, networkState{})
			f.links = append(f.links, &netlink.GenericLink{LinkAttrs: fakeAttrs(7, "work0"), LinkType: kind})
			f.addrs = append(f.addrs, fakeAddr(7, "10.8.0.2/24"))
			beside := readTestState(t, before)
			if before.gained(beside) {
				t.Fatal("a link beside the physical network counts as a new network")
			}
			f.routes = append(f.routes, fakeDefault(7, 50))
			if got, want := beside.gained(readTestState(t, beside)), !slices.Contains(tunnels, kind); got != want {
				t.Fatalf("link of the default route: gained = %v, want %v", got, want)
			}
		})
	}
}

// On a host of virtual machines, the bridge holds the address of the card:
// that address is a new network. The default route that goes and comes back
// on the same address is not, and neither is a container bridge.
func TestAddressOfTheUplinkBridgeCounts(t *testing.T) {
	f := installFakeNetwork(t)
	bridge := func(index int, name string) netlink.Link { return &netlink.Bridge{LinkAttrs: fakeAttrs(index, name)} }
	f.links = []netlink.Link{fakeCard(2, "eth0"), bridge(3, "br0"), bridge(4, "docker0")}
	f.addrs = []netlink.Addr{fakeAddr(4, "172.17.0.1/16")}
	state := readTestState(t, networkState{})
	step := func(name string, want bool, change func()) {
		t.Helper()
		change()
		next := readTestState(t, state)
		if got := state.gained(next); got != want {
			t.Fatalf("%s: gained = %v, want %v", name, got, want)
		}
		state = next
	}
	step("address and default route of br0", true, func() {
		f.addrs = append(f.addrs, fakeAddr(3, "192.0.2.10/24"))
		f.routes = []netlink.Route{fakeDefault(3, 0)}
	})
	step("default route lost", false, func() { f.routes = nil })
	step("default route back", false, func() { f.routes = []netlink.Route{fakeDefault(3, 0)} })
	step("container bridge", false, func() {
		f.links = append(f.links, bridge(5, "br-0123456789ab"))
		f.addrs = append(f.addrs, fakeAddr(5, "172.18.0.1/16"))
	})
	step("other address of br0", true, func() { f.addrs[1] = fakeAddr(3, "198.51.100.10/24") })
}

// A reading that a concurrent change interrupts is made again, and never
// passes for a network without interfaces: the local networks still conflict
// with a tunnel address, and the next reading brings nothing new.
func TestInterruptedReadingIsNotAnEmptyNetwork(t *testing.T) {
	e := apiTestEngine(t)
	f := installFakeNetwork(t)
	f.links = []netlink.Link{fakeCard(2, "eth0")}
	f.addrs = []netlink.Addr{fakeAddr(2, "10.8.0.10/24")}
	f.routes = []netlink.Route{fakeDefault(2, 100)}
	e.refreshLocalNetworks()
	var known networkState
	if !e.followNetwork(&known) {
		t.Fatal("network not read")
	}
	conflict := func() bool {
		return addressConflict([]netip.Prefix{netip.MustParsePrefix("10.8.0.2/32")}, e.localSubnets(), Options{})
	}
	for _, c := range []struct {
		name        string
		interrupted int
		read        bool
	}{{"once", 1, true}, {"always", 1 << 20, false}, {"no more", 0, true}} {
		f.interrupted = c.interrupted
		if got := e.followNetwork(&known); got != c.read {
			t.Errorf("interrupted %s: network read = %v, want %v", c.name, got, c.read)
		}
		if len(known.addrs) != 1 || !known.up[2] {
			t.Errorf("interrupted %s: known network lost: %+v", c.name, known)
		}
		f.interrupted = c.interrupted
		if !conflict() {
			t.Errorf("interrupted %s: conflict with the local network not seen", c.name)
		}
		f.interrupted = c.interrupted
		if e.refreshLocalNetworks() {
			t.Errorf("interrupted %s: local networks reported as changed", c.name)
		}
	}
	if count := networkAvailableCount(e); count != 0 {
		t.Fatalf("%d networkAvailable published on an unchanged network", count)
	}
}

// watchTestDelays shortens the delays of the network watch.
func watchTestDelays(t *testing.T, quiet, limit, restart time.Duration) {
	t.Helper()
	savedQuiet, savedLimit, savedRestart := watchQuiet, watchLimit, watchRestart
	watchQuiet, watchLimit, watchRestart = quiet, limit, restart
	t.Cleanup(func() { watchQuiet, watchLimit, watchRestart = savedQuiet, savedLimit, savedRestart })
}

// startTestWatch runs the network watch of e until the end of the test.
func startTestWatch(t *testing.T, e *Engine) {
	t.Helper()
	// No sleep watch here.
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "absent"))
	e.automatic.identify = func(context.Context) string { return "" }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.RunNetworkWatch(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		e.waitBackground(10 * time.Second)
	})
}

// A network that comes back while the watch is interrupted is announced once
// it starts again, and only once. What the first reading finds is not.
func TestNetworkWatchAnnouncesWhatCameWhileInterrupted(t *testing.T) {
	watchTestDelays(t, 50*time.Millisecond, 200*time.Millisecond, 50*time.Millisecond)
	e := apiTestEngine(t)
	f := installFakeNetwork(t)
	f.links = []netlink.Link{fakeCard(2, "eth0")}
	f.routes = []netlink.Route{fakeDefault(2, 100)}
	announcedBefore := -1
	f.onRead = func(reads int) {
		// The first reading gives the known network. The second one, of the
		// local networks, ends the watch.
		if reads == 2 {
			announcedBefore = networkAvailableCount(e)
			f.addrs = []netlink.Addr{fakeAddr(2, "192.0.2.10/24")}
			panic("test: network watch interrupted")
		}
	}
	startTestWatch(t, e)
	deadline := time.Now().Add(5 * time.Second)
	for networkAvailableCount(e) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("a network that came back while the watch was interrupted is never announced")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	if announcedBefore != 0 {
		t.Fatalf("networkAvailable published %d times by the first reading", announcedBefore)
	}
	if count := networkAvailableCount(e); count != 1 {
		t.Fatalf("networkAvailable published %d times, want once", count)
	}
}

// Events that never stop (containers restarting in a loop) do not put the
// announcement of a new network off until they do.
func TestNetworkWatchDoesNotWaitForTheEndOfTheEvents(t *testing.T) {
	disconnectTestRequireRoot(t)
	watchTestDelays(t, 700*time.Millisecond, 1500*time.Millisecond, 50*time.Millisecond)
	e := apiTestEngine(t)
	f := installFakeNetwork(t)
	f.links = []netlink.Link{fakeCard(2, "eth0")}
	f.routes = []netlink.Route{fakeDefault(2, 100)}
	startTestWatch(t, e)
	reads := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.reads
	}
	for deadline := time.Now().Add(5 * time.Second); reads() < 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("network never read")
		}
	}
	f.mu.Lock()
	f.addrs = []netlink.Addr{fakeAddr(2, "192.0.2.10/24")}
	f.mu.Unlock()
	const churn = "fzvtest-churn"
	t.Cleanup(func() { _ = netconf.DeleteLink(churn) })
	started := time.Now()
	for networkAvailableCount(e) == 0 {
		if time.Since(started) > 5*time.Second {
			t.Fatal("new network not announced while interfaces keep coming and going")
		}
		attrs := netlink.NewLinkAttrs()
		attrs.Name = churn
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
		if err := netconf.DeleteLink(churn); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if elapsed := time.Since(started); elapsed < watchQuiet {
		t.Fatalf("announced after %v: the events of one change are not gathered", elapsed)
	}
}

// A watch that stops with events still waiting (the case of a burst of
// interfaces during a slow firewall apply) ends its subscriptions too.
func TestNetworkWatchEndsItsSubscriptions(t *testing.T) {
	disconnectTestRequireRoot(t)
	e := apiTestEngine(t)
	e.automatic.identify = func(context.Context) string { return "" }
	f := installFakeNetwork(t)
	busy, release := make(chan struct{}), make(chan struct{})
	f.onRead = func(reads int) {
		if reads == 2 {
			close(busy)
			<-release
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.watchNetlink(ctx, new(networkState))
	}()
	<-busy
	const burst = "fzvtest-burst"
	t.Cleanup(func() { _ = netconf.DeleteLink(burst) })
	for range 100 { // more than the watch keeps waiting
		attrs := netlink.NewLinkAttrs()
		attrs.Name = burst
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
			t.Fatal(err)
		}
		if err := netconf.DeleteLink(burst); err != nil {
			t.Fatal(err)
		}
	}
	subscribed := func() bool {
		stacks := make([]byte, 1<<20)
		return strings.Contains(string(stacks[:runtime.Stack(stacks, true)]), "netlink.linkSubscribeAt")
	}
	if !subscribed() {
		t.Fatal("no subscription found: this test proves nothing")
	}
	cancel()
	close(release)
	<-done
	for deadline := time.Now().Add(5 * time.Second); subscribed(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("subscription left behind by the watch")
		}
	}
}

// The bridge of a host of virtual machines, with a real kernel: its address
// is a new network, and its default route identifies the network once the
// gateway is resolved, always in the same way.
func TestUplinkBridgeIsThePhysicalNetwork(t *testing.T) {
	disconnectTestRequireRoot(t)
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "absent"))
	sysbus.Close()
	t.Cleanup(sysbus.Close)
	const port, uplink, local = "fzvtest-port", "fzvtest-br", "fzvtest-docker"
	routeTestLink(t, port, netip.Prefix{})
	link := localBridgeTestAdd(t, uplink, "fe80::2/64")
	member, err := netlink.LinkByName(port)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetMaster(member, link); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); link.Attrs().OperState != netlink.OperUp; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("bridge without carrier")
		}
		if link, err = netlink.LinkByName(uplink); err != nil {
			t.Fatal(err)
		}
	}
	state := readTestState(t, networkState{})
	localBridgeTestAdd(t, local, "172.30.4.1/24")
	next := readTestState(t, state)
	if state.gained(next) {
		t.Fatal("a container bridge counts as a new network")
	}
	state = next

	address, err := netlink.ParseAddr("192.0.2.2/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(link, address); err != nil {
		t.Fatal(err)
	}
	localBridgeTestUplink(t, link, "192.0.2.1")
	if next = readTestState(t, state); !state.gained(next) {
		t.Fatal("the address of the uplink bridge is not a new network")
	}

	identify := func() string { return physicalNetworkID(t.Context()) }
	router := &netlink.Neigh{LinkIndex: link.Attrs().Index, Family: unix.AF_INET, IP: net.ParseIP("192.0.2.1"),
		State: unix.NUD_REACHABLE, HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
	set := func(state int, last byte) {
		t.Helper()
		router.State, router.HardwareAddr[5] = state, last
		if err := netlink.NeighSet(router); err != nil {
			t.Fatal(err)
		}
	}
	if identify() != "" {
		t.Fatal("network identified without its gateway")
	}
	set(unix.NUD_REACHABLE, 1)
	id := identify()
	if id == "" {
		t.Fatal("network behind a bridge not identified")
	}
	set(unix.NUD_FAILED, 1)
	if got := identify(); got != "" {
		t.Fatalf("gateway that does not answer: identity %q, want none", got)
	}
	set(unix.NUD_STALE, 1)
	if identify() != id {
		t.Fatal("same gateway, other identity")
	}
	set(unix.NUD_REACHABLE, 2)
	if got := identify(); got == "" || got == id {
		t.Fatal("another gateway behind the same address not told apart")
	}
}
