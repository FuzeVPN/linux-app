// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// addTun creates a TUN interface, as the VPN programs do.
func addTun(t *testing.T, name, address string) int {
	t.Helper()
	attrs := netlink.NewLinkAttrs()
	attrs.Name = name
	if err := netlink.LinkAdd(&netlink.Tuntap{LinkAttrs: attrs, Mode: netlink.TUNTAP_MODE_TUN}); err != nil {
		t.Skipf("no tun interface here: %v", err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	addr, err := netlink.ParseAddr(address)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatal(err)
	}
	return link.Attrs().Index
}

// addUplink connects the computer to a physical network, with the metric a
// network manager gives its default route.
func addUplink(t *testing.T, name, gateway, address string) {
	t.Helper()
	route := &netlink.Route{LinkIndex: addNetwork(t, name, "", address), Dst: prefixToIPNet(defaultPrefix(unix.AF_INET)),
		Gw: netip.MustParseAddr(gateway).AsSlice(), Priority: 100}
	if err := netlink.RouteReplace(route); err != nil {
		t.Fatal(err)
	}
}

func addLinkRoute(t *testing.T, index, table int, destination string) {
	t.Helper()
	route := &netlink.Route{LinkIndex: index, Dst: prefixToIPNet(netip.MustParsePrefix(destination)), Table: table, Scope: netlink.SCOPE_LINK}
	if err := netlink.RouteAdd(route); err != nil {
		t.Fatal(err)
	}
}

// tailscaleTable holds the routes of Tailscale, which its rule reaches after
// those of FuzeVPN.
const tailscaleTable = 52

// otherVPN is a VPN program that writes resolv.conf itself, with the
// interface, the routes and the rules it sets.
type otherVPN struct {
	file, server string
	start        func(t *testing.T)
	stop         func(t *testing.T)
}

func otherVPNs() map[string]otherVPN {
	deleteTun := func(name string) func(*testing.T) {
		return func(t *testing.T) {
			t.Helper()
			if err := DeleteLink(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	tailscale := func(t *testing.T) {
		t.Helper()
		addLinkRoute(t, addTun(t, "tailscale0", "100.101.102.103/32"), tailscaleTable, "100.100.100.100/32")
		mask := uint32(0xff0000)
		for priority, table := range map[int]int{5210: unix.RT_TABLE_MAIN, 5230: unix.RT_TABLE_DEFAULT, 5270: tailscaleTable} {
			rule := netlink.NewRule()
			rule.Family, rule.Priority, rule.Table = unix.AF_INET, priority, table
			if table != tailscaleTable {
				rule.Mark, rule.Mask = 0x80000, &mask
			}
			if err := netlink.RuleAdd(rule); err != nil {
				t.Fatal(err)
			}
		}
	}
	return map[string]otherVPN{
		"Tailscale": {tailscaleFile, "100.100.100.100", tailscale, deleteTun("tailscale0")},
		// Its interface stays, without its routes.
		"Tailscale turned off": {tailscaleFile, "100.100.100.100", tailscale, func(t *testing.T) {
			t.Helper()
			link, err := netlink.LinkByName("tailscale0")
			if err != nil {
				t.Fatal(err)
			}
			if err := netlink.RouteDel(&netlink.Route{LinkIndex: link.Attrs().Index, Table: tailscaleTable, Scope: netlink.SCOPE_LINK,
				Dst: prefixToIPNet(netip.MustParsePrefix("100.100.100.100/32"))}); err != nil {
				t.Fatal(err)
			}
		}},
		"vpnc, some networks": {vpncFile, "10.20.0.53", func(t *testing.T) {
			t.Helper()
			addLinkRoute(t, addTun(t, "tun9", "10.8.0.2/32"), unix.RT_TABLE_MAIN, "10.20.0.0/16")
		}, deleteTun("tun9")},
		"vpnc, everything": {vpncFile, "10.20.0.53", func(t *testing.T) {
			t.Helper()
			addLinkRoute(t, addTun(t, "tun9", "10.8.0.2/32"), unix.RT_TABLE_MAIN, "0.0.0.0/0")
		}, deleteTun("tun9")},
	}
}

// The interface that leads to a server is the one the traffic would take
// without FuzeVPN, in whatever table its route is.
func TestRootRouteOutsideTheTunnel(t *testing.T) {
	enterTestNetns(t)
	server := netip.MustParseAddr("100.100.100.100")
	check := func(when string, want outsideRoute) {
		t.Helper()
		if got, err := routeOutside(server); err != nil || got != want {
			t.Fatalf("%s: %+v, %v, want %+v", when, got, err, want)
		}
	}
	check("no network", outsideRoute{})
	if err := testRouting().Apply(testSpec()); err != nil {
		t.Fatal(err)
	}
	check("the tunnel alone", outsideRoute{})
	addUplink(t, "eth0", "192.168.50.1", "192.168.50.2/24")
	physical := outsideRoute{name: "eth0"}
	check("the physical network", physical)
	eth0, err := netlink.LinkByName("eth0")
	if err != nil {
		t.Fatal(err)
	}
	hop := func(gateway string) *netlink.NexthopInfo {
		return &netlink.NexthopInfo{LinkIndex: eth0.Attrs().Index, Gw: netip.MustParseAddr(gateway).AsSlice()}
	}
	if err := netlink.RouteReplace(&netlink.Route{Dst: prefixToIPNet(defaultPrefix(unix.AF_INET)), Priority: 100,
		MultiPath: []*netlink.NexthopInfo{hop("192.168.50.1"), hop("192.168.50.3")}}); err != nil {
		t.Fatal(err)
	}
	check("two gateways", physical)
	// Tailscale keeps the local networks out of its own tunnel so.
	if err := netlink.RouteAdd(&netlink.Route{Dst: prefixToIPNet(netip.MustParsePrefix("100.64.0.0/10")), Table: tailscaleTable, Type: unix.RTN_THROW}); err != nil {
		t.Fatal(err)
	}
	check("a route that leads nowhere", physical)
	addLinkRoute(t, addNetwork(t, "eth1", "", "192.168.70.2/24"), unix.RT_TABLE_MAIN, "0.0.0.0/0")
	check("a second network of lower metric", outsideRoute{name: "eth1"})
	if err := DeleteLink("eth1"); err != nil {
		t.Fatal(err)
	}
	addLinkRoute(t, addTun(t, "tun9", "10.8.0.2/32"), unix.RT_TABLE_MAIN, "0.0.0.0/0")
	check("a tunnel for everything", outsideRoute{name: "tun9", tunnel: true})
	// Read before the main table, for the traffic of that card alone.
	addLinkRoute(t, eth0.Attrs().Index, 50, "0.0.0.0/0")
	check("a tunnel for everything and a table for a network card", outsideRoute{name: "tun9", tunnel: true})
	addLinkRoute(t, addTun(t, "tailscale0", "100.101.102.103/32"), tailscaleTable, "100.100.100.100/32")
	check("a tunnel for the server", outsideRoute{name: "tailscale0", tunnel: true, bits: 32})
	for _, name := range []string{"tailscale0", "tun9"} {
		if err := DeleteLink(name); err != nil {
			t.Fatal(err)
		}
	}
	check("no other tunnel any more", physical)
}

// With the real routes and rules of FuzeVPN in place, the file of another VPN
// is given back as long as that VPN runs, whatever the physical network
// becomes, and the configuration of the network once it has stopped.
func TestRootFileOfAnotherVPNFollowsItsRoutes(t *testing.T) {
	for name, vpn := range otherVPNs() {
		for _, c := range []struct {
			name                         string
			during, stopsFirst, runsLast bool
		}{
			{"started before the connection", false, false, true},
			{"started before the connection, then stopped", false, false, false},
			{"started during the connection", true, false, true},
			{"started during the connection, then stopped", true, false, false},
			{"stopped before the connection", false, true, false},
		} {
			for _, moved := range []bool{false, true} {
				title := name + ", " + c.name
				if moved {
					title += ", another network meanwhile"
				}
				t.Run(title, func(t *testing.T) {
					tunnel := enterTestNetns(t)
					addUplink(t, "wlan0", "192.168.50.1", "192.168.50.2/24")
					d := testDNS(t, networkA, newFakeResolved())
					copied := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
					write(t, copied, networkB)
					d.fallbacks = []resolvFallback{{path: copied}}
					start := func() {
						vpn.start(t)
						write(t, d.resolvPath, vpn.file)
					}
					if !c.during {
						start()
					}
					if c.stopsFirst {
						vpn.stop(t)
					}
					r := testRouting()
					if err := r.Apply(testSpec()); err != nil {
						t.Fatal(err)
					}
					if err := d.Apply(testInterface, testServers); err != nil {
						t.Fatal(err)
					}
					if c.during {
						start()
						if !d.Maintain() {
							t.Fatal("the servers of FuzeVPN not put back")
						}
					}
					if !viaTunnel(vpn.server, tunnel) {
						t.Fatal("the routing of FuzeVPN is not in place: the test proves nothing")
					}
					if moved {
						if err := DeleteLink("wlan0"); err != nil {
							t.Fatal(err)
						}
						addUplink(t, "eth0", "192.168.60.1", "192.168.60.2/24")
					}
					want := vpn.file
					if !c.runsLast {
						want = networkB
						if !c.stopsFirst {
							vpn.stop(t)
						}
					}
					if err := d.Revert(); err != nil {
						t.Fatal(err)
					}
					if got := readFile(t, d.resolvPath); got != want {
						t.Fatalf("resolv.conf = %q, want %q", got, want)
					}
				})
			}
		}
	}
}
