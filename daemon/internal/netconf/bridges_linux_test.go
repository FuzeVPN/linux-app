// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"net"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestClassifyBridges(t *testing.T) {
	bridge := func(index int, name string) netlink.Link {
		return &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: index, Name: name}}
	}
	port := func(index, master int, kind string) netlink.Link {
		return &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: index, MasterIndex: master}, LinkType: kind}
	}
	links := []netlink.Link{
		bridge(1, "docker0"), bridge(2, "br-routed"), bridge(3, "br-physical"),
		bridge(4, "br-empty"), bridge(5, "bridge-name-too-long"),
		port(6, 1, "veth"), port(7, 1, "tun"), port(8, 1, "tuntap"),
		port(9, 1, "dummy"), port(10, 1, "vxlan"),
		port(11, 2, "veth"), port(12, 3, "veth"), port(13, 3, "device"),
	}
	want := map[int]bridgeRole{1: localBridge, 2: uplinkBridge, 3: uplinkBridge, 4: localBridge}
	for range 2 {
		got := classifyBridges(links, map[int]bool{2: true, 6: true})
		if !reflect.DeepEqual(got, want) {
			t.Errorf("bridge roles = %v, want %v", got, want)
		}
		slices.Reverse(links)
	}
}

// F-40: the subnet decides, not the address. A private address announced
// with too short a mask gives a subnet that holds public addresses.
func TestBridgeSubnet(t *testing.T) {
	for address, want := range map[string]string{
		"172.17.0.1/16":    "172.17.0.0/16",
		"192.168.122.1/24": "192.168.122.0/24",
		"10.0.3.1/24":      "10.0.3.0/24",
		"10.0.0.1/8":       "10.0.0.0/8",
		"169.254.1.1/16":   "169.254.0.0/16",
		"fd00:17::1/64":    "fd00:17::/64",
		"fe80::1/64":       "fe80::/64",
		"10.0.0.1/1":       "",
		"10.0.0.1/7":       "",
		"172.16.0.1/11":    "",
		"192.168.0.1/15":   "",
		"169.254.0.1/15":   "",
		"fd00::1/6":        "",
		"fe80::1/9":        "",
		"10.0.0.1/0":       "",
		"100.64.0.1/10":    "",
		"203.0.113.1/24":   "",
		"2001:db8::1/64":   "",
	} {
		prefix := netip.MustParsePrefix(address)
		got, ok := bridgeSubnet(prefix.Addr(), prefix.Bits())
		if want == "" {
			if ok {
				t.Errorf("%s: kept as %s", address, got)
			}
			continue
		}
		if !ok || got != netip.MustParsePrefix(want) {
			t.Errorf("%s: got %s (%v), want %s", address, got, ok, want)
		}
	}
	// An IPv4 address the kernel gives in its IPv6 form.
	if got, ok := bridgeSubnet(netip.MustParseAddr("::ffff:172.17.0.1"), 16); !ok || got != netip.MustParsePrefix("172.17.0.0/16") {
		t.Errorf("mapped address: got %s (%v)", got, ok)
	}
}

// F-02: a default route, or a route through a gateway to public addresses,
// makes the bridge a way out of this computer.
func TestLeadsOutside(t *testing.T) {
	network := func(text string) *net.IPNet {
		_, n, err := net.ParseCIDR(text)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, c := range []struct {
		dst     *net.IPNet
		gateway bool
		want    bool
	}{
		{nil, true, true},
		{nil, false, true},
		{network("0.0.0.0/0"), true, true},
		{network("::/0"), false, true},
		{network("203.0.113.0/24"), true, true},
		{network("0.0.0.0/1"), true, true},
		{network("2000::/3"), true, true},
		{network("10.0.0.0/7"), true, true},
		// The subnets of the bridge itself, whatever they are: bridgeSubnet
		// decides what the bridge may carry.
		{network("172.17.0.0/16"), false, false},
		{network("0.0.0.0/1"), false, false},
		{network("2001:db8::/64"), false, false},
		{network("fe80::/64"), false, false},
		{network("ff00::/8"), false, false},
		// Other private networks behind a virtual machine.
		{network("10.99.0.0/16"), true, false},
		{network("fd00:99::/64"), true, false},
	} {
		if got := leadsOutside(c.dst, c.gateway); got != c.want {
			t.Errorf("leadsOutside(%v, gateway %v) = %v, want %v", c.dst, c.gateway, got, c.want)
		}
	}
}

func bridgeTestAdd(t *testing.T, name string, addresses ...string) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
		t.Fatalf("bridge %s: %v", name, err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		addr, err := netlink.ParseAddr(address)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.AddrAdd(link, addr); err != nil {
			t.Fatalf("address %s of %s: %v", address, name, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	return link
}

func bridgeTestRoute(t *testing.T, link netlink.Link, dst, gateway string, table int) {
	t.Helper()
	route := &netlink.Route{LinkIndex: link.Attrs().Index, Gw: net.ParseIP(gateway), Table: table, Flags: int(netlink.FLAG_ONLINK)}
	if dst != "" {
		_, network, err := net.ParseCIDR(dst)
		if err != nil {
			t.Fatal(err)
		}
		route.Dst = network
	} else {
		route.Dst = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
	}
	if err := netlink.RouteAdd(route); err != nil {
		t.Fatalf("route %q through %s: %v", dst, link.Attrs().Name, err)
	}
}

// The bridges of a real kernel: which are local, and with which subnets.
func TestLocalBridgesLeaveOutUplinksAndPublicSubnets(t *testing.T) {
	enterTestNetns(t)
	bridgeTestAdd(t, "br-local", "172.30.0.1/24", "fd00:30::1/64")
	bridgeTestAdd(t, "br-wide", "10.0.0.1/1", "192.168.77.1/24")
	bridgeTestAdd(t, "br-public", "203.0.113.1/24")
	private := bridgeTestAdd(t, "br-private", "192.168.60.1/24")
	bridgeTestRoute(t, private, "10.99.0.0/16", "192.168.60.2", 0)
	uplink := bridgeTestAdd(t, "br-uplink", "192.168.50.1/24")
	bridgeTestRoute(t, uplink, "", "192.168.50.254", 0)
	routed := bridgeTestAdd(t, "br-routed", "192.168.51.1/24")
	bridgeTestRoute(t, routed, "198.51.100.0/24", "192.168.51.2", 0)
	// A default route in another table still sends traffic through it.
	tabled := bridgeTestAdd(t, "br-tabled", "192.168.52.1/24")
	bridgeTestRoute(t, tabled, "", "192.168.52.254", 4242)

	// Every next hop of a multipath route counts.
	first := bridgeTestAdd(t, "br-mp1", "192.168.53.1/24")
	second := bridgeTestAdd(t, "br-mp2", "192.168.54.1/24")
	_, public, _ := net.ParseCIDR("198.51.101.0/24")
	if err := netlink.RouteAdd(&netlink.Route{Dst: public, MultiPath: []*netlink.NexthopInfo{
		{LinkIndex: first.Attrs().Index, Gw: net.ParseIP("192.168.53.2"), Flags: int(netlink.FLAG_ONLINK)},
		{LinkIndex: second.Attrs().Index, Gw: net.ParseIP("192.168.54.2"), Flags: int(netlink.FLAG_ONLINK)},
	}}); err != nil {
		t.Fatalf("multipath route: %v", err)
	}
	// An IPv6 default route, as a router advertisement of a guest gives.
	v6 := bridgeTestAdd(t, "br-v6", "192.168.55.1/24")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: v6.Attrs().Index, Gw: net.ParseIP("fe80::1"),
		Dst: &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}); err != nil {
		t.Fatalf("IPv6 default route: %v", err)
	}
	// A default route without a gateway: every address is on the link.
	onlink := bridgeTestAdd(t, "br-onlink", "192.168.56.1/24")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: onlink.Attrs().Index, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}, Priority: 500}); err != nil {
		t.Fatalf("default route without a gateway: %v", err)
	}

	bridges, uplinks, err := Bridges()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, b := range bridges {
		subnets := []string{}
		for _, p := range b.Prefixes {
			// The link-local address comes and goes with the carrier.
			if !p.Addr().IsLinkLocalUnicast() {
				subnets = append(subnets, p.String())
			}
		}
		got[b.Name] = subnets
	}
	want := map[string][]string{
		"br-local":   {"172.30.0.0/24", "fd00:30::/64"},
		"br-wide":    {"192.168.77.0/24"},
		"br-public":  {},
		"br-private": {"192.168.60.0/24"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("local bridges = %v, want %v", got, want)
	}
	// Every other bridge is an uplink, with the address its hosts send this
	// computer their packets to.
	var names []string
	for _, b := range uplinks {
		names = append(names, b.Name)
		link, err := netlink.LinkByName(b.Name)
		if err != nil {
			t.Fatal(err)
		}
		if b.MAC == "" || b.MAC != link.Attrs().HardwareAddr.String() {
			t.Errorf("%s: address %q, want %s", b.Name, b.MAC, link.Attrs().HardwareAddr)
		}
	}
	slices.Sort(names)
	if wanted := []string{"br-mp1", "br-mp2", "br-onlink", "br-routed", "br-tabled", "br-uplink", "br-v6"}; !slices.Equal(names, wanted) {
		t.Errorf("uplink bridges = %v, want %v", names, wanted)
	}
}
