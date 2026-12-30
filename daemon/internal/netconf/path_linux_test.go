// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
)

// Linux applies the larger of the setting of every interface and that of the
// interface.
func TestStrictReversePath(t *testing.T) {
	for _, c := range []struct {
		all, own string
		want     bool
	}{
		{"0", "0", false}, {"0", "1", true}, {"0", "2", false},
		{"1", "0", true}, {"1", "1", true}, {"1", "2", false},
		{"2", "0", false}, {"2", "1", false}, {"2", "2", false},
		{"", "", false},
	} {
		if got := strictReversePath(c.all, c.own); got != c.want {
			t.Errorf("all=%q own=%q: strict %v, want %v", c.all, c.own, got, c.want)
		}
	}
}

func sysctl(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile("/proc/sys/net/"+path, []byte(value), 0o644); err != nil {
		t.Skipf("%s cannot be set here: %v", path, err)
	}
}

// addNetwork gives a dummy interface addresses, and an IPv4 default route
// through gateway unless it is empty.
func addNetwork(t *testing.T, name, gateway string, addresses ...string) int {
	t.Helper()
	index := addDummy(t, name)
	link, err := netlink.LinkByIndex(index)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range addresses {
		addr, err := netlink.ParseAddr(text)
		if err != nil {
			t.Fatal(err)
		}
		if addr.IP.To4() == nil {
			addr.Flags = unix.IFA_F_NODAD
		}
		if err := netlink.AddrAdd(link, addr); err != nil {
			t.Fatal(err)
		}
	}
	if gateway != "" {
		route := &netlink.Route{LinkIndex: index, Dst: prefixToIPNet(defaultPrefix(unix.AF_INET)), Gw: netip.MustParseAddr(gateway).AsSlice()}
		if err := netlink.RouteAdd(route); err != nil {
			t.Fatal(err)
		}
	}
	return index
}

// Compare runs on the same host with the same interfaces and routes.
func BenchmarkReadPhysicalPath(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ReadPhysicalPath(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestPhysicalPathReadsAddressesOnceAcrossBridges(t *testing.T) {
	savedLinks, savedAddrs := listLinks, listAddrs
	t.Cleanup(func() { listLinks, listAddrs = savedLinks, savedAddrs })
	var links, addresses int
	listLinks = func() ([]netlink.Link, error) {
		links++
		return []netlink.Link{
			&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: 101, Name: "br-one"}},
			&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: 102, Name: "br-two"}},
		}, nil
	}
	listAddrs = func(link netlink.Link, family int) ([]netlink.Addr, error) {
		addresses++
		if link != nil || family != unix.AF_UNSPEC {
			t.Fatalf("expected all addresses, got link %v and family %d", link, family)
		}
		return nil, nil
	}
	if _, err := ReadPhysicalPath(); err != nil {
		t.Fatal(err)
	}
	if links != 1 || addresses != 1 {
		t.Errorf("got %d interface and %d address dumps, want one of each", links, addresses)
	}
	listAddrs = func(netlink.Link, int) ([]netlink.Addr, error) { return nil, netlink.ErrDumpInterrupted }
	if _, err := ReadPhysicalPath(); !errors.Is(err, ErrUnread) || !errors.Is(err, netlink.ErrDumpInterrupted) {
		t.Errorf("interrupted address dump: %v", err)
	}
}

// The filter of any interface concerns every address of the computer, the
// interfaces a network is served on follow the routes, and the tunnel is
// neither.
func TestReadPhysicalPath(t *testing.T) {
	enterTestNetns(t)
	addNetwork(t, "eth0", "192.168.50.1", "192.168.50.2/24", "203.0.113.9/29", "2001:db8:50::2/64")
	addNetwork(t, "wlan1", "", "10.42.0.1/24", "fd42::1/64")
	addNetwork(t, "pub0", "", "198.51.100.1/24")
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(lo, &netlink.Addr{IPNet: prefixToIPNet(netip.MustParsePrefix("198.18.7.1/32"))}); err != nil {
		t.Fatal(err)
	}
	bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "docker0"}}
	if err := netlink.LinkAdd(bridge); err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(bridge, &netlink.Addr{IPNet: prefixToIPNet(netip.MustParsePrefix("172.17.0.1/32"))}); err != nil {
		t.Fatal(err)
	}
	read := func(all, eth0, wlan1 string) PhysicalPath {
		t.Helper()
		for _, name := range []string{"docker0", "pub0", testInterface} {
			sysctl(t, "ipv4/conf/"+name+"/rp_filter", "0")
		}
		sysctl(t, "ipv4/conf/all/rp_filter", all)
		sysctl(t, "ipv4/conf/eth0/rp_filter", eth0)
		sysctl(t, "ipv4/conf/wlan1/rp_filter", wlan1)
		path, err := ReadPhysicalPath()
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"wlan1"}; !slices.Equal(path.Shared, want) {
			t.Fatalf("networks served on %q, want %q", path.Shared, want)
		}
		if want := []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24"), netip.MustParsePrefix("fd42::/64")}; !slices.Equal(path.SharedNetworks, want) {
			t.Fatalf("networks served: %v, want %v", path.SharedNetworks, want)
		}
		return path
	}
	addrs := func(texts ...string) (list []netip.Addr) {
		for _, text := range texts {
			list = append(list, netip.MustParseAddr(text))
		}
		return list
	}
	every := addrs("10.42.0.1", "172.17.0.1", "192.168.50.2", "198.18.7.1", "198.51.100.1", "203.0.113.9")
	for _, c := range []struct {
		all, eth0, wlan1 string
		want             []netip.Addr
	}{
		{"0", "0", "0", nil},
		{"2", "1", "1", nil},
		{"0", "1", "2", every},
		{"1", "2", "0", every},
	} {
		if got := read(c.all, c.eth0, c.wlan1); !slices.Equal(got.ReturnSources, c.want) {
			t.Errorf("rp_filter all=%s eth0=%s wlan1=%s: %v, want %v", c.all, c.eth0, c.wlan1, got.ReturnSources, c.want)
		}
	}
	// Nothing of the physical network arrives by the tunnel or by lo.
	read("0", "0", "0")
	sysctl(t, "ipv4/conf/lo/rp_filter", "1")
	sysctl(t, "ipv4/conf/"+testInterface+"/rp_filter", "1")
	if path, err := ReadPhysicalPath(); err != nil || len(path.ReturnSources) != 0 {
		t.Errorf("strict filter of the tunnel and lo alone: %v, %v", path.ReturnSources, err)
	}
}

// getent runs glibc's getaddrinfo on a name that has both families, with a
// hosts file of its own, and returns the addresses in the order it gives them.
func getent(t *testing.T) []string {
	t.Helper()
	hosts := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hosts, []byte("2600:1f00::50 both.test\n203.0.113.50 both.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("unshare", "-m", "sh", "-c", `mount --bind "$1" /etc/hosts && getent ahosts both.test`, "sh", hosts).Output()
	if err != nil {
		t.Skipf("no private hosts file: %v", err)
	}
	var order []string
	for _, line := range strings.Split(string(out), "\n") {
		if fields := strings.Fields(line); len(fields) > 1 && fields[1] == "STREAM" {
			order = append(order, fields[0])
		}
	}
	return order
}

// With a tunnel that carries only IPv4, a name with both families gives its
// IPv4 address first even when the physical network has IPv6: a program that
// tries only the first address uses the tunnel.
func TestIPv4OnlyTunnelKeepsNamesOnIPv4(t *testing.T) {
	tunnel := enterTestNetns(t)
	physical := addNetwork(t, "eth0", "192.168.50.1", "192.168.50.2/24", "2600:9999:50::2/64")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: physical, Dst: prefixToIPNet(defaultPrefix(unix.AF_INET6)),
		Gw: netip.MustParseAddr("2600:9999:50::1").AsSlice()}); err != nil {
		t.Fatal(err)
	}
	ipv4First := []string{"203.0.113.50", "2600:1f00::50"}
	if order := getent(t); slices.Equal(order, ipv4First) {
		t.Skip("this system prefers IPv4 whatever the network: the order proves nothing")
	}
	r := testRouting()
	for name, spec := range map[string]RouteSpec{
		"full":    testSpec(),
		"exclude": specVariants()["exclude-lan"],
		"include": {Interface: testInterface, Split: firewall.SplitInclude,
			Ranges: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2600:1f00::/32")}},
	} {
		if err := r.Apply(spec); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		assertComplete(t, r, spec)
		if order := getent(t); !slices.Equal(order, ipv4First) {
			t.Errorf("%s: addresses in the order %v, want %v", name, order, ipv4First)
		}
		if !viaTunnel("2600:1f00::50", tunnel) {
			t.Errorf("%s: IPv6 is not led to the tunnel, where it is refused", name)
		}
	}
	// A program that takes the address off the interface takes it off the
	// route too: the watchdog must see it.
	link, _ := netlink.LinkByIndex(tunnel)
	if err := netlink.AddrDel(link, &netlink.Addr{IPNet: prefixToIPNet(hostPrefix(refusedIPv6Source))}); err != nil {
		t.Fatal(err)
	}
	spec := testSpec()
	if err := r.Apply(spec); err != nil {
		t.Fatal(err)
	}
	if order := getent(t); !slices.Equal(order, ipv4First) {
		t.Errorf("addresses in the order %v once the address is back, want %v", order, ipv4First)
	}
}

// IPv6 disabled while a dual-stack tunnel is up makes the kernel refuse its
// IPv6 routes: the missing IPv4 rules come back all the same, and the tunnel
// can go on with IPv4 only.
func TestRepairGoesOnWithoutIPv6(t *testing.T) {
	tunnel := enterTestNetns(t)
	r := testRouting()
	spec := specVariants()["dual-stack"]
	if err := r.Apply(spec); err != nil {
		t.Fatal(err)
	}
	sysctl(t, "ipv6/conf/all/disable_ipv6", "1")
	deleteRule(t, r, unix.AF_INET, r.PriorityBase+9)
	if viaTunnel("1.1.1.1", tunnel) {
		t.Fatal("deleting the rule did not take traffic out of the tunnel")
	}
	if _, err := r.Repair(spec); err == nil {
		t.Fatal("the kernel accepted IPv6 routes with IPv6 disabled: the test proves nothing")
	}
	if !viaTunnel("1.1.1.1", tunnel) {
		t.Fatal("IPv4 stays out of the tunnel because IPv6 is refused")
	}
	spec.TunnelIPv6 = false
	if err := r.Apply(spec); err != nil {
		t.Fatalf("IPv4 only: %v", err)
	}
	assertComplete(t, r, spec)
	_, routes := owned(t, r)
	if !slices.ContainsFunc(routes, func(route netlink.Route) bool { return describeRoute(&route) == "unreachable ::/0 table 26229" }) {
		t.Fatal("IPv6 is not unreachable")
	}
}

// A rule of another program read before those of FuzeVPN takes the traffic
// although every route and rule is in place: Verify tells it, until it goes.
func TestVerifyNamesTheRuleThatComesFirst(t *testing.T) {
	enterTestNetns(t)
	other := addNetwork(t, "ipsec0", "", "10.9.0.2/24")
	r := testRouting()
	spec := specVariants()["dual-stack"]
	if err := r.Apply(spec); err != nil {
		t.Fatal(err)
	}
	assertComplete(t, r, spec)
	rule := netlink.NewRule()
	rule.Priority, rule.Table, rule.Family = 220, 220, unix.AF_INET
	if err := netlink.RuleAdd(rule); err != nil {
		t.Fatal(err)
	}
	// An empty table takes nothing.
	assertComplete(t, r, spec)
	route := &netlink.Route{LinkIndex: other, Dst: prefixToIPNet(defaultPrefix(unix.AF_INET)), Table: 220, Scope: netlink.SCOPE_LINK}
	if err := netlink.RouteAdd(route); err != nil {
		t.Fatal(err)
	}
	missing, err := r.Verify(spec)
	if !errors.Is(err, ErrDetour) || len(missing) != 0 || !strings.Contains(err.Error(), "through ipsec0") || !strings.Contains(err.Error(), "220: to all lookup 220") {
		t.Fatalf("Verify with the traffic taken elsewhere: %q, %v", missing, err)
	}
	if err := netlink.RuleDel(rule); err != nil {
		t.Fatal(err)
	}
	assertComplete(t, r, spec)
}

// Only a tunnel of another program that carries the Internet access of this
// computer is reported.
func TestForeignUplink(t *testing.T) {
	enterTestNetns(t)
	if name := ForeignUplink(); name != "" {
		t.Fatalf("no network, yet %q", name)
	}
	addNetwork(t, "eth0", "192.168.50.1", "192.168.50.2/24")
	if name := ForeignUplink(); name != "" {
		t.Fatalf("Ethernet reported as a tunnel: %q", name)
	}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = "clat"
	tun := &netlink.Tuntap{LinkAttrs: attrs, Mode: netlink.TUNTAP_MODE_TUN}
	if err := netlink.LinkAdd(tun); err != nil {
		t.Skipf("no tun interface here: %v", err)
	}
	link, err := netlink.LinkByName("clat")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	route := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: prefixToIPNet(defaultPrefix(unix.AF_INET)), Scope: netlink.SCOPE_LINK, Priority: 2048}
	if err := netlink.RouteAdd(route); err != nil {
		t.Fatal(err)
	}
	if name := ForeignUplink(); name != "" {
		t.Fatalf("a tunnel behind the Ethernet route reported: %q", name)
	}
	eth0, err := netlink.LinkByName("eth0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(eth0); err != nil {
		t.Fatal(err)
	}
	if name := ForeignUplink(); name != "clat" {
		t.Fatalf("the tunnel that carries the Internet access is not reported: %q", name)
	}
}
