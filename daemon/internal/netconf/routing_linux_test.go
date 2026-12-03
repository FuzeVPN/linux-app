// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
)

const testInterface = "fuzevpn-wg"

func testRouting() Routing {
	return Routing{Table: 0x6675, Mark: 0x6675, PriorityBase: 5260}
}

// testSpec is an IPv4-only full tunnel with its DNS server and endpoint.
func testSpec() RouteSpec {
	return RouteSpec{
		Interface: testInterface,
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:51820")},
		DNS:       []netip.Addr{netip.MustParseAddr("10.64.0.1")},
		Split:     firewall.SplitOff,
	}
}

// specVariants covers every shape of route and rule desired builds.
func specVariants() map[string]RouteSpec {
	return map[string]RouteSpec{
		"ipv4-only": testSpec(),
		"dual-stack": {
			Interface:  testInterface,
			TunnelIPv6: true,
			Endpoints: []netip.AddrPort{
				netip.MustParseAddrPort("198.51.100.7:51820"),
				netip.MustParseAddrPort("[2001:db8::7]:51820"),
			},
			DNS:           []netip.Addr{netip.MustParseAddr("10.64.0.1"), netip.MustParseAddr("fd00::1")},
			Split:         firewall.SplitOff,
			LocalPrefixes: []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")},
		},
		"exclude-lan": {
			Interface: testInterface,
			Endpoints: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:1194")},
			DNS:       []netip.Addr{netip.MustParseAddr("10.64.0.1")},
			Split:     firewall.SplitExclude,
			Ranges:    []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8:1::/48")},
			AllowLAN:  true,
		},
		"include-ipv4-tunnel": {
			Interface: testInterface,
			Endpoints: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:51820")},
			DNS:       []netip.Addr{netip.MustParseAddr("10.64.0.1")},
			Split:     firewall.SplitInclude,
			Ranges: []netip.Prefix{
				netip.MustParsePrefix("203.0.113.0/24"),
				netip.MustParsePrefix("10.10.0.0/16"),
				netip.MustParsePrefix("2001:db8:1::/48"),
			},
		},
	}
}

func TestDesiredIPv4OnlyLayout(t *testing.T) {
	routes, rules := testRouting().desired(testSpec(), 7)
	got := describe(routes, rules)
	want := []string{
		"route 0.0.0.0/0 ifindex 7 table 26229",
		"route unreachable ::/0 table 26229",
		"route 10.64.0.1/32 ifindex 7 table 26229",
		"rule ipv4 5260: to all fwmark 0x6675/0xffffffff lookup 254",
		"rule ipv6 5260: to all fwmark 0x6675/0xffffffff lookup 254",
		"rule ipv4 5261: to 198.51.100.7/32 ipproto 17 dport 51820 lookup 254",
		"rule ipv4 5262: to 10.64.0.1/32 lookup 26229",
		"rule ipv6 5263: to fe80::/10 lookup 254",
		"rule ipv6 5263: to ff00::/8 lookup 254",
		"rule ipv4 5269: to all lookup 26229",
		"rule ipv6 5269: to all lookup 26229",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("desired routing:\n got %q\nwant %q", got, want)
	}
}

// Remove must find everything desired installs, and the catch-all rule must
// come after every exception of its family.
func TestDesiredStaysRemovableAndOrdered(t *testing.T) {
	r := testRouting()
	for name, spec := range specVariants() {
		routes, rules := r.desired(spec, 7)
		for _, route := range routes {
			if route.Table != r.Table {
				t.Errorf("%s: route %s outside the FuzeVPN table", name, describeRoute(route))
			}
		}
		last := map[int]int{}
		for _, rule := range rules {
			if rule.Priority < r.PriorityBase || rule.Priority > r.PriorityBase+9 ||
				(rule.Table != r.Table && rule.Table != unix.RT_TABLE_MAIN) {
				t.Errorf("%s: rule %s not recognised by Remove", name, describeRule(rule))
			}
			if rule.Priority < last[rule.Family] {
				t.Errorf("%s: rule %s installed after a higher priority", name, describeRule(rule))
			}
			last[rule.Family] = rule.Priority
		}
		for _, family := range families {
			if last[family] != r.PriorityBase+9 {
				t.Errorf("%s: family %d does not end with the catch-all rule", name, family)
			}
		}
	}
}

// The kernel lists routes and rules back in a different form than desired
// builds them; both must give the same key, and nothing else may.
func TestKeysMatchKernelForm(t *testing.T) {
	r := testRouting()
	routes, rules := r.desired(testSpec(), 7)
	defaultV4, unreachableV6 := routes[0], routes[1]
	markV4, catchAllV4 := rules[0], rules[6]

	listed := netlink.Route{Family: unix.AF_INET, Table: r.Table, Type: unix.RTN_UNICAST,
		Scope: netlink.SCOPE_LINK, LinkIndex: 7, Protocol: unix.RTPROT_BOOT}
	if keyOfRoute(&listed) != keyOfRoute(defaultV4) {
		t.Errorf("listed default route %+v does not match %s", listed, describeRoute(defaultV4))
	}
	listed = netlink.Route{Family: unix.AF_INET6, Table: r.Table, Type: unix.RTN_UNREACHABLE,
		LinkIndex: 1, Priority: 1024, Protocol: unix.RTPROT_BOOT}
	if keyOfRoute(&listed) != keyOfRoute(unreachableV6) {
		t.Errorf("listed unreachable route %+v does not match %s", listed, describeRoute(unreachableV6))
	}
	listed.Type = unix.RTN_UNICAST
	if keyOfRoute(&listed) == keyOfRoute(unreachableV6) {
		t.Error("a unicast route through lo stands in for the unreachable route")
	}
	listed = netlink.Route{Family: unix.AF_INET, Table: r.Table, Type: unix.RTN_UNICAST,
		Scope: netlink.SCOPE_LINK, LinkIndex: 8}
	if keyOfRoute(&listed) == keyOfRoute(defaultV4) {
		t.Error("a default route through another interface stands in for the tunnel route")
	}

	mask := uint32(0xffffffff)
	kernelRule := func() *netlink.Rule {
		rule := netlink.NewRule()
		rule.Priority = 0
		return rule
	}
	listedRule := kernelRule()
	listedRule.Family, listedRule.Priority, listedRule.Table = unix.AF_INET, r.PriorityBase, unix.RT_TABLE_MAIN
	listedRule.Mark, listedRule.Mask = r.Mark, &mask
	if keyOfRule(listedRule) != keyOfRule(markV4) {
		t.Errorf("listed mark rule %+v does not match %s", *listedRule, describeRule(markV4))
	}
	listedRule.Mask = nil
	if keyOfRule(listedRule) != keyOfRule(markV4) {
		t.Error("a mark without mask is not read as the full mask")
	}

	listedRule = kernelRule()
	listedRule.Family, listedRule.Priority, listedRule.Table = unix.AF_INET, r.PriorityBase+9, r.Table
	if keyOfRule(listedRule) != keyOfRule(catchAllV4) {
		t.Errorf("listed catch-all rule %+v does not match %s", *listedRule, describeRule(catchAllV4))
	}
	explicitAll := *catchAllV4
	explicitAll.Dst = prefixToIPNet(defaultPrefix(unix.AF_INET))
	if keyOfRule(&explicitAll) != keyOfRule(catchAllV4) {
		t.Error("a zero-length destination is not read as all")
	}
	listedRule.IifName = "lo"
	if keyOfRule(listedRule) == keyOfRule(catchAllV4) {
		t.Error("a narrower rule of another program stands in for the catch-all rule")
	}
}

// enterTestNetns moves the test goroutine into a fresh network namespace, so
// nothing touches the network of the host. The thread is never unlocked: it
// ends with the goroutine, and the namespace with it.
func enterTestNetns(t *testing.T) int {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (run inside unshare -n)")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skipf("no private network namespace: %v", err)
	}
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: testInterface}}); err != nil {
		t.Fatalf("dummy link: %v", err)
	}
	link, err := netlink.LinkByName(testInterface)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	if err := AddAddresses(testInterface, []netip.Prefix{netip.MustParsePrefix("10.64.0.2/32")}); err != nil {
		t.Fatal(err)
	}
	return link.Attrs().Index
}

// owned lists the FuzeVPN rules and routes of the namespace, as Remove finds
// them.
func owned(t *testing.T, r Routing) ([]netlink.Rule, []netlink.Route) {
	t.Helper()
	var rules []netlink.Rule
	var routes []netlink.Route
	for _, family := range families {
		list, err := netlink.RuleList(family)
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range list {
			if rule.Priority >= r.PriorityBase && rule.Priority <= r.PriorityBase+9 {
				rules = append(rules, rule)
			}
		}
		table, err := netlink.RouteListFiltered(family, &netlink.Route{Table: r.Table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			t.Fatal(err)
		}
		routes = append(routes, table...)
	}
	return rules, routes
}

func assertOwned(t *testing.T, r Routing, wantRules, wantRoutes int) {
	t.Helper()
	rules, routes := owned(t, r)
	if len(rules) != wantRules || len(routes) != wantRoutes {
		t.Fatalf("%d rules and %d routes installed, want %d and %d", len(rules), len(routes), wantRules, wantRoutes)
	}
}

func assertComplete(t *testing.T, r Routing, spec RouteSpec) {
	t.Helper()
	missing, err := r.Verify(spec)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(missing) != 0 {
		t.Fatalf("Verify reports missing objects on complete routing: %q", missing)
	}
}

// deleteRule deletes the rule of family at priority, as another program would.
func deleteRule(t *testing.T, r Routing, family, priority int) {
	t.Helper()
	rules, _ := owned(t, r)
	for _, rule := range rules {
		if rule.Family == family && rule.Priority == priority {
			if err := netlink.RuleDel(&rule); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatalf("no rule %d in family %d", priority, family)
}

// deleteRoute deletes the route of the FuzeVPN table towards dst.
func deleteRoute(t *testing.T, r Routing, dst netip.Prefix) {
	t.Helper()
	_, routes := owned(t, r)
	for _, route := range routes {
		if ipNetPrefix(route.Dst, route.Family) == dst {
			if err := netlink.RouteDel(&route); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatalf("no route to %s in the table", dst)
}

func viaTunnel(destination string, tunnel int) bool {
	routes, err := netlink.RouteGet(net.ParseIP(destination))
	return err == nil && len(routes) > 0 && routes[0].LinkIndex == tunnel
}

// routingEvents receives the kernel notifications of the namespace about the
// FuzeVPN rules and routes.
type routingEvents struct {
	fd int
	r  Routing
}

func watchRouting(t *testing.T, r Routing) *routingEvents {
	t.Helper()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	var groups uint32
	for _, g := range []uint32{unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE, unix.RTNLGRP_IPV4_RULE, unix.RTNLGRP_IPV6_RULE} {
		groups |= 1 << (g - 1)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		t.Fatal(err)
	}
	return &routingEvents{fd: fd, r: r}
}

// drain counts the FuzeVPN objects added and deleted since the last call. The
// kernel queues a notification before the change request returns.
func (w *routingEvents) drain(t *testing.T) (added, deleted int) {
	t.Helper()
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(w.fd, buf, unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EAGAIN) {
			return added, deleted
		}
		if err != nil {
			t.Fatal(err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range msgs {
			if !w.ours(m) {
				continue
			}
			switch m.Header.Type {
			case unix.RTM_NEWROUTE, unix.RTM_NEWRULE:
				added++
			case unix.RTM_DELROUTE, unix.RTM_DELRULE:
				deleted++
			}
		}
	}
}

// ours reports whether a route is in the FuzeVPN table or a rule at a FuzeVPN
// priority. Route and rule messages share the header size and the numbers of
// the table and priority attributes.
func (w *routingEvents) ours(m syscall.NetlinkMessage) bool {
	if len(m.Data) < unix.SizeofRtMsg {
		return false
	}
	attrs, err := nl.ParseRouteAttr(m.Data[unix.SizeofRtMsg:])
	if err != nil {
		return false
	}
	isRule := m.Header.Type == unix.RTM_NEWRULE || m.Header.Type == unix.RTM_DELRULE
	for _, a := range attrs {
		if len(a.Value) < 4 {
			continue
		}
		v := int(binary.NativeEndian.Uint32(a.Value))
		switch {
		case !isRule && a.Attr.Type == unix.RTA_TABLE:
			return v == w.r.Table
		case isRule && a.Attr.Type == unix.RTA_PRIORITY:
			return v >= w.r.PriorityBase && v <= w.r.PriorityBase+9
		}
	}
	return false
}

func TestRoutingRepairsWhatAnotherManagerDeleted(t *testing.T) {
	tunnel := enterTestNetns(t)
	r := testRouting()
	spec := testSpec()

	if err := r.Apply(spec); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	assertComplete(t, r, spec)
	assertOwned(t, r, 8, 3)
	if !viaTunnel("1.1.1.1", tunnel) {
		t.Fatal("traffic does not go through the tunnel after Apply")
	}

	// What systemd-networkd does when it reloads: foreign rules and the route
	// without link go away.
	deleteRule(t, r, unix.AF_INET, r.PriorityBase+9)
	deleteRule(t, r, unix.AF_INET, r.PriorityBase+1)
	deleteRoute(t, r, defaultPrefix(unix.AF_INET))
	deleteRoute(t, r, defaultPrefix(unix.AF_INET6))
	if viaTunnel("1.1.1.1", tunnel) {
		t.Fatal("deleting the rules did not take traffic out of the tunnel")
	}

	missing, err := r.Verify(spec)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	want := []string{
		fmt.Sprintf("route 0.0.0.0/0 ifindex %d table 26229", tunnel),
		"route unreachable ::/0 table 26229",
		"rule ipv4 5261: to 198.51.100.7/32 ipproto 17 dport 51820 lookup 254",
		"rule ipv4 5269: to all lookup 26229",
	}
	if !slices.Equal(missing, want) {
		t.Fatalf("Verify:\n got %q\nwant %q", missing, want)
	}

	events := watchRouting(t, r)
	repaired, err := r.Repair(spec)
	if err != nil {
		t.Fatalf("Repair: %v", err)
	}
	if !slices.Equal(repaired, want) {
		t.Fatalf("Repair reinstalled %q, want %q", repaired, want)
	}
	added, deleted := events.drain(t)
	if deleted != 0 {
		t.Fatalf("Repair deleted %d objects: traffic could leave the tunnel meanwhile", deleted)
	}
	if added != len(want) {
		t.Fatalf("Repair added %d objects, want %d", added, len(want))
	}
	assertComplete(t, r, spec)
	assertOwned(t, r, 8, 3)
	if !viaTunnel("1.1.1.1", tunnel) {
		t.Fatal("traffic does not go through the tunnel after Repair")
	}

	// Complete routing: Repair changes nothing at all.
	repaired, err = r.Repair(spec)
	if err != nil || len(repaired) != 0 {
		t.Fatalf("Repair on complete routing: %q, %v", repaired, err)
	}
	if added, deleted := events.drain(t); added != 0 || deleted != 0 {
		t.Fatalf("Repair on complete routing added %d and deleted %d objects", added, deleted)
	}

	if err := r.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	assertOwned(t, r, 0, 0)
	missing, err = r.Verify(spec)
	if err != nil {
		t.Fatalf("Verify after Remove: %v", err)
	}
	if len(missing) != 11 {
		t.Fatalf("Verify after Remove reports %d missing objects, want 11: %q", len(missing), missing)
	}
}

// Verify must not report what Apply just installed, whatever the shape of the
// rules and routes, or the watchdog would reinstall them every few seconds.
func TestRoutingVerifyAfterApplyVariants(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run inside unshare -n)")
	}
	for name, spec := range specVariants() {
		t.Run(name, func(t *testing.T) {
			enterTestNetns(t)
			r := testRouting()
			if err := r.Apply(spec); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			assertComplete(t, r, spec)
			routes, rules := r.desired(spec, 0)
			if repaired, err := r.Repair(spec); err != nil || len(repaired) != 0 {
				t.Fatalf("Repair on complete routing: %q, %v", repaired, err)
			}
			if err := r.Remove(); err != nil {
				t.Fatalf("Remove: %v", err)
			}
			assertOwned(t, r, 0, 0)
			missing, err := r.Verify(spec)
			if err != nil {
				t.Fatal(err)
			}
			if len(missing) != len(routes)+len(rules) {
				t.Fatalf("Verify after Remove reports %d missing objects, want %d", len(missing), len(routes)+len(rules))
			}
		})
	}
}

func TestVerifyWithoutTunnelInterface(t *testing.T) {
	enterTestNetns(t)
	spec := testSpec()
	spec.Interface = "fuzevpn-none"
	if _, err := testRouting().Verify(spec); err == nil {
		t.Fatal("Verify succeeds without the tunnel interface")
	}
	if _, err := testRouting().Repair(spec); err == nil {
		t.Fatal("Repair succeeds without the tunnel interface")
	}
}
