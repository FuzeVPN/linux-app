// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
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
		"strict-reverse-path": {
			Interface:     testInterface,
			Split:         firewall.SplitOff,
			ReturnSources: []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.168.1.5")},
		},
		"ipv6-disabled": {Interface: testInterface, Split: firewall.SplitOff, ipv6Off: true},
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
			Networks:  []netip.Prefix{netip.MustParsePrefix("10.64.0.0/24")},
			Split:     firewall.SplitExclude,
			Ranges:    []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8:1::/48")},
			AllowLAN:  true,
		},
		"exclude-shared": {
			Interface: testInterface,
			Split:     firewall.SplitExclude,
			Ranges:    []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8:1::/48")},
			SharedNetworks: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24"), netip.MustParsePrefix("10.43.0.0/24"),
				netip.MustParsePrefix("fd42::/64")},
		},
		"include-ipv4-tunnel": {
			Interface: testInterface,
			Endpoints: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:51820")},
			DNS:       []netip.Addr{netip.MustParseAddr("10.64.0.1"), netip.MustParseAddr("2001:4860:4860::8888")},
			Split:     firewall.SplitInclude,
			Ranges: []netip.Prefix{
				netip.MustParsePrefix("203.0.113.0/24"),
				netip.MustParsePrefix("10.10.0.0/16"),
				netip.MustParsePrefix("2001:db8:1::/48"),
			},
		},
	}
}

// The rule of a physical address behind a strict reverse path filter names that
// address alone, for UID 0 alone, and never reaches the journal.
func TestReturnRuleSelectors(t *testing.T) {
	r := testRouting()
	_, rules := r.desired(specVariants()["strict-reverse-path"], 7, true)
	var got []*netlink.Rule
	for _, rule := range rules {
		if rule.Priority == r.PriorityBase+1 {
			got = append(got, rule)
		}
	}
	want := mainRule(r.PriorityBase+1, "0.0.0.0/0")
	want.Src = prefixToIPNet(netip.MustParsePrefix("192.0.2.2/32"))
	want.UIDRange = netlink.NewRuleUIDRange(0, 0)
	if len(got) != 2 || keyOfRule(got[0]) != keyOfRule(want) || !r.specShaped(keyOfRule(got[0])) {
		t.Fatalf("unexpected return rules: %+v", got)
	}
	if log := describeRule(got[0]); strings.Contains(log, "192.0.2.2") {
		t.Errorf("physical address in a diagnostic: %s", log)
	}
	// During recovery, only the exact selectors may be taken for leftovers.
	for _, change := range []func(*netlink.Rule){
		func(r *netlink.Rule) { r.Src = nil },
		func(r *netlink.Rule) { r.Src = prefixToIPNet(netip.MustParsePrefix("192.0.2.0/24")) },
		func(r *netlink.Rule) { r.Dst = prefixToIPNet(netip.MustParsePrefix("198.51.100.0/24")) },
		func(r *netlink.Rule) { r.UIDRange = nil },
		func(r *netlink.Rule) { r.UIDRange = netlink.NewRuleUIDRange(0, 1) },
		func(r *netlink.Rule) { r.IifName = "eth9" },
		func(r *netlink.Rule) { r.Protocol = unix.RTPROT_STATIC },
		func(r *netlink.Rule) { r.IPProto = unix.IPPROTO_UDP },
	} {
		other := *want
		change(&other)
		if r.specShaped(keyOfRule(&other)) {
			t.Errorf("foreign rule accepted: %+v", other)
		}
	}
}

// The rule of what comes back to a shared connection names an excluded range and
// that network, never one without the other, and exists only for the ranges that
// stay outside the tunnel.
func TestSharedAnswerRuleSelectors(t *testing.T) {
	r := testRouting()
	answers := func(spec RouteSpec) (got []*netlink.Rule) {
		_, rules := r.desired(spec, 7, true)
		for _, rule := range rules {
			if rule.Priority == r.PriorityBase+8 && rule.IifName == "" {
				got = append(got, rule)
			}
		}
		return got
	}
	spec := specVariants()["exclude-shared"]
	got := answers(spec)
	want := mainRule(r.PriorityBase+8, "10.42.0.0/24")
	want.Src = prefixToIPNet(netip.MustParsePrefix("203.0.113.0/24"))
	want.SuppressPrefixlen = 0
	// Two networks in IPv4, one in IPv6.
	if len(got) != 3 || keyOfRule(got[0]) != keyOfRule(want) {
		t.Fatalf("unexpected rules: %+v", got)
	}
	for _, rule := range got {
		if !r.specShaped(keyOfRule(rule)) {
			t.Errorf("rule %s not recognised after a crash", describeRule(rule))
		}
	}
	// During recovery, only the exact selectors may be taken for leftovers.
	for _, change := range []func(*netlink.Rule){
		func(r *netlink.Rule) { r.Src = nil },
		func(r *netlink.Rule) { r.Dst = nil },
		func(r *netlink.Rule) { r.UIDRange = netlink.NewRuleUIDRange(0, 0) },
		func(r *netlink.Rule) { r.SuppressPrefixlen = -1 },
		func(r *netlink.Rule) { r.IifName = "eth9" },
		func(r *netlink.Rule) { r.Table = 220 },
		func(r *netlink.Rule) { r.Protocol = unix.RTPROT_STATIC },
	} {
		other := *want
		change(&other)
		if r.specShaped(keyOfRule(&other)) {
			t.Errorf("foreign rule accepted: %+v", other)
		}
	}
	allowed := spec
	allowed.AllowLAN = true
	include := spec
	include.Split = firewall.SplitInclude
	off := spec
	off.Split = firewall.SplitOff
	for name, spec := range map[string]RouteSpec{"local network allowed": allowed, "inclusion": include, "whole tunnel": off} {
		if got := answers(spec); len(got) != 0 {
			t.Errorf("%s: %d rules for a shared connection", name, len(got))
		}
	}
}

// The return rules come back when they go, follow the address of the moment,
// and leave neither a rule behind nor a rule of another program.
func TestReturnRulesFollowTheAddress(t *testing.T) {
	enterTestNetns(t)
	r := testRouting()
	spec := specVariants()["strict-reverse-path"]
	rule := func(address string) *netlink.Rule { return r.returnRule(netip.MustParseAddr(address)) }
	other := rule("192.0.2.2")
	other.IifName = "eth9"
	if err := netlink.RuleAdd(other); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(spec); err != nil {
		t.Fatal(err)
	}
	assertComplete(t, r, spec)
	if err := netlink.RuleDel(rule("192.168.1.5")); err != nil {
		t.Fatal(err)
	}
	missing, err := r.Verify(spec)
	if err != nil || len(missing) != 1 {
		t.Fatalf("Verify after deletion: %v, %v", missing, err)
	}
	if repaired, err := r.Repair(spec); err != nil || !slices.Equal(repaired, missing) {
		t.Fatalf("Repair: %v, %v", repaired, err)
	}
	spec.ReturnSources = []netip.Addr{netip.MustParseAddr("192.168.1.6")}
	if err := r.Apply(spec); err != nil {
		t.Fatal(err)
	}
	assertComplete(t, r, spec)
	if !hasRule(t, rule("192.168.1.6")) || hasRule(t, rule("192.168.1.5")) || hasRule(t, rule("192.0.2.2")) {
		t.Fatal("the rules do not follow the address")
	}
	forgetAllAdded()
	if err := r.Remove(); err != nil {
		t.Fatal(err)
	}
	if !hasRule(t, other) || hasRule(t, rule("192.168.1.6")) {
		t.Fatal("restart did not preserve the foreign rule and remove the return rule")
	}
	assertOwned(t, r, 1, 0)
}

func TestDesiredIPv4OnlyLayout(t *testing.T) {
	routes, rules := testRouting().desired(testSpec(), 7, true)
	got := describe(routes, rules)
	want := []string{
		"route 0.0.0.0/0 ifindex 7 table 26229",
		"route ::/0 ifindex 7 table 26229",
		"route 10.64.0.1/32 ifindex 7 table 26229",
		"rule ipv4 5260: to all fwmark 0x6675/0xffffffff lookup 254",
		"rule ipv6 5260: to all fwmark 0x6675/0xffffffff lookup 254",
		"rule ipv4 5261: to 198.51.100.7/32 ipproto 17 dport 51820 lookup 254",
		"rule ipv4 5262: to 10.64.0.1/32 lookup 26229",
		"rule ipv6 5263: to fe80::/10 lookup 254",
		"rule ipv6 5263: to ff00::/8 lookup 254",
		"rule ipv4 5268: to all iif fuzevpn-wg lookup 254",
		"rule ipv4 5269: to all lookup 26229",
		"rule ipv6 5269: to all lookup 26229",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("desired routing:\n got %q\nwant %q", got, want)
	}
	// The source address decides which address of a name a program tries
	// first: without it, IPv6 (TestIPv4OnlyTunnelKeepsNamesOnIPv4).
	if src := keyOfRoute(routes[1]).src; src != refusedIPv6Source {
		t.Fatalf("refused IPv6 leaves from %v", src)
	}
	spec := testSpec()
	spec.ipv6Off = true
	routes, _ = testRouting().desired(spec, 7, true)
	if got := describeRoute(routes[1]); got != "unreachable ::/0 table 26229" {
		t.Fatalf("IPv6 disabled on the tunnel: %s", got)
	}
}

// The network announced with the tunnel addresses stays in the tunnel ahead
// of the local networks and exclusions: the addresses are host addresses, so
// no prefix route of the interface in main carries it any more.
func TestDesiredRoutesTunnelNetworks(t *testing.T) {
	spec := RouteSpec{
		Interface: testInterface,
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:51820")},
		DNS:       []netip.Addr{netip.MustParseAddr("10.10.0.1")},
		Networks: []netip.Prefix{
			netip.MustParsePrefix("10.10.0.0/24"),
			netip.MustParsePrefix("172.17.5.0/24"), // inside a local bridge
			netip.MustParsePrefix("fd42::/64"),     // IPv4-only tunnel
		},
		Split:         firewall.SplitExclude,
		Ranges:        []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		AllowLAN:      true,
		LocalPrefixes: []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")},
	}
	routes, rules := testRouting().desired(spec, 7, true)
	got := describe(routes, rules)
	for _, want := range []string{
		"route 10.10.0.0/24 ifindex 7 table 26229",
		"rule ipv4 5262: to 10.10.0.0/24 lookup 26229",
		"rule ipv4 5264: to 10.0.0.0/8 lookup 254",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	for _, line := range got {
		if strings.Contains(line, "172.17.5.0/24") || strings.Contains(line, "fd42::/64") {
			t.Errorf("network kept despite a local bridge or an IPv4-only tunnel: %q", line)
		}
	}
	// Included as a range: one route only.
	spec.Split = firewall.SplitInclude
	spec.Ranges = []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")}
	routes, _ = testRouting().desired(spec, 7, true)
	count := 0
	for _, line := range describe(routes, nil) {
		if line == "route 10.10.0.0/24 ifindex 7 table 26229" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("route of the tunnel network listed %d times, want once", count)
	}
}

// Remove must find everything desired installs, even left over by a previous
// run, and the catch-all rule must come after every exception of its family.
func TestDesiredStaysRemovableAndOrdered(t *testing.T) {
	r := testRouting()
	for name, spec := range specVariants() {
		routes, rules := r.desired(spec, 7, true)
		for _, route := range routes {
			if route.Table != r.Table {
				t.Errorf("%s: route %s outside the FuzeVPN table", name, describeRoute(route))
			}
		}
		last := map[int]int{}
		fixed := r.fixedRules()
		for _, rule := range rules {
			// What a run that stopped without removing its routing left
			// must be recognised at the next start.
			if key := keyOfRule(rule); !r.inRange(rule) ||
				!(fixed[key] || rule.Table == r.Table || r.specShaped(key) || rule.IifName == spec.Interface) {
				t.Errorf("%s: rule %s not recognised by Remove after a restart", name, describeRule(rule))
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
	spec := testSpec()
	spec.ipv6Off = true
	routes, rules := r.desired(spec, 7, true)
	defaultV4, unreachableV6 := routes[0], routes[1]
	markV4, catchAllV4 := rules[0], rules[7]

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
	listedRule.IifName = ""
	listedRule.Protocol = unix.RTPROT_STATIC
	if keyOfRule(listedRule) == keyOfRule(catchAllV4) {
		t.Error("a rule tagged by another program stands in for the catch-all rule")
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
	forgetAllAdded()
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
	assertOwned(t, r, 9, 3)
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
		fmt.Sprintf("route ::/0 ifindex %d table 26229", tunnel),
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
	assertOwned(t, r, 9, 3)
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
	if len(missing) != 12 {
		t.Fatalf("Verify after Remove reports %d missing objects, want 12: %q", len(missing), missing)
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
			routes, rules := r.desired(spec, 0, IPv6StackPresent())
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

// forgetAllAdded empties the record of the rules this process added, as a
// restart of the daemon does.
func forgetAllAdded() {
	added.Lock()
	added.rules = map[Routing]map[ruleKey]bool{}
	added.Unlock()
}

// addDummy creates an interface that is up in the test namespace.
func addDummy(t *testing.T, name string) int {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
		t.Fatalf("dummy link %s: %v", name, err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	return link.Attrs().Index
}

// mainRule builds a rule towards the main table, as another program would
// add it.
func mainRule(priority int, dst string) *netlink.Rule {
	p := netip.MustParsePrefix(dst)
	rule := netlink.NewRule()
	rule.Family = familyOf(p)
	rule.Priority = priority
	rule.Dst = prefixToIPNet(p)
	rule.Table = unix.RT_TABLE_MAIN
	return rule
}

func hasRule(t *testing.T, rule *netlink.Rule) bool {
	t.Helper()
	list, err := netlink.RuleList(rule.Family)
	if err != nil {
		t.Fatal(err)
	}
	for _, listed := range list {
		if keyOfRule(&listed) == keyOfRule(rule) {
			return true
		}
	}
	return false
}

func TestTunnelAddr(t *testing.T) {
	for _, c := range []struct {
		prefix, want string
		flags        int
	}{
		{"10.66.0.5/32", "10.66.0.5/32", unix.IFA_F_NOPREFIXROUTE},
		{"192.168.1.77/24", "192.168.1.77/24", unix.IFA_F_NOPREFIXROUTE},
		{"fd00::5/128", "fd00::5/128", unix.IFA_F_NOPREFIXROUTE | unix.IFA_F_NODAD},
		{"fd00::5/64", "fd00::5/64", unix.IFA_F_NOPREFIXROUTE | unix.IFA_F_NODAD},
		// An IPv4-mapped host prefix is an IPv4 host address, not a mask of
		// 128 bits over 32 (which yields no mask at all).
		{"::ffff:10.66.0.5/128", "10.66.0.5/32", unix.IFA_F_NOPREFIXROUTE},
		{"::ffff:10.66.0.0/120", "10.66.0.0/24", unix.IFA_F_NOPREFIXROUTE},
	} {
		addr, err := tunnelAddr(netip.MustParsePrefix(c.prefix))
		if err != nil {
			t.Errorf("%s: %v", c.prefix, err)
			continue
		}
		if got := addr.IPNet.String(); got != c.want || addr.Flags != c.flags {
			t.Errorf("%s: assigned as %s flags %#x, want %s flags %#x", c.prefix, got, addr.Flags, c.want, c.flags)
		}
	}
	for _, bad := range []netip.Prefix{{}, netip.MustParsePrefix("::ffff:0.0.0.0/80")} {
		if _, err := tunnelAddr(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestAbsentFamily(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{unix.EAFNOSUPPORT, true},
		{fmt.Errorf("rule list: %w", unix.EOPNOTSUPP), true},
		{unix.EPERM, false},
		{fmt.Errorf("rule list: %w", unix.ENOBUFS), false},
		{netlink.ErrDumpInterrupted, false},
		{errors.New("address family not supported"), false},
		{nil, false},
	} {
		if got := absentFamily(c.err); got != c.want {
			t.Errorf("absentFamily(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

// A socket refused by a sandbox is no absent stack: the kernel must agree.
func TestIPv6StackAbsent(t *testing.T) {
	sandboxed := fmt.Errorf("socket: %w", unix.EAFNOSUPPORT)
	for _, c := range []struct {
		name                        string
		socketErr, procErr, dumpErr error
		want                        bool
	}{
		{"ipv6.disable=1", sandboxed, fs.ErrNotExist, unix.EAFNOSUPPORT, true},
		{"RestrictAddressFamilies", sandboxed, nil, nil, false},
		{"sandbox hiding /proc/net", sandboxed, fs.ErrNotExist, nil, false},
		{"sandbox without netlink rules", sandboxed, nil, unix.EAFNOSUPPORT, false},
		{"no file descriptor left", unix.EMFILE, fs.ErrNotExist, unix.EAFNOSUPPORT, false},
		{"/proc unreadable", sandboxed, fs.ErrPermission, unix.EAFNOSUPPORT, false},
	} {
		if got := ipv6StackAbsent(c.socketErr, c.procErr, c.dumpErr); got != c.want {
			t.Errorf("%s: absent = %v, want %v", c.name, got, c.want)
		}
	}
}

// The probe agrees with the kernel's own sign of an IPv6 stack.
func TestIPv6StackPresentMatchesProc(t *testing.T) {
	_, err := os.Stat("/proc/net/if_inet6")
	if want := err == nil; IPv6StackPresent() != want {
		t.Fatalf("IPv6StackPresent() = %v, /proc/net/if_inet6 present: %v", !want, want)
	}
}

// Without an IPv6 stack the IPv6 objects are left out, the IPv4 ones stay.
func TestDesiredWithoutIPv6Stack(t *testing.T) {
	r := testRouting()
	for name, spec := range specVariants() {
		allRoutes, allRules := r.desired(spec, 7, true)
		var wantRoutes []*netlink.Route
		var wantRules []*netlink.Rule
		for _, route := range allRoutes {
			if route.Dst.IP.To4() != nil {
				wantRoutes = append(wantRoutes, route)
			}
		}
		for _, rule := range allRules {
			if rule.Family == unix.AF_INET {
				wantRules = append(wantRules, rule)
			}
		}
		routes, rules := r.desired(spec, 7, false)
		if got, want := describe(routes, rules), describe(wantRoutes, wantRules); !slices.Equal(got, want) {
			t.Errorf("%s without IPv6:\n got %q\nwant %q", name, got, want)
		}
	}
}

// In inclusion mode with an IPv4-only tunnel, an IPv6 VPN DNS server must hit
// a route of the table, where it is refused, never fall through to the main
// table.
func TestDesiredIPv6DNSOfIPv4Tunnel(t *testing.T) {
	routes, rules := testRouting().desired(specVariants()["include-ipv4-tunnel"], 7, true)
	got := describe(routes, rules)
	for _, want := range []string{
		"route 2001:4860:4860::8888/128 ifindex 7 table 26229",
		"rule ipv6 5262: to 2001:4860:4860::8888/128 lookup 26229",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

// owned recognises the FuzeVPN rules by their full selector: a rule of
// another program at a FuzeVPN priority is never FuzeVPN's, except that a
// rule shaped like a spec exception is taken for a leftover of a previous run
// when that run's fixed rules are still there and nothing was added yet.
func TestOwnedSelectors(t *testing.T) {
	defer forgetAllAdded()
	r := testRouting()
	_, rules := r.desired(testSpec(), 7, true)
	catchAll := *rules[len(rules)-2]
	admin := *mainRule(r.PriorityBase+5, "10.20.0.0/16")
	adminIif := *mainRule(r.PriorityBase+4, "192.168.50.0/24")
	adminIif.IifName = "eth9"
	adminNoPort := *mainRule(r.PriorityBase+1, "192.0.2.1/32")
	excluded := *mainRule(r.PriorityBase+5, "203.0.113.0/24")
	ownTable := *mainRule(r.PriorityBase+2, "10.64.0.1/32")
	ownTable.Table = r.Table
	outside := *mainRule(r.PriorityBase+10, "10.30.0.0/16")
	names := map[ruleKey]string{
		keyOfRule(&catchAll): "catch-all", keyOfRule(&admin): "admin", keyOfRule(&adminIif): "admin-iif",
		keyOfRule(&adminNoPort): "admin-no-port", keyOfRule(&excluded): "excluded",
		keyOfRule(&ownTable): "own-table", keyOfRule(&outside): "outside",
	}
	ownedNames := func(present ...netlink.Rule) []string {
		var got []string
		for _, rule := range r.owned(present) {
			got = append(got, names[keyOfRule(&rule)])
		}
		return got
	}
	all := []netlink.Rule{admin, adminIif, adminNoPort, excluded, outside}

	forgetAllAdded()
	if got := ownedNames(all...); len(got) != 0 {
		t.Errorf("clean start: %q taken for FuzeVPN rules", got)
	}
	if got, want := ownedNames(append(slices.Clone(all), ownTable)...), []string{"admin", "excluded", "own-table"}; !slices.Equal(got, want) {
		t.Errorf("leftovers with a rule to the table: %q, want %q", got, want)
	}
	if got, want := ownedNames(append(slices.Clone(all), catchAll)...), []string{"admin", "excluded", "catch-all"}; !slices.Equal(got, want) {
		t.Errorf("leftovers with the catch-all rule: %q, want %q", got, want)
	}
	r.recordAdded(keyOfRule(&excluded))
	r.recordAdded(keyOfRule(&catchAll))
	if got, want := ownedNames(append(slices.Clone(all), catchAll)...), []string{"excluded", "catch-all"}; !slices.Equal(got, want) {
		t.Errorf("rules added by this process: %q, want %q", got, want)
	}
}

// A bridge appearing or the tunnel changing interface while the tunnel is up
// changes only what differs: the catch-all rule and the default route never
// leave, so traffic never falls through to the main table.
func TestApplyChangesOnlyWhatDiffers(t *testing.T) {
	tunnel := enterTestNetns(t)
	r := testRouting()
	spec := testSpec()
	spec.LocalPrefixes = []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")}
	if err := r.Apply(spec); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	assertComplete(t, r, spec)
	events := watchRouting(t, r)

	if err := r.Apply(spec); err != nil {
		t.Fatalf("Apply again: %v", err)
	}
	if added, deleted := events.drain(t); added != 0 || deleted != 0 {
		t.Fatalf("Apply of the routing in place added %d and deleted %d objects", added, deleted)
	}

	// docker compose up and down: a bridge comes, another goes; and a second
	// DNS server.
	next := spec
	next.LocalPrefixes = []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16")}
	next.DNS = []netip.Addr{netip.MustParseAddr("10.64.0.1"), netip.MustParseAddr("10.64.0.2")}
	if err := r.Apply(next); err != nil {
		t.Fatalf("Apply after a bridge change: %v", err)
	}
	// Added: the route and the rule of 10.64.0.2, the rule of 172.18.0.0/16.
	// Deleted: the rule of 172.17.0.0/16 only.
	if added, deleted := events.drain(t); added != 3 || deleted != 1 {
		t.Fatalf("Apply after a bridge change added %d and deleted %d objects, want 3 and 1", added, deleted)
	}
	assertComplete(t, r, next)
	routes, rules := r.desired(next, tunnel, true)
	assertOwned(t, r, len(rules), len(routes))
	if !viaTunnel("1.1.1.1", tunnel) {
		t.Fatal("traffic does not go through the tunnel after the bridge change")
	}

	// Another tunnel interface: its routes replace those of the old one in
	// place, none is ever deleted.
	other := addDummy(t, "fuzevpn-tun")
	moved := next
	moved.Interface = "fuzevpn-tun"
	if err := r.Apply(moved); err != nil {
		t.Fatalf("Apply on another interface: %v", err)
	}
	// The rule of what arrives by the previous interface is the only one that
	// names it.
	if _, deleted := events.drain(t); deleted != 1 {
		t.Fatalf("Apply on another interface deleted %d objects, want 1", deleted)
	}
	assertComplete(t, r, moved)
	assertOwned(t, r, len(rules), len(routes))
	if !viaTunnel("1.1.1.1", other) {
		t.Fatal("traffic does not go through the new tunnel interface")
	}

	if err := r.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	assertOwned(t, r, 0, 0)
}

// Rules of another program at FuzeVPN priorities survive Apply and Remove,
// even one FuzeVPN wanted too while it was there.
func TestRoutingSparesRulesOfOtherPrograms(t *testing.T) {
	enterTestNetns(t)
	r := testRouting()
	adminIif := mainRule(r.PriorityBase+4, "192.168.50.0/24")
	adminIif.IifName = "eth9"
	theirs := []*netlink.Rule{
		mainRule(r.PriorityBase+5, "10.20.0.0/16"),
		adminIif,
		mainRule(r.PriorityBase+1, "192.0.2.1/32"),
	}
	for _, rule := range theirs {
		if err := netlink.RuleAdd(rule); err != nil {
			t.Fatalf("rule %s: %v", describeRule(rule), err)
		}
	}
	spec := specVariants()["exclude-lan"]
	spec.Ranges = append(slices.Clone(spec.Ranges), netip.MustParsePrefix("10.20.0.0/16"))
	if err := r.Apply(spec); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	assertComplete(t, r, spec)
	spec.Ranges = spec.Ranges[:len(spec.Ranges)-1]
	if err := r.Apply(spec); err != nil {
		t.Fatalf("Apply without 10.20.0.0/16: %v", err)
	}
	assertComplete(t, r, spec)
	if err := r.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	for _, rule := range theirs {
		if !hasRule(t, rule) {
			t.Errorf("rule %s of another program deleted", describeRule(rule))
		}
	}
	assertOwned(t, r, len(theirs), 0)
}

// The kernel deletes the first rule at the priority whose selectors include
// those of the request. A rule of another program listed first, with the
// selectors of a FuzeVPN rule plus an input interface, must survive Apply and
// Remove, and the FuzeVPN rule must go all the same.
func TestRoutingSparesShadowingRulesOfOtherPrograms(t *testing.T) {
	enterTestNetns(t)
	r := testRouting()
	excludedIif := mainRule(r.PriorityBase+5, "203.0.113.0/24")
	excludedIif.IifName = "eth9"
	markIif := netlink.NewRule()
	markIif.Family, markIif.Priority, markIif.Table = unix.AF_INET, r.PriorityBase, unix.RT_TABLE_MAIN
	mask := uint32(0xffffffff)
	markIif.Mark, markIif.Mask = r.Mark, &mask
	markIif.IifName = "eth9"
	theirs := []*netlink.Rule{excludedIif, markIif}
	for _, rule := range theirs {
		if err := netlink.RuleAdd(rule); err != nil {
			t.Fatalf("rule %s: %v", describeRule(rule), err)
		}
	}
	assertTheirs := func(when string) {
		t.Helper()
		for _, rule := range theirs {
			if !hasRule(t, rule) {
				t.Fatalf("%s: rule %s iif eth9 of another program deleted", when, describeRule(rule))
			}
		}
	}

	spec := specVariants()["exclude-lan"]
	excluded := mainRule(r.PriorityBase+5, "203.0.113.0/24")
	if spec.Ranges[0] != netip.MustParsePrefix("203.0.113.0/24") {
		t.Fatalf("exclude-lan no longer excludes 203.0.113.0/24 first: %v", spec.Ranges)
	}
	if err := r.Apply(spec); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	assertComplete(t, r, spec)

	// The user stops excluding the range: Apply deletes its rule.
	narrower := spec
	narrower.Ranges = spec.Ranges[1:]
	if err := r.Apply(narrower); err != nil {
		t.Fatalf("Apply without 203.0.113.0/24: %v", err)
	}
	assertTheirs("Apply")
	if hasRule(t, excluded) {
		t.Fatal("the FuzeVPN exclusion of 203.0.113.0/24 outlives the spec")
	}
	assertComplete(t, r, narrower)

	if err := r.Apply(spec); err != nil {
		t.Fatalf("Apply with 203.0.113.0/24 again: %v", err)
	}
	if err := r.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	assertTheirs("Remove")
	assertOwned(t, r, len(theirs), 0)
	if mine := r.addedRules(); len(mine) != 0 {
		t.Fatalf("%d rules still recorded as added after Remove", len(mine))
	}
}

// A run that stopped without removing its routing leaves it in place: the
// next start removes all of it, though it no longer knows the spec.
func TestRemoveCleansLeftoversOfAPreviousRun(t *testing.T) {
	enterTestNetns(t)
	r := testRouting()
	if err := r.Apply(specVariants()["exclude-lan"]); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	forgetAllAdded() // the daemon restarts
	if err := r.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	assertOwned(t, r, 0, 0)

	// Nothing left over: a rule shaped like an exclusion is another program's.
	theirs := mainRule(r.PriorityBase+5, "10.20.0.0/16")
	if err := netlink.RuleAdd(theirs); err != nil {
		t.Fatal(err)
	}
	if err := r.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if !hasRule(t, theirs) {
		t.Fatal("a rule of another program deleted at a clean start")
	}
}

// In inclusion mode with an IPv4-only tunnel, the IPv6 VPN DNS server must
// not be reached through the main table.
func TestIPv6DNSOfIPv4TunnelNeverReachesMain(t *testing.T) {
	enterTestNetns(t)
	uplink := addDummy(t, "uplink0")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: uplink, Dst: prefixToIPNet(defaultPrefix(unix.AF_INET6))}); err != nil {
		t.Fatalf("main IPv6 default route: %v", err)
	}
	if !viaTunnel("2001:4860:4860::8888", uplink) {
		t.Fatal("the test uplink does not carry IPv6")
	}
	r := testRouting()
	if err := r.Apply(specVariants()["include-ipv4-tunnel"]); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if viaTunnel("2001:4860:4860::8888", uplink) {
		t.Fatal("the IPv6 VPN DNS server is reached through the main table")
	}
	if err := r.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
}

// Without an IPv6 stack, Apply, Verify and Remove work on IPv4 alone.
func TestRoutingWithoutIPv6Stack(t *testing.T) {
	tunnel := enterTestNetns(t)
	defer func(probe func() bool) { ipv6Stack = probe }(ipv6Stack)
	ipv6Stack = func() bool { return false }
	r := testRouting()
	spec := specVariants()["dual-stack"]
	if err := r.Apply(spec); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	assertComplete(t, r, spec)
	rules, routes := owned(t, r)
	for _, rule := range rules {
		if rule.Family != unix.AF_INET {
			t.Errorf("IPv6 rule %s installed", describeRule(&rule))
		}
	}
	for _, route := range routes {
		if route.Family != unix.AF_INET {
			t.Errorf("IPv6 route %s installed", describeRoute(&route))
		}
	}
	wantRoutes, wantRules := r.desired(spec, tunnel, false)
	assertOwned(t, r, len(wantRules), len(wantRoutes))
	if err := r.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	assertOwned(t, r, 0, 0)
}

// The kernel adds no route to the prefix of a tunnel address in the main
// table: it would pull the local networks, the excluded ranges and the
// tunnel transport, which the rules send to the main table, into the tunnel.
func TestAddAddressesAddNoPrefixRoute(t *testing.T) {
	tunnel := enterTestNetns(t)
	if err := AddAddresses(testInterface, []netip.Prefix{
		netip.MustParsePrefix("192.168.1.77/24"),
		netip.MustParsePrefix("200.0.0.1/1"),
		netip.MustParsePrefix("fd00:66::5/64"),
		netip.MustParsePrefix("::ffff:10.77.0.9/128"),
	}); err != nil {
		t.Fatalf("AddAddresses: %v", err)
	}
	for _, family := range families {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		if err != nil {
			t.Fatal(err)
		}
		for _, route := range routes {
			// The kernel's own fe80::/64 of the interface is not an
			// address prefix route.
			dst := ipNetPrefix(route.Dst, route.Family)
			if route.LinkIndex == tunnel && !dst.Addr().IsLinkLocalUnicast() {
				t.Errorf("main table route %s through the tunnel", dst)
			}
		}
	}
	link, err := netlink.LinkByName(testInterface)
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := netlink.AddrList(link, unix.AF_UNSPEC)
	if err != nil {
		t.Fatal(err)
	}
	mapped := false
	for _, addr := range addrs {
		if addr.IPNet.String() == "10.77.0.9/32" {
			mapped = true
		}
		if addr.Flags&unix.IFA_F_NOPREFIXROUTE == 0 && !addr.IP.IsLinkLocalUnicast() {
			t.Errorf("address %s without IFA_F_NOPREFIXROUTE", addr.IPNet)
		}
	}
	if !mapped {
		t.Errorf("IPv4-mapped address not assigned as 10.77.0.9/32: %v", addrs)
	}
	if viaTunnel("192.168.1.10", tunnel) || viaTunnel("185.1.2.3", tunnel) {
		t.Error("an address prefix routes traffic of the main table into the tunnel")
	}
}

// Without an IPv6 stack the IPv6 tunnel addresses are skipped, not refused
// with the tunnel.
func TestAddAddressesWithoutIPv6Stack(t *testing.T) {
	enterTestNetns(t)
	defer func(probe func() bool) { ipv6Stack = probe }(ipv6Stack)
	ipv6Stack = func() bool { return false }
	addDummy(t, "fuzevpn-v4")
	if err := AddAddresses("fuzevpn-v4", []netip.Prefix{
		netip.MustParsePrefix("10.77.0.9/32"),
		netip.MustParsePrefix("fd00:66::5/128"),
	}); err != nil {
		t.Fatalf("AddAddresses: %v", err)
	}
	link, err := netlink.LinkByName("fuzevpn-v4")
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := netlink.AddrList(link, unix.AF_UNSPEC)
	if err != nil {
		t.Fatal(err)
	}
	ipv4 := false
	for _, addr := range addrs {
		switch {
		case addr.IPNet.String() == "10.77.0.9/32":
			ipv4 = true
		case addr.IP.To4() == nil && !addr.IP.IsLinkLocalUnicast():
			t.Errorf("IPv6 address %s assigned without an IPv6 stack", addr.IPNet)
		}
	}
	if !ipv4 {
		t.Errorf("IPv4 address not assigned: %v", addrs)
	}
}
