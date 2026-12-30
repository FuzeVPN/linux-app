// SPDX-License-Identifier: MPL-2.0

// Package netconf configures routing and DNS for the active tunnel.
//
// Routing uses a dedicated table and policy rules instead of replacing the
// main default route, the approach of wg-quick and other Linux VPN clients:
//
//	prio+0  fwmark <mark>           lookup main   (tunnel transport)
//	prio+1  to <server endpoint> udp dport <port> lookup main
//	        and from <physical IPv4> uidrange 0-0 lookup main
//	                                              (strict reverse path check)
//	prio+2  to <VPN DNS servers>    lookup <table>
//	        and <tunnel networks>   (announced with the tunnel addresses)
//	prio+3  to link-local/multicast lookup main   (IPv6 neighbour discovery)
//	prio+4  to <local networks>     lookup main   (when allowed, and the
//	                                              subnets of local container
//	                                              and VM bridges)
//	prio+5  to <excluded ranges>    lookup main   (split tunnel, exclusion)
//	prio+8  iif <tunnel>            lookup main, except its default route
//	        and from <excluded range> to <shared network>
//	                                              (clients of a shared connection)
//	prio+9  all                     lookup <table>
//
// The table holds the default routes through the tunnel (or only the included
// ranges) and the routes of the DNS servers and tunnel networks. It holds the
// same IPv6 routes when the tunnel is IPv4-only: IPv6 then ends at the tunnel
// interface, where the firewall refuses it (see refuseIPv6). Anything else
// absent from the table falls through to the main table. The tunnel addresses
// are host addresses without
// a prefix route in main, so the network they announce is routed here
// instead, ahead of the local networks and exclusions that would otherwise
// send it outside the tunnel.
//
// Apply changes only what differs from the routing in place: new objects go
// in first, then the objects no longer wanted go away, so the catch-all rule
// and the default route of the table never disappear while the tunnel is up.
//
// Other network managers may delete these objects while the tunnel is up:
// systemd-networkd removes foreign policy rules and the foreign routes not
// bound to a link (an unreachable default) when it starts or reloads
// (ManageForeignRoutingPolicyRules=yes, ManageForeignRoutes=yes). Verify and
// Repair, run by the daemon watchdog, detect and put back what is missing.
//
// The rules carry no FRA_PROTOCOL tag. networkd spares only the rules tagged
// "kernel" (RTPROT_KERNEL); claiming that tag would be false and any other tag
// protects nothing, and an unregistered protocol number would only show as a
// bare number in `ip rule`. Remove and Apply therefore delete a rule only when
// its full selector is one FuzeVPN creates: the rules every tunnel has and the
// rules towards the FuzeVPN table always; a rule to the main table that only
// a spec explains (endpoint, local networks, excluded ranges), which another
// program may use at the same priority, only when this process added it, or
// at start when the rules every tunnel has show that a previous run stopped
// without removing its routing.
//
// On a kernel without an IPv6 stack (booted with ipv6.disable=1) there is no
// IPv6 traffic to route: the IPv6 objects are left out instead of failing.
package netconf

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
)

// Routing holds the identifiers of the FuzeVPN routing objects.
type Routing struct {
	Table        int
	Mark         uint32
	PriorityBase int
}

// RouteSpec describes the routes of one tunnel.
type RouteSpec struct {
	Interface  string
	TunnelIPv6 bool
	Endpoints  []netip.AddrPort // UDP transport of the server
	DNS        []netip.Addr
	Split      firewall.SplitMode
	Ranges     []netip.Prefix
	AllowLAN   bool
	// LocalPrefixes are the subnets of local container and VM bridges,
	// which stay reachable from this computer.
	LocalPrefixes []netip.Prefix
	// Networks are announced with the tunnel addresses (10.10.0.0/24 for
	// 10.10.0.2/24) and stay inside the tunnel. A network that overlaps
	// LocalPrefixes is left out, so a bridge appearing later keeps its rule.
	Networks []netip.Prefix
	// ReturnSources are the physical IPv4 addresses behind a strict reverse
	// path filter (PhysicalPath). Their rules open a way out of the tunnel
	// that the firewall must close: see ReturnGuard.
	ReturnSources []netip.Addr
	// SharedNetworks are the subnets of the connections this computer shares
	// without a bridge (PhysicalPath), whose clients also use the excluded
	// ranges.
	SharedNetworks []netip.Prefix
	// ipv6Off tells that IPv6 is disabled on the tunnel interface: it can
	// then hold neither an IPv6 address nor an IPv6 route.
	ipv6Off bool
}

// ReturnGuard is what the firewall must refuse while the rules of
// spec.ReturnSources exist: from those addresses, whatever spec sends into the
// tunnel.
func (spec RouteSpec) ReturnGuard() firewall.ReturnGuard {
	guard := firewall.ReturnGuard{Sources: spec.ReturnSources}
	if spec.Split == firewall.SplitInclude && len(spec.ReturnSources) > 0 {
		guard.Destinations = append(slices.Clone(spec.Ranges), spec.Networks...)
		for _, dns := range spec.DNS {
			guard.Destinations = append(guard.Destinations, hostPrefix(dns))
		}
	}
	return guard
}

// refusedIPv6Source is the source address of the IPv6 traffic a tunnel that
// carries only IPv4 refuses. See refuseIPv6.
var refusedIPv6Source = netip.MustParseAddr("fe80::6675")

var families = []int{unix.AF_INET, unix.AF_INET6}

// ipv6Stack is the probe behind IPv6StackPresent, replaced by tests.
var ipv6Stack = probeIPv6Stack

// IPv6StackPresent reports whether the kernel has an IPv6 stack at all. It is
// absent when the kernel was booted with ipv6.disable=1: IPv6 sockets, routes
// and policy rules then do not exist. IPv6 disabled by sysctl
// (disable_ipv6=1) leaves the stack present.
func IPv6StackPresent() bool { return ipv6Stack() }

func probeIPv6Stack() bool {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err == nil {
		unix.Close(fd)
		return true
	}
	_, procErr := os.Stat("/proc/net/if_inet6")
	_, dumpErr := netlink.RuleList(unix.AF_INET6)
	return !ipv6StackAbsent(err, procErr, dumpErr)
}

// ipv6StackAbsent decides from the three signs of an IPv6 stack whether it is
// absent. EAFNOSUPPORT from socket(AF_INET6) alone is not enough: a sandbox
// (systemd RestrictAddressFamilies=, a seccomp profile) returns it too while
// the kernel keeps routing IPv6, and leaving the IPv6 objects out would then
// let IPv6 leave through the main table. The stack is absent only when the
// kernel agrees: no /proc/net/if_inet6 and no IPv6 policy rules over netlink.
// Any other failure says nothing about the stack: the IPv6 objects stay.
func ipv6StackAbsent(socketErr, procErr, dumpErr error) bool {
	return errors.Is(socketErr, unix.EAFNOSUPPORT) && errors.Is(procErr, fs.ErrNotExist) && absentFamily(dumpErr)
}

// activeFamilies returns the address families the kernel routes.
func activeFamilies() []int {
	if IPv6StackPresent() {
		return families
	}
	return families[:1]
}

// absentFamily reports whether a netlink dump failed because the kernel does
// not handle the family at all (no IPv6 stack, or no IPv6 policy routing):
// there is nothing of that family to list or remove.
func absentFamily(err error) bool {
	return errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP)
}

// added records, per Routing, the policy rules this process added and has not
// deleted since. A rule to the main table that a spec explains has the same
// selector as a rule another program could set at that priority: Remove and
// Apply delete it only when it is recorded here (see the package comment).
// A rule that already existed when FuzeVPN wanted it (EEXIST) is not recorded
// and stays when FuzeVPN no longer wants it.
var added = struct {
	sync.Mutex
	rules map[Routing]map[ruleKey]bool
}{rules: map[Routing]map[ruleKey]bool{}}

func (r Routing) recordAdded(key ruleKey) {
	added.Lock()
	defer added.Unlock()
	if added.rules[r] == nil {
		added.rules[r] = map[ruleKey]bool{}
	}
	added.rules[r][key] = true
}

func (r Routing) forgetAdded(key ruleKey) {
	added.Lock()
	defer added.Unlock()
	delete(added.rules[r], key)
}

// addedRules returns a copy of the rules this process added for r.
func (r Routing) addedRules() map[ruleKey]bool {
	added.Lock()
	defer added.Unlock()
	rules := make(map[ruleKey]bool, len(added.rules[r]))
	for key := range added.rules[r] {
		rules[key] = true
	}
	return rules
}

func prefixToIPNet(p netip.Prefix) *net.IPNet {
	p = p.Masked()
	addr := p.Addr().Unmap()
	return &net.IPNet{IP: net.IP(addr.AsSlice()), Mask: net.CIDRMask(p.Bits(), addr.BitLen())}
}

func hostPrefix(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen())
}

func familyOf(p netip.Prefix) int {
	if p.Addr().Unmap().Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

func defaultPrefix(family int) netip.Prefix {
	if family == unix.AF_INET {
		return netip.MustParsePrefix("0.0.0.0/0")
	}
	return netip.MustParsePrefix("::/0")
}

// Apply brings the FuzeVPN routes and rules to those of spec, changing only
// what differs. The routes and rules spec adds or changes go in first, in
// installation order (a route replaces the route of the same destination in
// place); the FuzeVPN routes and rules spec no longer has go away after. The
// objects common to both, the catch-all rule and the default route of the
// table among them, stay in place throughout: a refresh while the tunnel is
// up (a container bridge appearing) never lets traffic fall through to the
// main table, and a failure part way leaves the previous routing complete
// rather than half removed.
func (r Routing) Apply(spec RouteSpec) error {
	link, err := netlink.LinkByName(spec.Interface)
	if err != nil {
		return fmt.Errorf("tunnel interface: %w", err)
	}
	spec.ipv6Off = IPv6Disabled(spec.Interface)
	routes, rules := r.desired(spec, link.Attrs().Index, IPv6StackPresent())
	presentRoutes, presentRules, err := r.present()
	if err != nil {
		return err
	}
	if err := r.install(missingFrom(routes, rules, presentRoutes, presentRules)); err != nil {
		return err
	}

	wantRoutes := map[routeKey]bool{}
	for _, route := range routes {
		wantRoutes[keyOfRoute(route)] = true
	}
	wantRules := map[ruleKey]bool{}
	for _, rule := range rules {
		wantRules[keyOfRule(rule)] = true
	}
	var staleRoutes []netlink.Route
	for _, route := range presentRoutes {
		if !wantRoutes[keyOfRoute(&route)] {
			staleRoutes = append(staleRoutes, route)
		}
	}
	var staleRules []netlink.Rule
	for _, rule := range r.owned(presentRules) {
		if !wantRules[keyOfRule(&rule)] {
			staleRules = append(staleRules, rule)
		}
	}
	if len(staleRoutes) == 0 && len(staleRules) == 0 {
		return nil
	}
	if err := r.delete(staleRules, staleRoutes); err != nil {
		return err
	}
	// The kernel deletes the first object matching the attributes a deletion
	// carries, which may be a wanted one with fewer selectors: put back
	// anything of spec that went with a stale object.
	_, err = r.Repair(spec)
	return err
}

// Verify reports the routes and policy rules Apply installs for spec that are
// missing, described for the log. An empty list means the routing of the
// tunnel is complete. Complete is not enough when another program placed a
// rule before those of FuzeVPN: the error then names it (see detour). An error
// that is ErrUnread says nothing of the routing.
func (r Routing) Verify(spec RouteSpec) ([]string, error) {
	routes, rules, err := r.missing(spec)
	if err != nil {
		return nil, err
	}
	if len(routes) == 0 && len(rules) == 0 {
		return nil, r.detour(spec)
	}
	return describe(routes, rules), nil
}

// Repair reinstalls the routes and policy rules of spec that are missing, in
// the order Apply installs them, and returns what it reinstalled. Unlike Apply
// it removes nothing first: the rules still in place keep steering traffic
// into the tunnel while the missing ones come back.
func (r Routing) Repair(spec RouteSpec) ([]string, error) {
	routes, rules, err := r.missing(spec)
	if err != nil {
		return nil, err
	}
	err = r.install(routes, rules)
	return describe(routes, rules), err
}

// desired returns the routes of the FuzeVPN table and the policy rules of
// spec, in installation order: the routes first, then the rules by rising
// priority, so the catch-all rule towards the table never precedes the
// exceptions that keep the tunnel transport out of the tunnel. Apply, Verify
// and Repair all work from this list. Without an IPv6 stack (ipv6 false) the
// IPv6 objects are left out: the kernel has neither IPv6 routes nor rules,
// and no IPv6 traffic to steer.
//
// IPv6 a tunnel does not carry is led to the tunnel interface all the same,
// with a link-local source address (refuseIPv6), and the firewall refuses it
// there. An unreachable route instead would also cut the answers of this
// computer to the IPv6 connections it receives: the kernel looks their route
// up before the firewall can mark them, and gives up. The source address is
// what keeps the programs on IPv4: getaddrinfo sorts the addresses of a name
// by the source each would use, and puts a global destination reached from a
// link-local source after the IPv4 ones. Without that address the kernel would
// pick the global IPv6 address of the physical interface, IPv6 would come
// first, and a program that tries only the first address would fail. The
// unreachable route remains for an interface that cannot hold IPv6.
func (r Routing) desired(spec RouteSpec, linkIndex int, ipv6 bool) ([]*netlink.Route, []*netlink.Rule) {
	var routes []*netlink.Route
	addRoute := func(p netip.Prefix) {
		route := &netlink.Route{LinkIndex: linkIndex, Dst: prefixToIPNet(p), Table: r.Table}
		if familyOf(p) == unix.AF_INET {
			// No gateway on a point-to-point tunnel, as `ip route add dev`.
			route.Scope = netlink.SCOPE_LINK
		}
		routes = append(routes, route)
	}
	refuseIPv6 := func(p netip.Prefix) {
		if spec.ipv6Off {
			routes = append(routes, &netlink.Route{Dst: prefixToIPNet(p), Table: r.Table, Type: unix.RTN_UNREACHABLE, Family: familyOf(p)})
			return
		}
		addRoute(p)
		routes[len(routes)-1].Src = refusedIPv6Source.AsSlice()
	}
	tunnelCarries := func(p netip.Prefix) bool {
		return familyOf(p) == unix.AF_INET || spec.TunnelIPv6
	}

	// Routes of the dedicated table.
	if spec.Split == firewall.SplitInclude {
		for _, p := range firewall.NormalizePrefixes(spec.Ranges) {
			if tunnelCarries(p) {
				addRoute(p)
			} else {
				refuseIPv6(p)
			}
		}
	} else {
		addRoute(defaultPrefix(unix.AF_INET))
		if spec.TunnelIPv6 {
			addRoute(defaultPrefix(unix.AF_INET6))
		} else {
			refuseIPv6(defaultPrefix(unix.AF_INET6))
		}
	}
	for _, dns := range spec.DNS {
		if p := hostPrefix(dns); tunnelCarries(p) {
			addRoute(p)
		} else {
			// An IPv6 server of an IPv4-only tunnel: rule prio+2 sends it
			// to the table, where in inclusion mode nothing else covers it.
			// It must fail there rather than leave through the main table.
			refuseIPv6(p)
		}
	}
	var networks []netip.Prefix
	for _, p := range firewall.NormalizePrefixes(spec.Networks) {
		if !tunnelCarries(p) || slices.ContainsFunc(firewall.NormalizePrefixes(spec.LocalPrefixes), func(local netip.Prefix) bool {
			return familyOf(local) == familyOf(p) && (local.Contains(p.Addr()) || p.Contains(local.Addr()))
		}) {
			continue
		}
		networks = append(networks, p)
		if !slices.ContainsFunc(routes, func(route *netlink.Route) bool {
			return route.Type != unix.RTN_UNREACHABLE && route.Dst.String() == prefixToIPNet(p).String()
		}) {
			addRoute(p)
		}
	}

	// Policy rules.
	rules := []*netlink.Rule{}
	for _, family := range families {
		rule := netlink.NewRule()
		rule.Family = family
		rule.Priority = r.PriorityBase
		rule.Mark = r.Mark
		mask := uint32(0xffffffff)
		rule.Mask = &mask
		rule.Table = unix.RT_TABLE_MAIN
		rules = append(rules, rule)
	}
	toMain := func(priority int, p netip.Prefix) {
		rule := netlink.NewRule()
		rule.Family = familyOf(p)
		rule.Priority = priority
		rule.Dst = prefixToIPNet(p)
		rule.Table = unix.RT_TABLE_MAIN
		rules = append(rules, rule)
	}
	// Only the tunnel transport to the server bypasses the tunnel: other
	// traffic to the server address must not (TunnelCrack "ServerIP").
	for _, endpoint := range spec.Endpoints {
		p := hostPrefix(endpoint.Addr())
		rule := netlink.NewRule()
		rule.Family = familyOf(p)
		rule.Priority = r.PriorityBase + 1
		rule.Dst = prefixToIPNet(p)
		rule.IPProto = unix.IPPROTO_UDP
		rule.Dport = netlink.NewRulePortRange(endpoint.Port(), endpoint.Port())
		rule.Table = unix.RT_TABLE_MAIN
		rules = append(rules, rule)
	}
	for _, source := range spec.ReturnSources {
		rules = append(rules, r.returnRule(source))
	}
	for _, dns := range spec.DNS {
		rule := netlink.NewRule()
		p := hostPrefix(dns)
		rule.Family = familyOf(p)
		rule.Priority = r.PriorityBase + 2
		rule.Dst = prefixToIPNet(p)
		rule.Table = r.Table
		rules = append(rules, rule)
	}
	for _, p := range networks {
		rule := netlink.NewRule()
		rule.Family = familyOf(p)
		rule.Priority = r.PriorityBase + 2
		rule.Dst = prefixToIPNet(p)
		rule.Table = r.Table
		rules = append(rules, rule)
	}
	toMain(r.PriorityBase+3, netip.MustParsePrefix("fe80::/10"))
	toMain(r.PriorityBase+3, netip.MustParsePrefix("ff00::/8"))
	for _, p := range firewall.NormalizePrefixes(spec.LocalPrefixes) {
		toMain(r.PriorityBase+4, p)
	}
	if spec.Split == firewall.SplitExclude {
		if spec.AllowLAN {
			for _, p := range firewall.LocalNetworks {
				toMain(r.PriorityBase+4, p)
			}
		}
		for _, p := range firewall.NormalizePrefixes(spec.Ranges) {
			toMain(r.PriorityBase+5, p)
		}
	}
	if spec.Split == firewall.SplitExclude && !spec.AllowLAN {
		for _, p := range firewall.NormalizePrefixes(spec.Ranges) {
			for _, network := range firewall.NormalizePrefixes(spec.SharedNetworks) {
				if familyOf(p) == familyOf(network) {
					rules = append(rules, r.sharedAnswerRule(p, network))
				}
			}
		}
	}
	if spec.Interface != "" {
		rules = append(rules, r.sharedRule(unix.AF_INET, spec.Interface))
		if spec.TunnelIPv6 {
			rules = append(rules, r.sharedRule(unix.AF_INET6, spec.Interface))
		}
	}
	for _, family := range families {
		rule := netlink.NewRule()
		rule.Family = family
		rule.Priority = r.PriorityBase + 9
		rule.Table = r.Table
		rules = append(rules, rule)
	}
	if !ipv6 {
		routes = slices.DeleteFunc(routes, func(route *netlink.Route) bool { return route.Dst.IP.To4() == nil })
		rules = slices.DeleteFunc(rules, func(rule *netlink.Rule) bool { return rule.Family == unix.AF_INET6 })
	}
	return routes, rules
}

// returnRule keeps the physical IPv4 address source reachable behind a strict
// reverse path filter. For every packet or ARP request received, the kernel
// looks up the route back from that address, with UID 0 and without any mark,
// and drops what would not return by the interface it came from. All of it
// would return by the tunnel: the requests of the gateway for the address of
// this computer, the replies of the VPN server, the connections this computer
// receives, the clients of a connection it shares.
//
// The programs of root that bind this address follow the rule too: the
// firewall refuses them (RouteSpec.ReturnGuard).
func (r Routing) returnRule(source netip.Addr) *netlink.Rule {
	rule := netlink.NewRule()
	rule.Family = unix.AF_INET
	rule.Priority = r.PriorityBase + 1
	rule.Src = prefixToIPNet(hostPrefix(source))
	rule.UIDRange = netlink.NewRuleUIDRange(0, 0)
	rule.Table = unix.RT_TABLE_MAIN
	return rule
}

// sharedRule sends what arrives by the tunnel for a client of a connection
// this computer shares to that client, whose network is in the main table: the
// catch-all rule would send it back into the tunnel. The default route of main
// is left out. This computer receives its own traffic before any rule.
func (r Routing) sharedRule(family int, tunnel string) *netlink.Rule {
	rule := netlink.NewRule()
	rule.Family = family
	rule.Priority = r.PriorityBase + 8
	rule.IifName = tunnel
	rule.Table = unix.RT_TABLE_MAIN
	rule.SuppressPrefixlen = 0
	return rule
}

// sharedAnswerRule is sharedRule for what comes back from excluded, a range
// that stays outside the tunnel, to network, the clients of a connection this
// computer shares: it arrives by the physical network. The strict reverse path
// filter makes the same lookup for their requests. Never from excluded alone:
// when this computer holds an address of excluded, what a program sends from it
// to the Internet must not follow the routes of main.
func (r Routing) sharedAnswerRule(excluded, network netip.Prefix) *netlink.Rule {
	rule := netlink.NewRule()
	rule.Family = familyOf(excluded)
	rule.Priority = r.PriorityBase + 8
	rule.Src = prefixToIPNet(excluded)
	rule.Dst = prefixToIPNet(network)
	rule.Table = unix.RT_TABLE_MAIN
	rule.SuppressPrefixlen = 0
	return rule
}

// install adds the routes then the rules of each family, in order, and stops
// at the first failure of that family: IPv6 refused by the kernel (disabled
// while the tunnel is up) never keeps the IPv4 objects from coming back. A
// route replaces any route of the same destination in the FuzeVPN table; a
// rule already present is kept. The rules it adds are recorded as added by
// this process.
func (r Routing) install(routes []*netlink.Route, rules []*netlink.Rule) error {
	var errs []error
	for _, family := range families {
		errs = append(errs, r.installFamily(
			slices.DeleteFunc(slices.Clone(routes), func(route *netlink.Route) bool {
				return familyOf(ipNetPrefix(route.Dst, route.Family)) != family
			}),
			slices.DeleteFunc(slices.Clone(rules), func(rule *netlink.Rule) bool { return rule.Family != family })))
	}
	return errors.Join(errs...)
}

func (r Routing) installFamily(routes []*netlink.Route, rules []*netlink.Rule) error {
	for _, route := range routes {
		if route.Src != nil {
			// The kernel accepts a source address the interface holds only,
			// and takes it off the route when the address goes.
			if err := addRefusedIPv6Source(route.LinkIndex); err != nil {
				return fmt.Errorf("route %s: %w", describeRoute(route), err)
			}
		}
		if err := netlink.RouteReplace(route); err != nil {
			return fmt.Errorf("route %s: %w", describeRoute(route), err)
		}
	}
	for _, rule := range rules {
		err := netlink.RuleAdd(rule)
		switch {
		case err == nil:
			r.recordAdded(keyOfRule(rule))
		case !errors.Is(err, syscall.EEXIST):
			return fmt.Errorf("policy rule %s: %w", describeRule(rule), err)
		}
	}
	return nil
}

// present lists the policy rules of the families the kernel routes and the
// routes of the FuzeVPN table.
func (r Routing) present() ([]netlink.Route, []netlink.Rule, error) {
	var routes []netlink.Route
	var rules []netlink.Rule
	for _, family := range activeFamilies() {
		table, err := r.listRoutes(family)
		if err != nil {
			return nil, nil, fmt.Errorf("route list: %w: %w", ErrUnread, err)
		}
		routes = append(routes, table...)
		list, err := listRules(family)
		if err != nil {
			return nil, nil, fmt.Errorf("rule list: %w: %w", ErrUnread, err)
		}
		rules = append(rules, list...)
	}
	return routes, rules, nil
}

func (r Routing) listRoutes(family int) ([]netlink.Route, error) {
	routes, err := Dump(func() ([]netlink.Route, error) {
		return netlink.RouteListFiltered(family, &netlink.Route{Table: r.Table}, netlink.RT_FILTER_TABLE)
	})
	if err != nil && absentFamily(err) {
		return nil, nil
	}
	return routes, err
}

func listRules(family int) ([]netlink.Rule, error) {
	rules, err := Dump(func() ([]netlink.Rule, error) { return netlink.RuleList(family) })
	if err != nil && absentFamily(err) {
		return nil, nil
	}
	return rules, err
}

// missing returns the routes and rules of spec absent from the kernel, in
// installation order.
func (r Routing) missing(spec RouteSpec) ([]*netlink.Route, []*netlink.Rule, error) {
	link, err := findLink(spec.Interface)
	if err != nil {
		return nil, nil, fmt.Errorf("tunnel interface: %w", err)
	}
	spec.ipv6Off = IPv6Disabled(spec.Interface)
	routes, rules := r.desired(spec, link.Attrs().Index, IPv6StackPresent())
	presentRoutes, presentRules, err := r.present()
	if err != nil {
		return nil, nil, err
	}
	missingRoutes, missingRules := missingFrom(routes, rules, presentRoutes, presentRules)
	return missingRoutes, missingRules, nil
}

// missingFrom returns the routes and rules absent from the present ones, in
// the order given, each once.
func missingFrom(routes []*netlink.Route, rules []*netlink.Rule, presentRoutes []netlink.Route, presentRules []netlink.Rule) ([]*netlink.Route, []*netlink.Rule) {
	haveRoutes := map[routeKey]bool{}
	for i := range presentRoutes {
		haveRoutes[keyOfRoute(&presentRoutes[i])] = true
	}
	haveRules := map[ruleKey]bool{}
	for i := range presentRules {
		haveRules[keyOfRule(&presentRules[i])] = true
	}
	var missingRoutes []*netlink.Route
	for _, route := range routes {
		if key := keyOfRoute(route); !haveRoutes[key] {
			haveRoutes[key] = true // once, even if spec repeats it
			missingRoutes = append(missingRoutes, route)
		}
	}
	var missingRules []*netlink.Rule
	for _, rule := range rules {
		if key := keyOfRule(rule); !haveRules[key] {
			haveRules[key] = true
			missingRules = append(missingRules, rule)
		}
	}
	return missingRoutes, missingRules
}

// dumpAttempts bounds the retries of a netlink dump interrupted by a
// concurrent change, whose list may be incomplete.
const dumpAttempts = 3

// Readings of the kernel, replaced by the tests.
var (
	listLinks = netlink.LinkList
	listAddrs = netlink.AddrList
)

// Dump runs a netlink dump, again when a concurrent change interrupted it. A
// list that is still incomplete is an error, never a short list: an absent
// interface or address would pass for a network that is gone.
func Dump[T any](list func() ([]T, error)) ([]T, error) {
	var err error
	for range dumpAttempts {
		var items []T
		if items, err = list(); err == nil {
			return items, nil
		}
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	return nil, err
}

// ipNetPrefix converts a netlink address to a comparable prefix. The kernel
// reports a zero-length prefix ("all", "default") as no address at all.
func ipNetPrefix(n *net.IPNet, family int) netip.Prefix {
	if n == nil || n.IP == nil {
		return defaultPrefix(family)
	}
	addr, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}
	}
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(addr.Unmap(), ones).Masked()
}

// routeKey identifies a route of the FuzeVPN table, equal for a route built by
// desired and for the same route listed back by the kernel: the default route
// comes back without destination, the type as unicast instead of unset, and
// an unreachable route on lo. The metric is left out: the kernel gives IPv6
// routes 1024 when none is set.
type routeKey struct {
	table int
	dst   netip.Prefix
	typ   int
	link  int
	scope netlink.Scope
	gw    netip.Addr
	src   netip.Addr
}

func keyOfRoute(route *netlink.Route) routeKey {
	key := routeKey{
		table: route.Table,
		dst:   ipNetPrefix(route.Dst, route.Family),
		typ:   route.Type,
		link:  route.LinkIndex,
		scope: route.Scope,
	}
	if key.typ == unix.RTN_UNSPEC {
		key.typ = unix.RTN_UNICAST
	}
	if key.typ != unix.RTN_UNICAST {
		key.link = 0
	}
	if gw, ok := netip.AddrFromSlice(route.Gw); ok {
		key.gw = gw.Unmap()
	}
	if src, ok := netip.AddrFromSlice(route.Src); ok {
		key.src = src.Unmap()
	}
	return key
}

// ruleKey identifies a policy rule, equal for a rule built by desired and for
// the same rule listed back by the kernel: "all" comes back without
// destination, the main table as 254, and a mark with its full mask. Every
// selector takes part, so a rule of another program at a FuzeVPN priority with
// an extra condition never stands in for a FuzeVPN rule. The protocol takes
// part too: FuzeVPN sets none, so a rule tagged by another program (static for
// systemd-networkd) is never FuzeVPN's.
type ruleKey struct {
	family, priority, table int
	src, dst                netip.Prefix
	mark, mask              uint32
	tos, tunID              uint
	iif, oif                string
	ipProto                 int
	sport, dport, uids      string
	goTo, flow              int
	suppressPrefixlen       int
	suppressIfgroup         int
	invert                  bool
	protocol                uint8
}

func keyOfRule(rule *netlink.Rule) ruleKey {
	key := ruleKey{
		family:            rule.Family,
		priority:          rule.Priority,
		table:             rule.Table,
		src:               ipNetPrefix(rule.Src, rule.Family),
		dst:               ipNetPrefix(rule.Dst, rule.Family),
		mark:              rule.Mark,
		tos:               rule.Tos,
		tunID:             rule.TunID,
		iif:               rule.IifName,
		oif:               rule.OifName,
		ipProto:           rule.IPProto,
		goTo:              rule.Goto,
		flow:              rule.Flow,
		suppressPrefixlen: rule.SuppressPrefixlen,
		suppressIfgroup:   rule.SuppressIfgroup,
		invert:            rule.Invert,
		protocol:          rule.Protocol,
	}
	switch {
	case rule.Mask != nil:
		key.mask = *rule.Mask
	case rule.Mark != 0:
		key.mask = 0xffffffff // the kernel default with a mark
	}
	key.sport = portRange(rule.Sport)
	key.dport = portRange(rule.Dport)
	if rule.UIDRange != nil {
		key.uids = fmt.Sprintf("%d-%d", rule.UIDRange.Start, rule.UIDRange.End)
	}
	return key
}

func portRange(p *netlink.RulePortRange) string {
	switch {
	case p == nil:
		return ""
	case p.Start == p.End:
		return fmt.Sprint(p.Start)
	}
	return fmt.Sprintf("%d-%d", p.Start, p.End)
}

func describeRoute(route *netlink.Route) string {
	key := keyOfRoute(route)
	if key.typ == unix.RTN_UNREACHABLE {
		return fmt.Sprintf("unreachable %s table %d", key.dst, key.table)
	}
	return fmt.Sprintf("%s ifindex %d table %d", key.dst, key.link, key.table)
}

func describeRule(rule *netlink.Rule) string {
	key := keyOfRule(rule)
	var b strings.Builder
	if key.family == unix.AF_INET6 {
		b.WriteString("ipv6 ")
	} else {
		b.WriteString("ipv4 ")
	}
	if key.dst.Bits() == 0 {
		fmt.Fprintf(&b, "%d: to all", key.priority)
	} else {
		fmt.Fprintf(&b, "%d: to %s", key.priority, key.dst)
	}
	if key.src.Bits() > 0 {
		// Never the address itself: it may be the public one of this computer.
		b.WriteString(" from one address or range")
	}
	if key.iif != "" {
		fmt.Fprintf(&b, " iif %s", key.iif)
	}
	if key.mark != 0 {
		fmt.Fprintf(&b, " fwmark %#x/%#x", key.mark, key.mask)
	}
	if key.ipProto != 0 {
		fmt.Fprintf(&b, " ipproto %d", key.ipProto)
	}
	if key.dport != "" {
		fmt.Fprintf(&b, " dport %s", key.dport)
	}
	fmt.Fprintf(&b, " lookup %d", key.table)
	return b.String()
}

func describe(routes []*netlink.Route, rules []*netlink.Rule) []string {
	var items []string
	for _, route := range routes {
		items = append(items, "route "+describeRoute(route))
	}
	for _, rule := range rules {
		items = append(items, "rule "+describeRule(rule))
	}
	return items
}

// Remove deletes the FuzeVPN rules and the content of the FuzeVPN table. A
// rule of another program at a FuzeVPN priority stays (see owned).
func (r Routing) Remove() error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	var rules []netlink.Rule
	var routes []netlink.Route
	for _, family := range activeFamilies() {
		list, err := listRules(family)
		keep(err)
		rules = append(rules, list...)
		table, err := r.listRoutes(family)
		keep(err)
		routes = append(routes, table...)
	}
	keep(r.delete(r.owned(rules), routes))
	return firstErr
}

// owned returns the FuzeVPN rules among present: at a FuzeVPN priority and
// with the full selector of a rule every tunnel has, towards the FuzeVPN
// table, or added by this process and not deleted since. A rule to the main
// table that only a spec explains (endpoint, local networks, excluded ranges,
// answers to a shared connection) and that this process did not add is
// FuzeVPN's only when nothing was added
// yet and a rule every tunnel has is still in place: a previous run stopped
// without removing its routing, and its specs are unknown. Otherwise such a
// rule belongs to another program and stays. The rule of what a tunnel brings
// to a shared connection names that tunnel: it is FuzeVPN's in any case.
func (r Routing) owned(present []netlink.Rule) []netlink.Rule {
	fixed := r.fixedRules()
	mine := r.addedRules()
	leftover := false
	if len(mine) == 0 {
		for i := range present {
			if r.inRange(&present[i]) && (fixed[keyOfRule(&present[i])] || present[i].Table == r.Table) {
				leftover = true
				break
			}
		}
	}
	var rules []netlink.Rule
	for _, rule := range present {
		if !r.inRange(&rule) {
			continue
		}
		key := keyOfRule(&rule)
		if fixed[key] || rule.Table == r.Table || mine[key] || (leftover && r.specShaped(key)) ||
			(strings.HasPrefix(key.iif, "fuzevpn-") && key == keyOfRule(r.sharedRule(key.family, key.iif))) {
			rules = append(rules, rule)
		}
	}
	return rules
}

func (r Routing) inRange(rule *netlink.Rule) bool {
	return rule.Priority >= r.PriorityBase && rule.Priority <= r.PriorityBase+9
}

// fixedRules returns the keys of the rules every tunnel has: the marked
// transport, IPv6 link-local and multicast, and the catch-all rules.
func (r Routing) fixedRules() map[ruleKey]bool {
	_, rules := r.desired(RouteSpec{Split: firewall.SplitOff}, 0, true)
	keys := map[ruleKey]bool{}
	for _, rule := range rules {
		keys[keyOfRule(rule)] = true
	}
	return keys
}

// specShaped reports whether key has exactly the selectors of a rule desired
// builds from a spec towards the main table: one destination at prio+4 or
// prio+5, at prio+1 the UDP endpoint or a physical address (returnRule), and at
// prio+8 a range and a network (sharedAnswerRule).
func (r Routing) specShaped(key ruleKey) bool {
	template := netlink.NewRule()
	template.Family, template.Priority, template.Table = key.family, key.priority, unix.RT_TABLE_MAIN
	switch key.priority {
	case r.PriorityBase + 1:
		if key.src.Bits() > 0 {
			return key.src.IsSingleIP() && key == keyOfRule(r.returnRule(key.src.Addr()))
		}
		if key.dport == "" || strings.Contains(key.dport, "-") {
			return false
		}
		template.IPProto = unix.IPPROTO_UDP
	case r.PriorityBase + 4, r.PriorityBase + 5:
	case r.PriorityBase + 8:
		return key.src.Bits() > 0 && key.dst.Bits() > 0 && key == keyOfRule(r.sharedAnswerRule(key.src, key.dst))
	default:
		return false
	}
	want := keyOfRule(template)
	want.dst = key.dst
	if key.priority == r.PriorityBase+1 {
		want.dport = key.dport
	}
	return key == want
}

// delete removes rules then routes, carrying on after a failure, and returns
// the first failure. The rules to the main table that a spec explains go
// first and the rules every tunnel has last, the marked transport at the
// very end: should the daemon stop part way, the rules every tunnel has are
// still there for owned to recognise what is left as a leftover at the next
// start. A rule or route already gone is no failure.
//
// The kernel does not delete the rule a request describes but the first rule
// at that priority whose selectors include the request's: a selector the
// request leaves out (input interface, source, uid range...) matches any
// value. A rule of another program listed before a FuzeVPN rule, with the
// same destination and table plus one more selector, would go in its place.
// delete therefore lists the rules again after each pass, puts back from its
// listed form any other rule at a FuzeVPN priority that went, and deletes
// again the FuzeVPN rules still there: the rule put back now comes after
// them. A rule is forgotten as added only once its exact selector is gone.
func (r Routing) delete(rules []netlink.Rule, routes []netlink.Route) error {
	fixed := r.fixedRules()
	rank := func(rule *netlink.Rule) int {
		if rule.Table == unix.RT_TABLE_MAIN && !fixed[keyOfRule(rule)] {
			return 0
		}
		return 1
	}
	rules = slices.Clone(rules)
	slices.SortStableFunc(rules, func(a, b netlink.Rule) int {
		if c := rank(&a) - rank(&b); c != 0 {
			return c
		}
		return b.Priority - a.Priority
	})
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if len(rules) > 0 {
		keep(r.deleteRules(rules))
	}
	for _, route := range routes {
		if err := netlink.RouteDel(&route); err != nil && !errors.Is(err, syscall.ESRCH) && firstErr == nil {
			firstErr = fmt.Errorf("route %s: %w", describeRoute(&route), err)
		}
	}
	return firstErr
}

// deleteRounds bounds the passes of deleteRules. Each pass a rule put back
// moves after the FuzeVPN rule it stood for, so a FuzeVPN rule preceded by k
// such rules goes in k+1 passes.
const deleteRounds = 4

// deleteRules deletes rules, in order, and checks the outcome against the
// rules at FuzeVPN priorities listed before and after (see delete). Without
// that first list it cannot tell what a deletion took: it deletes once and
// forgets a rule as soon as its deletion succeeds.
func (r Routing) deleteRules(rules []netlink.Rule) error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	targets := map[ruleKey]bool{}
	for i := range rules {
		targets[keyOfRule(&rules[i])] = true
	}
	before, err := r.rulesInRange()
	if err != nil {
		keep(err)
		for _, rule := range rules {
			err := netlink.RuleDel(&rule)
			switch {
			case err == nil || errors.Is(err, syscall.ENOENT):
				r.forgetAdded(keyOfRule(&rule))
			default:
				keep(fmt.Errorf("policy rule %s: %w", describeRule(&rule), err))
			}
		}
		return firstErr
	}
	// The other rules at FuzeVPN priorities, those of other programs and the
	// FuzeVPN rules kept, in the kernel's order, and how many of each.
	var others []netlink.Rule
	wanted := map[ruleKey]int{}
	for _, rule := range before {
		if key := keyOfRule(&rule); !targets[key] {
			others = append(others, rule)
			wanted[key]++
		}
	}

	pending := rules
	for round := 0; len(pending) > 0; round++ {
		if round == deleteRounds {
			keep(fmt.Errorf("policy rule %s: still present after %d deletions", describeRule(&pending[0]), deleteRounds))
			break
		}
		for _, rule := range pending {
			if err := netlink.RuleDel(&rule); err != nil && !errors.Is(err, syscall.ENOENT) {
				keep(fmt.Errorf("policy rule %s: %w", describeRule(&rule), err))
			}
		}
		after, err := r.rulesInRange()
		if err != nil {
			keep(err)
			break
		}
		count := map[ruleKey]int{}
		for i := range after {
			count[keyOfRule(&after[i])]++
		}
		// Put back, in their order, the other rules a deletion took.
		for _, rule := range others {
			key := keyOfRule(&rule)
			if count[key] >= wanted[key] {
				continue
			}
			if err := netlink.RuleAdd(&rule); err != nil && !errors.Is(err, syscall.EEXIST) {
				keep(fmt.Errorf("policy rule %s of another program, deleted with a FuzeVPN rule: %w", describeRule(&rule), err))
			}
			count[key]++
		}
		var still []netlink.Rule
		for _, rule := range pending {
			if key := keyOfRule(&rule); count[key] > 0 {
				still = append(still, rule)
			} else {
				r.forgetAdded(key)
			}
		}
		pending = still
	}
	return firstErr
}

// rulesInRange lists the policy rules at FuzeVPN priorities, in the kernel's
// order.
func (r Routing) rulesInRange() ([]netlink.Rule, error) {
	var rules []netlink.Rule
	for _, family := range activeFamilies() {
		list, err := listRules(family)
		if err != nil {
			return nil, fmt.Errorf("rule list: %w", err)
		}
		for _, rule := range list {
			if r.inRange(&rule) {
				rules = append(rules, rule)
			}
		}
	}
	return rules, nil
}

// AddAddresses assigns the tunnel addresses to the interface. Every address
// carries IFA_F_NOPREFIXROUTE: the routing of the tunnel lives in the FuzeVPN
// table only, and the route the kernel would otherwise add to the prefix of
// the address in the main table, the table the rules send the tunnel
// transport, the local networks and the excluded ranges to, would pull them
// into the tunnel when the prefix is wide. On a kernel without an IPv6 stack
// the IPv6 addresses are skipped: there is no IPv6 to carry, and the kernel
// would refuse them and the tunnel with them.
func AddAddresses(name string, addresses []netip.Prefix) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	ipv6 := IPv6StackPresent()
	for _, address := range addresses {
		addr, err := tunnelAddr(address)
		if err != nil {
			return err
		}
		if !ipv6 && addr.IP.To4() == nil {
			continue
		}
		if err := netlink.AddrReplace(link, addr); err != nil {
			return fmt.Errorf("address %s: %w", address, err)
		}
	}
	return nil
}

// tunnelAddr builds the netlink form of a tunnel address. An IPv4 address
// written as IPv4-mapped IPv6 is assigned as IPv4, its prefix length counted
// on 32 bits (/128 becomes /32).
func tunnelAddr(p netip.Prefix) (*netlink.Addr, error) {
	if !p.IsValid() {
		return nil, fmt.Errorf("address %s: invalid prefix", p)
	}
	ip, bits := p.Addr(), p.Bits()
	if ip.Is4In6() {
		if bits < 96 {
			return nil, fmt.Errorf("address %s: IPv4-mapped prefix shorter than /96", p)
		}
		ip, bits = ip.Unmap(), bits-96
	}
	flags := unix.IFA_F_NOPREFIXROUTE
	if ip.Is6() {
		// Skip duplicate address detection: the address is assigned by the
		// server and the tunnel is point to point.
		flags |= unix.IFA_F_NODAD
	}
	return &netlink.Addr{
		IPNet: &net.IPNet{IP: net.IP(ip.AsSlice()), Mask: net.CIDRMask(bits, ip.BitLen())},
		Flags: flags,
	}, nil
}

// DeleteLink removes the named interface if it exists.
func DeleteLink(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return nil
		}
		return err
	}
	return netlink.LinkDel(link)
}

// LinkExists reports whether the named interface exists.
func LinkExists(name string) bool {
	_, err := netlink.LinkByName(name)
	return err == nil
}

// LinkGone reports whether no interface is named name. A failed lookup is
// not an absence: the caller would remove a tunnel that still exists.
func LinkGone(name string) bool {
	_, err := netlink.LinkByName(name)
	var notFound netlink.LinkNotFoundError
	return errors.As(err, &notFound)
}

// LinkCounters returns the received and transmitted byte counters of name.
func LinkCounters(name string) (rx, tx uint64, err error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return 0, 0, err
	}
	stats := link.Attrs().Statistics
	if stats == nil {
		return 0, 0, errors.New("no statistics")
	}
	return stats.RxBytes, stats.TxBytes, nil
}

// LinkKind returns the netlink kind of an interface ("wireguard", "tun",
// "ovpn-dco", "ovpn"...).
func LinkKind(name string) string {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return ""
	}
	return link.Type()
}

// Bridge is a local container or virtual machine bridge. Prefixes are its
// subnets that lie entirely in a private or link-local range (bridgeSubnet):
// the only destinations the protection lets through to it and the tunnel
// routing leaves to the main table.
type Bridge struct {
	Name     string
	Prefixes []netip.Prefix
}

// bridgeBlocks are the ranges the subnet of a local bridge may lie in.
var bridgeBlocks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// bridgeSubnet returns the subnet of an address of a bridge announced with
// ones bits, when the whole subnet lies in one of bridgeBlocks. The address
// alone does not tell: 10.0.0.1/1 is a private address whose subnet,
// 0.0.0.0/1, holds half of the public addresses, which would then leave
// outside the tunnel.
func bridgeSubnet(ip netip.Addr, ones int) (netip.Prefix, bool) {
	ip = ip.Unmap()
	prefix, err := ip.Prefix(ones)
	if err != nil {
		return netip.Prefix{}, false
	}
	for _, block := range bridgeBlocks {
		if block.Addr().BitLen() == ip.BitLen() && block.Contains(ip) && ones >= block.Bits() {
			return prefix, true
		}
	}
	return netip.Prefix{}, false
}

// leadsOutside reports whether a route through a bridge shows that the
// bridge is a way out of this computer and not the end of a local network:
// a default route, or a route through a gateway to destinations that are
// not all private (bridgeBlocks). A virtual machine acting as the router of
// this computer is reached that way, by a bridge whose only port is a tap.
// The route of a subnet of the bridge itself has no gateway and never
// counts: what the bridge may carry is decided by bridgeSubnet.
func leadsOutside(dst *net.IPNet, gateway bool) bool {
	if dst == nil {
		return true
	}
	ip, ok := netip.AddrFromSlice(dst.IP)
	ones, bits := dst.Mask.Size()
	if !ok || bits == 0 || ones == 0 {
		return true
	}
	if !gateway {
		return false
	}
	_, private := bridgeSubnet(ip, ones)
	return !private
}

// uplinkInterfaces returns the indexes of the interfaces that carry a route
// out of this computer (leadsOutside), in any routing table.
func uplinkInterfaces() (map[int]bool, error) {
	routes, err := Dump(func() ([]netlink.Route, error) {
		return netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	})
	if err != nil {
		return nil, err
	}
	uplink := map[int]bool{}
	for _, route := range routes {
		if route.Type != unix.RTN_UNICAST {
			continue
		}
		if len(route.MultiPath) == 0 {
			if leadsOutside(route.Dst, len(route.Gw) > 0 || route.Via != nil) {
				uplink[route.LinkIndex] = true
			}
			continue
		}
		for _, hop := range route.MultiPath {
			if leadsOutside(route.Dst, len(hop.Gw) > 0 || hop.Via != nil) {
				uplink[hop.LinkIndex] = true
			}
		}
	}
	return uplink, nil
}

type bridgeRole uint8

const (
	notBridge bridgeRole = iota
	localBridge
	uplinkBridge
)

// classifyBridges uses a single reading of the links and routes. A bridge
// is local only if it has no physical port and no route out of this computer.
// The role is indexed by interface, independent of the order of its ports.
func classifyBridges(links []netlink.Link, uplink map[int]bool) map[int]bridgeRole {
	physicalPort := map[int]bool{}
	for _, link := range links {
		attrs := link.Attrs()
		if attrs.MasterIndex == 0 {
			continue
		}
		switch link.Type() {
		case "veth", "tun", "tuntap", "dummy", "vxlan":
		default:
			// An Ethernet, Wi-Fi or bond port makes the bridge an uplink.
			physicalPort[attrs.MasterIndex] = true
		}
	}
	roles := map[int]bridgeRole{}
	for _, link := range links {
		attrs := link.Attrs()
		if link.Type() != "bridge" || len(attrs.Name) > 15 {
			continue
		}
		if physicalPort[attrs.Index] || uplink[attrs.Index] {
			roles[attrs.Index] = uplinkBridge
		} else {
			roles[attrs.Index] = localBridge
		}
	}
	return roles
}

// Bridges lists the local bridges with their private subnets, and the
// uplink bridges whose name and MAC the protection can use.
func Bridges() (local []Bridge, uplinks []firewall.UplinkBridge, err error) {
	links, err := Dump(listLinks)
	if err != nil {
		return nil, nil, err
	}
	uplink, err := uplinkInterfaces()
	if err != nil {
		return nil, nil, err
	}
	roles := classifyBridges(links, uplink)
	for _, link := range links {
		attrs := link.Attrs()
		switch roles[attrs.Index] {
		case notBridge:
			continue
		case uplinkBridge:
			if firewall.SafeBridgeName(attrs.Name) && len(attrs.HardwareAddr) == 6 {
				uplinks = append(uplinks, firewall.UplinkBridge{Name: attrs.Name, MAC: attrs.HardwareAddr.String()})
			}
			continue
		}
		bridge := Bridge{Name: attrs.Name}
		addrs, err := Dump(func() ([]netlink.Addr, error) { return listAddrs(link, unix.AF_UNSPEC) })
		if err != nil {
			return nil, nil, err
		}
		for _, addr := range addrs {
			if addr.IPNet == nil {
				continue
			}
			ip, ok := netip.AddrFromSlice(addr.IPNet.IP)
			if !ok {
				continue
			}
			ones, _ := addr.IPNet.Mask.Size()
			// Only private subnets: a public prefix would bypass the tunnel.
			if prefix, ok := bridgeSubnet(ip, ones); ok {
				bridge.Prefixes = append(bridge.Prefixes, prefix)
			}
		}
		local = append(local, bridge)
	}
	return local, uplinks, nil
}
