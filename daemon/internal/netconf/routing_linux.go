// SPDX-License-Identifier: MPL-2.0

// Package netconf configures routing and DNS for the active tunnel.
//
// Routing uses a dedicated table and policy rules instead of replacing the
// main default route, the approach of wg-quick and other Linux VPN clients:
//
//	prio+0  fwmark <mark>           lookup main   (tunnel transport)
//	prio+1  to <server endpoint> udp dport <port> lookup main
//	prio+2  to <VPN DNS servers>    lookup <table>
//	prio+3  to link-local/multicast lookup main   (IPv6 neighbour discovery)
//	prio+4  to <local networks>     lookup main   (when allowed, and the
//	                                              subnets of local container
//	                                              and VM bridges)
//	prio+5  to <excluded ranges>    lookup main   (split tunnel, exclusion)
//	prio+9  all                     lookup <table>
//
// The table holds the default routes through the tunnel (or only the included
// ranges), and an unreachable IPv6 default when the tunnel is IPv4-only.
// Anything absent from the table falls through to the main table.
//
// Other network managers may delete these objects while the tunnel is up:
// systemd-networkd removes foreign policy rules and the foreign routes not
// bound to a link (the unreachable default) when it starts or reloads
// (ManageForeignRoutingPolicyRules=yes, ManageForeignRoutes=yes). Verify and
// Repair, run by the daemon watchdog, detect and put back what is missing.
//
// The rules carry no FRA_PROTOCOL tag. networkd spares only the rules tagged
// "kernel" (RTPROT_KERNEL); claiming that tag would be false and any other tag
// protects nothing. Their priority range and table already identify them, as
// Remove relies on, and an unregistered protocol number would only show as a
// bare number in `ip rule`.
package netconf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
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
}

var families = []int{unix.AF_INET, unix.AF_INET6}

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

// Apply replaces the FuzeVPN routes and rules with those of spec.
func (r Routing) Apply(spec RouteSpec) error {
	link, err := netlink.LinkByName(spec.Interface)
	if err != nil {
		return fmt.Errorf("tunnel interface: %w", err)
	}
	if err := r.Remove(); err != nil {
		return err
	}
	routes, rules := r.desired(spec, link.Attrs().Index)
	return install(routes, rules)
}

// Verify reports the routes and policy rules Apply installs for spec that are
// missing, described for the log. An empty list means the routing of the
// tunnel is complete.
func (r Routing) Verify(spec RouteSpec) ([]string, error) {
	routes, rules, err := r.missing(spec)
	if err != nil {
		return nil, err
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
	err = install(routes, rules)
	return describe(routes, rules), err
}

// desired returns the routes of the FuzeVPN table and the policy rules of
// spec, in installation order: the routes first, then the rules by rising
// priority, so the catch-all rule towards the table never precedes the
// exceptions that keep the tunnel transport out of the tunnel. Apply, Verify
// and Repair all work from this list.
func (r Routing) desired(spec RouteSpec, linkIndex int) ([]*netlink.Route, []*netlink.Rule) {
	var routes []*netlink.Route
	addRoute := func(p netip.Prefix) {
		route := &netlink.Route{LinkIndex: linkIndex, Dst: prefixToIPNet(p), Table: r.Table}
		if familyOf(p) == unix.AF_INET {
			// No gateway on a point-to-point tunnel, as `ip route add dev`.
			route.Scope = netlink.SCOPE_LINK
		}
		routes = append(routes, route)
	}
	unreachable := func(p netip.Prefix) {
		routes = append(routes, &netlink.Route{Dst: prefixToIPNet(p), Table: r.Table, Type: unix.RTN_UNREACHABLE, Family: familyOf(p)})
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
				unreachable(p)
			}
		}
	} else {
		addRoute(defaultPrefix(unix.AF_INET))
		if spec.TunnelIPv6 {
			addRoute(defaultPrefix(unix.AF_INET6))
		} else {
			unreachable(defaultPrefix(unix.AF_INET6))
		}
	}
	for _, dns := range spec.DNS {
		if p := hostPrefix(dns); tunnelCarries(p) {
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
	for _, dns := range spec.DNS {
		rule := netlink.NewRule()
		p := hostPrefix(dns)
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
	for _, family := range families {
		rule := netlink.NewRule()
		rule.Family = family
		rule.Priority = r.PriorityBase + 9
		rule.Table = r.Table
		rules = append(rules, rule)
	}
	return routes, rules
}

// install adds routes then rules, in order, and stops at the first failure. A
// route replaces any route of the same destination in the FuzeVPN table; a
// rule already present is kept.
func install(routes []*netlink.Route, rules []*netlink.Rule) error {
	for _, route := range routes {
		if err := netlink.RouteReplace(route); err != nil {
			return fmt.Errorf("route %s: %w", describeRoute(route), err)
		}
	}
	for _, rule := range rules {
		if err := netlink.RuleAdd(rule); err != nil && !errors.Is(err, syscall.EEXIST) {
			return fmt.Errorf("policy rule %s: %w", describeRule(rule), err)
		}
	}
	return nil
}

// missing returns the routes and rules of spec absent from the kernel, in
// installation order.
func (r Routing) missing(spec RouteSpec) ([]*netlink.Route, []*netlink.Rule, error) {
	link, err := netlink.LinkByName(spec.Interface)
	if err != nil {
		return nil, nil, fmt.Errorf("tunnel interface: %w", err)
	}
	routes, rules := r.desired(spec, link.Attrs().Index)
	haveRoutes := map[routeKey]bool{}
	haveRules := map[ruleKey]bool{}
	for _, family := range families {
		present, err := dump(func() ([]netlink.Route, error) {
			return netlink.RouteListFiltered(family, &netlink.Route{Table: r.Table}, netlink.RT_FILTER_TABLE)
		})
		if err != nil {
			return nil, nil, fmt.Errorf("route list: %w", err)
		}
		for i := range present {
			haveRoutes[keyOfRoute(&present[i])] = true
		}
		presentRules, err := dump(func() ([]netlink.Rule, error) { return netlink.RuleList(family) })
		if err != nil {
			return nil, nil, fmt.Errorf("rule list: %w", err)
		}
		for i := range presentRules {
			haveRules[keyOfRule(&presentRules[i])] = true
		}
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
	return missingRoutes, missingRules, nil
}

// dumpAttempts bounds the retries of a netlink dump interrupted by a
// concurrent change, whose list may be incomplete.
const dumpAttempts = 3

func dump[T any](list func() ([]T, error)) ([]T, error) {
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
	return key
}

// ruleKey identifies a policy rule, equal for a rule built by desired and for
// the same rule listed back by the kernel: "all" comes back without
// destination, the main table as 254, and a mark with its full mask. Every
// selector takes part, so a rule of another program at a FuzeVPN priority with
// an extra condition never stands in for a FuzeVPN rule. The protocol is left
// out: FuzeVPN sets none.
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

// Remove deletes every FuzeVPN rule and the content of the FuzeVPN table.
func (r Routing) Remove() error {
	var firstErr error
	for _, family := range families {
		existing, err := netlink.RuleList(family)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, rule := range existing {
			// Only the rules FuzeVPN creates: its priorities, towards its
			// table or the main table.
			if rule.Priority >= r.PriorityBase && rule.Priority <= r.PriorityBase+9 &&
				(rule.Table == r.Table || rule.Table == unix.RT_TABLE_MAIN) {
				rule := rule
				if err := netlink.RuleDel(&rule); err != nil && !errors.Is(err, syscall.ENOENT) && firstErr == nil {
					firstErr = err
				}
			}
		}
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: r.Table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, route := range routes {
			route := route
			if err := netlink.RouteDel(&route); err != nil && !errors.Is(err, syscall.ESRCH) && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// AddAddresses assigns the tunnel addresses to the interface.
func AddAddresses(name string, addresses []netip.Prefix) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	for _, address := range addresses {
		addr := &netlink.Addr{IPNet: &net.IPNet{
			IP:   net.IP(address.Addr().Unmap().AsSlice()),
			Mask: net.CIDRMask(address.Bits(), address.Addr().Unmap().BitLen()),
		}}
		if address.Addr().Is6() && !address.Addr().Is4In6() {
			// Skip duplicate address detection: the address is assigned by
			// the server and the tunnel is point to point.
			addr.Flags = unix.IFA_F_NODAD
		}
		if err := netlink.AddrReplace(link, addr); err != nil {
			return fmt.Errorf("address: %w", err)
		}
	}
	return nil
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

// Bridge is a local container or virtual machine bridge.
type Bridge struct {
	Name     string
	Prefixes []netip.Prefix
}

// LocalBridges lists the bridges that only connect local containers or
// virtual machines (docker0, br-<id>, virbr0, lxdbr0...): no physical port
// is enslaved to them. A bridge carrying the uplink of this computer is not
// local and is never returned.
func LocalBridges() ([]Bridge, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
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
	var bridges []Bridge
	for _, link := range links {
		attrs := link.Attrs()
		if link.Type() != "bridge" || physicalPort[attrs.Index] || len(attrs.Name) > 15 {
			continue
		}
		bridge := Bridge{Name: attrs.Name}
		addrs, err := netlink.AddrList(link, unix.AF_UNSPEC)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if addr.IPNet == nil {
				continue
			}
			ip, ok := netip.AddrFromSlice(addr.IPNet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			ones, _ := addr.IPNet.Mask.Size()
			prefix := netip.PrefixFrom(ip, ones).Masked()
			// Only private subnets: a public prefix would bypass the tunnel.
			if prefix.Bits() == 0 || !(ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
				continue
			}
			bridge.Prefixes = append(bridge.Prefixes, prefix)
		}
		bridges = append(bridges, bridge)
	}
	return bridges, nil
}
