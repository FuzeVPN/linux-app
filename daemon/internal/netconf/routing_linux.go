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
package netconf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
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
	index := link.Attrs().Index
	addRoute := func(p netip.Prefix) error {
		route := &netlink.Route{LinkIndex: index, Dst: prefixToIPNet(p), Table: r.Table}
		if familyOf(p) == unix.AF_INET {
			// No gateway on a point-to-point tunnel, as `ip route add dev`.
			route.Scope = netlink.SCOPE_LINK
		}
		return netlink.RouteReplace(route)
	}
	unreachable := func(p netip.Prefix) error {
		route := &netlink.Route{Dst: prefixToIPNet(p), Table: r.Table, Type: unix.RTN_UNREACHABLE, Family: familyOf(p)}
		return netlink.RouteReplace(route)
	}
	tunnelCarries := func(p netip.Prefix) bool {
		return familyOf(p) == unix.AF_INET || spec.TunnelIPv6
	}

	// Routes of the dedicated table.
	if spec.Split == firewall.SplitInclude {
		for _, p := range firewall.NormalizePrefixes(spec.Ranges) {
			if tunnelCarries(p) {
				err = addRoute(p)
			} else {
				err = unreachable(p)
			}
			if err != nil {
				return fmt.Errorf("route: %w", err)
			}
		}
	} else {
		if err := addRoute(defaultPrefix(unix.AF_INET)); err != nil {
			return fmt.Errorf("default route: %w", err)
		}
		if spec.TunnelIPv6 {
			err = addRoute(defaultPrefix(unix.AF_INET6))
		} else {
			err = unreachable(defaultPrefix(unix.AF_INET6))
		}
		if err != nil {
			return fmt.Errorf("IPv6 default route: %w", err)
		}
	}
	for _, dns := range spec.DNS {
		p := hostPrefix(dns)
		if tunnelCarries(p) {
			if err := addRoute(p); err != nil {
				return fmt.Errorf("DNS route: %w", err)
			}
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
	for _, rule := range rules {
		if err := netlink.RuleAdd(rule); err != nil && !errors.Is(err, syscall.EEXIST) {
			return fmt.Errorf("policy rule: %w", err)
		}
	}
	return nil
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
