// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
)

// tunnelNamePrefix starts the name of every FuzeVPN tunnel interface.
const tunnelNamePrefix = "fuzevpn-"

// PhysicalPath is what the routing and the protection of a tunnel take from
// the physical interfaces of the moment. It changes with the addresses, the
// routes and the reverse path settings of this computer.
type PhysicalPath struct {
	// ReturnSources are the IPv4 addresses of this computer when an interface
	// of its networks applies a strict reverse path filter:
	// RouteSpec.ReturnSources. The interface that receives a packet decides,
	// not the one that holds the address: the addresses of the loopback
	// interface and of interfaces without that filter are among them.
	ReturnSources []netip.Addr
	// Shared are the interfaces that hold a private IPv4 address and no route
	// out of this computer: the networks it may serve itself (a shared
	// connection), local bridges aside.
	Shared []string
	// SharedNetworks are the private subnets of those networks, IPv6
	// included: RouteSpec.SharedNetworks.
	SharedNetworks []netip.Prefix
}

func (p PhysicalPath) Equal(q PhysicalPath) bool {
	return slices.Equal(p.ReturnSources, q.ReturnSources) && slices.Equal(p.Shared, q.Shared) &&
		slices.Equal(p.SharedNetworks, q.SharedNetworks)
}

// procSys is the root of the kernel settings, replaced by tests.
var procSys = "/proc/sys"

func readSetting(path string) string {
	value, _ := os.ReadFile(procSys + "/" + path)
	return strings.TrimSpace(string(value))
}

// ReadPhysicalPath reads the physical interfaces. Its errors are ErrUnread.
func ReadPhysicalPath() (PhysicalPath, error) {
	links, err := Dump(netlink.LinkList)
	if err != nil {
		return PhysicalPath{}, fmt.Errorf("interface list: %w: %w", ErrUnread, err)
	}
	uplink, err := dumpUplinks()
	if err != nil {
		return PhysicalPath{}, fmt.Errorf("route list: %w: %w", ErrUnread, err)
	}
	bridges, _, err := Bridges()
	if err != nil {
		return PhysicalPath{}, fmt.Errorf("bridge list: %w: %w", ErrUnread, err)
	}
	addrs, err := Dump(func() ([]netlink.Addr, error) { return netlink.AddrList(nil, unix.AF_UNSPEC) })
	if err != nil {
		return PhysicalPath{}, fmt.Errorf("address list: %w: %w", ErrUnread, err)
	}
	var path PhysicalPath
	strict := false
	all := readSetting("net/ipv4/conf/all/rp_filter")
	for _, link := range links {
		attrs := link.Attrs()
		if strings.HasPrefix(attrs.Name, tunnelNamePrefix) {
			continue
		}
		loopback := attrs.Flags&net.FlagLoopback != 0
		strict = strict || !loopback && strictReversePath(all, readSetting("net/ipv4/conf/"+attrs.Name+"/rp_filter"))
		serves := !loopback && !uplink[attrs.Index] && firewall.SafeBridgeName(attrs.Name) &&
			!slices.ContainsFunc(bridges, func(b Bridge) bool { return b.Name == attrs.Name })
		for _, addr := range addrs {
			if addr.LinkIndex != attrs.Index || addr.IPNet == nil {
				continue
			}
			ip, ok := netip.AddrFromSlice(addr.IPNet.IP)
			if ip = ip.Unmap(); !ok {
				continue
			}
			if ip.Is4() && (ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast()) {
				path.ReturnSources = append(path.ReturnSources, ip)
			}
			if !serves || !ip.IsPrivate() {
				continue
			}
			if ip.Is4() {
				path.Shared = append(path.Shared, attrs.Name)
			}
			ones, _ := addr.IPNet.Mask.Size()
			if network, ok := bridgeSubnet(ip, ones); ok {
				path.SharedNetworks = append(path.SharedNetworks, network)
			}
		}
	}
	if !strict {
		path.ReturnSources = nil
	}
	slices.SortFunc(path.ReturnSources, netip.Addr.Compare)
	path.ReturnSources = slices.Compact(path.ReturnSources)
	slices.Sort(path.Shared)
	path.Shared = slices.Compact(path.Shared)
	path.SharedNetworks = firewall.NormalizePrefixes(path.SharedNetworks)
	return path, nil
}

func dumpUplinks() (map[int]bool, error) {
	var err error
	for range dumpAttempts {
		var uplink map[int]bool
		if uplink, err = uplinkInterfaces(); err == nil {
			return uplink, nil
		}
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	return nil, err
}

// strictReversePath reports whether an interface whose rp_filter is own
// applies the strict filter, all being the value for every interface: Linux
// takes the larger of the two, 1 is strict and 2 loose. The service reads
// these settings of the computer and never changes them.
func strictReversePath(all, own string) bool {
	return max(all, own) == "1"
}

// IPv6Disabled reports whether IPv6 is disabled on the interface name while the
// kernel has an IPv6 stack, by its own setting or by the one of all interfaces,
// which the kernel copies to each.
func IPv6Disabled(name string) bool {
	value := readSetting("net/ipv6/conf/" + name + "/disable_ipv6")
	return value != "" && value != "0"
}

// addRefusedIPv6Source gives the tunnel interface index the address
// refusedIPv6Source. No packet leaves with it: the firewall refuses them all.
func addRefusedIPv6Source(index int) error {
	link, err := netlink.LinkByIndex(index)
	if err != nil {
		return err
	}
	addr, err := tunnelAddr(hostPrefix(refusedIPv6Source))
	if err != nil {
		return err
	}
	return netlink.AddrReplace(link, addr)
}

// ErrDetour marks a tunnel whose routes and rules are all in place, but that
// the traffic does not enter: what comes first belongs to another program, and
// neither a repair nor a new connection changes it.
var ErrDetour = errors.New("traffic does not enter the tunnel")

// detour returns ErrDetour when ordinary traffic does not reach the tunnel of
// spec although its routes and rules are in place: a policy rule of another
// program precedes those of FuzeVPN (another VPN, strongSwan at priority 220).
// The servers of the VPN DNS are looked up, the one destination that belongs to
// the tunnel in every split mode.
func (r Routing) detour(spec RouteSpec) error {
	for _, family := range activeFamilies() {
		if family == unix.AF_INET6 && !spec.TunnelIPv6 {
			continue
		}
		i := slices.IndexFunc(spec.DNS, func(a netip.Addr) bool { return familyOf(hostPrefix(a)) == family })
		if i < 0 {
			continue
		}
		link, err := findLink(spec.Interface)
		if err != nil {
			return fmt.Errorf("tunnel interface: %w", err)
		}
		routes, err := netlink.RouteGet(spec.DNS[i].Unmap().AsSlice())
		if err == nil && len(routes) > 0 && routes[0].LinkIndex == link.Attrs().Index {
			continue
		}
		cause := "no route"
		if err != nil {
			cause = err.Error()
		} else if len(routes) > 0 {
			cause = "through " + linkName(routes[0].LinkIndex)
		}
		return fmt.Errorf("%w (%s): %s", ErrDetour, cause, r.precedingRules(family))
	}
	return nil
}

func linkName(index int) string {
	if link, err := netlink.LinkByIndex(index); err == nil {
		return link.Attrs().Name
	}
	return fmt.Sprintf("interface %d", index)
}

// precedingRules names the rules of other programs the kernel reads before
// those of FuzeVPN, for the log.
func (r Routing) precedingRules(family int) string {
	rules, err := listRules(family)
	if err != nil {
		return "policy rules unreadable"
	}
	var before []string
	for i := range rules {
		if rules[i].Priority < r.PriorityBase && rules[i].Table != unix.RT_TABLE_LOCAL {
			before = append(before, describeRule(&rules[i]))
		}
	}
	if len(before) == 0 {
		return "no policy rule precedes those of FuzeVPN"
	}
	return "policy rules of another program come first: " + strings.Join(before, ", ")
}

// ForeignUplink returns the name of the interface the IPv4 default route of
// the main table leaves by when it is a tunnel of another program, or a PPP
// link that may be one, and "" otherwise. Such a program sends the packets it
// encapsulates as ordinary traffic, which the protection keeps inside the
// FuzeVPN tunnel: the transport of that tunnel may then never leave.
func ForeignUplink() string {
	routes, err := Dump(func() ([]netlink.Route, error) {
		return netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	})
	if err != nil {
		return ""
	}
	best := -1
	for i, route := range routes {
		if route.Type == unix.RTN_UNICAST && ipNetPrefix(route.Dst, unix.AF_INET).Bits() == 0 &&
			(best < 0 || route.Priority < routes[best].Priority) {
			best = i
		}
	}
	if best < 0 {
		return ""
	}
	link, err := netlink.LinkByIndex(routes[best].LinkIndex)
	if err != nil || strings.HasPrefix(link.Attrs().Name, tunnelNamePrefix) {
		return ""
	}
	switch link.Type() {
	case "tun", "tuntap", "ppp", "wireguard", "ovpn", "ovpn-dco", "vti", "xfrm", "ipip", "gre":
		return link.Attrs().Name
	}
	return ""
}
