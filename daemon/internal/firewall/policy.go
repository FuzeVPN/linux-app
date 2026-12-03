// SPDX-License-Identifier: MPL-2.0

// Package firewall renders and applies the FuzeVPN network protection as one
// nftables table. The whole table is replaced in a single nft transaction, so
// the system never sees a half-applied policy.
//
// Output chain (traffic of this computer), first match wins:
//
//  1. loopback, packets marked by the daemon itself (tunnel transport,
//     bootstrap DNS) or belonging to a connection opened from outside to
//     this computer (its replies leave the way the request came; only
//     unicast requests received from a network other than loopback, a
//     tunnel or a local bridge, whose source is routed back through the
//     interface they arrived on, never an ICMP error, see renderMarking),
//     the tunnel interface once it exists, local container and VM bridges;
//  2. the VPN server endpoints and the API addresses (TCP 443) needed to
//     enroll before the tunnel exists;
//  3. DHCP and IPv6 neighbour discovery, so the physical link stays usable;
//  4. DNS (53, 853) outside the tunnel is dropped when the kill switch or DNS
//     protection is on. This precedes every exception below;
//  5. local network (only when allowed, exclusion mode) and excluded ranges;
//  6. IPv6 outside the tunnel when the tunnel does not carry IPv6;
//  7. UDP outside the tunnel (WebRTC protection) when the kill switch is off;
//  8. everything else when the kill switch is on.
//
// The forward chain applies the kill switch to containers, virtual machines
// and shared connections: their traffic to public addresses must use the
// tunnel. Connections opened from the VPN side are refused in both input and
// forward directions.
package firewall

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// TableName is the nftables table owned by FuzeVPN (family inet).
const TableName = "fuzevpn"

// tunnelPattern matches every FuzeVPN tunnel interface.
const tunnelPattern = "fuzevpn-*"

// Phase is the lifecycle stage of the protection.
type Phase string

const (
	// PhasePrepared blocks according to the options before a tunnel exists.
	PhasePrepared Phase = "prepared"
	// PhaseTunnel additionally allows the tunnel interface.
	PhaseTunnel Phase = "tunnel"
)

// SplitMode mirrors the client's effective split-tunnel mode.
type SplitMode string

const (
	SplitOff     SplitMode = "off"
	SplitExclude SplitMode = "exclude"
	SplitInclude SplitMode = "include"
)

// Endpoint is a VPN server transport address.
type Endpoint struct {
	Addr     netip.Addr
	Port     uint16
	Protocol string // "udp" or "tcp"
}

// Policy is everything the rendered table depends on.
type Policy struct {
	Phase            Phase
	KillSwitch       bool
	DNSProtection    bool
	WebRTCProtection bool
	Interface        string // tunnel interface, used in PhaseTunnel
	TunnelIPv6       bool   // the tunnel carries IPv6
	Endpoints        []Endpoint
	APIAddresses     []netip.Addr
	Mark             uint32
	Split            SplitMode
	SplitRanges      []netip.Prefix
	AllowLAN         bool     // only honoured with SplitExclude
	LocalBridges     []string // container and VM bridges of this computer
	// WithoutReplyMarking omits the marking of incoming connections, for
	// kernels or nft versions without inet route chains or fib.
	WithoutReplyMarking bool
}

// LocalNetworks is the fixed list of non-routable ranges reachable when local
// network access is allowed. It never depends on what the current network
// announces (TunnelCrack LocalNet).
var LocalNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/24"),
	netip.MustParsePrefix("239.255.255.250/32"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("ff02::/16"),
}

// privateDestinations are the non-public ranges forwarded traffic (between
// containers, virtual machines and the local network) may reach without the
// tunnel. Public destinations are what the kill switch protects.
var privateDestinations = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("ff00::/8"),
}

func (p Policy) lanAllowed() bool { return p.Split == SplitExclude && p.AllowLAN }

func (p Policy) validate() error {
	if p.Phase != PhasePrepared && p.Phase != PhaseTunnel {
		return fmt.Errorf("invalid phase %q", p.Phase)
	}
	if p.Phase == PhaseTunnel && (!validInterfaceName(p.Interface) || !strings.HasPrefix(p.Interface, "fuzevpn-")) {
		return fmt.Errorf("invalid interface name")
	}
	for _, name := range p.LocalBridges {
		if !validInterfaceName(name) || strings.HasPrefix(name, "fuzevpn-") {
			return fmt.Errorf("invalid bridge name")
		}
	}
	// Only plain addresses reach the script: a zone (fe80::1%eth0) or an
	// invalid value is refused rather than rendered.
	for _, e := range p.Endpoints {
		if !e.Addr.IsValid() || e.Addr.Zone() != "" || e.Port == 0 {
			return fmt.Errorf("invalid endpoint")
		}
	}
	for _, a := range p.APIAddresses {
		if !a.IsValid() || a.Zone() != "" {
			return fmt.Errorf("invalid API address")
		}
	}
	for _, r := range p.SplitRanges {
		if !r.IsValid() || r.Addr().Zone() != "" {
			return fmt.Errorf("invalid split range")
		}
	}
	return nil
}

// Render returns the nft script replacing the FuzeVPN table.
func (p Policy) Render() (string, error) {
	if err := p.validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	// Declaring then deleting makes the deletion valid whether or not the
	// table exists; the new definition follows in the same transaction.
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\n", TableName, TableName)
	fmt.Fprintf(&b, "table inet %s {\n", TableName)
	p.renderMarking(&b)
	p.renderOutput(&b)
	p.renderInput(&b)
	if p.KillSwitch {
		p.renderForward(&b)
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// renderMarking marks the connections opened from outside to this computer
// (SSH to a server, a published container port...). Their replies carry the
// mark, so the policy rules route them back through the network they came
// from instead of the tunnel, and the output chain lets them through.
// Connections this computer opens are never marked.
//
// Marked replies leave outside the tunnel, so a connection is only marked
// when its request really came from the network its replies will use:
//
//   - never when it arrives by loopback, a tunnel or a local container or VM
//     bridge. A process, container or virtual machine of this computer could
//     otherwise forge the source of a request (the address of a public
//     server) and have the replies sent through the physical network,
//     outside the tunnel and with the real address;
//   - only for a packet addressed to this computer alone (packet type
//     host). fib accepts any packet received by loopback or looped back by
//     this computer as coming from the right interface. A process of this
//     computer can send a datagram whose header names this computer and a
//     forged source through a broadcast or multicast route: its local copy
//     is looped back by the physical interface. The loopback interface is
//     excluded by name, looped back copies by their packet type;
//   - only for a packet of the connection itself, new or established, in
//     its original direction. An ICMP error belongs to the connection it
//     quotes, so its own source, which may pass the check, is not the
//     address the replies go to;
//   - only when the route back to the source, looked up with the mark as the
//     replies will be (main table), leaves by the interface the request
//     arrived on: a strict reverse path check, which also covers routed
//     container and VM interfaces that are not bridges.
//
// fib uses the mark of the packet, so the packet is marked for the check
// only and unmarked again whatever the result: only the connection keeps
// the mark. The first packet of a connection thus leaves this chain
// unmarked, because other software reads bits of the mark on it (CNI
// portmap and kube-proxy masquerade packets carrying 0x2000 or 0x4000);
// the following packets get the mark from the first rule. Only packets
// carrying no mark are candidates, so the reset never erases a mark set by
// other software (such a connection is left unmarked).
func (p Policy) renderMarking(b *strings.Builder) {
	if p.Mark == 0 || p.WithoutReplyMarking {
		return
	}
	rule := func(format string, args ...any) { fmt.Fprintf(b, "\t\t"+format+"\n", args...) }
	b.WriteString("\tchain prerouting {\n\t\ttype filter hook prerouting priority -150; policy accept;\n")
	// Packets of marked connections, including the replies of a container
	// behind a published port, which arrive by its bridge.
	rule("ct mark 0x%x meta mark set 0x%x", p.Mark, p.Mark)
	rule(`iifname "lo" return`)
	rule(`iifname "%s" return`, tunnelPattern)
	for _, bridge := range p.LocalBridges {
		rule(`iifname "%s" return`, bridge)
	}
	// Keep the "oif exists" spelling: recent nft lists it as "check
	// exists", which older versions do not parse.
	rule("meta mark 0x0 meta pkttype host ct state new,established ct direction original "+
		"ct mark != 0x%x fib daddr type local "+
		"meta mark set 0x%x fib saddr . mark . iif oif exists ct mark set 0x%x meta mark set 0x0",
		p.Mark, p.Mark, p.Mark)
	// The check failed: remove the provisional mark.
	rule("ct mark != 0x%x meta mark 0x%x meta mark set 0x0", p.Mark, p.Mark)
	b.WriteString("\t}\n")
	b.WriteString("\tchain mark_replies {\n\t\ttype route hook output priority -150; policy accept;\n")
	rule("ct mark 0x%x meta mark set 0x%x", p.Mark, p.Mark)
	b.WriteString("\t}\n")
}

func (p Policy) renderOutput(b *strings.Builder) {
	b.WriteString("\tchain output {\n\t\ttype filter hook output priority -5; policy accept;\n")
	rule := func(format string, args ...any) { fmt.Fprintf(b, "\t\t"+format+"\n", args...) }
	rule(`oifname "lo" accept`)
	if p.Mark != 0 {
		rule("meta mark 0x%x accept", p.Mark)
	}
	if p.Phase == PhaseTunnel {
		rule(`oifname "%s" accept`, p.Interface)
	}
	for _, bridge := range p.LocalBridges {
		rule(`oifname "%s" accept`, bridge)
	}
	for _, e := range p.Endpoints {
		proto := "udp"
		if e.Protocol == "tcp" {
			proto = "tcp"
		}
		rule("%s daddr %s %s dport %d accept", family(e.Addr), e.Addr.Unmap(), proto, e.Port)
	}
	v4, v6 := splitAddrs(p.APIAddresses)
	if len(v4) > 0 {
		rule("ip daddr { %s } tcp dport 443 accept", joinAddrs(v4))
	}
	if len(v6) > 0 {
		rule("ip6 daddr { %s } tcp dport 443 accept", joinAddrs(v6))
	}
	rule("udp sport 68 udp dport 67 accept")
	rule("udp sport 546 udp dport 547 accept")
	rule("icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept")

	if p.KillSwitch || p.DNSProtection {
		rule("udp dport { 53, 853 } drop")
		rule("tcp dport { 53, 853 } drop")
	}

	include := p.Split == SplitInclude
	if p.lanAllowed() {
		lan4, lan6 := splitPrefixes(LocalNetworks)
		rule("ip daddr { %s } accept", joinPrefixes(lan4))
		rule("ip6 daddr { %s } accept", joinPrefixes(lan6))
	}
	if p.Split == SplitExclude {
		ex4, ex6 := splitPrefixes(p.SplitRanges)
		if len(ex4) > 0 {
			rule("ip daddr { %s } accept", joinPrefixes(ex4))
		}
		if len(ex6) > 0 {
			rule("ip6 daddr { %s } accept", joinPrefixes(ex6))
		}
	}

	if include {
		// Only the listed ranges belong to the VPN. With the kill switch
		// they stay blocked outside the tunnel; the rest of the traffic is
		// not the VPN's concern.
		if p.KillSwitch {
			in4, in6 := splitPrefixes(p.SplitRanges)
			if len(in4) > 0 {
				rule("ip daddr { %s } drop", joinPrefixes(in4))
			}
			if len(in6) > 0 {
				rule("ip6 daddr { %s } drop", joinPrefixes(in6))
			}
		}
		b.WriteString("\t}\n")
		return
	}

	if !p.TunnelIPv6 {
		// IPv6 cannot use an IPv4-only tunnel: block it outside the tunnel
		// whatever the kill switch, except link-local and multicast scopes.
		rule("ip6 daddr != { fe80::/10, ff00::/8 } drop")
	}
	if p.KillSwitch {
		rule("drop")
	} else if p.WebRTCProtection {
		rule("meta l4proto udp drop")
	}
	b.WriteString("\t}\n")
}

// renderInput refuses connections opened from the VPN side: other peers of
// the server network must not reach this computer's services.
func (p Policy) renderInput(b *strings.Builder) {
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority -5; policy accept;\n")
	rule := func(format string, args ...any) { fmt.Fprintf(b, "\t\t"+format+"\n", args...) }
	rule(`iifname "%s" ct state established,related accept`, tunnelPattern)
	rule(`iifname "%s" drop`, tunnelPattern)
	b.WriteString("\t}\n")
}

// renderForward applies the kill switch to forwarded traffic (containers,
// virtual machines, connection sharing): public destinations only through
// the tunnel, private ones (other containers, the local network) directly.
func (p Policy) renderForward(b *strings.Builder) {
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority -5; policy accept;\n")
	rule := func(format string, args ...any) { fmt.Fprintf(b, "\t\t"+format+"\n", args...) }
	if p.Mark != 0 {
		// Replies of connections opened from outside to a published port.
		rule("ct mark 0x%x accept", p.Mark)
	}
	if p.Phase == PhaseTunnel {
		rule(`oifname "%s" accept`, p.Interface)
		rule(`iifname "%s" ct state established,related accept`, p.Interface)
	}
	rule(`iifname "%s" drop`, tunnelPattern)
	rule("udp dport { 53, 853 } drop")
	rule("tcp dport { 53, 853 } drop")
	if p.Split == SplitInclude {
		in4, in6 := splitPrefixes(p.SplitRanges)
		if len(in4) > 0 {
			rule("ip daddr { %s } drop", joinPrefixes(in4))
		}
		if len(in6) > 0 {
			rule("ip6 daddr { %s } drop", joinPrefixes(in6))
		}
		b.WriteString("\t}\n")
		return
	}
	if p.Split == SplitExclude {
		ex4, ex6 := splitPrefixes(p.SplitRanges)
		if len(ex4) > 0 {
			rule("ip daddr { %s } accept", joinPrefixes(ex4))
		}
		if len(ex6) > 0 {
			rule("ip6 daddr { %s } accept", joinPrefixes(ex6))
		}
	}
	private4, private6 := splitPrefixes(privateDestinations)
	rule("ip daddr { %s } accept", joinPrefixes(private4))
	rule("ip6 daddr { %s } accept", joinPrefixes(private6))
	rule("drop")
	b.WriteString("\t}\n")
}

func validInterfaceName(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func family(a netip.Addr) string {
	if a.Is4() || a.Is4In6() {
		return "ip"
	}
	return "ip6"
}

func splitAddrs(addrs []netip.Addr) (v4, v6 []netip.Addr) {
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		a = a.Unmap()
		if !a.IsValid() || seen[a] {
			continue
		}
		seen[a] = true
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	sort.Slice(v4, func(i, j int) bool { return v4[i].Less(v4[j]) })
	sort.Slice(v6, func(i, j int) bool { return v6[i].Less(v6[j]) })
	return v4, v6
}

// splitPrefixes separates the families and drops prefixes covered by another
// one: nftables refuses overlapping intervals in a set.
func splitPrefixes(prefixes []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range NormalizePrefixes(prefixes) {
		p = p.Masked()
		if !p.IsValid() {
			continue
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

// NormalizePrefixes masks host bits, removes invalid and duplicate entries
// and any prefix contained in another one, and sorts the result.
func NormalizePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	var masked []netip.Prefix
	for _, p := range prefixes {
		if !p.IsValid() {
			continue
		}
		masked = append(masked, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
	}
	sort.Slice(masked, func(i, j int) bool {
		if masked[i].Bits() != masked[j].Bits() {
			return masked[i].Bits() < masked[j].Bits()
		}
		return masked[i].Addr().Less(masked[j].Addr())
	})
	var result []netip.Prefix
outer:
	for _, p := range masked {
		for _, kept := range result {
			if kept.Addr().BitLen() == p.Addr().BitLen() && kept.Bits() <= p.Bits() && kept.Contains(p.Addr()) {
				continue outer
			}
		}
		result = append(result, p)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Addr().Less(result[j].Addr()) })
	return result
}

func joinAddrs(addrs []netip.Addr) string {
	parts := make([]string, len(addrs))
	for i, a := range addrs {
		parts[i] = a.String()
	}
	return strings.Join(parts, ", ")
}

func joinPrefixes(prefixes []netip.Prefix) string {
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ", ")
}
