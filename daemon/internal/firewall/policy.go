// SPDX-License-Identifier: MPL-2.0

// Package firewall renders and applies the FuzeVPN network protection as one
// nftables table. The whole table is replaced in a single nft transaction, so
// the system never sees a half-applied policy.
//
// Output chain (traffic of this computer), first match wins:
//
//  0. while WireGuard goes through the Stealth engine, unmarked packets to
//     its loopback port are dropped (StealthPort);
//  1. loopback (the systemd-resolved stub among others), packets marked by
//     the daemon itself (tunnel transport, bootstrap DNS) or belonging to a
//     connection opened from outside to this computer (its replies leave the
//     way the request came; only unicast requests received from a network
//     other than loopback, a tunnel or a local bridge, whose source is
//     routed back through the interface they arrived on, never an ICMP
//     error, see renderMarking). Block direct use of Stealth's reverse
//     paths by other traffic before allowing the private subnets of the
//     local container and VM bridges through their bridge;
//  2. once the tunnel exists, DNS (53, 853) only to the VPN DNS servers and
//     only through the tunnel, LLMNR and mDNS (5355, 5353) never outside it
//     unless local network access is allowed, whatever the options; then
//     the tunnel interface;
//  3. the API addresses (TCP 443, only for the sockets of root and of the
//     protection owner) needed to enroll before the tunnel exists;
//  4. DHCP towards private, shared (100.64.0.0/10) and broadcast
//     destinations for the accounts of the DHCP clients only, never through
//     a tunnel, and IPv6 neighbour discovery, so the physical link stays
//     usable, and before the tunnel exists NTP and NTS-KE for the accounts
//     of the time daemons only;
//  5. DNS (53, 853) outside the tunnel is dropped when the kill switch or DNS
//     protection is on. This precedes every exception below;
//  6. the VPN server endpoints, unless their whole transport carries the
//     mark (WireGuard, see EndpointsMarked) and is accepted in step 1, so
//     no other process may use the address and port of the server. Placed
//     after step 5 (and step 2), a server on port 53 never opens DNS;
//  7. local network (only when allowed, exclusion mode) and excluded ranges;
//  8. IPv6 outside the tunnel when the tunnel does not carry IPv6;
//  9. UDP outside the tunnel (WebRTC protection) when the kill switch is off;
//  10. everything else when the kill switch is on.
//
// The forward chain applies the kill switch to containers, virtual machines
// and shared connections: their traffic to public addresses must use the
// tunnel. Connections opened from the VPN side are refused in both input and
// forward directions, and the addresses of the tunnel are only reachable
// through the tunnel or from this computer.
//
// Whatever the options and the phase, the maximum segment size announced by
// TCP connections crossing a tunnel is lowered so that their packets fit in
// 1280 bytes (TunnelMSS4, TunnelMSS6): the path inside a tunnel may silently
// drop larger packets.
package firewall

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// TableName is the nftables table owned by FuzeVPN (family inet).
const TableName = "fuzevpn"

// tunnelPattern matches every FuzeVPN tunnel interface.
const tunnelPattern = "fuzevpn-*"

// TunnelMSS4 and TunnelMSS6 are the largest TCP maximum segment sizes, for
// IPv4 and IPv6, announced through the tunnel: a 1280-byte packet (the
// smallest MTU IPv6 requires of every link) less the IP header
// (20 or 40 bytes) and the TCP header (20 bytes). The interface MTU of the
// tunnel does not tell what the path behind the server carries, and a path
// that drops larger packets without an ICMP error (a PMTU black hole) stalls
// TCP after its handshake, a TLS handshake among others.
const (
	TunnelMSS4 = 1280 - 20 - 20
	TunnelMSS6 = 1280 - 40 - 20
)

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

// Bridge is a container or virtual machine bridge of this computer.
// Prefixes are its subnets, all private: the only destinations, with the
// link scope (bridgeLinkScope), accepted through it. Its name alone would
// accept every destination, and the whole traffic of this computer when a
// route sends it through the bridge.
type Bridge struct {
	Name     string
	Prefixes []netip.Prefix
}

// Endpoint is a VPN server transport address.
type Endpoint struct {
	Addr     netip.Addr
	Port     uint16
	Protocol string // "udp" or "tcp"
}

// StealthReply identifies the reverse lookup of a TCP reply to the
// Stealth engine. Source is the local IPv4 address of the physical link.
// The routing rule for this tuple must never grant an output exception.
type StealthReply struct {
	Source netip.Addr
	Entry  netip.AddrPort
}

func (s StealthReply) Valid() bool {
	dst := s.Entry.Addr()
	return s.Source.Is4() && s.Source.IsGlobalUnicast() &&
		dst.Is4() && dst.IsGlobalUnicast() && dst != s.Source && s.Entry.Port() != 0
}

func (s StealthReply) match() string {
	return fmt.Sprintf("ip saddr %s ip daddr %s tcp dport %d", s.Source, s.Entry.Addr(), s.Entry.Port())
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
	LocalBridges     []Bridge // container and VM bridges of this computer
	// WithoutReplyMarking omits the marking of incoming connections, for
	// kernels or nft versions without inet route chains or fib.
	WithoutReplyMarking bool
	// WithoutARP leaves the arp table out of the script, its removal
	// included, for kernels without ARP support in nf_tables: any mention
	// of the family would make them refuse the whole transaction.
	WithoutARP bool
	// WithoutMSSClamp leaves out the clamping of the TCP maximum segment
	// size through the tunnel (renderMSSClamp), for kernels or nft versions
	// that cannot rewrite TCP options: the protection must not be refused
	// because of it.
	WithoutMSSClamp bool
	// TunnelAddresses are the addresses of the tunnel interface. In
	// PhaseTunnel, packets to them are dropped unless they arrive through a
	// tunnel or from this computer, and so is the ARP that would tell a
	// physical network which IPv4 address the tunnel uses.
	TunnelAddresses []netip.Addr
	// TunnelDNS are the DNS servers of the VPN. In PhaseTunnel they are the
	// only DNS servers this computer may query, and only through the tunnel.
	TunnelDNS []netip.Addr
	// TimeDaemonUIDs are the accounts of the time synchronization daemons
	// (systemd-timesyncd, chrony...). In PhasePrepared they alone may reach
	// NTP and NTS-KE servers, so the clock can still be corrected before
	// the tunnel exists. Root is never accepted here.
	TimeDaemonUIDs []uint32
	// EndpointsMarked tells that the transport of the tunnel to Endpoints
	// carries Mark (both WireGuard implementations set it on every packet),
	// so no address and port exception is rendered for them. It stays false
	// for OpenVPN: with data channel offload the kernel sends the data
	// packets without the mark of the control socket.
	EndpointsMarked bool
	// APIUIDs are the accounts whose sockets may reach APIAddresses, in
	// addition to root: the API exception is not open to every process.
	APIUIDs []uint32
	// DHCPClientUIDs are the accounts of the DHCP clients (systemd-networkd,
	// dhcpcd), in addition to root (NetworkManager, dhclient): the DHCP
	// exception is not open to every process able to bind port 68 or 546.
	DHCPClientUIDs []uint32
	// StealthPort is the loopback UDP port of the Stealth engine, which
	// WireGuard uses as its endpoint (0 without it). Only packets carrying
	// Mark may reach it: both WireGuard implementations mark theirs, and
	// any other local process could otherwise have its packets carried to
	// the server without the credentials of the entries.
	StealthPort uint16
	// StealthReplies is guarded as long as the corresponding routing
	// rules can exist, including transitions through PhasePrepared.
	StealthReplies []StealthReply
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

// dhcpServers4 are the destinations of a DHCPv4 client: broadcast, and the
// server of the local network for renewals. A renewal to a server with a
// public address is refused; the client then rebinds by broadcast.
var dhcpServers4 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

// bridgeLinkScope are the destinations accepted through a local bridge
// besides its subnets: what never leaves the link. The DHCP server and the
// router advertisements of a virtual network (dnsmasq, radvd) answer the
// guests there.
var bridgeLinkScope = []netip.Prefix{
	netip.MustParsePrefix("224.0.0.0/24"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff02::/16"),
}

// dhcpServers6 are the destinations of a DHCPv6 client: the
// All_DHCP_Relay_Agents_and_Servers group and link-local servers.
var dhcpServers6 = []netip.Prefix{
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff02::1:2/128"),
}

func (p Policy) lanAllowed() bool { return p.Split == SplitExclude && p.AllowLAN }

func (p Policy) validate() error {
	if p.Phase != PhasePrepared && p.Phase != PhaseTunnel {
		return fmt.Errorf("invalid phase %q", p.Phase)
	}
	if p.Phase == PhaseTunnel && (!validInterfaceName(p.Interface) || !strings.HasPrefix(p.Interface, "fuzevpn-")) {
		return fmt.Errorf("invalid interface name")
	}
	for _, bridge := range p.LocalBridges {
		if !SafeBridgeName(bridge.Name) {
			return fmt.Errorf("invalid bridge name")
		}
		for _, prefix := range bridge.Prefixes {
			if !prefix.IsValid() || prefix.Addr().Zone() != "" || prefix.Bits() == 0 {
				return fmt.Errorf("invalid bridge subnet")
			}
		}
	}
	// Only plain addresses reach the script: a zone (fe80::1%eth0) or an
	// invalid value is refused rather than rendered.
	for _, e := range p.Endpoints {
		if !e.Addr.IsValid() || e.Addr.Zone() != "" || e.Port == 0 {
			return fmt.Errorf("invalid endpoint")
		}
	}
	for _, s := range p.StealthReplies {
		if !s.Valid() || p.Mark == 0 {
			return fmt.Errorf("invalid Stealth reverse path guard")
		}
	}
	for _, a := range p.APIAddresses {
		if !a.IsValid() || a.Zone() != "" {
			return fmt.Errorf("invalid API address")
		}
	}
	for _, uid := range p.APIUIDs {
		if uid == ^uint32(0) {
			return fmt.Errorf("invalid API account")
		}
	}
	for _, uid := range p.DHCPClientUIDs {
		if uid == ^uint32(0) {
			return fmt.Errorf("invalid DHCP client account")
		}
	}
	for _, r := range p.SplitRanges {
		if !r.IsValid() || r.Addr().Zone() != "" {
			return fmt.Errorf("invalid split range")
		}
	}
	for _, a := range p.TunnelAddresses {
		if !a.IsValid() || a.Zone() != "" {
			return fmt.Errorf("invalid tunnel address")
		}
	}
	for _, a := range p.TunnelDNS {
		if !a.IsValid() || a.Zone() != "" {
			return fmt.Errorf("invalid VPN DNS server")
		}
	}
	return nil
}

// Render returns the nft script replacing the FuzeVPN tables: the inet
// table, and the arp table that goes with it (renderARP).
func (p Policy) Render() (string, error) {
	if err := p.validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	// Declaring then deleting makes the deletion valid whether or not the
	// table exists; the new definition follows in the same transaction.
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\n", TableName, TableName)
	fmt.Fprintf(&b, "table inet %s {\n", TableName)
	p.renderTunnelAddresses(&b)
	p.renderMarking(&b)
	p.renderMSSClamp(&b)
	p.renderOutput(&b)
	p.renderInput(&b)
	if p.KillSwitch {
		p.renderForward(&b)
	}
	b.WriteString("}\n")
	p.renderARP(&b)
	return b.String(), nil
}

// renderARP keeps the IPv4 addresses of the tunnel out of the ARP of the
// physical networks. The chain tunnel_addresses only sees IP: an address of
// the tunnel is an address of this computer, and Linux answers on every
// interface the ARP request for any of its addresses (arp_ignore is 0 by
// default), an address probe (sender 0.0.0.0) included. A host of the local
// network would find the address of the tunnel by sweeping its range.
//
// A table of the arp family, replaced in the same transaction as the inet
// table: in PhaseTunnel, ARP whose target is an IPv4 address of the tunnel
// is dropped on input (no answer, no neighbour learned), and ARP that would
// name one as its sender is dropped on output. The tunnel interfaces carry
// no ARP, so no interface is excepted. In any other case the table is only
// removed.
//
// The addresses are matched in the packet itself (@nh): versions of nft
// before 0.9.3 placed "arp saddr ip" and "arp daddr ip" at the wrong
// offsets. In an Ethernet ARP packet for IPv4, which the three first
// matches select, the sender address is at byte 14 and the target address
// at byte 24.
func (p Policy) renderARP(b *strings.Builder) {
	if p.WithoutARP {
		return
	}
	fmt.Fprintf(b, "table arp %s\ndelete table arp %s\n", TableName, TableName)
	v4, _ := p.tunnelAddresses()
	if len(v4) == 0 {
		return
	}
	const ethernetIPv4 = "arp htype 1 arp hlen 6 arp plen 4"
	fmt.Fprintf(b, "table arp %s {\n", TableName)
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n")
	for _, a := range v4 {
		fmt.Fprintf(b, "\t\t%s @nh,192,32 0x%08x drop\n", ethernetIPv4, binary.BigEndian.Uint32(a.AsSlice()))
	}
	b.WriteString("\t}\n\tchain output {\n\t\ttype filter hook output priority 0; policy accept;\n")
	for _, a := range v4 {
		fmt.Fprintf(b, "\t\t%s @nh,112,32 0x%08x drop\n", ethernetIPv4, binary.BigEndian.Uint32(a.AsSlice()))
	}
	b.WriteString("\t}\n}\n")
}

// renderTunnelAddresses keeps the addresses of the tunnel out of reach of the
// physical networks (CVE-2019-14899): a host of the local network could
// otherwise route packets for them to this computer, find which address the
// tunnel uses, reach the services bound to it and inject packets into
// tunneled connections. Packets to these addresses are only accepted from a
// tunnel or from this computer (loopback), before connection tracking, so
// they never create a connection that the marking could send back outside
// the tunnel. The chain needs neither fib nor route chains: it stays in the
// policy installed without reply marking.
func (p Policy) renderTunnelAddresses(b *strings.Builder) {
	v4, v6 := p.tunnelAddresses()
	if len(v4) == 0 && len(v6) == 0 {
		return
	}
	rule := func(format string, args ...any) { fmt.Fprintf(b, "\t\t"+format+"\n", args...) }
	b.WriteString("\tchain tunnel_addresses {\n\t\ttype filter hook prerouting priority -300; policy accept;\n")
	rule(`iifname "lo" return`)
	rule(`iifname "%s" return`, tunnelPattern)
	if len(v4) > 0 {
		rule("ip daddr { %s } drop", joinAddrs(v4))
	}
	if len(v6) > 0 {
		rule("ip6 daddr { %s } drop", joinAddrs(v6))
	}
	b.WriteString("\t}\n")
}

// tunnelAddresses returns the addresses of the tunnel to protect, in
// PhaseTunnel only. Link-local and other scoped addresses are left out:
// the kernel only accepts them on their own interface.
func (p Policy) tunnelAddresses() (v4, v6 []netip.Addr) {
	if p.Phase != PhaseTunnel {
		return nil, nil
	}
	var global []netip.Addr
	for _, a := range p.TunnelAddresses {
		if a.Unmap().IsGlobalUnicast() {
			global = append(global, a)
		}
	}
	return splitAddrs(global)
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
		rule(`iifname "%s" return`, bridge.Name)
	}
	// Connections to the tunnel addresses are only accepted from the tunnel
	// (see renderTunnelAddresses): never send their replies outside it.
	tunnel4, tunnel6 := p.tunnelAddresses()
	if len(tunnel4) > 0 {
		rule("ip daddr { %s } return", joinAddrs(tunnel4))
	}
	if len(tunnel6) > 0 {
		rule("ip6 daddr { %s } return", joinAddrs(tunnel6))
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
	// On the Stealth reverse path, preserve the socket mark. An incoming
	// connection must not lend the transport mark to another socket.
	for _, s := range p.StealthReplies {
		rule("%s return", s.match())
	}
	rule("ct mark 0x%x meta mark set 0x%x", p.Mark, p.Mark)
	b.WriteString("\t}\n")
}

// renderMSSClamp lowers the maximum segment size option of the TCP SYN and
// SYN-ACK packets crossing a tunnel interface to TunnelMSS4 or TunnelMSS6,
// in both directions: the SYNs leaving through the tunnel
// (from this computer and from its containers and virtual machines) make the
// remote end send smaller segments, and the SYN-ACKs and SYNs arriving
// through it make this computer and its guests send smaller ones. A smaller
// value is left alone: "set" writes its value unconditionally in the rule
// language, and while recent kernels refuse to raise the MSS, the
// comparison before it keeps the rule from depending on that. A SYN without
// the option is left without one: the size it then implies (536 bytes) is
// smaller.
//
// The chains run at the mangle priority and whatever the options: the
// packets lost on such a path are not a matter of protection, and a tunnel
// without any of them must work too. They match every tunnel interface and
// are already there in PhasePrepared: the engine routes traffic into a new
// tunnel before it promotes the protection, and the first SYN of a
// connection opened in between, which WireGuard may also hold until its
// handshake, must leave clamped like the following ones. The MTU of the
// interface (rt mtu) is not used: it may be larger than what the path
// carries.
func (p Policy) renderMSSClamp(b *strings.Builder) {
	if p.WithoutMSSClamp {
		return
	}
	rule := func(format string, args ...any) { fmt.Fprintf(b, "\t\t"+format+"\n", args...) }
	for _, c := range []struct{ name, hook, match string }{
		{"tunnel_mss_in", "prerouting", "iifname"},
		{"tunnel_mss_out", "postrouting", "oifname"},
	} {
		fmt.Fprintf(b, "\tchain %s {\n\t\ttype filter hook %s priority -150; policy accept;\n", c.name, c.hook)
		for _, f := range []struct {
			family string
			mss    int
		}{{"ipv4", TunnelMSS4}, {"ipv6", TunnelMSS6}} {
			rule(`%s "%s" meta nfproto %s tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d`,
				c.match, tunnelPattern, f.family, f.mss, f.mss)
		}
		b.WriteString("\t}\n")
	}
}

func (p Policy) renderOutput(b *strings.Builder) {
	b.WriteString("\tchain output {\n\t\ttype filter hook output priority -5; policy accept;\n")
	rule := func(format string, args ...any) { fmt.Fprintf(b, "\t\t"+format+"\n", args...) }
	if p.StealthPort != 0 && p.Mark != 0 {
		// The replies of the engine leave from that port, not to it.
		rule(`oifname "lo" udp dport %d meta mark != 0x%x drop`, p.StealthPort, p.Mark)
	}
	rule(`oifname "lo" accept`)
	if p.Mark != 0 {
		rule("meta mark 0x%x accept", p.Mark)
	}
	// Linux checks the return path of Stealth TCP replies against a
	// dedicated route. Only marked traffic may take it directly, even
	// during setup or when an API, LAN or split exception overlaps it.
	for _, s := range p.StealthReplies {
		if p.Phase == PhaseTunnel {
			rule(`oifname != "%s" %s drop`, p.Interface, s.match())
		} else {
			rule("%s drop", s.match())
		}
	}
	for _, bridge := range p.LocalBridges {
		// Never the name alone: see Bridge.
		local4, local6 := splitPrefixes(append(append([]netip.Prefix(nil), bridgeLinkScope...), bridge.Prefixes...))
		rule(`oifname "%s" ip daddr { %s } accept`, bridge.Name, joinPrefixes(local4))
		rule(`oifname "%s" ip6 daddr { %s } accept`, bridge.Name, joinPrefixes(local6))
	}
	if p.Phase == PhaseTunnel {
		p.renderTunnelDNS(b)
		rule(`oifname "%s" accept`, p.Interface)
	}
	// Only the sockets of the accounts running the clients (the protection
	// owner, root) may use the API exception: an address given by a lying
	// DNS server must not open a way out for the non-root services and the
	// other accounts of the computer. The match is on the account, not on
	// the program: other applications of the owner, and the services
	// running as root, still match.
	uids := joinUIDs(p.APIUIDs)
	v4, v6 := splitAddrs(p.APIAddresses)
	if len(v4) > 0 {
		rule("meta skuid { %s } ip daddr { %s } tcp dport 443 accept", uids, joinAddrs(v4))
	}
	if len(v6) > 0 {
		rule("meta skuid { %s } ip6 daddr { %s } tcp dport 443 accept", uids, joinAddrs(v6))
	}
	dhcp4, _ := splitPrefixes(dhcpServers4)
	_, dhcp6 := splitPrefixes(dhcpServers6)
	// For the accounts of the DHCP clients only, and never through a tunnel:
	// where unprivileged processes may bind low ports
	// (net.ipv4.ip_unprivileged_port_start, lowered for rootless containers),
	// any process could otherwise exchange UDP with these destinations from
	// port 68 or 546. The first messages of a client leave by a packet
	// socket, which nftables does not see; this is for its renewals.
	dhcpUIDs := joinUIDs(p.DHCPClientUIDs)
	rule(`oifname != "%s" meta skuid { %s } ip daddr { %s } udp sport 68 udp dport 67 accept`, tunnelPattern, dhcpUIDs, joinPrefixes(dhcp4))
	rule(`oifname != "%s" meta skuid { %s } ip6 daddr { %s } udp sport 546 udp dport 547 accept`, tunnelPattern, dhcpUIDs, joinPrefixes(dhcp6))
	rule("icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept")
	if uids := p.timeDaemonUIDs(); p.Phase == PhasePrepared && uids != "" {
		// The tunnel handshake, the TLS of the API and the OpenVPN
		// certificates depend on the clock, and only the tunnel could
		// otherwise bring it back: let the time daemons alone reach NTP and
		// NTS-KE (TCP 4460) servers.
		rule("meta skuid { %s } udp dport 123 accept", uids)
		rule("meta skuid { %s } tcp dport 4460 accept", uids)
	}

	if p.KillSwitch || p.DNSProtection {
		rule("udp dport { 53, 853 } drop")
		rule("tcp dport { 53, 853 } drop")
	}

	if p.Mark == 0 || !p.EndpointsMarked {
		// When its packets do not all carry the mark, the transport of the
		// tunnel cannot be told from other traffic: allow the server
		// address and port, after the DNS block (and in the tunnel phase
		// after the DNS restriction) so that a server on port 53 does not
		// open DNS.
		for _, e := range p.Endpoints {
			proto := "udp"
			if e.Protocol == "tcp" {
				proto = "tcp"
			}
			rule("%s daddr %s %s dport %d accept", family(e.Addr), e.Addr.Unmap(), proto, e.Port)
		}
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

// renderTunnelDNS restricts name resolution once the tunnel exists, whatever
// the options: DNS (53, 853) only to the VPN DNS servers and only through the
// tunnel. netconf.DNS removes the routing domains and the DNS default route
// of the other links in systemd-resolved, but the links of systemd-networkd
// refuse (LinkBusy) and NetworkManager can restore its domains until the next
// check (a search domain announced by the network wins over the "~." of the
// tunnel): resolved may then still send queries to the resolvers of the
// physical network, bound to its interface. These rules drop them (defence
// in depth). LLMNR (5355) and mDNS (5353) never leave outside the tunnel
// either, unless local network access is allowed: they only resolve the
// names of the local network. The stub of systemd-resolved (loopback), the
// bootstrap resolution of the daemon (marked) and the subnets of the local
// bridges are accepted before these rules.
func (p Policy) renderTunnelDNS(b *strings.Builder) {
	rule := func(format string, args ...any) { fmt.Fprintf(b, "\t\t"+format+"\n", args...) }
	rule(`oifname != "%s" udp dport { 53, 853 } drop`, p.Interface)
	rule(`oifname != "%s" tcp dport { 53, 853 } drop`, p.Interface)
	dns4, dns6 := splitAddrs(p.TunnelDNS)
	for _, proto := range []string{"udp", "tcp"} {
		if len(dns4) > 0 {
			rule("ip daddr != { %s } %s dport { 53, 853 } drop", joinAddrs(dns4), proto)
		} else {
			rule("meta nfproto ipv4 %s dport { 53, 853 } drop", proto)
		}
		if len(dns6) > 0 {
			rule("ip6 daddr != { %s } %s dport { 53, 853 } drop", joinAddrs(dns6), proto)
		} else {
			rule("meta nfproto ipv6 %s dport { 53, 853 } drop", proto)
		}
	}
	if !p.lanAllowed() {
		rule(`oifname != "%s" udp dport { 5353, 5355 } drop`, p.Interface)
		rule(`oifname != "%s" tcp dport 5355 drop`, p.Interface)
	}
}

// timeDaemonUIDs returns the sorted accounts of the time daemons as the body
// of an nft set, without root, or "" when there is none.
func (p Policy) timeDaemonUIDs() string {
	var uids []uint32
	for _, uid := range p.TimeDaemonUIDs {
		if uid != 0 {
			uids = append(uids, uid)
		}
	}
	return uidSet(uids)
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

// SafeBridgeName reports whether a local bridge can be named in the policy:
// at most 15 characters among letters, digits, "-", "_", "." and "@", which
// are inert inside an nft quoted string ("*" would be a wildcard, a quote
// would end the string), and not a FuzeVPN tunnel. Linux accepts other
// names; their bridge is left out of the policy rather than the whole
// policy refused.
func SafeBridgeName(name string) bool {
	if name == "" || len(name) > 15 || strings.HasPrefix(strings.ToLower(name), "fuzevpn-") {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '-' || r == '_' || r == '.' || r == '@') {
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

// joinUIDs lists root and uids, sorted and without duplicates.
func joinUIDs(uids []uint32) string {
	return uidSet(append([]uint32{0}, uids...))
}

// uidSet lists uids sorted and without duplicates as the body of an nft
// set, or "" when there is none.
func uidSet(uids []uint32) string {
	all := append([]uint32(nil), uids...)
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	parts := make([]string, 0, len(all))
	for i, uid := range all {
		if i > 0 && uid == all[i-1] {
			continue
		}
		parts = append(parts, strconv.FormatUint(uint64(uid), 10))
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
