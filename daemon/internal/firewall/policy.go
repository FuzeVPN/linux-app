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
//     error, see renderMarking); then the private subnets of the local
//     container and VM bridges through their bridge;
//  2. as long as a tunnel holds the routes, IPv6 that it does not carry is
//     refused with an answer; once it is the one of the protection, DNS
//     (53, 853) only to the VPN DNS servers and only through the tunnel,
//     LLMNR and mDNS (5355, 5353) never outside it unless local network
//     access is allowed, whatever the options; then the tunnel interface;
//  3. before the tunnel exists, or while its routes leave the API outside
//     (APIDirect), the API addresses needed to enroll (TCP 443, only for the
//     sockets of root and of the protection owner);
//  4. DHCP towards private, shared (100.64.0.0/10) and broadcast
//     destinations for the accounts of the DHCP clients only, never through
//     a tunnel, the answers of the DHCP servers of this computer to the
//     clients of a connection it shares, and IPv6 neighbour discovery, so the
//     physical link stays usable, and before the tunnel exists NTP and NTS-KE
//     for the accounts of the time daemons only;
//  5. DNS (53, 853) outside the tunnel is dropped when the kill switch or DNS
//     protection is on. This precedes every exception below;
//  6. the VPN server endpoints, unless their whole transport carries the
//     mark (WireGuard, see EndpointsMarked) and is accepted in step 1, so
//     no other process may use the address and port of the server. Placed
//     after step 5 (and step 2), a server on port 53 never opens DNS;
//  7. local network (only when allowed, exclusion mode) and excluded ranges;
//  8. what belongs to the tunnel, sent from a physical address that has a
//     direct route for its strict reverse path filter (ReturnGuard);
//  9. IPv6 outside the tunnel when the tunnel does not carry IPv6;
//  10. UDP outside the tunnel (WebRTC protection) when the kill switch is off;
//  11. everything else when the kill switch is on.
//
// In inclusion mode, steps 9 to 11 do not apply: with the kill switch, the
// listed ranges alone are dropped outside the tunnel.
//
// The forward chain applies the DNS block (kill switch or DNS protection) and
// the kill switch to containers, virtual machines and shared connections:
// with the kill switch, their traffic to public addresses must use the
// tunnel (renderForward). Whatever the options, connections opened from the
// VPN side are refused in both input and forward directions, and the
// addresses of the tunnel are only reachable through the tunnel or from this
// computer.
//
// Whatever the options and the phase, the maximum segment size announced by
// TCP connections crossing a tunnel is lowered so that their packets fit in
// 1280 bytes (TunnelMSS4, TunnelMSS6): the path inside a tunnel may silently
// drop larger packets.
package firewall

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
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

// UplinkBridge is a bridge through which this computer reaches a network: a
// physical port is attached to it, or a route leads outside through it. The
// virtual machines attached to it are hosts of that network. MAC is the
// address of the bridge itself, by which its hosts send this computer the
// packets it routes.
type UplinkBridge struct {
	Name string
	MAC  string
}

// Flow is a TCP connection or a connected UDP socket of this computer.
type Flow struct {
	Local, Remote netip.AddrPort
}

func (f Flow) valid() bool {
	for _, end := range []netip.AddrPort{f.Local, f.Remote} {
		if !end.Addr().IsValid() || end.Addr().Zone() != "" || end.Port() == 0 {
			return false
		}
	}
	return f.Local.Addr().Unmap().BitLen() == f.Remote.Addr().Unmap().BitLen()
}

// OpenFlows are the connections this computer already had when connection
// tracking may not have followed them: before the table was installed, or,
// for UDP, once their entry expired. Tracking then takes the first packet it
// sees for the one that opened the connection, whoever sends it. The sockets
// tell what it cannot (see renderMarking).
type OpenFlows struct {
	// InboundTCP are the connections received by a listening port of this
	// computer, OutboundTCP and OutboundUDP those it opened itself.
	InboundTCP, OutboundTCP, OutboundUDP []Flow
	// UDPKnown tells that OutboundUDP holds every connected UDP socket.
	// While it is false, no UDP packet marks a connection, except towards a
	// published port.
	UDPKnown bool
	// UDPUnread tells that the sockets could not be read at all: whatever UDP
	// connection is already marked, except towards a published port, may be
	// one this computer opened, and loses its mark.
	UDPUnread bool
}

// Endpoint is a VPN server transport address.
type Endpoint struct {
	Addr     netip.Addr
	Port     uint16
	Protocol string // "udp" or "tcp"
}

// ReturnGuard is the traffic the routing would let out of the tunnel for the
// sake of a strict reverse path filter: each source, a physical IPv4 address of
// this computer, has a route outside for UID 0. Unmarked packets from a source
// to the destinations, or to any address when there are none, belong to the
// tunnel and are dropped.
type ReturnGuard struct {
	Sources      []netip.Addr
	Destinations []netip.Prefix
}

// Union covers the traffic of both guards.
func (g ReturnGuard) Union(other ReturnGuard) ReturnGuard {
	if len(g.Sources) == 0 {
		return other
	}
	if len(other.Sources) == 0 {
		return g
	}
	union := ReturnGuard{Sources: append(append([]netip.Addr(nil), g.Sources...), other.Sources...)}
	if len(g.Destinations) > 0 && len(other.Destinations) > 0 {
		union.Destinations = append(append([]netip.Prefix(nil), g.Destinations...), other.Destinations...)
	}
	return union.normalized()
}

// Equal reports whether both guards cover the same traffic.
func (g ReturnGuard) Equal(other ReturnGuard) bool {
	g, other = g.normalized(), other.normalized()
	return slices.Equal(g.Sources, other.Sources) && slices.Equal(g.Destinations, other.Destinations)
}

func (g ReturnGuard) normalized() ReturnGuard {
	sources, _ := splitAddrs(g.Sources)
	return ReturnGuard{Sources: sources, Destinations: NormalizePrefixes(g.Destinations)}
}

// Policy is everything the rendered table depends on.
type Policy struct {
	Phase            Phase
	KillSwitch       bool
	DNSProtection    bool
	WebRTCProtection bool
	// Interface is the tunnel that holds the routes, whatever the phase: it
	// stays while a connection of the other protocol is prepared. It is
	// accepted in PhaseTunnel only. TunnelIPv6 tells that it carries IPv6.
	Interface    string
	TunnelIPv6   bool
	Endpoints    []Endpoint
	APIAddresses []netip.Addr
	Mark         uint32
	Split        SplitMode
	SplitRanges  []netip.Prefix
	AllowLAN     bool     // only honoured with SplitExclude
	LocalBridges []Bridge // container and VM bridges of this computer
	// UplinkBridges are the other bridges. Only the frames they carry
	// between their own hosts are accepted, never what this computer sends
	// or routes through them.
	UplinkBridges []UplinkBridge
	// OpenFlows are the connections the marking of incoming ones must not
	// mistake, in both directions.
	OpenFlows OpenFlows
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
	// WithoutReject drops the IPv6 a tunnel does not carry instead of
	// answering, for kernels without the nftables reject statement.
	WithoutReject bool
	// TunnelAddresses are the addresses of the tunnel interface, as long as it
	// may hold them, whatever the phase: a tunnel stays while a connection of
	// the other protocol is prepared. Packets to them are dropped unless they
	// arrive through a tunnel or from this computer, and so is the ARP that
	// would tell a physical network which IPv4 address the tunnel uses.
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
	// UnmarkedEndpoints are servers whose tunnel still runs while the
	// protection already belongs to a protocol that marks its transport:
	// OpenVPN, until the WireGuard connection being prepared replaces it.
	// Their address and port stay an exception whatever EndpointsMarked is.
	UnmarkedEndpoints []Endpoint
	// MarkedEndpoints are the opposite case: the server of a WireGuard tunnel
	// that runs until the OpenVPN connection being prepared replaces it. Like
	// StealthEntries, no exception is rendered for them.
	MarkedEndpoints []Endpoint
	// APIUIDs are the accounts whose sockets may reach APIAddresses, in
	// addition to root: the API exception is not open to every process.
	APIUIDs []uint32
	// APIDirect keeps the exception of APIAddresses in PhaseTunnel: the
	// routes of the tunnel leave the API outside it, and the options block
	// what is outside.
	APIDirect bool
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
	// StealthEntries are the TCP addresses the Stealth engine connects to.
	// Like Endpoints, their IPv6 answers must pass the reverse path filter of
	// the system (renderMarking); no exception is rendered for them.
	StealthEntries []netip.AddrPort
	// ReturnGuard is rendered as long as the routing rules it stands for can
	// exist, whatever the phase.
	ReturnGuard ReturnGuard
	// SharedInterfaces are the interfaces, other than the local bridges, of
	// the networks this computer may serve: they hold a private address and
	// no route leaves by them. DHCPServerUIDs are the accounts of its DHCP
	// servers, in addition to root, which may answer the clients there.
	SharedInterfaces []string
	DHCPServerUIDs   []uint32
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

// dhcpClients4 are the destinations of a DHCPv4 server: broadcast, and the
// private address it gives a client.
var dhcpClients4 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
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
	if (p.Phase == PhaseTunnel || p.Interface != "") && (!validInterfaceName(p.Interface) || !strings.HasPrefix(p.Interface, "fuzevpn-")) {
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
	for _, bridge := range p.UplinkBridges {
		if !SafeBridgeName(bridge.Name) {
			return fmt.Errorf("invalid bridge name")
		}
		if mac, err := net.ParseMAC(bridge.MAC); err != nil || len(mac) != 6 || mac.String() != bridge.MAC {
			return fmt.Errorf("invalid bridge address")
		}
	}
	for _, set := range p.OpenFlows.sets() {
		for _, flow := range set.flows {
			if !flow.valid() {
				return fmt.Errorf("invalid open connection")
			}
		}
	}
	// Only plain addresses reach the script: a zone (fe80::1%eth0) or an
	// invalid value is refused rather than rendered.
	for _, e := range slices.Concat(p.Endpoints, p.UnmarkedEndpoints, p.MarkedEndpoints) {
		if !e.Addr.IsValid() || e.Addr.Zone() != "" || e.Port == 0 {
			return fmt.Errorf("invalid endpoint")
		}
	}
	for _, e := range p.StealthEntries {
		if !e.Addr().IsValid() || e.Addr().Zone() != "" || e.Port() == 0 {
			return fmt.Errorf("invalid Stealth entry")
		}
	}
	for _, a := range p.ReturnGuard.Sources {
		if !a.Is4() || a.IsUnspecified() {
			return fmt.Errorf("invalid physical address")
		}
	}
	for _, r := range p.ReturnGuard.Destinations {
		if !r.IsValid() || r.Addr().Zone() != "" {
			return fmt.Errorf("invalid guarded range")
		}
	}
	for _, name := range p.SharedInterfaces {
		if !SafeBridgeName(name) {
			return fmt.Errorf("invalid shared interface name")
		}
	}
	for _, uid := range p.DHCPServerUIDs {
		if uid == ^uint32(0) {
			return fmt.Errorf("invalid DHCP server account")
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
	p.renderForward(&b)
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
// table: ARP whose target is an IPv4 address of the tunnel is dropped on
// input (no answer, no neighbour learned), and ARP that would name one as its
// sender is dropped on output. The tunnel interfaces carry no ARP, so no
// interface is excepted. Without such an address the table is only removed.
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

// tunnelAddresses returns the addresses of the tunnel to protect. Link-local
// and other scoped addresses are left out: the kernel only accepts them on
// their own interface.
func (p Policy) tunnelAddresses() (v4, v6 []netip.Addr) {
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
//
// Connections this computer opens are not marked. Connection tracking alone
// does not tell them apart: it starts with the table when nothing else uses
// it, and forgets an idle UDP flow, then takes the next packet for an opening
// even when it is the answer of a server. A packet is therefore a candidate
// only when something else shows that the connection comes from outside:
//
//   - TCP: its opening packet (SYN alone), or a connection a listening
//     socket had already received when the table was last applied
//     (OpenFlows.InboundTCP);
//   - UDP, which has no opening packet: any flow but those of the sockets
//     already connected at that time (OpenFlows.OutboundUDP), which also lose
//     the mark they already have: a protection that let them out may have
//     taken the answer of their server for an opening. A service with one
//     connected socket for each client cannot be told from them. What remains
//     is a client that never connected its socket and was already open;
//   - a published port (ct status dnat), whose service is in another network
//     namespace: tracking had to follow it from the start to translate it.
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
//
// The strict reverse path filter firewalld applies to IPv6 (priority 10)
// also looks the source up with the mark of the packet: without it, the
// route back is the tunnel and the first packet of an incoming connection is
// dropped, and so are the neighbour advertisement of a client of the local
// network and the answers of the VPN server or Stealth entry the tunnel goes
// through. They carry the mark during that check only (priorities 9 and 11),
// after the other software has read it, and only when they carry none.
func (p Policy) renderMarking(b *strings.Builder) {
	if p.Mark == 0 || p.WithoutReplyMarking {
		return
	}
	rule := func(format string, args ...any) { fmt.Fprintf(b, "\t\t"+format+"\n", args...) }
	// flows renders one rule for each family that has connections in the
	// set name. The sets name the remote end first, as the received packets.
	const received, sent = "%[1]s saddr . %[2]s sport . %[1]s daddr . %[2]s dport", "%[1]s daddr . %[2]s dport . %[1]s saddr . %[2]s sport"
	flows := func(prefix, name, protocol, packet, verdict string) {
		for _, set := range p.OpenFlows.sets() {
			if set.name != name {
				continue
			}
			v4, v6 := set.elements()
			if len(v4) > 0 {
				rule(prefix+packet+" @%[3]s4 %[4]s", "ip", protocol, name, verdict)
			}
			if len(v6) > 0 {
				rule(prefix+packet+" @%[3]s6 %[4]s", "ip6", protocol, name, verdict)
			}
		}
	}
	p.OpenFlows.render(b)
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
	// The connections of this computer first, whatever comes in on them: a
	// SYN sent again on one of them is not an opening either.
	flows("", "outbound_tcp", "tcp", received, "return")
	flows("", "outbound_udp", "udp", received, "return")
	rule("ct status dnat goto mark_incoming")
	if !p.OpenFlows.UDPKnown {
		rule("meta l4proto udp return")
	}
	flows("", "inbound_tcp", "tcp", received, "goto mark_incoming")
	rule("tcp flags & (fin | syn | rst | ack) != syn return")
	rule("goto mark_incoming")
	b.WriteString("\t}\n")
	b.WriteString("\tchain mark_incoming {\n")
	// Keep the "oif exists" spelling: recent nft lists it as "check
	// exists", which older versions do not parse.
	rule("meta mark 0x0 meta pkttype host ct state new,established ct direction original "+
		"ct mark != 0x%x fib daddr type local "+
		"meta mark set 0x%x fib saddr . mark . iif oif exists ct mark set 0x%x meta mark set 0x0",
		p.Mark, p.Mark, p.Mark)
	// The check failed: remove the provisional mark.
	rule("ct mark != 0x%x meta mark 0x%x meta mark set 0x0", p.Mark, p.Mark)
	b.WriteString("\t}\n")
	for _, c := range []struct {
		name              string
		priority          int
		carried, assigned uint32
	}{{"rpfilter_mark", 9, 0, p.Mark}, {"rpfilter_unmark", 11, p.Mark, 0}} {
		fmt.Fprintf(b, "\tchain %s {\n\t\ttype filter hook prerouting priority %d; policy accept;\n", c.name, c.priority)
		rule("meta nfproto ipv6 ct state new ct direction original ct mark 0x%x meta mark 0x%x meta mark set 0x%x", p.Mark, c.carried, c.assigned)
		rule(`iifname != "%s" icmpv6 type nd-neighbor-advert meta mark 0x%x meta mark set 0x%x`, tunnelPattern, c.carried, c.assigned)
		for _, answer := range p.transportAnswers6() {
			rule(`iifname != "%s" %s meta mark 0x%x meta mark set 0x%x`, tunnelPattern, answer, c.carried, c.assigned)
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("\tchain mark_replies {\n\t\ttype route hook output priority -150; policy accept;\n")
	// This computer may speak first on a connection it had received. When
	// tracking starts with that packet, it takes this computer for the one
	// that opened the connection, and no packet of the client would be a
	// candidate any more. When it already followed the connection (another
	// firewall), the packet is a reply; what this computer opened itself is
	// not. A SYN-ACK proves nothing: a container or virtual machine may have
	// forged the source of the SYN it answers.
	for _, packet := range []string{"ct state new ", "ct state established ct direction reply tcp flags & syn == 0x0 "} {
		flows(`oifname != "lo" `+packet, "inbound_tcp", "tcp", sent, fmt.Sprintf("ct mark set 0x%x", p.Mark))
	}
	// Before any packet leaves with it, the connections this computer opened
	// itself lose the mark they already have. Only ours: another program may
	// use the other values.
	marked := fmt.Sprintf("ct mark 0x%x ", p.Mark)
	flows(marked, "outbound_udp", "udp", sent, "ct mark set 0x0")
	if p.OpenFlows.UDPUnread {
		rule(marked + "meta l4proto udp ct status & dnat != dnat ct mark set 0x0")
	}
	rule("ct mark 0x%x meta mark set 0x%x", p.Mark, p.Mark)
	b.WriteString("\t}\n")
}

// transportAnswers6 matches what the far ends of the tunnel transport send this
// computer over IPv6.
func (p Policy) transportAnswers6() []string {
	var matches []string
	add := func(a netip.Addr, protocol string, port uint16) {
		match := fmt.Sprintf("ip6 saddr %s %s sport %d", a, protocol, port)
		if a.Is6() && !a.Is4In6() && !slices.Contains(matches, match) {
			matches = append(matches, match)
		}
	}
	for _, e := range slices.Concat(p.Endpoints, p.UnmarkedEndpoints, p.MarkedEndpoints) {
		add(e.Addr, e.Protocol, e.Port)
	}
	for _, e := range p.StealthEntries {
		add(e.Addr(), "tcp", e.Port())
	}
	return matches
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
	// Before the DNS rules of the tunnel, which drop without an answer, and
	// before the tunnel is accepted.
	p.renderRefusedIPv6(b)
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
	//
	// Once the tunnel exists the API is reached through it: a socket bound to
	// the physical interface must not keep a way out, unless it is the only
	// one (APIDirect).
	if p.Phase == PhasePrepared || p.APIDirect {
		uids := joinUIDs(p.APIUIDs)
		v4, v6 := splitAddrs(p.APIAddresses)
		if len(v4) > 0 {
			rule("meta skuid { %s } ip daddr { %s } tcp dport 443 accept", uids, joinAddrs(v4))
		}
		if len(v6) > 0 {
			rule("meta skuid { %s } ip6 daddr { %s } tcp dport 443 accept", uids, joinAddrs(v6))
		}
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
	if len(p.SharedInterfaces) > 0 {
		// The offers of this computer to the clients of a connection it
		// shares, which hold no address yet: no request of theirs is
		// marked (renderMarking), and nothing else lets the answers out.
		clients4, _ := splitPrefixes(dhcpClients4)
		rule(`oifname { "%s" } meta skuid { %s } ip daddr { %s } udp sport 67 udp dport 68 accept`,
			strings.Join(p.SharedInterfaces, `", "`), joinUIDs(p.DHCPServerUIDs), joinPrefixes(clients4))
	}
	rule("icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept")
	// The answers to the multicast querier of the network: without them, a
	// switch that filters multicast soon stops forwarding the neighbour
	// solicitations for this computer, and nothing outside can open a
	// connection to it any more. They list the groups of the interface they
	// leave by, and a hop limit of 1 keeps them on the link.
	rule(`oifname != "%s" ip6 hoplimit 1 icmpv6 type { mld-listener-report, mld-listener-done, mld2-listener-report } accept`, tunnelPattern)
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

	// When its packets do not all carry the mark, the transport of the
	// tunnel cannot be told from other traffic: allow the server address
	// and port, after the DNS block (and in the tunnel phase after the DNS
	// restriction) so that a server on port 53 does not open DNS.
	unmarked := p.UnmarkedEndpoints
	if p.Mark == 0 || !p.EndpointsMarked {
		unmarked = slices.Concat(p.Endpoints, unmarked)
	}
	for _, e := range unmarked {
		proto := "udp"
		if e.Protocol == "tcp" {
			proto = "tcp"
		}
		rule("%s daddr %s %s dport %d accept", family(e.Addr), e.Addr.Unmap(), proto, e.Port)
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

	// After every exception that may leave directly, whatever the options: the
	// rest took the route of the reverse path filter instead of the tunnel.
	if guard := p.ReturnGuard.normalized(); len(guard.Sources) > 0 {
		if ranges, _ := splitPrefixes(guard.Destinations); len(guard.Destinations) == 0 {
			rule("ip saddr { %s } drop", joinAddrs(guard.Sources))
		} else if len(ranges) > 0 {
			rule("ip saddr { %s } ip daddr { %s } drop", joinAddrs(guard.Sources), joinPrefixes(ranges))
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

	if p.Phase != PhaseTunnel || !p.TunnelIPv6 {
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

// refusesIPv6 reports whether the routes lead to a tunnel without IPv6.
func (p Policy) refusesIPv6() bool { return p.Interface != "" && !p.TunnelIPv6 }

// renderRefusedIPv6 refuses, whatever the options and the phase, the IPv6 the
// routing leads to a tunnel that carries only IPv4. An answer rather than
// silence: a program that tried IPv6 goes on with IPv4 at once. Of the ICMPv6
// codes, a UDP socket is told of a prohibition; it is never told that there is
// no route.
func (p Policy) renderRefusedIPv6(b *strings.Builder) {
	if !p.refusesIPv6() {
		return
	}
	tcp, other := "reject with tcp reset", "reject with icmpv6 type admin-prohibited"
	if p.WithoutReject {
		tcp, other = "drop", "drop"
	}
	fmt.Fprintf(b, "\t\toifname \"%s\" meta nfproto ipv6 meta l4proto tcp %s\n", p.Interface, tcp)
	fmt.Fprintf(b, "\t\toifname \"%s\" meta nfproto ipv6 %s\n", p.Interface, other)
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

// renderForward filters forwarded traffic (containers, virtual machines,
// connection sharing), first match wins:
//
//  1. connections opened from outside to a published port, and their replies;
//  2. traffic that stays on one bridge. It only comes here with
//     br_netfilter, or translated from a service address to another guest of
//     the bridge. Through an uplink bridge, only the frames it carries for its
//     own hosts: what this computer routes back through it (its MAC address
//     is then the destination) leaves the computer;
//  3. IPv6 a tunnel does not carry is refused, whatever the options;
//  4. once the tunnel exists, what leaves through it;
//  5. replies coming from the VPN side; everything else from there is refused,
//     whatever the options: the ports published by containers and virtual
//     machines are redirected before the input chain, which never sees them;
//  6. with the kill switch or DNS protection, DNS (53, 853) is dropped, except
//     towards the subnets of the local bridges, which it does not leave;
//  7. with the kill switch, public destinations are dropped; private ones
//     (other containers, the local network) and the excluded ranges are
//     reached directly. In inclusion mode, the listed ranges alone are
//     dropped.
func (p Policy) renderForward(b *strings.Builder) {
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority -5; policy accept;\n")
	defer b.WriteString("\t}\n")
	rule := func(format string, args ...any) { fmt.Fprintf(b, "\t\t"+format+"\n", args...) }
	if p.Mark != 0 {
		rule("ct mark 0x%x accept", p.Mark)
	}
	for _, bridge := range p.LocalBridges {
		rule(`iifname "%s" oifname "%s" accept`, bridge.Name, bridge.Name)
	}
	for _, bridge := range p.UplinkBridges {
		rule(`iifname "%s" oifname "%s" ether daddr != %s accept`, bridge.Name, bridge.Name, bridge.MAC)
	}
	// Before the tunnel is accepted (step 3).
	p.renderRefusedIPv6(b)
	if p.Phase == PhaseTunnel {
		rule(`oifname "%s" accept`, p.Interface)
	}
	rule(`iifname "%s" ct state established,related accept`, tunnelPattern)
	rule(`iifname "%s" drop`, tunnelPattern)
	if p.KillSwitch || p.DNSProtection {
		for _, bridge := range p.LocalBridges {
			local4, local6 := splitPrefixes(bridge.Prefixes)
			if len(local4) > 0 {
				rule(`oifname "%s" ip daddr { %s } accept`, bridge.Name, joinPrefixes(local4))
			}
			if len(local6) > 0 {
				rule(`oifname "%s" ip6 daddr { %s } accept`, bridge.Name, joinPrefixes(local6))
			}
		}
		rule("udp dport { 53, 853 } drop")
		rule("tcp dport { 53, 853 } drop")
	}
	if !p.KillSwitch {
		return
	}
	if p.Split == SplitInclude {
		in4, in6 := splitPrefixes(p.SplitRanges)
		if len(in4) > 0 {
			rule("ip daddr { %s } drop", joinPrefixes(in4))
		}
		if len(in6) > 0 {
			rule("ip6 daddr { %s } drop", joinPrefixes(in6))
		}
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
}

// flowSet is one list of OpenFlows with the name of its nft sets, one for
// each family (name4, name6).
type flowSet struct {
	name  string
	flows []Flow
}

func (o OpenFlows) sets() []flowSet {
	return []flowSet{{"inbound_tcp", o.InboundTCP}, {"outbound_tcp", o.OutboundTCP}, {"outbound_udp", o.OutboundUDP}}
}

// elements returns the connections of each family as nft writes the packets
// received in them: remote address and port, then local address and port.
func (f flowSet) elements() (v4, v6 []string) {
	seen := map[Flow]bool{}
	for _, flow := range f.flows {
		flow.Local = netip.AddrPortFrom(flow.Local.Addr().Unmap(), flow.Local.Port())
		flow.Remote = netip.AddrPortFrom(flow.Remote.Addr().Unmap(), flow.Remote.Port())
		if seen[flow] {
			continue
		}
		seen[flow] = true
		element := fmt.Sprintf("%s . %d . %s . %d", flow.Remote.Addr(), flow.Remote.Port(), flow.Local.Addr(), flow.Local.Port())
		if flow.Local.Addr().Is4() {
			v4 = append(v4, element)
		} else {
			v6 = append(v6, element)
		}
	}
	return v4, v6
}

// render declares the sets that have elements.
func (o OpenFlows) render(b *strings.Builder) {
	for _, set := range o.sets() {
		v4, v6 := set.elements()
		for _, f := range []struct {
			suffix, address string
			elements        []string
		}{{"4", "ipv4_addr", v4}, {"6", "ipv6_addr", v6}} {
			if len(f.elements) > 0 {
				fmt.Fprintf(b, "\tset %s%s {\n\t\ttype %s . inet_service . %s . inet_service\n\t\telements = { %s }\n\t}\n",
					set.name, f.suffix, f.address, f.address, strings.Join(f.elements, ", "))
			}
		}
	}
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
