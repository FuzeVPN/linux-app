// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
)

// maxOpenFlows bounds each list of OpenFlows, all rendered in the table.
const maxOpenFlows = 4096

// OpenFlows reads the connections of this computer from the kernel
// (sock_diag). known are the received connections of an earlier reading: they
// stay so while they live, even when their service no longer listens.
//
// A list of received connections that is too long is cut: their replies then
// follow the tunnel. The list of connected UDP sockets must be complete, so
// one that cannot be read or is too long is reported as unknown.
func OpenFlows(known []firewall.Flow) (firewall.OpenFlows, error) {
	open, err := OpenTCPFlows(known)
	if err != nil {
		return open, err
	}
	udp, err := diagnose(netlink.SocketDiagUDP)
	if err != nil {
		return open, fmt.Errorf("UDP sockets: %w", err)
	}
	connected := udpFlows(udp)
	if len(connected) > maxOpenFlows {
		return open, fmt.Errorf("%d connected UDP sockets", len(connected))
	}
	open.OutboundUDP, open.UDPKnown = connected, true
	return open, nil
}

// OpenTCPFlows is OpenFlows for the TCP connections alone.
func OpenTCPFlows(known []firewall.Flow) (firewall.OpenFlows, error) {
	open := firewall.OpenFlows{InboundTCP: known}
	tcp, err := diagnose(netlink.SocketDiagTCP)
	if err != nil {
		return open, fmt.Errorf("TCP sockets: %w", err)
	}
	outside, err := outsideAddresses()
	if err != nil {
		return open, err
	}
	inbound, outbound := tcpFlows(tcp, known, outside)
	if len(inbound) > maxOpenFlows || len(outbound) > maxOpenFlows {
		slog.Warn("too many open TCP connections for the protection to follow them all", "received", len(inbound), "opened", len(outbound))
	}
	open.InboundTCP = inbound[:min(len(inbound), maxOpenFlows)]
	open.OutboundTCP = outbound[:min(len(outbound), maxOpenFlows)]
	return open, nil
}

// outsideAddresses returns the addresses of this computer, those of the
// FuzeVPN tunnels excepted.
func outsideAddresses() (map[netip.Addr]bool, error) {
	links, err := Dump(netlink.LinkList)
	if err != nil {
		return nil, fmt.Errorf("interface list: %w", err)
	}
	tunnels := map[int]bool{}
	for _, link := range links {
		if strings.HasPrefix(link.Attrs().Name, tunnelNamePrefix) {
			tunnels[link.Attrs().Index] = true
		}
	}
	addrs, err := Dump(func() ([]netlink.Addr, error) { return netlink.AddrList(nil, unix.AF_UNSPEC) })
	if err != nil {
		return nil, fmt.Errorf("address list: %w", err)
	}
	outside := map[netip.Addr]bool{}
	for _, addr := range addrs {
		if addr.IPNet == nil || tunnels[addr.LinkIndex] {
			continue
		}
		if ip, ok := netip.AddrFromSlice(addr.IPNet.IP); ok {
			outside[ip.Unmap()] = true
		}
	}
	return outside, nil
}

func diagnose(read func(family uint8) ([]*netlink.Socket, error)) ([]*netlink.Socket, error) {
	var sockets []*netlink.Socket
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		found, err := read(family)
		if err != nil {
			return nil, err
		}
		sockets = append(sockets, found...)
	}
	return sockets, nil
}

// tcpFlows separates the connections received by a listening socket from
// those this computer opened. A program may also open connections from the
// port it listens on (Syncthing and libp2p do, to cross NATs): the remote end
// is then a service too, with a port below 1024 or the same as the local one.
// Such a connection counts as opened here: taken for a received one, it
// would stay outside the tunnel. So does one whose local address is not among
// outside: no connection comes in through the tunnel (renderInput), and what
// goes through it must not leave by another way.
func tcpFlows(sockets []*netlink.Socket, known []firewall.Flow, outside map[netip.Addr]bool) (inbound, outbound []firewall.Flow) {
	listening := map[netip.AddrPort]bool{}
	for _, s := range sockets {
		if address, ok := netip.AddrFromSlice(s.ID.Source); ok && s.State == unix.BPF_TCP_LISTEN {
			listening[netip.AddrPortFrom(address.Unmap(), s.ID.SourcePort)] = true
		}
	}
	// A socket listening on every IPv6 address also receives IPv4.
	receives := func(local netip.AddrPort) bool {
		return listening[local] || listening[netip.AddrPortFrom(netip.IPv6Unspecified(), local.Port())] ||
			local.Addr().Is4() && listening[netip.AddrPortFrom(netip.IPv4Unspecified(), local.Port())]
	}
	received := map[firewall.Flow]bool{}
	for _, flow := range known {
		received[flow] = true
	}
	for _, s := range sockets {
		switch s.State {
		case unix.BPF_TCP_LISTEN, unix.BPF_TCP_CLOSE, unix.BPF_TCP_TIME_WAIT:
			continue
		}
		flow, ok := flowOf(s)
		if !ok {
			continue
		}
		remote := flow.Remote.Port()
		if received[flow] || s.State != unix.BPF_TCP_SYN_SENT && outside[flow.Local.Addr()] && receives(flow.Local) &&
			remote >= 1024 && remote != flow.Local.Port() {
			inbound = append(inbound, flow)
		} else {
			outbound = append(outbound, flow)
		}
	}
	return inbound, outbound
}

// udpFlows returns the connected sockets.
func udpFlows(sockets []*netlink.Socket) []firewall.Flow {
	var flows []firewall.Flow
	for _, s := range sockets {
		if flow, ok := flowOf(s); ok && s.State == unix.BPF_TCP_ESTABLISHED {
			flows = append(flows, flow)
		}
	}
	return flows
}

// flowOf returns the connection of a socket, false when it has none or when
// it never leaves this computer (loopback).
func flowOf(s *netlink.Socket) (firewall.Flow, bool) {
	local, ok := netip.AddrFromSlice(s.ID.Source)
	remote, ok2 := netip.AddrFromSlice(s.ID.Destination)
	if !ok || !ok2 || s.ID.SourcePort == 0 || s.ID.DestinationPort == 0 {
		return firewall.Flow{}, false
	}
	local, remote = local.Unmap(), remote.Unmap()
	if local.IsUnspecified() || remote.IsUnspecified() || local.IsLoopback() || remote.IsLoopback() || local.Is4() != remote.Is4() {
		return firewall.Flow{}, false
	}
	return firewall.Flow{
		Local:  netip.AddrPortFrom(local, s.ID.SourcePort),
		Remote: netip.AddrPortFrom(remote, s.ID.DestinationPort),
	}, true
}
