// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
)

func testSocket(state uint8, local, remote string) *netlink.Socket {
	l, r := netip.MustParseAddrPort(local), netip.MustParseAddrPort(remote)
	return &netlink.Socket{State: state, ID: netlink.SocketID{
		SourcePort: l.Port(), Source: l.Addr().AsSlice(),
		DestinationPort: r.Port(), Destination: r.Addr().AsSlice(),
	}}
}

func testFlow(local, remote string) firewall.Flow {
	return firewall.Flow{Local: netip.MustParseAddrPort(local), Remote: netip.MustParseAddrPort(remote)}
}

func TestOpenTCPFlowsBySide(t *testing.T) {
	const up = unix.BPF_TCP_ESTABLISHED
	sockets := []*netlink.Socket{
		testSocket(unix.BPF_TCP_LISTEN, "[::]:22", "[::]:0"),
		testSocket(unix.BPF_TCP_LISTEN, "192.168.1.2:22000", "0.0.0.0:0"),
		testSocket(unix.BPF_TCP_LISTEN, "0.0.0.0:9000", "0.0.0.0:0"),
		testSocket(unix.BPF_TCP_LISTEN, "127.0.0.1:40010", "0.0.0.0:0"),
		// Received: by a listener of every address, over IPv4 and IPv6, and
		// while the client closes its side.
		testSocket(up, "[::ffff:192.168.1.2]:22", "[::ffff:198.51.100.20]:50000"),
		testSocket(up, "[2001:db8::2]:22", "[2001:db8:6::20]:50000"),
		testSocket(unix.BPF_TCP_CLOSE_WAIT, "192.168.1.2:22000", "198.51.100.20:40000"),
		testSocket(up, "192.168.1.2:9000", "198.51.100.20:40001"),
		// Opened by this computer: from an ephemeral port, and from the port
		// a program listens on, towards a service or while it opens.
		testSocket(up, "192.168.1.2:40000", "203.0.113.50:443"),
		testSocket(up, "192.168.1.2:22000", "203.0.113.50:443"),
		testSocket(up, "192.168.1.2:22000", "203.0.113.50:22000"),
		testSocket(unix.BPF_TCP_SYN_SENT, "192.168.1.2:22000", "203.0.113.50:5000"),
		// These listeners cannot have received them: another address, another
		// family.
		testSocket(up, "192.168.1.2:40010", "203.0.113.50:6697"),
		testSocket(up, "[2001:db8::2]:9000", "[2001:db8:5::50]:6697"),
		// Through the tunnel, where nothing is received.
		testSocket(up, "10.64.0.2:22", "203.0.113.50:6697"),
		// The listener of this one is gone.
		testSocket(up, "192.168.1.2:8000", "198.51.100.20:50001"),
		// No packet of theirs leaves this computer, or no longer.
		testSocket(up, "127.0.0.1:22", "127.0.0.1:50000"),
		testSocket(up, "[::1]:22", "[::1]:50000"),
		testSocket(unix.BPF_TCP_TIME_WAIT, "192.168.1.2:22", "198.51.100.20:50002"),
		testSocket(unix.BPF_TCP_CLOSE, "0.0.0.0:0", "0.0.0.0:0"),
	}
	kept := testFlow("192.168.1.2:8000", "198.51.100.20:50001")
	received := []firewall.Flow{
		testFlow("192.168.1.2:22", "198.51.100.20:50000"),
		testFlow("[2001:db8::2]:22", "[2001:db8:6::20]:50000"),
		testFlow("192.168.1.2:22000", "198.51.100.20:40000"),
		testFlow("192.168.1.2:9000", "198.51.100.20:40001"),
	}
	opened := []firewall.Flow{
		testFlow("192.168.1.2:40000", "203.0.113.50:443"),
		testFlow("192.168.1.2:22000", "203.0.113.50:443"),
		testFlow("192.168.1.2:22000", "203.0.113.50:22000"),
		testFlow("192.168.1.2:22000", "203.0.113.50:5000"),
		testFlow("192.168.1.2:40010", "203.0.113.50:6697"),
		testFlow("[2001:db8::2]:9000", "[2001:db8:5::50]:6697"),
		testFlow("10.64.0.2:22", "203.0.113.50:6697"),
	}
	outside := map[netip.Addr]bool{netip.MustParseAddr("192.168.1.2"): true, netip.MustParseAddr("2001:db8::2"): true}
	inbound, outbound := tcpFlows(sockets, nil, outside)
	if !slices.Equal(inbound, received) || !slices.Equal(outbound, append(slices.Clone(opened), kept)) {
		t.Errorf("first reading:\nreceived %v\nopened %v", inbound, outbound)
	}
	// Known from an earlier reading, it stays received; the ones that are
	// closed since are forgotten.
	inbound, outbound = tcpFlows(sockets, []firewall.Flow{kept, testFlow("192.168.1.2:22", "198.51.100.20:1")}, outside)
	if !slices.Equal(inbound, append(slices.Clone(received), kept)) || !slices.Equal(outbound, opened) {
		t.Errorf("later reading:\nreceived %v\nopened %v", inbound, outbound)
	}
}

func TestOpenUDPFlowsAreTheConnectedSockets(t *testing.T) {
	got := udpFlows([]*netlink.Socket{
		testSocket(unix.BPF_TCP_CLOSE, "0.0.0.0:5353", "0.0.0.0:0"),
		testSocket(unix.BPF_TCP_ESTABLISHED, "192.168.1.2:40000", "203.0.113.50:443"),
		testSocket(unix.BPF_TCP_ESTABLISHED, "[::ffff:192.168.1.2]:40001", "[::ffff:203.0.113.50]:443"),
		testSocket(unix.BPF_TCP_ESTABLISHED, "[2001:db8::2]:40000", "[2001:db8:5::50]:443"),
		testSocket(unix.BPF_TCP_ESTABLISHED, "127.0.0.1:40000", "127.0.0.53:53"),
	})
	want := []firewall.Flow{
		testFlow("192.168.1.2:40000", "203.0.113.50:443"),
		testFlow("192.168.1.2:40001", "203.0.113.50:443"),
		testFlow("[2001:db8::2]:40000", "[2001:db8:5::50]:443"),
	}
	if !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// The sockets as the kernel lists them.
func TestRootOpenFlowsOfTheKernel(t *testing.T) {
	enterTestNetns(t) // its interface is the tunnel, with the address 10.64.0.2
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}}); err != nil {
		t.Fatal(err)
	}
	if err := AddAddresses("eth0", []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}); err != nil {
		t.Fatal(err)
	}
	if lo, err := netlink.LinkByName("lo"); err != nil || netlink.LinkSetUp(lo) != nil {
		t.Fatalf("loopback: %v", err)
	}
	listener, err := net.Listen("tcp", ":2000") // IPv4 clients on an IPv6 socket
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp", "192.0.2.1:2000")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	through, err := net.Dial("tcp", "10.64.0.2:2000")
	if err != nil {
		t.Fatal(err)
	}
	defer through.Close()
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	connected, err := net.Dial("udp", "192.0.2.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer connected.Close()
	service, err := net.ListenPacket("udp", ":2000")
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	clientEnd := client.LocalAddr().String()
	received := []firewall.Flow{testFlow("192.0.2.1:2000", clientEnd)}
	opened := []firewall.Flow{
		testFlow(clientEnd, "192.0.2.1:2000"),
		testFlow("10.64.0.2:2000", through.LocalAddr().String()),
		testFlow(through.LocalAddr().String(), "10.64.0.2:2000"),
	}
	order := func(flows []firewall.Flow) []firewall.Flow {
		slices.SortFunc(flows, func(a, b firewall.Flow) int { return a.Local.Compare(b.Local) })
		return flows
	}
	check := func(when string, known []firewall.Flow) {
		t.Helper()
		open, err := OpenFlows(known)
		if err != nil {
			t.Fatal(err)
		}
		if !open.UDPKnown || !slices.Equal(open.InboundTCP, received) ||
			!slices.Equal(order(open.OutboundTCP), order(opened)) ||
			!slices.Equal(open.OutboundUDP, []firewall.Flow{testFlow(connected.LocalAddr().String(), "192.0.2.1:443")}) {
			t.Errorf("%s: %+v", when, open)
		}
	}
	check("service listening", nil)
	listener.Close()
	check("service no longer listening", received)
}
