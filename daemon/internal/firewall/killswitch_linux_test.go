// SPDX-License-Identifier: MPL-2.0

package firewall

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// blockProbeChild names the variable that makes TestEndOfOutputChainOnThisKernel
// do its work: it is set in the copy the test starts in a new, empty network
// namespace.
const blockProbeChild = "FUZEVPN_BLOCK_PROBE_CHILD"

// The end of the output chain, as the kernel of this system applies it: with
// each policy loaded, packets are sent towards a physical interface and
// towards the tunnel, and the kernel tells which ones the policy dropped
// (EPERM). It covers what the rendered text alone does not prove: the kill
// switch in the tunnel phase, with and without a split tunnel, WebRTC
// protection alone, and the IPv6 block that holds without the kill switch.
// The interfaces and the table only exist in a new network namespace
// (unshare -n), never in the network of the computer running the test.
// Needs root, nft and unshare.
func TestEndOfOutputChainOnThisKernel(t *testing.T) {
	if os.Getenv(blockProbeChild) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("needs root")
		}
		if !Available() {
			t.Skip("needs nft")
		}
		unshare, err := exec.LookPath("unshare")
		if err != nil {
			t.Skip("needs unshare")
		}
		cmd := exec.Command(unshare, "-n", os.Args[0], "-test.run", "^TestEndOfOutputChainOnThisKernel$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), blockProbeChild+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestEndOfOutputChainOnThisKernel") {
			t.Fatalf("in a new network namespace: %v\n%s", err, out)
		}
		return
	}

	const physical, tunnel = "fz-ks-phys", "fuzevpn-ks"
	var (
		public4  = netip.MustParseAddr("203.0.113.50")
		public6  = netip.MustParseAddr("2001:db8:5::9")
		split4   = netip.MustParseAddr("198.18.0.9") // in the split tunnel ranges
		inTunnel = netip.MustParseAddr("198.51.100.9")
		local    = netip.MustParseAddr("127.0.0.1")
	)
	ranges := []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}
	// Two interfaces that take every packet and answer none: the physical
	// network, which has the default routes, and the tunnel, which only has
	// the route of inTunnel (the engine installs the real ones elsewhere).
	for _, name := range []string{physical, tunnel} {
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
			t.Fatalf("interface %s: %v", name, err)
		}
	}
	for _, link := range []struct{ name, address string }{
		{"lo", ""}, {physical, "192.0.2.1/24"}, {physical, "2001:db8:91::1/64"}, {tunnel, "10.66.0.5/32"},
	} {
		l, err := netlink.LinkByName(link.name)
		if err != nil {
			t.Fatal(err)
		}
		if link.address != "" {
			addr, err := netlink.ParseAddr(link.address)
			if err != nil {
				t.Fatal(err)
			}
			// No duplicate address detection: the address is usable at once.
			addr.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(l, addr); err != nil {
				t.Fatalf("address of %s: %v", link.name, err)
			}
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	route := func(name, destination string) {
		t.Helper()
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		_, dst, err := net.ParseCIDR(destination)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: dst, Scope: netlink.SCOPE_LINK}); err != nil {
			t.Fatalf("route to %s by %s: %v", destination, name, err)
		}
	}
	route(physical, "0.0.0.0/0")
	route(physical, "::/0")
	route(tunnel, inTunnel.String()+"/32")

	// sent reports whether the kernel let a packet to dst leave; false means
	// that the policy dropped it.
	sent := func(what string, dst netip.Addr, send func() error) bool {
		t.Helper()
		err := send()
		if err == nil {
			return true
		}
		if errors.Is(err, unix.EPERM) {
			return false
		}
		t.Fatalf("%s to %s: %v", what, dst, err)
		return false
	}
	udp := func(dst netip.Addr) bool {
		t.Helper()
		return sent("UDP", dst, func() error {
			// Port 9: neither DNS nor DHCP, which have rules of their own.
			conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 9)))
			if err != nil {
				return err
			}
			defer conn.Close()
			_, err = conn.Write([]byte("fuzevpn test"))
			return err
		})
	}
	// An echo request: traffic that is neither UDP nor TCP, so only a rule
	// that drops everything stops it.
	icmp := func(dst netip.Addr) bool {
		t.Helper()
		return sent("ICMP", dst, func() error {
			family, protocol, request := unix.AF_INET, unix.IPPROTO_ICMP, []byte{8, 0, 0xf7, 0xfe, 0, 1, 0, 0}
			var to unix.Sockaddr
			if dst.Is6() {
				// The kernel computes the checksum of ICMPv6.
				family, protocol, request = unix.AF_INET6, unix.IPPROTO_ICMPV6, []byte{128, 0, 0, 0, 0, 1, 0, 0}
				to = &unix.SockaddrInet6{Addr: dst.As16()}
			} else {
				to = &unix.SockaddrInet4{Addr: dst.As4()}
			}
			fd, err := unix.Socket(family, unix.SOCK_RAW, protocol)
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			return unix.Sendto(fd, request, 0, to)
		})
	}
	type probe struct {
		name string
		dst  netip.Addr
		send func(netip.Addr) bool
	}
	probes := []probe{
		{"udp loopback", local, udp},
		{"udp public", public4, udp}, {"icmp public", public4, icmp},
		{"udp split", split4, udp}, {"icmp split", split4, icmp},
		{"udp tunnel", inTunnel, udp}, {"icmp tunnel", inTunnel, icmp},
		{"udp ipv6", public6, udp}, {"icmp ipv6", public6, icmp},
	}
	// check sends every probe and compares what left with passing, the
	// names of the probes that must leave.
	check := func(policy string, passing ...string) {
		t.Helper()
		want := map[string]bool{}
		for _, name := range passing {
			want[name] = true
		}
		for _, p := range probes {
			if got := p.send(p.dst); got != want[p.name] {
				t.Errorf("%s: %s to %s left: %v, want %v", policy, p.name, p.dst, got, want[p.name])
			}
			delete(want, p.name)
		}
		for name := range want {
			t.Fatalf("%s: no probe named %q", policy, name)
		}
	}
	all := []string{"udp loopback", "udp public", "icmp public", "udp split", "icmp split", "udp tunnel", "icmp tunnel", "udp ipv6", "icmp ipv6"}
	check("no policy (if this fails, the test proves nothing)", all...)

	apply := func(change func(*Policy)) {
		t.Helper()
		p := Policy{Phase: PhaseTunnel, Interface: tunnel, Mark: 0x6675, EndpointsMarked: true}
		change(&p)
		if err := Apply(context.Background(), p); err != nil {
			t.Fatalf("policy refused: %v", err)
		}
	}
	apply(func(p *Policy) { p.Phase, p.Interface, p.KillSwitch = PhasePrepared, "", true })
	check("kill switch, before the tunnel", "udp loopback")

	apply(func(p *Policy) { p.KillSwitch = true })
	check("kill switch, tunnel", "udp loopback", "udp tunnel", "icmp tunnel")

	apply(func(p *Policy) { p.KillSwitch, p.Split, p.SplitRanges = true, SplitExclude, ranges })
	check("kill switch, tunnel, exclusion", "udp loopback", "udp tunnel", "icmp tunnel", "udp split", "icmp split")

	// Inclusion: only the listed ranges belong to the VPN, and they stay
	// blocked outside the tunnel.
	apply(func(p *Policy) { p.KillSwitch, p.Split, p.SplitRanges = true, SplitInclude, ranges })
	check("kill switch, tunnel, inclusion", "udp loopback", "udp tunnel", "icmp tunnel", "udp public", "icmp public", "udp ipv6", "icmp ipv6")

	// Without the kill switch the listed ranges are not blocked either.
	apply(func(p *Policy) { p.DNSProtection, p.Split, p.SplitRanges = true, SplitInclude, ranges })
	check("DNS protection alone, inclusion", all...)

	apply(func(p *Policy) { p.WebRTCProtection = true })
	check("WebRTC protection alone", "udp loopback", "udp tunnel", "icmp tunnel", "icmp public", "icmp split")

	// No kill switch, no WebRTC protection: IPv6 still cannot leave beside
	// a tunnel that carries none.
	apply(func(p *Policy) { p.DNSProtection = true })
	check("DNS protection alone", "udp loopback", "udp tunnel", "icmp tunnel", "udp public", "icmp public", "udp split", "icmp split")

	apply(func(p *Policy) { p.DNSProtection, p.TunnelIPv6 = true, true })
	check("DNS protection alone, IPv6 in the tunnel", all...)

	apply(func(p *Policy) { p.KillSwitch, p.TunnelIPv6 = true, true })
	check("kill switch, IPv6 in the tunnel", "udp loopback", "udp tunnel", "icmp tunnel")

	// A root process selecting the same physical address and destination
	// as the Stealth engine must not benefit from its reverse lookup, even
	// when the API exception matches and the kill switch is off.
	// A nonblocking TCP connect can return EINPROGRESS even when the
	// SYN was dropped. Observe it after the real output chain instead.
	const observe = `table ip stealth_probe {
		chain before {
			type filter hook output priority -175; policy accept;
			meta mark 1 ct mark set 0x6675
		}
		chain out {
			type filter hook output priority 0; policy accept;
			oifname "fz-ks-phys" meta l4proto tcp counter
		}
	}
`
	if _, err := runNft(context.Background(), observe, "-f", "-"); err != nil {
		t.Fatal(err)
	}
	counter := func() string {
		t.Helper()
		out, err := runNft(context.Background(), "", "list", "table", "ip", "stealth_probe")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	tcp := func(port, mark int) bool {
		t.Helper()
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
			t.Fatal(err)
		}
		before := counter()
		err = unix.Connect(fd, &unix.SockaddrInet4{Addr: public4.As4(), Port: port})
		if !errors.Is(err, unix.EINPROGRESS) && !errors.Is(err, unix.EPERM) {
			t.Fatalf("TCP connect to dummy interface: %v", err)
		}
		return before != counter()
	}
	for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
		apply(func(p *Policy) {
			p.Phase, p.APIAddresses = phase, []netip.Addr{public4}
			p.StealthReplies = []StealthReply{{
				Source: netip.MustParseAddr("192.0.2.1"),
				Entry:  netip.AddrPortFrom(public4, 443),
			}}
		})
		// The probe with mark 1 simulates a connection that would
		// receive the daemon mark from conntrack in mark_replies.
		for _, c := range []struct {
			port, mark int
			want       bool
		}{{443, 0, false}, {443, 1, false}, {443, 0x6675, true}, {444, 0, true}} {
			if got := tcp(c.port, c.mark); got != c.want {
				t.Errorf("%s: TCP to %s:%d with mark %#x left: %v, want %v", phase, public4, c.port, c.mark, got, c.want)
			}
		}
	}
	apply(func(p *Policy) {})
	if !tcp(443, 0) {
		t.Error("reverse path guard remained after leaving Stealth")
	}

	if err := Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	check("policy removed", all...)
}
