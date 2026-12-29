// SPDX-License-Identifier: MPL-2.0

package firewall

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// stubNft replaces nft by run for the test, and forgets what the last
// policy applied went without.
func stubNft(t *testing.T, run func(script string) error) *[]string {
	t.Helper()
	var scripts []string
	saved := runNft
	runNft = func(_ context.Context, script string, _ ...string) (string, error) {
		scripts = append(scripts, script)
		return "", run(script)
	}
	t.Cleanup(func() {
		runNft = saved
		reduced.Store(0)
	})
	return &scripts
}

// nft prints the offending line of its input below the diagnostic. The policy
// contains the physical addresses of this computer and the IPv6 Stealth
// entries. They must not be copied to the daemon's log on rejection.
func TestNftDoesNotEchoStealthRules(t *testing.T) {
	saved := nftPaths
	t.Cleanup(func() { nftPaths = saved })
	nftPaths = []string{"/bin/sh"}
	p := tunnelPolicy()
	p.ReturnGuard.Sources = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	p.StealthEntries = []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::11]:31451")}
	// Reproduce nft's stderr format without changing any network namespace.
	const diagnostic = "stdin:57:4-66: Error: Could not process rule: Operation not supported\n"
	_, err := execNft(context.Background(), diagnostic+mustRender(t, p), "-c", "cat >&2; exit 1")
	if err == nil || !strings.Contains(err.Error(), "Operation not supported") {
		t.Fatal("lost the nft diagnostic")
	}
	for _, field := range []string{"192.0.2.1", "2001:db8::11", "31451"} {
		if strings.Contains(err.Error(), field) {
			t.Error("the nft error includes data from a Stealth rule")
		}
	}
}

// An installation that could accept the protected policy before MSS
// clamping was added must not lose the ARP guard to make space for it.
func TestClampDoesNotDisplaceProtection(t *testing.T) {
	p := tunnelPolicy()
	p.WithoutMSSClamp = true
	protected := mustRender(t, p)
	p.WithoutMSSClamp = false
	p.WithoutARP = true
	withoutARP := mustRender(t, p)
	p.WithoutARP = false
	limit := max(len(protected), len(withoutARP))
	scripts := stubNft(t, func(script string) error {
		if len(script) > limit {
			return unix.EMSGSIZE
		}
		return nil
	})
	if err := Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if len(*scripts) != 2 || (*scripts)[1] != protected || reduced.Load() != reducedMSSClamp {
		t.Errorf("protection lost to TCP MSS clamping: missing parts %b", reduced.Load())
	}
}

// F-72: a kernel without ARP support in nf_tables refuses any script that
// names the arp family. The kill switch must not go with it: the policy is
// installed without the arp table, and without the reply marking or the MSS
// clamping as well when the system refuses them too.
func TestApplyGoesWithoutWhatTheSystemRefuses(t *testing.T) {
	refused := errors.New("nft: Error: Could not process rule: Operation not supported")
	arpTable := func(s string) bool { return strings.Contains(s, "table arp ") }
	marking := func(s string) bool { return strings.Contains(s, "chain prerouting {") }
	clamp := func(s string) bool { return strings.Contains(s, "maxseg size set") }
	reject := func(s string) bool { return strings.Contains(s, " reject with ") }
	for _, c := range []struct {
		name                string
		refuse              func(script string) bool
		arp, marking, clamp bool
		attempts            int
		prepared, err       bool
		ipv4Only            bool
	}{
		{name: "nothing refused", refuse: func(string) bool { return false }, arp: true, marking: true, clamp: true, attempts: 1},
		{name: "MSS clamping", refuse: clamp, arp: true, marking: true, attempts: 2},
		{name: "MSS clamping, prepared phase", refuse: clamp, arp: true, marking: true, attempts: 2, prepared: true},
		{name: "arp family", refuse: arpTable, marking: true, clamp: true, attempts: 3},
		{name: "arp family, prepared phase", refuse: arpTable, marking: true, clamp: true, attempts: 3, prepared: true},
		{name: "reply marking", refuse: marking, arp: true, clamp: true, attempts: 4},
		{name: "reply marking, prepared phase", refuse: marking, arp: true, clamp: true, attempts: 4, prepared: true},
		{name: "arp and clamping", refuse: func(s string) bool { return arpTable(s) || clamp(s) }, marking: true, attempts: 5},
		{name: "marking and clamping", refuse: func(s string) bool { return marking(s) || clamp(s) }, arp: true, attempts: 6},
		{name: "arp and marking", refuse: func(s string) bool { return arpTable(s) || marking(s) }, clamp: true, attempts: 7},
		{name: "all three", refuse: func(s string) bool { return arpTable(s) || marking(s) || clamp(s) }, attempts: 8},
		{name: "everything", refuse: func(string) bool { return true }, attempts: 8, err: true},
		{name: "answers to refused IPv6", refuse: reject, arp: true, marking: true, clamp: true, attempts: 3, ipv4Only: true},
		{name: "answers to refused IPv6, other protocol prepared", refuse: reject, arp: true, marking: true, clamp: true, attempts: 3, ipv4Only: true, prepared: true},
		{name: "everything, IPv4-only tunnel", refuse: func(string) bool { return true }, attempts: 16, err: true, ipv4Only: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			scripts := stubNft(t, func(script string) error {
				if c.refuse(script) {
					return refused
				}
				return nil
			})
			p := tunnelPolicy()
			p.TunnelIPv6 = !c.ipv4Only
			p.ReturnGuard.Sources = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
			if c.prepared {
				p.Phase = PhasePrepared
			}
			err := Apply(context.Background(), p)
			if len(*scripts) != c.attempts {
				t.Fatalf("%d runs of nft, want %d", len(*scripts), c.attempts)
			}
			if c.err {
				if !errors.Is(err, refused) {
					t.Fatalf("error %v, want the refusal of the full policy", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("policy not applied: %v", err)
			}
			last := (*scripts)[len(*scripts)-1]
			// The table that blocks traffic is in every policy installed.
			indexOf(t, last, "table inet fuzevpn {")
			output := chain(t, last, "output")
			indexOf(t, output, "ip saddr { 192.0.2.1 } drop")
			indexOf(t, output, dnsBlock)
			if !strings.HasSuffix(output, "\t\tdrop") || !strings.HasSuffix(chain(t, last, "forward"), "\t\tdrop") {
				t.Fatal("fallback lost the kill switch")
			}
			if !c.prepared {
				indexOf(t, chain(t, last, "tunnel_addresses"), "ip daddr { 10.66.0.5 } drop")
			}
			if got := arpTable(last); got != c.arp {
				t.Errorf("arp table in the policy installed: %v, want %v\n%s", got, c.arp, last)
			}
			if got := marking(last); got != c.marking {
				t.Errorf("reply marking in the policy installed: %v, want %v", got, c.marking)
			}
			if got := clamp(last); got != c.clamp {
				t.Errorf("MSS clamping in the policy installed: %v, want %v", got, c.clamp)
			}
			var want uint32
			if !c.arp {
				want |= reducedARP
			}
			if !c.marking {
				want |= reducedMarking
			}
			if !c.clamp {
				want |= reducedMSSClamp
			}
			if c.ipv4Only && !reject(last) {
				want |= reducedReject
			}
			if got := reduced.Load(); got != want {
				t.Errorf("reported as missing: %b, want %b", got, want)
			}
		})
	}
	// A policy that already goes without all of them has nothing left to
	// drop.
	scripts := stubNft(t, func(string) error { return refused })
	p := tunnelPolicy()
	p.WithoutARP, p.WithoutReplyMarking, p.WithoutMSSClamp, p.WithoutReject = true, true, true, true
	if err := Apply(context.Background(), p); err == nil || len(*scripts) != 1 {
		t.Fatalf("reduced policy: error %v after %d runs, want one refusal", err, len(*scripts))
	}
}

// F-72: Remove deletes both tables, and the inet table decides: a kernel
// that refuses the arp family must still let the kill switch go.
func TestRemoveDeletesBothTables(t *testing.T) {
	scripts := stubNft(t, func(string) error { return nil })
	if err := Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*scripts) != 1 || !strings.Contains((*scripts)[0], "delete table inet fuzevpn") || !strings.Contains((*scripts)[0], "delete table arp fuzevpn") {
		t.Fatalf("removal: %q", *scripts)
	}

	refused := errors.New("nft: Operation not supported")
	scripts = stubNft(t, func(script string) error {
		if strings.Contains(script, "table arp ") {
			return refused
		}
		return nil
	})
	if err := Remove(context.Background()); err != nil {
		t.Fatalf("the arp family refused must not keep the inet table: %v", err)
	}
	alone := false
	for _, script := range *scripts {
		alone = alone || script == "table inet fuzevpn\ndelete table inet fuzevpn\n"
	}
	if !alone {
		t.Fatalf("inet table not deleted alone: %q", *scripts)
	}

	stubNft(t, func(script string) error {
		if strings.Contains(script, "table inet ") {
			return refused
		}
		return nil
	})
	if err := Remove(context.Background()); !errors.Is(err, refused) {
		t.Fatalf("error %v, want the refusal for the inet table", err)
	}
}

// arpProbeChild names the variable that makes TestTunnelAddressGetsNoARPAnswer
// do its work: it is set in the copy the test starts in a new, empty network
// namespace.
const arpProbeChild = "FUZEVPN_ARP_PROBE_CHILD"

// F-72: with the policy of a tunnel applied, in either phase, the kernel of
// this system answers no ARP for the IPv4 address of the tunnel on a physical
// interface, and sends none that names it, while the addresses of that
// interface keep answering. Without the policy it does answer: that is the
// leak. The interfaces and the tables only exist in a new network namespace
// (unshare -n), never in the network of the computer running the test.
// Needs root, nft and unshare.
func TestTunnelAddressGetsNoARPAnswer(t *testing.T) {
	if os.Getenv(arpProbeChild) != "1" {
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
		cmd := exec.Command(unshare, "-n", os.Args[0], "-test.run", "^TestTunnelAddressGetsNoARPAnswer$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), arpProbeChild+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestTunnelAddressGetsNoARPAnswer") {
			t.Fatalf("in a new network namespace: %v\n%s", err, out)
		}
		return
	}

	const (
		host, peer = "fz-arp-host", "fz-arp-peer"
		tunnel     = "fuzevpn-arp"
	)
	tunnelAddr := netip.MustParseAddr("10.66.0.5")
	hostAddr := netip.MustParseAddr("192.168.90.1")
	// A physical network: the two ends of a veth pair. The probes are
	// written on one end and reach the kernel through the other.
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: host}, PeerName: peer}); err != nil {
		t.Fatalf("veth pair: %v", err)
	}
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: tunnel}}); err != nil {
		t.Fatalf("tunnel interface: %v", err)
	}
	for name, address := range map[string]string{host: hostAddr.String() + "/24", peer: "", tunnel: tunnelAddr.String() + "/32", "lo": ""} {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if address != "" {
			addr, err := netlink.ParseAddr(address)
			if err != nil {
				t.Fatal(err)
			}
			if err := netlink.AddrAdd(link, addr); err != nil {
				t.Fatalf("address of %s: %v", name, err)
			}
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
	}
	probe := arpProber(t, peer)
	unspecified := netip.IPv4Unspecified()
	neighbour := netip.MustParseAddr("192.168.90.77")

	// Without the policy the kernel tells: the address probe (sender
	// 0.0.0.0) is the one a host of the network sweeps the range with.
	if !probe(unspecified, tunnelAddr) {
		t.Fatal("no ARP answer for the tunnel address without the policy: this test proves nothing")
	}
	if !probe(neighbour, hostAddr) {
		t.Fatal("no ARP answer for the address of the interface: this test proves nothing")
	}

	p := Policy{Phase: PhaseTunnel, KillSwitch: true, DNSProtection: true, Mark: 0x6675, Interface: tunnel,
		TunnelAddresses: []netip.Addr{tunnelAddr, netip.MustParseAddr("fd00:66::5")}}
	if err := Apply(context.Background(), p); err != nil {
		t.Fatalf("policy refused: %v", err)
	}
	if reduced.Load() != 0 {
		t.Fatalf("policy applied without a part of it (%d): the kernel or nft of this system refuses the full form", reduced.Load())
	}
	hidden := func() {
		t.Helper()
		for _, sender := range []netip.Addr{unspecified, neighbour} {
			if probe(sender, tunnelAddr) {
				t.Errorf("%s phase: ARP answer for the tunnel address to a request from %s", p.Phase, sender)
			}
		}
		if !probe(neighbour, hostAddr) {
			t.Errorf("%s phase: the address of the physical interface no longer answers ARP", p.Phase)
		}
	}
	hidden()

	// A connection of the other protocol is prepared: the tunnel is still
	// there.
	p.Phase = PhasePrepared
	if err := Apply(context.Background(), p); err != nil {
		t.Fatalf("policy refused: %v", err)
	}
	hidden()

	// Without a tunnel nothing is filtered any more.
	guarded := p.TunnelAddresses
	p.TunnelAddresses = nil
	if err := Apply(context.Background(), p); err != nil {
		t.Fatalf("policy refused: %v", err)
	}
	if out, err := exec.Command("nft", "list", "tables").CombinedOutput(); err != nil || strings.Contains(string(out), "table arp") {
		t.Fatalf("arp table left without a tunnel: %v\n%s", err, out)
	}
	if !probe(unspecified, tunnelAddr) {
		t.Error("ARP still filtered without a tunnel")
	}
	p.Phase, p.TunnelAddresses = PhaseTunnel, guarded
	if err := Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if err := Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("nft", "list", "tables").CombinedOutput(); err != nil || strings.Contains(string(out), TableName) {
		t.Fatalf("tables left after the removal: %v\n%s", err, out)
	}
}

// arpProber returns a function that writes an ARP request for target, from
// sender, on the named interface and reports whether an answer came.
func arpProber(t *testing.T, name string) func(sender, target netip.Addr) bool {
	t.Helper()
	iface, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	// The protocol of a packet socket is in network byte order.
	const protocol = (unix.ETH_P_ARP&0xff)<<8 | unix.ETH_P_ARP>>8
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(protocol))
	if err != nil {
		t.Fatalf("packet socket: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	link := &unix.SockaddrLinklayer{Protocol: protocol, Ifindex: iface.Index, Halen: 6}
	copy(link.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	if err := unix.Bind(fd, link); err != nil {
		t.Fatalf("packet socket: %v", err)
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100_000}); err != nil {
		t.Fatal(err)
	}
	return func(sender, target netip.Addr) bool {
		t.Helper()
		frame := make([]byte, 0, 42)
		frame = append(frame, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
		frame = append(frame, iface.HardwareAddr...)
		frame = binary.BigEndian.AppendUint16(frame, unix.ETH_P_ARP)
		frame = binary.BigEndian.AppendUint16(frame, 1) // Ethernet
		frame = binary.BigEndian.AppendUint16(frame, unix.ETH_P_IP)
		frame = append(frame, 6, 4)
		frame = binary.BigEndian.AppendUint16(frame, 1) // request
		frame = append(frame, iface.HardwareAddr...)
		frame = append(frame, sender.AsSlice()...)
		frame = append(frame, 0, 0, 0, 0, 0, 0)
		frame = append(frame, target.AsSlice()...)
		if err := unix.Sendto(fd, frame, 0, link); err != nil {
			t.Fatalf("ARP request: %v", err)
		}
		buffer := make([]byte, 128)
		for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
			n, _, err := unix.Recvfrom(fd, buffer, 0)
			if err != nil || n < 42 {
				continue
			}
			arp := buffer[14:n]
			// An answer naming target as its sender.
			if binary.BigEndian.Uint16(arp[6:8]) == 2 && netip.AddrFrom4([4]byte(arp[14:18])) == target {
				return true
			}
		}
		return false
	}
}

// multicastProbeChild names the variable that makes
// TestNeighboursFindThisComputerBehindAFilteringSwitch do its work: it is set
// in the copy the test starts in a new, empty network namespace.
const multicastProbeChild = "FUZEVPN_MULTICAST_PROBE_CHILD"

// A switch that filters multicast (MLD snooping) forwards the neighbour
// solicitations for an address only to the computers that report its group
// when it asks, every few minutes. With the kill switch on, in either phase,
// this computer must keep reporting it, or no other can open an IPv6
// connection to it any more. A bridge stands for the switch, with intervals of
// a few seconds at most. The interfaces and the tables only exist in a new
// network namespace (unshare -n), never in the network of the computer running
// the test. Needs root, nft, unshare, ip and the bridge module.
func TestNeighboursFindThisComputerBehindAFilteringSwitch(t *testing.T) {
	if os.Getenv(multicastProbeChild) != "1" {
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
		if _, err := exec.LookPath("ip"); err != nil {
			t.Skip("needs ip")
		}
		cmd := exec.Command(unshare, "-n", os.Args[0], "-test.run", "^TestNeighboursFindThisComputerBehindAFilteringSwitch$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), multicastProbeChild+"=1")
		out, err := cmd.CombinedOutput()
		if strings.Contains(string(out), "--- SKIP") {
			t.Skipf("%s", out)
		}
		if err != nil || !strings.Contains(string(out), "--- PASS: TestNeighboursFindThisComputerBehindAFilteringSwitch") {
			t.Fatalf("in a new network namespace: %v\n%s", err, out)
		}
		return
	}

	const (
		host, neighbour = "fz-mld-host", "fz-mld-peer"
		address         = "2001:db8:90::1"
	)
	ip := func(args ...string) error {
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, out)
		}
		return nil
	}
	// Hundredths of a second.
	if err := ip("link", "add", "fz-mld-switch", "type", "bridge", "mcast_snooping", "1",
		"mcast_query_interval", "50", "mcast_query_response_interval", "20", "mcast_startup_query_interval", "50",
		"mcast_membership_interval", "150"); err != nil {
		t.Skipf("no bridge that filters multicast here: %v", err)
	}
	for _, args := range [][]string{
		// Alone: the bridge filters after the response interval it has then.
		{"link", "set", "fz-mld-switch", "type", "bridge", "mcast_querier", "1"},
		{"link", "add", host, "type", "veth", "peer", "name", "fz-mld-port1"},
		{"link", "add", neighbour, "type", "veth", "peer", "name", "fz-mld-port2"},
		{"link", "set", "fz-mld-port1", "master", "fz-mld-switch"},
		{"link", "set", "fz-mld-port2", "master", "fz-mld-switch"},
		{"addr", "add", address + "/64", "dev", host, "nodad"},
		{"link", "set", "lo", "up"},
		{"link", "set", "fz-mld-switch", "up"},
		{"link", "set", "fz-mld-port1", "up"},
		{"link", "set", "fz-mld-port2", "up"},
		{"link", "set", host, "up"},
		{"link", "set", neighbour, "up"},
	} {
		if err := ip(args...); err != nil {
			t.Fatal(err)
		}
	}
	found := neighbourProber(t, neighbour, netip.MustParseAddr(address))
	within := func(want bool) bool {
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if found() == want {
				return true
			}
		}
		return false
	}
	nft := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("nft", args...).CombinedOutput(); err != nil {
			t.Fatalf("nft %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	for name, p := range map[string]Policy{
		"before the tunnel": {Phase: PhasePrepared, KillSwitch: true, DNSProtection: true, Mark: 0x6675},
		"tunnel":            {Phase: PhaseTunnel, Interface: "fuzevpn-mld", KillSwitch: true, DNSProtection: true, Mark: 0x6675},
	} {
		if err := Apply(context.Background(), p); err != nil {
			t.Fatalf("policy refused: %v", err)
		}
		// Once the switch has forgotten the group, only a report brings the
		// solicitations back.
		nft("add table ip6 fz_mld; add chain ip6 fz_mld out { type filter hook output priority -10; policy accept; }; " +
			"add rule ip6 fz_mld out icmpv6 type { mld-listener-report, mld-listener-done, mld2-listener-report } drop")
		if !within(false) {
			t.Fatalf("%s: the switch forwards the solicitations without any report: this test proves nothing", name)
		}
		nft("delete table ip6 fz_mld")
		if !within(true) {
			t.Errorf("%s: no neighbour finds this computer any more: its reports to the switch are blocked", name)
		}
	}
}

// neighbourProber returns a function that writes, on the named interface, the
// solicitation of a neighbour that looks for target, and reports whether an
// answer came.
func neighbourProber(t *testing.T, name string, target netip.Addr) func() bool {
	t.Helper()
	iface, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	// The protocol of a packet socket is in network byte order.
	const protocol = (unix.ETH_P_IPV6&0xff)<<8 | unix.ETH_P_IPV6>>8
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(protocol))
	if err != nil {
		t.Fatalf("packet socket: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	link := &unix.SockaddrLinklayer{Protocol: protocol, Ifindex: iface.Index, Halen: 6}
	if err := unix.Bind(fd, link); err != nil {
		t.Fatalf("packet socket: %v", err)
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 50_000}); err != nil {
		t.Fatal(err)
	}

	sender, wanted := netip.MustParseAddr("fe80::77").As16(), target.As16()
	group := netip.MustParseAddr("ff02::1:ff00:0").As16()
	copy(group[13:], wanted[13:])
	message := []byte{135, 0, 0, 0, 0, 0, 0, 0} // neighbour solicitation
	message = append(message, wanted[:]...)
	message = append(message, 1, 1) // the hardware address of the sender
	message = append(message, iface.HardwareAddr...)
	pseudo := slices.Concat(sender[:], group[:], []byte{0, 0, 0, byte(len(message)), 0, 0, 0, unix.IPPROTO_ICMPV6}, message)
	binary.BigEndian.PutUint16(message[2:], internetChecksum(pseudo))
	frame := slices.Concat([]byte{0x33, 0x33}, group[12:], iface.HardwareAddr, []byte{0x86, 0xdd},
		[]byte{0x60, 0, 0, 0, 0, byte(len(message)), unix.IPPROTO_ICMPV6, 255}, sender[:], group[:], message)
	return func() bool {
		t.Helper()
		if err := unix.Sendto(fd, frame, 0, link); err != nil {
			t.Fatalf("neighbour solicitation: %v", err)
		}
		buffer := make([]byte, 256)
		for deadline := time.Now().Add(300 * time.Millisecond); time.Now().Before(deadline); {
			n, _, err := unix.Recvfrom(fd, buffer, 0)
			// An advertisement (136) of target.
			if err == nil && n >= 14+40+24 && buffer[14+6] == unix.IPPROTO_ICMPV6 && buffer[14+40] == 136 &&
				bytes.Equal(buffer[14+40+8:14+40+24], wanted[:]) {
				return true
			}
		}
		return false
	}
}

// mssProbeChild names the variable that makes TestTunnelSegmentsFitOnThisKernel
// do its work: it is set in the copy the test starts in a new, empty network
// namespace.
const mssProbeChild = "FUZEVPN_MSS_PROBE_CHILD"

// The clamping of the maximum segment size, as the kernel of this system
// applies it. A tun interface stands for the tunnel: the test reads the SYN
// the kernel sends through it and answers with a SYN-ACK of its own. With the
// policy of the tunnel phase applied, the SYN must announce at most
// TunnelMSS4 or TunnelMSS6, and the kernel must then send segments no larger
// whatever the SYN-ACK announced; smaller values must be left alone in both
// directions. Without the policy the full size of the interface is
// announced and used: that is what lets a path dropping large packets stall
// TCP. The interface and the tables only exist in a new network namespace
// (unshare -n), never in the network of the computer running the test.
// Needs root, nft, unshare and /dev/net/tun.
func TestTunnelSegmentsFitOnThisKernel(t *testing.T) {
	if os.Getenv(mssProbeChild) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("needs root")
		}
		if !Available() {
			t.Skip("needs nft")
		}
		if _, err := os.Stat("/dev/net/tun"); err != nil {
			t.Skip("needs /dev/net/tun")
		}
		unshare, err := exec.LookPath("unshare")
		if err != nil {
			t.Skip("needs unshare")
		}
		cmd := exec.Command(unshare, "-n", os.Args[0], "-test.run", "^TestTunnelSegmentsFitOnThisKernel$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), mssProbeChild+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestTunnelSegmentsFitOnThisKernel") {
			t.Fatalf("in a new network namespace: %v\n%s", err, out)
		}
		return
	}

	const tunnel = "fuzevpn-mss"
	var (
		client4 = netip.MustParseAddr("10.66.0.5")
		client6 = netip.MustParseAddr("fd00:66::5")
		server4 = netip.MustParseAddr("198.51.100.9")
		server6 = netip.MustParseAddr("2001:db8:5::9")
	)
	tun := openTun(t, tunnel)
	link, err := netlink.LinkByName(tunnel)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{client4.String() + "/32", client6.String() + "/128"} {
		addr, err := netlink.ParseAddr(address)
		if err != nil {
			t.Fatal(err)
		}
		// No duplicate address detection on this isolated point-to-point link.
		addr.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(link, addr); err != nil {
			t.Fatalf("address %s: %v", address, err)
		}
	}
	for _, name := range []string{"lo", tunnel} {
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	for _, server := range []netip.Addr{server4, server6} {
		dst := &net.IPNet{IP: server.AsSlice(), Mask: net.CIDRMask(server.BitLen(), server.BitLen())}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: dst, Scope: netlink.SCOPE_LINK}); err != nil {
			t.Fatalf("route to %s: %v", server, err)
		}
	}

	// On Rocky 9 the kernel can send the first SYN before the local IPv6
	// route is ready, even with NODAD. The test only sends one SYN-ACK.
	// Check the return path before opening the socket, not by retrying a
	// failed handshake. The control measurement must work without nft.
	incoming := &netlink.RouteGetOptions{Iif: tunnel, SrcAddr: server6.AsSlice()}
	for deadline := time.Now().Add(3 * time.Second); ; {
		routes, err := netlink.RouteGetWithOptions(client6.AsSlice(), incoming)
		if err == nil && len(routes) == 1 && routes[0].Type == unix.RTN_LOCAL {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("IPv6 return route not local before MSS test: %v, %v", routes, err)
		}
		time.Sleep(time.Millisecond)
	}

	// connect opens a connection to server port 443 through the tunnel,
	// with TCP_MAXSEG set to maxseg unless it is 0, answers its SYN with a
	// SYN-ACK announcing answer, and returns the size the SYN announced and
	// the size of the segments the kernel then sends.
	connect := func(server netip.Addr, maxseg, answer uint16) (announced, sent uint16) {
		t.Helper()
		domain := unix.AF_INET6
		var to unix.Sockaddr = &unix.SockaddrInet6{Port: 443, Addr: server.As16()}
		if server.Is4() {
			domain = unix.AF_INET
			to = &unix.SockaddrInet4{Port: 443, Addr: server.As4()}
		}
		fd, err := unix.Socket(domain, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if maxseg != 0 {
			if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_MAXSEG, int(maxseg)); err != nil {
				t.Fatal(err)
			}
		}
		if err := unix.Connect(fd, to); err != nil && !errors.Is(err, unix.EINPROGRESS) {
			t.Fatalf("connection to %s: %v", server, err)
		}
		local, err := unix.Getsockname(fd)
		if err != nil {
			t.Fatal(err)
		}
		var port int
		switch sa := local.(type) {
		case *unix.SockaddrInet4:
			port = sa.Port
		case *unix.SockaddrInet6:
			port = sa.Port
		}
		syn := readSYN(t, tun, uint16(port))
		reply := tcpPacket(syn.dst, syn.src, 7000, syn.seq+1, tcpSYN|tcpACK, answer)
		if _, err := unix.Write(tun, reply); err != nil {
			t.Fatalf("SYN-ACK: %v", err)
		}
		if !pollFd(t, fd, unix.POLLOUT, 3*time.Second) {
			t.Fatalf("connection to %s not established", server)
		}
		if soErr, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR); err != nil || soErr != 0 {
			t.Fatalf("connection to %s: %v %v", server, err, unix.Errno(soErr))
		}
		info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			t.Fatal(err)
		}
		return syn.mss, uint16(info.Snd_mss)
	}

	// Without the policy the kernel announces and uses the size of the
	// interface (MTU 1500).
	if announced, sent := connect(server4, 0, 1460); announced != 1460 || sent != 1460 {
		t.Fatalf("IPv4 without the policy: %d announced, %d sent, want 1460: this test proves nothing", announced, sent)
	}
	if announced, sent := connect(server6, 0, 1460); announced != 1440 || sent != 1440 {
		t.Fatalf("IPv6 without the policy: %d announced, %d sent, want 1440: this test proves nothing", announced, sent)
	}

	// The routes send traffic into a new tunnel before the protection is
	// promoted: the prepared phase already clamps, with every option off.
	// The inclusion only lifts the block of IPv6 outside a tunnel, which would
	// drop the IPv6 SYN before it reaches the clamp.
	if err := Apply(context.Background(), Policy{Phase: PhasePrepared, Mark: 0x6675, Split: SplitInclude}); err != nil {
		t.Fatalf("prepared policy refused: %v", err)
	}
	if announced, sent := connect(server4, 0, 1460); announced != TunnelMSS4 || sent != TunnelMSS4 {
		t.Errorf("IPv4, prepared phase: %d announced, %d sent, want %d", announced, sent, TunnelMSS4)
	}
	if announced, sent := connect(server6, 0, 1460); announced != TunnelMSS6 || sent != TunnelMSS6 {
		t.Errorf("IPv6, prepared phase: %d announced, %d sent, want %d", announced, sent, TunnelMSS6)
	}

	p := Policy{Phase: PhaseTunnel, KillSwitch: true, DNSProtection: true, WebRTCProtection: true, Mark: 0x6675,
		Interface: tunnel, TunnelIPv6: true, TunnelAddresses: []netip.Addr{client4, client6}, TunnelDNS: []netip.Addr{netip.MustParseAddr("10.64.0.1")}}
	if err := Apply(context.Background(), p); err != nil {
		t.Fatalf("policy refused: %v", err)
	}
	if reduced.Load() != 0 {
		t.Fatalf("policy applied without a part of it (%d): the kernel or nft of this system refuses the full form", reduced.Load())
	}
	for _, c := range []struct {
		name            string
		server          netip.Addr
		maxseg, answer  uint16
		announced, sent uint16
	}{
		{"IPv4", server4, 0, 1460, TunnelMSS4, TunnelMSS4},
		{"IPv6", server6, 0, 1460, TunnelMSS6, TunnelMSS6},
		{"IPv4, smaller SYN", server4, 1000, 1460, 1000, 1000},
		{"IPv6, smaller SYN", server6, 1000, 1460, 1000, 1000},
		{"IPv4, smaller SYN-ACK", server4, 0, 1100, TunnelMSS4, 1100},
		{"IPv6, smaller SYN-ACK", server6, 0, 1100, TunnelMSS6, 1100},
	} {
		if announced, sent := connect(c.server, c.maxseg, c.answer); announced != c.announced || sent != c.sent {
			t.Errorf("%s: %d announced, %d sent, want %d and %d", c.name, announced, sent, c.announced, c.sent)
		}
	}

	if err := Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// openTun creates the tun interface name (IP packets, no header) for the
// test and returns its file descriptor, which reads what the kernel sends
// through the interface and writes what it receives.
func openTun(t *testing.T, name string) int {
	t.Helper()
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("tun: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatalf("tun %s: %v", name, err)
	}
	return fd
}

// pollFd waits up to timeout for events on fd.
func pollFd(t *testing.T, fd int, events int16, timeout time.Duration) bool {
	t.Helper()
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); {
		fds := []unix.PollFd{{Fd: int32(fd), Events: events}}
		n, err := unix.Poll(fds, int(time.Until(deadline).Milliseconds())+1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		return n > 0 && fds[0].Revents&events != 0
	}
	return false
}

const (
	tcpSYN = 0x02
	tcpACK = 0x10
)

// tcpSegment is what the test reads of a SYN.
type tcpSegment struct {
	src, dst netip.AddrPort
	seq      uint32
	mss      uint16 // 0 without the option
}

// readSYN returns the first SYN from local port the kernel sends through the
// tun interface fd.
func readSYN(t *testing.T, fd int, port uint16) tcpSegment {
	t.Helper()
	buffer := make([]byte, 2048)
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if !pollFd(t, fd, unix.POLLIN, time.Until(deadline)) {
			break
		}
		n, err := unix.Read(fd, buffer)
		if err != nil {
			continue
		}
		if syn, ok := parseSYN(buffer[:n]); ok && syn.src.Port() == port && syn.dst.Port() == 443 {
			return syn
		}
	}
	t.Fatalf("no SYN from port %d through the tunnel", port)
	return tcpSegment{}
}

// parseSYN reads a TCP SYN without ACK in an IPv4 or IPv6 packet.
func parseSYN(packet []byte) (tcpSegment, bool) {
	var src, dst netip.Addr
	var tcp []byte
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		header := int(packet[0]&0x0f) * 4
		if packet[9] != unix.IPPROTO_TCP || header < 20 || len(packet) < header+20 {
			return tcpSegment{}, false
		}
		src, dst = netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
		tcp = packet[header:]
	case len(packet) >= 60 && packet[0]>>4 == 6:
		if packet[6] != unix.IPPROTO_TCP {
			return tcpSegment{}, false
		}
		src, dst = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
		tcp = packet[40:]
	default:
		return tcpSegment{}, false
	}
	offset := int(tcp[12]>>4) * 4
	if tcp[13]&(tcpSYN|tcpACK) != tcpSYN || offset < 20 || len(tcp) < offset {
		return tcpSegment{}, false
	}
	syn := tcpSegment{
		src: netip.AddrPortFrom(src, binary.BigEndian.Uint16(tcp[0:2])),
		dst: netip.AddrPortFrom(dst, binary.BigEndian.Uint16(tcp[2:4])),
		seq: binary.BigEndian.Uint32(tcp[4:8]),
	}
	for options := tcp[20:offset]; len(options) > 0 && options[0] != 0; {
		if options[0] == 1 { // no operation
			options = options[1:]
			continue
		}
		if len(options) < 2 || options[1] < 2 || int(options[1]) > len(options) {
			break
		}
		if options[0] == 2 && options[1] == 4 {
			syn.mss = binary.BigEndian.Uint16(options[2:4])
		}
		options = options[options[1]:]
	}
	return syn, true
}

// tcpPacket builds an IPv4 or IPv6 packet holding a TCP segment without
// data whose only option is a maximum segment size of mss.
func tcpPacket(src, dst netip.AddrPort, seq, ack uint32, flags byte, mss uint16) []byte {
	tcp := make([]byte, 24)
	binary.BigEndian.PutUint16(tcp[0:], src.Port())
	binary.BigEndian.PutUint16(tcp[2:], dst.Port())
	binary.BigEndian.PutUint32(tcp[4:], seq)
	binary.BigEndian.PutUint32(tcp[8:], ack)
	tcp[12] = byte(len(tcp)/4) << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:], 65535)
	tcp[20], tcp[21] = 2, 4
	binary.BigEndian.PutUint16(tcp[22:], mss)
	pseudo := append(src.Addr().AsSlice(), dst.Addr().AsSlice()...)
	if src.Addr().Is4() {
		pseudo = append(pseudo, 0, unix.IPPROTO_TCP)
		pseudo = binary.BigEndian.AppendUint16(pseudo, uint16(len(tcp)))
	} else {
		pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(tcp)))
		pseudo = append(pseudo, 0, 0, 0, unix.IPPROTO_TCP)
	}
	binary.BigEndian.PutUint16(tcp[16:], internetChecksum(append(pseudo, tcp...)))
	var ip []byte
	if src.Addr().Is4() {
		ip = make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(tcp)))
		binary.BigEndian.PutUint16(ip[6:], 0x4000) // do not fragment
		ip[8] = 64
		ip[9] = unix.IPPROTO_TCP
		copy(ip[12:16], src.Addr().AsSlice())
		copy(ip[16:20], dst.Addr().AsSlice())
		binary.BigEndian.PutUint16(ip[10:], internetChecksum(ip))
	} else {
		ip = make([]byte, 40)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(len(tcp)))
		ip[6] = unix.IPPROTO_TCP
		ip[7] = 64
		copy(ip[8:24], src.Addr().AsSlice())
		copy(ip[24:40], dst.Addr().AsSlice())
	}
	return append(ip, tcp...)
}

// internetChecksum is the checksum of IP and TCP headers (RFC 1071).
func internetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
