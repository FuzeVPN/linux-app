// SPDX-License-Identifier: MPL-2.0

package firewall

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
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

func tunnelPolicy() Policy {
	p := basePolicy()
	p.Phase = PhaseTunnel
	p.Interface = "fuzevpn-wg"
	p.TunnelAddresses = []netip.Addr{netip.MustParseAddr("10.66.0.5")}
	return p
}

// F-72: a kernel without ARP support in nf_tables refuses any script that
// names the arp family. The kill switch must not go with it: the policy is
// installed without the arp table, and without the reply marking as well
// when the system refuses both.
func TestApplyGoesWithoutWhatTheSystemRefuses(t *testing.T) {
	refused := errors.New("nft: Error: Could not process rule: Operation not supported")
	for _, c := range []struct {
		name          string
		refuse        func(script string) bool
		arp, marking  bool
		attempts      int
		prepared, err bool
	}{
		{name: "nothing refused", refuse: func(string) bool { return false }, arp: true, marking: true, attempts: 1},
		{name: "arp family", refuse: func(s string) bool { return strings.Contains(s, "table arp ") }, marking: true, attempts: 2},
		{name: "arp family, prepared phase", refuse: func(s string) bool { return strings.Contains(s, "table arp ") }, marking: true, attempts: 2, prepared: true},
		{name: "reply marking", refuse: func(s string) bool { return strings.Contains(s, "chain prerouting {") }, arp: true, attempts: 3},
		{name: "both", refuse: func(s string) bool {
			return strings.Contains(s, "table arp ") || strings.Contains(s, "chain prerouting {")
		}, attempts: 4},
		{name: "everything", refuse: func(string) bool { return true }, attempts: 4, err: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			scripts := stubNft(t, func(script string) error {
				if c.refuse(script) {
					return refused
				}
				return nil
			})
			p := tunnelPolicy()
			p.StealthReplies = []StealthReply{{
				Source: netip.MustParseAddr("192.0.2.1"),
				Entry:  netip.MustParseAddrPort("203.0.113.11:443"),
			}}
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
			indexOf(t, chain(t, last, "output"), "ip saddr 192.0.2.1 ip daddr 203.0.113.11 tcp dport 443 drop")
			if !c.prepared {
				indexOf(t, chain(t, last, "tunnel_addresses"), "ip daddr { 10.66.0.5 } drop")
			}
			if got := strings.Contains(last, "table arp "); got != c.arp {
				t.Errorf("arp table in the policy installed: %v, want %v\n%s", got, c.arp, last)
			}
			if got := strings.Contains(last, "chain prerouting {"); got != c.marking {
				t.Errorf("reply marking in the policy installed: %v, want %v", got, c.marking)
			}
		})
	}
	// A policy that already goes without both has nothing left to drop.
	scripts := stubNft(t, func(string) error { return refused })
	p := tunnelPolicy()
	p.WithoutARP, p.WithoutReplyMarking = true, true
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

// F-72: with the policy of the tunnel phase applied, the kernel of this
// system answers no ARP for the IPv4 address of the tunnel on a physical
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
	for _, sender := range []netip.Addr{unspecified, neighbour} {
		if probe(sender, tunnelAddr) {
			t.Errorf("ARP answer for the tunnel address to a request from %s", sender)
		}
	}
	if !probe(neighbour, hostAddr) {
		t.Error("the address of the physical interface no longer answers ARP")
	}

	// Outside the tunnel phase nothing is filtered any more.
	p.Phase = PhasePrepared
	if err := Apply(context.Background(), p); err != nil {
		t.Fatalf("policy refused: %v", err)
	}
	if out, err := exec.Command("nft", "list", "tables").CombinedOutput(); err != nil || strings.Contains(string(out), "table arp") {
		t.Fatalf("arp table left in the prepared phase: %v\n%s", err, out)
	}
	if !probe(unspecified, tunnelAddr) {
		t.Error("ARP still filtered in the prepared phase")
	}
	p.Phase = PhaseTunnel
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
