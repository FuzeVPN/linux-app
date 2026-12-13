// SPDX-License-Identifier: MPL-2.0

package wg

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// These tests run the linked amneziawg-go engine on the configuration the
// service writes for it. TestAmneziaUAPI compares that configuration with
// names written by hand: a release of the engine that renamed a key would
// leave it green and break every AmneziaWG connection.

// engineState reads the configuration back from the engine: every value of
// each key, in the order of the engine.
func engineState(t *testing.T, dev *awgdevice.Device) map[string][]string {
	t.Helper()
	text, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	state := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("line %q of the engine state has no value", line)
		}
		state[key] = append(state[key], value)
	}
	return state
}

// The engine reads every key of the configuration and reports the values
// it was given: the keys, the mark, the four paddings and the four message
// types, the header protection key, the two switches and the peer.
func TestLinkedEngineReadsTheAmneziaConfiguration(t *testing.T) {
	plain := amneziaTestConfig(t)
	other := amneziaTestConfig(t)
	params := *other.Amnezia
	params.S = [4]uint16{15, 24, 33, 42}
	params.H = [4]string{"100-200", "300-400", "500-600", "700-800"}
	params.RandomTrailers, params.DisableCookies = false, true
	for i := range params.HeaderProtectionKey {
		params.HeaderProtectionKey[i] = byte(0xa0 + i)
	}
	other.Amnezia = &params
	other.Mark = 0x1234
	other.PersistentKeepalive = 0
	other.Endpoint = netip.MustParseAddrPort("192.0.2.77:443")
	other.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}

	for name, cfg := range map[string]Config{"profile of the tests": plain, "other values": other} {
		t.Run(name, func(t *testing.T) {
			dev, err := runAmnezia(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0], cfg)
			if err != nil {
				t.Fatalf("the linked engine does not start on the configuration of the service: %v", err)
			}
			defer dev.Close()
			p := cfg.Amnezia
			flag := func(on bool) string {
				if on {
					return "1"
				}
				return "0"
			}
			want := map[string][]string{
				"private_key":           {hex.EncodeToString(cfg.PrivateKey[:])},
				"fwmark":                {strconv.FormatUint(uint64(cfg.Mark), 10)},
				"s1":                    {strconv.Itoa(int(p.S[0]))},
				"s2":                    {strconv.Itoa(int(p.S[1]))},
				"s3":                    {strconv.Itoa(int(p.S[2]))},
				"s4":                    {strconv.Itoa(int(p.S[3]))},
				"h1":                    {p.H[0]},
				"h2":                    {p.H[1]},
				"h3":                    {p.H[2]},
				"h4":                    {p.H[3]},
				"header_protection_key": {hex.EncodeToString(p.HeaderProtectionKey[:])},
				"random_trailers":       {flag(p.RandomTrailers)},
				"disable_cookies":       {flag(p.DisableCookies)},
				"public_key":            {hex.EncodeToString(cfg.PeerPublicKey[:])},
				// The test transport names every endpoint by its port.
				"endpoint": {"127.0.0.1:" + strconv.Itoa(int(cfg.Endpoint.Port()))},
			}
			if seconds := int(cfg.PersistentKeepalive / time.Second); seconds != 0 {
				want["persistent_keepalive_interval"] = []string{strconv.Itoa(seconds)}
			}
			for _, prefix := range cfg.AllowedIPs {
				want["allowed_ip"] = append(want["allowed_ip"], prefix.String())
			}
			got := engineState(t, dev)
			slices.Sort(got["allowed_ip"])
			slices.Sort(want["allowed_ip"])
			for key, values := range want {
				if !slices.Equal(got[key], values) {
					t.Errorf("the engine reports %s = %q, want %q", key, got[key], values)
				}
			}
			// What the service leaves at the defaults of the engine, and
			// what describes the state of the tunnel, not its configuration.
			for _, key := range []string{"listen_port", "protocol_version", "preshared_key", "last_handshake_time_sec", "last_handshake_time_nsec", "tx_bytes", "rx_bytes"} {
				delete(got, key)
			}
			for key, values := range got {
				if _, known := want[key]; !known {
					t.Errorf("the engine reports %s = %q, which the service never set", key, values)
				}
			}
		})
	}

	// A configuration the engine cannot read is refused, without quoting it.
	broken := amneziaTestConfig(t)
	bad := *broken.Amnezia
	bad.H[1] = "not-a-header"
	broken.Amnezia = &bad
	_, err := runAmnezia(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0], broken)
	if err == nil || strings.Contains(err.Error(), "not-a-header") {
		t.Fatalf("configuration with an unreadable H2: error %v, want a refusal that does not quote the profile", err)
	}
}

// amneziaServer is the other end of the tunnel of cfg: the same engine,
// with the obfuscation parameters of the profile and cfg's key as its peer.
func amneziaServer(t *testing.T, cfg Config, private wgtypes.Key, bind awgconn.Bind, listen string) (*awgdevice.Device, *tuntest.ChannelTUN) {
	t.Helper()
	p := cfg.Amnezia
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(private[:]))
	b.WriteString(listen)
	for i := range p.S {
		fmt.Fprintf(&b, "s%d=%d\nh%d=%s\n", i+1, p.S[i], i+1, p.H[i])
	}
	fmt.Fprintf(&b, "header_protection_key=%s\n", hex.EncodeToString(p.HeaderProtectionKey[:]))
	fmt.Fprintf(&b, "random_trailers=%t\ndisable_cookies=%t\n", p.RandomTrailers, p.DisableCookies)
	client := cfg.PrivateKey.PublicKey()
	fmt.Fprintf(&b, "replace_peers=true\npublic_key=%s\nreplace_allowed_ips=true\n", hex.EncodeToString(client[:]))
	for _, address := range cfg.Addresses {
		fmt.Fprintf(&b, "allowed_ip=%s\n", address)
	}
	channel := tuntest.NewChannelTUN()
	dev := awgdevice.NewDevice(channel.TUN(), bind, awgdevice.NewLogger(awgdevice.LogLevelError, "test server: "))
	if err := dev.IpcSet(b.String()); err != nil {
		dev.Close()
		t.Fatalf("test server: %v", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		t.Fatalf("test server: %v", err)
	}
	t.Cleanup(dev.Close)
	return dev, channel
}

// amneziaPairConfig is amneziaTestConfig with a peer whose private key the
// test keeps, to run the other end.
func amneziaPairConfig(t *testing.T) (Config, wgtypes.Key) {
	t.Helper()
	cfg := amneziaTestConfig(t)
	server, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.PeerPublicKey = server.PublicKey()
	params := *cfg.Amnezia
	params.S = [4]uint16{15, 24, 33, 42}
	params.H = [4]string{"100-200", "300-400", "500-600", "700-800"}
	cfg.Amnezia = &params
	return cfg, server
}

// With the configuration of the service, the engine completes a handshake
// with a peer that has the parameters of the profile and carries a packet
// to it. Both ends run in this process, on a transport and interfaces made
// of channels: no socket, no privilege.
func TestLinkedEngineConnectsWithTheAmneziaConfiguration(t *testing.T) {
	cfg, serverKey := amneziaPairConfig(t)
	binds := bindtest.NewChannelBinds()
	// The channel transport reaches its peer as port 1 or 3.
	cfg.Endpoint = netip.MustParseAddrPort("192.0.2.10:1")
	_, server := amneziaServer(t, cfg, serverKey, binds[1], "")
	clientTUN := tuntest.NewChannelTUN()
	client, err := runAmnezia(clientTUN.TUN(), binds[0], cfg)
	if err != nil {
		t.Fatalf("the linked engine does not start on the configuration of the service: %v", err)
	}
	defer client.Close()

	packet := tuntest.Ping(netip.MustParseAddr("10.240.0.1"), cfg.Addresses[0].Addr())
	// A tunnel of datagrams may lose one, and over this transport without
	// any latency the engine sometimes drops the packet it held during the
	// handshake: the packet is sent again until one crosses.
	deadline := time.After(30 * time.Second)
	for crossed := false; !crossed; {
		select {
		case clientTUN.Outbound <- packet:
		case <-deadline:
			t.Fatal("the engine configured by the service reads nothing from its interface")
		}
		select {
		case got := <-server.Inbound:
			if string(got) != string(packet) {
				t.Fatalf("the packet changed in the tunnel: %x, want %x", got, packet)
			}
			crossed = true
		case <-time.After(100 * time.Millisecond):
		case <-deadline:
			t.Fatal("no packet crossed the tunnel: the peer and the engine configured by the service did not complete a handshake")
		}
	}
	stats, err := userspaceStats(client)
	if err != nil || stats.LastHandshake.IsZero() || stats.Sent == 0 {
		t.Fatalf("statistics after the packet: %+v, %v; want a handshake and bytes sent", stats, err)
	}
}

// amneziaMarkChild names the variable that makes
// TestAmneziaTunnelMarksItsTransport do its work: it is set in the copy the
// test starts in a new, empty network namespace.
const amneziaMarkChild = "FUZEVPN_AWG_MARK_CHILD"

// The whole of Up for an AmneziaWG profile, on the kernel of this system:
// the TUN interface, the engine on real sockets, a handshake with a peer on
// the loopback interface, and the mark. A rule drops every packet to the
// port of the peer that does not carry the mark of the service, as the kill
// switch does for the transport of the tunnel: the handshake only completes
// if the engine marks its packets. The interface and the rule only exist in
// a new network namespace (unshare -n), never in the network of the computer
// running the test. Needs root, nft, unshare and the tun driver.
func TestAmneziaTunnelMarksItsTransport(t *testing.T) {
	if os.Getenv(amneziaMarkChild) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("needs root")
		}
		if _, err := exec.LookPath("nft"); err != nil {
			t.Skip("needs nft")
		}
		unshare, err := exec.LookPath("unshare")
		if err != nil {
			t.Skip("needs unshare")
		}
		if _, err := os.Stat("/dev/net/tun"); err != nil {
			t.Skip("no tun driver")
		}
		cmd := exec.Command(unshare, "-n", os.Args[0], "-test.run", "^TestAmneziaTunnelMarksItsTransport$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), amneziaMarkChild+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestAmneziaTunnelMarksItsTransport") {
			t.Fatalf("in a new network namespace: %v\n%s", err, out)
		}
		return
	}

	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	cfg, serverKey := amneziaPairConfig(t)
	// The peer listens on a port the system picks.
	serverDev, server := amneziaServer(t, cfg, serverKey, awgconn.NewDefaultBind(), "listen_port=0\n")
	ports := engineState(t, serverDev)["listen_port"]
	if len(ports) != 1 {
		t.Fatalf("listen port of the test server: %q", ports)
	}
	port, err := strconv.ParseUint(ports[0], 10, 16)
	if err != nil || port == 0 {
		t.Fatalf("listen port of the test server: %q", ports)
	}
	cfg.Endpoint = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))

	rule := fmt.Sprintf("table inet fuzevpn_awg_test {\n\tchain output {\n\t\ttype filter hook output priority 0; policy accept;\n"+
		"\t\tudp dport %d meta mark != 0x%x drop\n\t}\n}\n", port, cfg.Mark)
	nft := exec.Command("nft", "-f", "-")
	nft.Stdin = strings.NewReader(rule)
	if out, err := nft.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v\n%s", err, out)
	}
	// The rule works: a packet without the mark does not leave.
	plain, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(cfg.Endpoint))
	if err != nil {
		t.Fatal(err)
	}
	_, err = plain.Write([]byte("unmarked"))
	plain.Close()
	if !errors.Is(err, unix.EPERM) {
		t.Fatalf("unmarked packet to the port of the peer: %v, want it dropped (if not, this test proves nothing)", err)
	}

	tunnel, err := Up(cfg)
	if err != nil {
		t.Fatalf("Up: %v", err)
	}
	defer tunnel.Close()
	if !tunnel.Amnezia {
		t.Fatal("the tunnel does not run the AmneziaWG engine")
	}
	link, err := netlink.LinkByName(InterfaceName)
	if err != nil {
		t.Fatalf("interface: %v", err)
	}
	if link.Attrs().MTU != cfg.MTU {
		t.Fatalf("MTU of the interface %d, want %d", link.Attrs().MTU, cfg.MTU)
	}
	// What the routing of the service does elsewhere: one destination into
	// the tunnel, and a packet to it, which starts the handshake.
	inside := netip.MustParseAddr("10.240.0.1")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: inside.AsSlice(), Mask: net.CIDRMask(32, 32)}}); err != nil {
		t.Fatalf("route into the tunnel: %v", err)
	}
	probe, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(inside, 9)))
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	// A tunnel of datagrams may lose one: the packet is sent again until
	// one crosses.
	deadline := time.After(30 * time.Second)
	for crossed := false; !crossed; {
		if _, err := probe.Write([]byte("through the tunnel")); err != nil {
			t.Fatalf("packet into the tunnel: %v", err)
		}
		select {
		case got := <-server.Inbound:
			// An IPv4 packet from the address of the tunnel to the probed one.
			if len(got) < 20 || got[0]>>4 != 4 || netip.AddrFrom4([4]byte(got[12:16])) != cfg.Addresses[0].Addr() ||
				netip.AddrFrom4([4]byte(got[16:20])) != inside {
				t.Fatalf("unexpected packet out of the tunnel: %x", got)
			}
			crossed = true
		case <-time.After(100 * time.Millisecond):
		case <-deadline:
			t.Fatal("no packet crossed the tunnel: no handshake, although only unmarked packets are dropped")
		}
	}
	stats, err := tunnel.Stats()
	if err != nil || !stats.HasHandshake || stats.Sent == 0 || stats.Received == 0 {
		t.Fatalf("statistics of the tunnel: %+v, %v; want a handshake and bytes both ways", stats, err)
	}
	// The handshake moved peer bytes, but only decrypted IP traffic
	// should advance the interface counter used by the stall check.
	rx := func() uint64 {
		t.Helper()
		iface, err := netlink.LinkByName(InterfaceName)
		if err != nil || iface.Attrs().Statistics == nil {
			t.Fatalf("missing AmneziaWG interface counters: %v", err)
		}
		return iface.Attrs().Statistics.RxPackets
	}
	if count := rx(); count != 0 {
		t.Fatalf("handshake alone accounted for %d received IP packets", count)
	}
	packet := tuntest.Ping(cfg.Addresses[0].Addr(), inside)
	for rx() == 0 {
		select {
		case server.Outbound <- packet:
			time.Sleep(50 * time.Millisecond)
		case <-deadline:
			t.Fatal("no incoming packet on the AmneziaWG interface after its handshake")
		}
	}
	if err := tunnel.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := netlink.LinkByName(InterfaceName); err == nil {
		t.Fatal("interface left after Close")
	}
}
