// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
)

var leakOther = ipc.Caller{UID: 1001, GID: 1001}

// openOutgoing opens a TCP connection and a connected UDP flow of an
// application of this computer, over IPv4 and IPv6, to the outside server.
func (w *leakNet) openOutgoing(port int) []*session {
	w.t.Helper()
	var flows []*session
	for _, network := range []string{"tcp4", "tcp6", "udp4", "udp6"} {
		server := leakServer4
		if strings.HasSuffix(network, "6") {
			server = "[" + leakServer6 + "]"
		}
		flows = append(flows, w.open("outgoing "+network, network, w.host, "", w.outside, fmt.Sprintf("%s:%d", server, port)))
	}
	return flows
}

// A connection this computer opened before the protection must not go on
// outside the tunnel, whoever speaks first afterwards: connection tracking
// starts with the table, or has forgotten the flow, and takes the packet of
// the server for the opening of an incoming connection.
func TestRootConnectionsOpenedBeforeTheProtectionStayBlocked(t *testing.T) {
	for name, run := range map[string]func(*leakNet){
		"server speaks at every moment": func(w *leakNet) {
			flows := w.openOutgoing(443)
			w.prepare(disconnectTestUser, WireGuard, leakOptions())
			w.silent("while connecting", true, flows...)
			w.connect()
			w.silent("connected", true, flows...)
			w.reapply()
			w.silent("table applied again", true, flows...)
			w.drop()
			w.silent("connection lost", true, flows...)
			w.restart()
			w.silent("service restarted", true, flows...)
		},
		"server silent until the tunnel is up": func(w *leakNet) {
			flows := w.openOutgoing(443)
			w.prepare(disconnectTestUser, WireGuard, leakOptions())
			w.connect()
			w.silent("connected", true, flows...)
		},
		"application first, OpenVPN": func(w *leakNet) {
			flows := w.openOutgoing(443)
			w.prepare(disconnectTestUser, OpenVPN, leakOptions())
			w.silent("while connecting", false, flows...)
			w.silent("then answered", true, flows...)
			w.connect()
			w.silent("connected", true, flows...)
		},
		"service restarted before the server speaks": func(w *leakNet) {
			flows := w.openOutgoing(443)
			w.prepare(disconnectTestUser, WireGuard, leakOptions())
			w.restart()
			w.silent("service restarted", true, flows...)
		},
		"disconnected, then another account connects": func(w *leakNet) {
			before := w.openOutgoing(443)
			w.prepare(disconnectTestUser, WireGuard, leakOptions())
			w.disconnect(disconnectTestUser, WireGuard)
			flows := append(before, w.openOutgoing(444)...)
			w.prepare(leakOther, OpenVPN, leakOptions())
			w.silent("while the other account connects", true, flows...)
			w.connect()
			w.silent("the other account connected", true, flows...)
		},
		"UDP entry of connection tracking expired": func(w *leakNet) {
			w.track()
			w.forgetUDP()
			flows := w.openOutgoing(443)
			time.Sleep(2500 * time.Millisecond)
			w.prepare(disconnectTestUser, WireGuard, leakOptions())
			w.silent("while connecting", true, flows...)
			w.connect()
			w.silent("connected", true, flows...)
		},
		"opened under a protection without the kill switch": func(w *leakNet) {
			w.track()
			w.forgetUDP()
			w.prepare(disconnectTestUser, WireGuard, leakOptions("killSwitch", false, "webRtcProtection", false))
			// The protection blocks IPv6 beside a tunnel that carries none.
			var flows []*session
			for _, network := range []string{"tcp4", "udp4"} {
				flows = append(flows, w.open("outgoing "+network, network, w.host, "", w.outside, leakServer4+":443"))
			}
			time.Sleep(2500 * time.Millisecond)
			w.prepare(disconnectTestUser, WireGuard, leakOptions())
			w.silent("kill switch enabled", true, flows...)
		},
		"table removed by another program": func(w *leakNet) {
			w.prepare(disconnectTestUser, WireGuard, leakOptions())
			w.host.sh("nft flush ruleset")
			flows := w.openOutgoing(443)
			w.e.maintainFirewall(t.Context(), false, &watchdogState{})
			w.silent("table installed again", true, flows...)
		},
		// Before the watchdog: a bridge that changes, a client that prepares.
		"table removed, then applied for another reason": func(w *leakNet) {
			w.prepare(disconnectTestUser, WireGuard, leakOptions())
			w.host.sh("nft flush ruleset")
			flows := w.openOutgoing(443)
			w.reapply()
			w.silent("table installed again", true, flows...)
		},
		// The reading of the UDP sockets is refused: the flows are unknown.
		"open connections not readable": func(w *leakNet) {
			saved := readOpenFlows
			w.t.Cleanup(func() { readOpenFlows = saved })
			readOpenFlows = failedOpenFlows
			flows := w.openOutgoing(443)
			w.prepare(disconnectTestUser, WireGuard, leakOptions())
			w.silent("while connecting", true, flows...)
			w.connect()
			w.silent("connected", true, flows...)
		},
		// A SYN of the server on an open connection opens nothing: this
		// computer answers it in that connection.
		"server sends a new SYN": func(w *leakNet) {
			flows := w.openOutgoing(443)
			w.prepare(disconnectTestUser, WireGuard, leakOptions())
			for _, s := range flows {
				if s.name == "outgoing tcp4" {
					w.outside.sendSYN(netip.MustParseAddrPort(leakServer4+":443"), s.at)
				}
			}
			time.Sleep(100 * time.Millisecond)
			w.silent("after the SYN", false, flows...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if leakNamespace(t) {
				run(newLeakNet(t, "eth0"))
			}
		})
	}
}

// A UDP flow a program opened outside the tunnel, as a weaker protection
// allowed, does not survive the options that forbid it, even once tracking has
// taken a packet of the server for the opening of a received connection. What
// this computer received from the network goes on.
func TestRootUDPFlowsAllowedByAWeakerProtectionStop(t *testing.T) {
	inclusion := leakOptions("splitTunnelMode", string(firewall.SplitInclude), "splitTunnelRoutes", []string{"10.20.0.0/16"})
	strengthened := func(w *leakNet) { w.prepare(disconnectTestUser, WireGuard, leakOptions()) }
	for name, c := range map[string]struct {
		weak      map[string]any
		networks  []string
		connected bool
		strong    func(*leakNet)
	}{
		"inclusion ended":                 {inclusion, []string{"udp4", "udp6"}, false, strengthened},
		"inclusion ended, tunnel up":      {inclusion, []string{"udp4", "udp6"}, true, strengthened},
		"exclusion of the server ended":   {leakExclusion("splitTunnelRoutes", []string{"203.0.113.0/24", "2001:db8:5::/48"}), []string{"udp4", "udp6"}, false, strengthened},
		"kill switch enabled":             {leakOptions("killSwitch", false, "webRtcProtection", false), []string{"udp4"}, false, strengthened},
		"other protocol, inclusion ended": {inclusion, []string{"udp4", "udp6"}, true, func(w *leakNet) { w.prepare(disconnectTestUser, OpenVPN, leakOptions()) }},
		"disconnected, then another account": {inclusion, []string{"udp4", "udp6"}, false, func(w *leakNet) {
			w.disconnect(disconnectTestUser, WireGuard)
			w.prepare(leakOther, WireGuard, leakOptions())
		}},
		"open connections no longer readable": {inclusion, []string{"udp4", "udp6"}, false, func(w *leakNet) {
			saved := readOpenFlows
			w.t.Cleanup(func() { readOpenFlows = saved })
			readOpenFlows = failedOpenFlows
			strengthened(w)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if !leakNamespace(t) {
				return
			}
			w := newLeakNet(t, "eth0")
			w.docker()
			container := w.guest("veth1", "docker0", "172.17.0.2/16", "172.17.0.1")
			w.track()
			w.prepare(disconnectTestUser, WireGuard, c.weak)
			if c.connected {
				w.connect()
			}
			received := []*session{w.open("published port", "udp4", w.outside, leakClient4, container, "172.17.0.2:80", leakHost4+":8080")}
			if name != "open connections no longer readable" {
				received = append(received, w.open("service", "udp4", w.outside, leakClient4, w.host, leakHost4+":2000"))
			}
			w.forgetUDP()
			for _, s := range received {
				// Its entry takes the new timeout with its next packet.
				s.client.send("again;")
			}
			var flows []*session
			for _, network := range c.networks {
				server := map[string]string{"udp4": leakServer4, "udp6": "[" + leakServer6 + "]"}[network]
				flows = append(flows, w.open("outgoing "+network, network, w.host, "", w.outside, server+":443"))
			}
			time.Sleep(2500 * time.Millisecond)
			w.host.sh(`
				echo 60 >/proc/sys/net/netfilter/nf_conntrack_udp_timeout
				echo 60 >/proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream`)
			w.alive("before", clientFirst, received...)
			for _, s := range flows {
				s.server.send("news;")
				if !s.client.received("news;", leakAnswer) {
					t.Fatalf("%s: the weaker protection stops the server", s.name)
				}
			}
			if got := w.marked(443); got != len(flows) {
				t.Fatalf("%d flows of the servers taken for received ones, want %d: the test proves nothing", got, len(flows))
			}
			c.strong(w)
			w.silent("options changed", false, flows...)
			w.silent("then answered", true, flows...)
			w.alive("options changed", clientFirst, received...)
			w.reapply()
			w.silent("table applied again", true, flows...)
			if w.iface == "" {
				w.connect()
				w.silent("connected", true, flows...)
				w.alive("connected", clientFirst, received...)
			}
		})
	}
}

// marked counts the UDP flows tracked as opened from a source port, with the
// mark of the connections received from the network.
func (w *leakNet) marked(port uint16) int {
	w.t.Helper()
	count := 0
	for _, family := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
		flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, family)
		if err != nil {
			w.t.Fatal(err)
		}
		for _, flow := range flows {
			if flow.Forward.Protocol == unix.IPPROTO_UDP && flow.Forward.SrcPort == port && flow.Mark == w.e.cfg.Mark {
				count++
			}
		}
	}
	return count
}

// track starts connection tracking before the protection, as another firewall
// does.
func (w *leakNet) track() {
	w.t.Helper()
	w.host.sh(`
		nft -f - <<-'EOF'
		table inet other {
			chain input { type filter hook input priority 0; ct state established accept; }
			chain output { type filter hook output priority 0; ct state established accept; }
		}
		EOF`)
}

// forgetUDP makes the entries of UDP flows expire a second after their next
// packet.
func (w *leakNet) forgetUDP() {
	w.t.Helper()
	w.host.sh(`
		echo 1 >/proc/sys/net/netfilter/nf_conntrack_udp_timeout
		echo 1 >/proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream`)
}

// sendSYN sends a bare SYN with addresses of its choice.
func (h *leakHost) sendSYN(from, to netip.AddrPort) {
	h.t.Helper()
	segment := make([]byte, 20)
	binary.BigEndian.PutUint16(segment[0:], from.Port())
	binary.BigEndian.PutUint16(segment[2:], to.Port())
	binary.BigEndian.PutUint32(segment[4:], 12345)
	segment[12], segment[13] = 5<<4, 2
	binary.BigEndian.PutUint16(segment[14:], 64240)
	source, destination := from.Addr().As4(), to.Addr().As4()
	pseudo := append(append(append([]byte(nil), source[:]...), destination[:]...), 0, unix.IPPROTO_TCP, 0, 20)
	var sum uint32
	for _, part := range [][]byte{pseudo, segment} {
		for i := 0; i < len(part); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(part[i:]))
		}
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(segment[16:], ^uint16(sum))
	var err error
	h.do(func() {
		var fd int
		if fd, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_TCP); err != nil {
			return
		}
		defer unix.Close(fd)
		if err = unix.Bind(fd, &unix.SockaddrInet4{Addr: source}); err == nil {
			err = unix.Sendto(fd, segment, 0, &unix.SockaddrInet4{Addr: destination})
		}
	})
	if err != nil {
		h.t.Fatalf("SYN: %v", err)
	}
}

// A session a client opened to this computer before the protection survives
// it, whoever speaks first and however long it stays silent, whether another
// firewall already followed it or not.
func TestRootSessionsReceivedBeforeTheProtectionSurvive(t *testing.T) {
	for name, opts := range map[string]map[string]any{
		"kill switch":                   leakOptions(),
		"no kill switch":                leakOptions("killSwitch", false),
		"kill switch, another firewall": leakOptions(),
	} {
		for _, protocol := range []Protocol{WireGuard, OpenVPN} {
			t.Run(name+" "+string(protocol), func(t *testing.T) {
				if !leakNamespace(t) {
					return
				}
				w := newLeakNet(t, "eth0")
				if strings.Contains(name, "another firewall") {
					w.track()
				}
				var talking, pushing, idle []*session
				for i, list := range []*[]*session{&talking, &pushing, &idle} {
					port := 22 + i*100
					*list = append(*list,
						w.open(fmt.Sprintf("session %d", port), "tcp4", w.outside, leakClient4, w.host, fmt.Sprintf("%s:%d", leakHost4, port)),
						// The service listens on every address, IPv4 and IPv6.
						w.open(fmt.Sprintf("IPv6 session %d", port), "tcp", w.outside, leakClient6, w.host, fmt.Sprintf("[%s]:%d", leakHost6, port)))
				}
				w.prepare(disconnectTestUser, protocol, opts)
				w.alive("while connecting", serverFirst, pushing...)
				w.alive("while connecting", clientFirst, talking...)
				w.connect()
				w.alive("connected", serverFirst, pushing...)
				w.alive("connected", clientFirst, talking...)
				w.reapply()
				w.reapply()
				w.alive("table applied twice", clientFirst, idle...)
				w.drop()
				w.alive("connection lost", clientFirst, idle...)
				w.restart()
				w.alive("service restarted", clientFirst, append(append(talking, pushing...), idle...)...)
				if name != "no kill switch" {
					w.host.refused("the protection still blocks", "tcp", leakServer4+":443")
				}
			})
		}
	}
}

// The tracking entries are erased while connected (conntrack -F). A session
// received under the protection goes on once the table is applied again. A
// connection a program opened through the tunnel, from the port it listens
// on, stays there.
func TestRootSessionsSurviveTheLossOfTheirTracking(t *testing.T) {
	if !leakNamespace(t) {
		return
	}
	w := newLeakNet(t, "eth0")
	w.prepare(disconnectTestUser, WireGuard, leakOptions())
	w.connect()
	received := w.open("received", "tcp4", w.outside, leakClient4, w.host, leakHost4+":22")
	reuse := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) (err error) {
		ctlErr := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1) })
		return errors.Join(err, ctlErr)
	}}
	listener, err := reuse.Listen(t.Context(), "tcp4", ":22000")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	w.vpn.serve("vpn side", leakServer4+":5000")
	dialer := net.Dialer{Timeout: leakAnswer, Control: reuse.Control, LocalAddr: &net.TCPAddr{Port: 22000}}
	conn, err := dialer.Dial("tcp4", leakServer4+":5000")
	if err != nil {
		t.Fatal(err)
	}
	through := talkOver(t, conn)
	w.outside.sh(`nft 'add table inet seen; add chain inet seen in { type filter hook prerouting priority 0; }
		add counter inet seen program; add rule inet seen in tcp sport 22000 counter name program'`)

	if err := netlink.ConntrackTableFlush(netlink.ConntrackTable); err != nil {
		t.Fatal(err)
	}
	w.reapply()
	w.alive("tracking lost", clientFirst, received)
	through.send("after;")
	if !through.received("vpn side saw "+leakTunnel4+": after;", leakAnswer) {
		t.Error("the connection opened through the tunnel no longer carries data")
	}
	if out := w.outside.sh("nft list counter inet seen program"); !strings.Contains(out, "packets 0 ") {
		t.Errorf("packets of the connection opened through the tunnel left outside it:\n%s", out)
	}
}

// The services of this computer answer new clients of the physical network
// from the address they contacted, also when they started after the
// protection; so do the ports published by a container engine.
func TestRootServicesAnswerThroughThePhysicalNetwork(t *testing.T) {
	if !leakNamespace(t) {
		return
	}
	w := newLeakNet(t, "eth0")
	w.docker()
	container := w.guest("veth1", "docker0", "172.17.0.2/16", "172.17.0.1")
	container.serve("container", "0.0.0.0:80")
	w.vpn.serve("vpn side", leakServer4+":443")
	w.outside.serve("outside", leakServer4+":443")
	// Published ports, used before the protection.
	before := w.open("published port", "tcp4", w.outside, leakClient4, container, "172.17.0.2:81", leakHost4+":8081")
	w.prepare(disconnectTestUser, WireGuard, leakOptions())
	started := func(moment string) {
		w.t.Helper()
		w.alive(moment, clientFirst, before)
		for _, network := range []string{"tcp4", "udp4"} {
			w.outside.answeredFrom(moment, network, leakClient4, leakHost4+":2000", "service saw "+leakClient4)
			w.outside.answeredFrom(moment, network, leakClient4, leakHost4+":8080", "container saw "+leakClient4)
		}
		for _, network := range []string{"tcp6", "udp6"} {
			w.outside.answeredFrom(moment, network, leakClient6, "["+leakHost6+"]:2000", "service saw "+leakClient6)
		}
	}
	w.host.serve("service", leakHost4+":2000")
	w.host.serve("service", "["+leakHost6+"]:2000")
	started("while connecting")
	w.connect()
	started("connected")
	w.restart()
	started("service restarted")
	w.host.refused("the protection still blocks", "tcp", leakServer4+":443")
}

// The way out to the API exists until the tunnel does. A program may tie its
// socket to the physical interface: the route through the tunnel does not
// hold it back then. It also exists while the tunnel keeps the routes of an
// inclusion that a preparation ended: they leave the API outside.
func TestRootAPIAddressReachedDirectlyOnlyBeforeTheTunnel(t *testing.T) {
	if !leakNamespace(t) {
		return
	}
	w := newLeakNet(t, "eth0")
	w.outside.serve("outside", leakServer4+":443")
	w.outside.serve("outside", "["+leakServer6+"]:443")
	w.vpn.serve("vpn side", leakServer4+":443")
	w.prepare(disconnectTestUser, WireGuard, leakOptions())
	w.e.state.Lock()
	w.e.apiAddrs = (*apiExceptions)(nil).update(testAddrs(leakServer4, leakServer6))
	w.e.state.Unlock()
	w.reapply()
	servers := []string{leakServer4 + ":443", "[" + leakServer6 + "]:443"}
	direct := func(moment string, open bool) {
		t.Helper()
		for _, server := range servers {
			wait := leakRefusal
			if open {
				wait = leakAnswer
			}
			if got := w.host.ask("tcp", "dev eth0", server, wait); strings.HasPrefix(got, "outside saw ") != open {
				t.Errorf("%s: %s answered %q", moment, server, got)
			}
		}
	}
	direct("before the tunnel", true)
	w.connect()
	direct("connected", false)
	w.host.answered("connected", "tcp4", leakServer4+":443", "vpn side", leakTunnel4)
	w.drop()
	direct("connection lost", true)

	w.disconnect(disconnectTestUser, WireGuard)
	w.prepare(disconnectTestUser, WireGuard, leakOptions("splitTunnelMode", "include", "splitTunnelRoutes", []string{"10.20.0.0/16"}))
	w.connect()
	w.prepare(disconnectTestUser, WireGuard, leakOptions())
	direct("inclusion ended, no address resolved", false)
	w.e.state.Lock()
	w.e.apiAddrs = (*apiExceptions)(nil).update(testAddrs(leakServer4, leakServer6))
	w.e.state.Unlock()
	w.reapply()
	direct("inclusion ended", true)
}

// Linux chooses the source of the answers of a UDP service that listens on
// every address and does not set it: once connected, the address of the
// tunnel, through the tunnel. Documented; the answer never leaves by the
// physical network, and a service bound to its address is not concerned.
func TestRootUDPServiceOnEveryAddressAnswersThroughTheTunnel(t *testing.T) {
	if !leakNamespace(t) {
		return
	}
	w := newLeakNet(t, "eth0")
	w.host.serve("bound", leakHost4+":2000")
	w.host.serve("everywhere", "0.0.0.0:2001")
	w.host.sh(`nft -f - <<-'EOF'
		table inet probe {
			counter physical { }
			counter vpn { }
			chain out {
				type filter hook output priority 300;
				udp sport 2001 oifname "eth0" counter name physical
				udp sport 2001 oifname "fuzevpn-*" ip saddr ` + leakTunnel4 + ` counter name vpn
			}
		}
		EOF`)
	w.outside.answeredFrom("before the protection", "udp4", leakClient4, leakHost4+":2001", "everywhere saw "+leakClient4)
	before := w.counted("physical")
	w.prepare(disconnectTestUser, WireGuard, leakOptions())
	w.connect()
	w.outside.answeredFrom("connected", "udp4", leakClient4, leakHost4+":2000", "bound saw "+leakClient4)
	if got := w.outside.ask("udp4", leakClient4, leakHost4+":2001", leakRefusal); got != "" {
		t.Errorf("answer %q: the documented limit no longer exists", got)
	}
	if n := w.counted("physical"); n != before {
		t.Errorf("%d answers left by the physical network", n-before)
	}
	if w.counted("vpn") == 0 {
		t.Error("no answer through the tunnel")
	}
}

// counted returns the packets of a named counter of the table inet probe.
func (w *leakNet) counted(name string) int {
	w.t.Helper()
	out := w.host.sh("nft list counter inet probe " + name)
	match := regexp.MustCompile(`packets (\d+)`).FindStringSubmatch(out)
	if match == nil {
		w.t.Fatalf("counter %s: %s", name, out)
	}
	var n int
	_, _ = fmt.Sscan(match[1], &n)
	return n
}

// answeredFrom checks the answer to a new connection from an address of h.
func (h *leakHost) answeredFrom(what, network, from, address, want string) {
	h.t.Helper()
	if got := h.ask(network, from, address, leakAnswer); !strings.HasPrefix(got, want+": ") {
		h.t.Errorf("%s: %s %s answered %q, want %q", what, network, address, got, want)
	}
}

// firewalld drops every IPv6 packet whose source is not routed back through
// the interface it came by, looked up with the mark of the packet (rule
// copied from firewalld 1.3, IPv6_rpfilter=strict, priority 10). With a
// dual-stack tunnel, only the mark leads the route back to the physical
// network.
func TestRootIncomingIPv6PassesTheFirewalldReversePathFilter(t *testing.T) {
	for name, opts := range map[string]map[string]any{
		"kill switch":    leakOptions(),
		"no kill switch": leakOptions("killSwitch", false),
	} {
		t.Run(name, func(t *testing.T) {
			if !leakNamespace(t) {
				return
			}
			w := newLeakNet(t, "eth0")
			const neighbour6 = "2001:db8:50::77"
			w.outside.sh("ip addr add " + neighbour6 + "/64 dev up0 nodad")
			w.host.sh(`nft -f - <<-'EOF'
				table inet probe {
					counter unmarked { }
					counter marked { }
					counter foreign { }
					counter dropped { }
					chain other_software {
						type filter hook prerouting priority -100;
						tcp dport 4000 meta mark set meta mark or 0x4000
					}
					chain firewalld {
						type filter hook prerouting priority 10;
						icmpv6 type { nd-router-advert, nd-neighbor-solicit } accept
						tcp dport 4000 accept
						meta nfproto ipv6 fib saddr . mark . iif oif missing counter name dropped drop
					}
					chain after {
						type filter hook prerouting priority 12;
						iifname "eth0" ip6 nexthdr tcp ct state new tcp dport 2000 meta mark 0x0 counter name unmarked
						iifname "eth0" ip6 nexthdr tcp ct state new tcp dport 2000 meta mark != 0x0 counter name marked
						iifname "eth0" tcp dport 4000 tcp flags & (syn | ack) == syn meta mark 0x4000 counter name foreign
					}
				}
				EOF`)
			w.host.serve("service", "["+leakHost6+"]:2000")
			w.host.serve("service", leakHost4+":2000")
			w.prepare(disconnectTestUser, WireGuard, opts)
			w.connect()
			for _, network := range []string{"tcp6", "udp6"} {
				for _, client := range []string{leakClient6, neighbour6} {
					w.host.sh("ip neigh flush dev eth0")
					w.outside.answeredFrom("connected", network, client, "["+leakHost6+"]:2000", "service saw "+client)
				}
			}
			w.outside.answeredFrom("connected", "tcp4", leakClient4, leakHost4+":2000", "service saw "+leakClient4)
			if w.counted("unmarked") == 0 || w.counted("marked") != 0 {
				t.Errorf("first packets after the filter: %d without a mark, %d with one", w.counted("unmarked"), w.counted("marked"))
			}
			// The mark another program reads or sets stays its own.
			w.outside.ask("tcp6", leakClient6, "["+leakHost6+"]:4000", leakRefusal)
			w.outside.ask("tcp4", leakClient4, leakHost4+":4000", leakRefusal)
			if w.counted("foreign") < 2 {
				t.Errorf("mark 0x4000 of another program found on %d packets, want one of each family at least", w.counted("foreign"))
			}
		})
	}
}

// leakProtections are the option sets that filter the forwarded traffic
// differently.
var leakProtections = map[string]map[string]any{
	"kill switch":                  leakOptions(),
	"kill switch alone, exclusion": leakExclusion("dnsProtection", false),
	"DNS protection":               leakOptions("killSwitch", false),
	"DNS protection, exclusion":    leakExclusion("killSwitch", false),
	"nothing":                      leakOptions("killSwitch", false, "dnsProtection", false, "webRtcProtection", false),
}

// The DNS of containers and virtual machines never leaves in clear while the
// kill switch or DNS protection is on, and always works between guests of
// this computer.
func TestRootForwardedDNS(t *testing.T) {
	for name, opts := range leakProtections {
		for _, bridged := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s bridge-nf-call-iptables=%d", name, bridged), func(t *testing.T) {
				if !leakNamespace(t) {
					return
				}
				w := newLeakNet(t, "eth0")
				w.docker()
				w.bridgeNetfilter(bridged)
				w.host.sh("ip link add br-other type bridge; ip addr add 172.18.0.1/16 dev br-other; ip link set br-other up")
				client := w.guest("veth1", "docker0", "172.17.0.2/16", "172.17.0.1")
				resolver := w.guest("veth2", "docker0", "172.17.0.3/16", "172.17.0.1")
				resolver.serve("same bridge", "0.0.0.0:53")
				// A subnet of the guests this computer has no address in.
				client.sh("ip addr add 10.99.0.2/24 dev eth0")
				resolver.sh("ip addr add 10.99.0.3/24 dev eth0")
				w.guest("veth3", "br-other", "172.18.0.2/16", "172.18.0.1").serve("other bridge", "0.0.0.0:53")
				w.outside.serve("box", leakRouter4+":53")
				w.outside.serve("box", leakRouter4+":5454")
				w.outside.serve("outside", leakServer4+":53")
				w.vpn.serve("vpn side", leakServer4+":53")
				check := func(phase string, armed, connected bool) {
					for _, network := range []string{"tcp4", "udp4"} {
						what := phase + ", " + network
						client.answered(what, network, "172.17.0.3:53", "same bridge", "172.17.0.2")
						client.answered(what, network, "10.99.0.3:53", "same bridge", "10.99.0.2")
						client.answered(what, network, "10.43.0.10:53", "same bridge", "172.17.0.1")
						client.answered(what, network, "172.18.0.2:53", "other bridge", "172.18.0.1")
						if name == "nothing" || !armed {
							if !connected {
								client.answered(what, network, leakRouter4+":53", "box", leakHost4)
							}
							continue
						}
						client.refusedBy(what, network, leakRouter4+":53", "box")
						if connected {
							client.answered(what, network, leakServer4+":53", "vpn side", leakTunnel4)
						} else {
							client.refused(what, network, leakServer4+":53")
						}
					}
					if !connected || opts["splitTunnelLan"] == true {
						// The path itself is open: DNS alone is refused.
						client.answered(phase, "tcp4", leakRouter4+":5454", "box", leakHost4)
					}
				}
				check("before the protection", false, false)
				w.prepare(disconnectTestUser, WireGuard, opts)
				check("prepared", true, false)
				w.connect()
				check("connected", true, true)
			})
		}
	}
}

// refusedBy checks that the service name never answers. Another one may: the
// VPN side, once the traffic goes through the tunnel.
func (h *leakHost) refusedBy(what, network, address, name string) {
	h.t.Helper()
	if got := h.ask(network, "", address, leakRefusal); strings.HasPrefix(got, name+" saw ") {
		h.t.Errorf("%s: %s %s answered %q", what, network, address, got)
	}
}

// Whatever the options, nothing opens a connection from the VPN side to a
// published port, while the guests reach the VPN and get their answers.
func TestRootPublishedPortsClosedToTheVPN(t *testing.T) {
	for name, opts := range leakProtections {
		for _, protocol := range []Protocol{WireGuard, OpenVPN} {
			t.Run(name+" "+string(protocol), func(t *testing.T) {
				if !leakNamespace(t) {
					return
				}
				w := newLeakNet(t, "eth0")
				w.docker()
				container := w.guest("veth1", "docker0", "172.17.0.2/16", "172.17.0.1")
				container.serve("container", "0.0.0.0:80")
				w.host.serve("host", "0.0.0.0:9090")
				w.vpn.serve("vpn side", leakServer4+":443")
				w.outside.serve("outside", leakServer4+":443")
				w.prepare(disconnectTestUser, protocol, opts)
				w.connect()
				for _, network := range []string{"tcp4", "udp4"} {
					w.vpn.refused("from the VPN side", network, leakTunnel4+":8080")
					w.vpn.refused("from the VPN side", network, leakTunnel4+":9090")
					container.answered("through the VPN", network, leakServer4+":443", "vpn side", leakTunnel4)
					w.outside.answeredFrom("from outside", network, leakClient4, leakHost4+":8080", "container saw "+leakClient4)
				}
			})
		}
	}
}

// A neighbour finds neither the addresses of the tunnel nor what listens on
// them, as long as the tunnel exists: the preparation of the other protocol
// leaves it in place, and a crash of the service leaves its interface until
// the next start has removed it.
func TestRootTunnelAddressesStayHiddenUntilTheTunnelIsGone(t *testing.T) {
	for _, protocol := range []Protocol{WireGuard, OpenVPN} {
		t.Run(string(protocol), func(t *testing.T) {
			if !leakNamespace(t) {
				return
			}
			w := newLeakNet(t, "eth0")
			w.host.serve("service", "[::]:2000")
			w.outside.sh(fmt.Sprintf(`
				ip route add %s/32 dev up0
				ip -6 route add fd00:66::5/128 via %s`, leakTunnel4, leakHost6))
			// Not /sys/class/net: it shows the namespace /sys was mounted in.
			hardware := strings.TrimSpace(w.host.sh("ip -o link show dev eth0 | sed 's/.* link.ether \\([^ ]*\\) .*/\\1/'"))
			hidden := func(moment string) {
				t.Helper()
				w.outside.answered(moment, "tcp4", leakHost4+":2000", "service", leakRouter4)
				if out := w.asks(leakTunnel4); strings.Contains(out, "lladdr") {
					t.Errorf("%s: this computer tells the network that it holds %s: %q", moment, leakTunnel4, out)
				}
				// Told where it is, the neighbour still reaches nothing.
				w.outside.sh("ip neigh replace " + leakTunnel4 + " lladdr " + hardware + " dev up0")
				w.outside.refused(moment, "tcp4", leakTunnel4+":2000")
				w.outside.sh("ip neigh del " + leakTunnel4 + " dev up0")
				w.outside.refused(moment, "tcp6", "[fd00:66::5]:2000")
			}
			w.prepare(disconnectTestUser, protocol, leakOptions())
			w.connect()
			hidden("connected")
			for _, prepared := range []Protocol{disconnectTestOther(protocol), protocol} {
				w.prepare(disconnectTestUser, prepared, leakOptions())
				hidden(string(prepared) + " prepared")
			}

			saved, first := applyTable, true
			applyTable = func(ctx context.Context, p firewall.Policy) error {
				err := saved(ctx, p)
				if first {
					first = false
					if !netconf.LinkExists(w.iface) {
						t.Error("the interface went before the table: the test proves nothing")
					}
					hidden("after a crash")
				}
				return err
			}
			defer func() { applyTable = saved }()
			// The unit that precedes the service comes first.
			w.earlyBoot()
			if first {
				t.Error("the table was not applied before the service starts")
			}
			first = true
			w.restart()
			if table := nftTable(t); first || netconf.LinkExists(w.iface) || strings.Contains(table, "tunnel_addresses") {
				t.Errorf("once the tunnel is gone:\n%s", table)
			}
		})
	}
}

// A virtual machine bridged to the physical interface is a computer of that
// network: the protection changes nothing for it, even when its frames cross
// the IP hooks. When it uses this computer as its router instead, it is
// protected as the other guests.
func TestRootGuestsBridgedToThePhysicalNetwork(t *testing.T) {
	for _, bridged := range []int{0, 1} {
		for name, opts := range map[string]map[string]any{"kill switch": leakOptions(), "exclusion": leakExclusion()} {
			t.Run(fmt.Sprintf("%s bridge-nf-call-iptables=%d", name, bridged), func(t *testing.T) {
				if !leakNamespace(t) {
					return
				}
				w := newLeakNet(t, "br0")
				w.bridgeNetfilter(bridged)
				w.host.sh("echo 1 >/proc/sys/net/ipv4/ip_forward")
				direct := w.guest("vm1", "br0", "192.168.50.30/24", leakRouter4)
				routed := w.guest("vm2", "br0", "192.168.50.31/24", leakHost4)
				w.outside.serve("outside", leakServer4+":443")
				w.outside.serve("outside", leakRouter4+":53")
				w.vpn.serve("vpn side", leakServer4+":443")
				check := func(phase string) {
					for _, network := range []string{"tcp4", "udp4"} {
						direct.answered(phase, network, leakServer4+":443", "outside", "192.168.50.30")
						direct.answered(phase, network, leakRouter4+":53", "outside", "192.168.50.30")
					}
				}
				check("before the protection")
				routed.answered("before the protection", "tcp4", leakServer4+":443", "outside", "192.168.50.31")
				w.prepare(disconnectTestUser, WireGuard, opts)
				check("prepared")
				routed.refused("prepared, through this computer", "tcp4", leakServer4+":443")
				routed.refused("prepared, through this computer", "udp4", leakServer4+":443")
				w.connect()
				w.vpn.sh("ip route add 192.168.50.0/24 dev vpn0")
				check("connected")
				if name == "exclusion" { // the way back needs the local network
					routed.answered("connected, through this computer", "tcp4", leakServer4+":443", "vpn side", "192.168.50.31")
				} else {
					routed.refusedBy("connected, through this computer", "tcp4", leakServer4+":443", "outside")
				}
			})
		}
	}
}
