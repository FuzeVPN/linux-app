// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// reversePath sets the reverse path filter of every interface of this
// computer, present and to come.
func (w *leakNet) reversePath(value string) {
	w.t.Helper()
	w.host.sh("for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo " + value + " >$f; done")
}

// changed tells the service that the network changed, as its watch does.
func (w *leakNet) changed() {
	w.t.Helper()
	w.e.onLocalNetworksChanged(context.Background())
	if !w.e.waitBackground(10 * time.Second) {
		w.t.Fatal("the change of network is still being applied")
	}
}

// move gives this computer the IPv4 address host behind router, in place of
// the previous one.
func (w *leakNet) move(from, host, router string) {
	w.t.Helper()
	w.outside.sh("ip addr replace " + router + "/24 dev up0")
	w.host.sh(fmt.Sprintf(`
		ip addr del %s/24 dev eth0
		ip addr add %s/24 dev eth0
		ip route replace default via %s dev eth0`, from, host, router))
	w.changed()
}

// tcpFrom opens a connection from h, from the address source when it is given,
// and returns the error and the time it took.
func (h *leakHost) tcpFrom(source, address string, wait time.Duration) (error, time.Duration) {
	dialer := net.Dialer{Timeout: wait}
	if source != "" {
		dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
	}
	var conn net.Conn
	var err error
	start := time.Now()
	h.do(func() { conn, err = dialer.Dial("tcp", address) })
	if err == nil {
		conn.Close()
	}
	return err, time.Since(start)
}

// transport returns the answer of the server at address to the transport of
// the tunnel, which carries the mark of the service, or "".
func (w *leakNet) transport(network, address string, wait time.Duration) string {
	dialer := net.Dialer{Timeout: wait, Control: func(_, _ string, c syscall.RawConn) (err error) {
		ctlErr := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(w.e.cfg.Mark)) })
		return errors.Join(err, ctlErr)
	}}
	conn, err := dialer.Dial(network, address)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("handshake"))
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 64)
	n, _ := conn.Read(buf)
	return string(buf[:n])
}

// asks returns the entry of the gateway for address after it asked again, as it
// does when its entry grows old.
func (w *leakNet) asks(address string) string {
	w.t.Helper()
	return w.outside.sh("ip neigh flush dev up0; ping -c1 -W1 " + address + " >/dev/null || true; ip neigh show to " + address + " dev up0")
}

// knows checks that the gateway still finds this computer at address.
func (w *leakNet) knows(moment, address string) {
	w.t.Helper()
	out := w.asks(address)
	if !strings.Contains(out, "lladdr") {
		w.t.Errorf("%s: this computer does not answer the ARP requests of the gateway: %q", moment, strings.TrimSpace(out))
	}
}

// noRuleLeft checks that nothing of the routing stays.
func (w *leakNet) noRuleLeft() {
	w.t.Helper()
	out := w.host.sh("ip rule; ip -6 rule; ip route show table 26229 2>/dev/null || true; ip -6 route show table 26229 2>/dev/null || true")
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "526") || strings.Contains(line, "fuzevpn") || strings.Contains(line, "fe80::6675") {
			w.t.Errorf("left after the disconnection: %s", line)
		}
	}
}

// What the physical network sends this computer, and what it answers, passes
// whatever the reverse path filter, the options and what the tunnel carries,
// when connected and after each change of address. Nothing else leaves outside
// the tunnel for it.
func TestRootPhysicalNetworkKeepsBothWays(t *testing.T) {
	const neighbour = "192.168.50.77"
	protections := map[string]map[string]any{
		"kill switch":    leakOptions(),
		"no kill switch": leakOptions("killSwitch", false, "dnsProtection", false, "webRtcProtection", false),
		"exclusion":      leakExclusion("splitTunnelLan", false),
	}
	for _, c := range []struct {
		filter, options string
		ipv6            bool
		protocol        Protocol
	}{
		{"1", "kill switch", false, WireGuard},
		{"1", "no kill switch", false, OpenVPN},
		{"1", "exclusion", true, WireGuard},
		{"1", "no kill switch", true, WireGuard},
		{"0", "exclusion", false, WireGuard},
		{"2", "kill switch", false, OpenVPN},
		{"2", "no kill switch", true, WireGuard},
	} {
		t.Run(fmt.Sprintf("rp_filter %s, %s, IPv6 %v", c.filter, c.options, c.ipv6), func(t *testing.T) {
			if !leakNamespace(t) {
				return
			}
			w := newLeakNet(t, "eth0")
			w.reversePath(c.filter)
			w.outside.sh("ip addr add " + neighbour + "/24 dev up0")
			w.outside.serve("outside", leakServer4+":443")
			w.outside.serve("outside", leakRouter4+":5000")
			w.outside.serve("outside", leakRouter4+":53")
			w.vpn.serve("vpn side", leakServer4+":443")
			w.host.serve("service", "0.0.0.0:2000")
			w.host.serve("service", "["+leakHost6+"]:2006")
			before := []*session{
				w.open("session", "tcp4", w.outside, leakClient4, w.host, leakHost4+":22"),
				w.open("IPv6 session", "tcp6", w.outside, leakClient6, w.host, "["+leakHost6+"]:22"),
			}
			w.prepare(disconnectTestUser, c.protocol, protections[c.options])
			w.connectTunnel(c.ipv6)
			moment := "connected"
			// address is that of this computer, router its gateway.
			check := func(address, router string) {
				t.Helper()
				w.knows(moment, address)
				for _, client := range []string{leakClient4, router, neighbour} {
					if strings.HasPrefix(address, "192.168.60.") && client == neighbour {
						continue // on another network now
					}
					w.outside.answeredFrom(moment, "tcp4", client, address+":2000", "service saw "+client)
				}
				w.outside.answeredFrom(moment, "tcp6", leakClient6, "["+leakHost6+"]:2006", "service saw "+leakClient6)
				// The transport of the tunnel, marked.
				for _, network := range []string{"tcp4", "udp4"} {
					if got := w.transport(network, leakServer4+":443", leakAnswer); !strings.HasPrefix(got, "outside saw "+address) {
						t.Errorf("%s: %s transport of the tunnel answered %q", moment, network, got)
					}
				}
				// The rest uses the tunnel, or nothing: the address of the
				// physical network is not a way out, for root either.
				w.host.answered(moment, "tcp4", leakServer4+":443", "vpn side", leakTunnel4)
				var wait sync.WaitGroup
				for _, target := range []string{leakServer4 + ":443", leakRouter4 + ":5000", leakRouter4 + ":53"} {
					for _, network := range []string{"tcp4", "udp4"} {
						wait.Go(func() {
							if got := w.host.ask(network, address, target, leakRefusal); strings.HasPrefix(got, "outside") {
								t.Errorf("%s: %s from the physical address to %s left outside the tunnel", moment, network, target)
							}
						})
					}
				}
				wait.Wait()
			}
			check(leakHost4, leakRouter4)
			w.alive(moment, clientFirst, before...)

			moment = "another network"
			w.move(leakHost4, "192.168.60.2", "192.168.60.1")
			check("192.168.60.2", "192.168.60.1")
			moment = "another address of the same network"
			w.move("192.168.60.2", "192.168.60.3", "192.168.60.1")
			check("192.168.60.3", "192.168.60.1")
			moment = "network gone then back"
			w.host.sh("ip addr del 192.168.60.3/24 dev eth0")
			w.changed()
			if sources := w.e.route.ReturnSources; len(sources) != 0 {
				t.Errorf("rules left for %v without a network", sources)
			}
			w.host.sh("ip addr add 192.168.50.2/24 dev eth0; ip route replace default via 192.168.50.1 dev eth0")
			w.changed()
			check(leakHost4, leakRouter4)
			if want := c.filter == "1"; slices.Contains(w.e.route.ReturnSources, netip.MustParseAddr(leakHost4)) != want {
				t.Errorf("addresses with a return rule: %v", w.e.route.ReturnSources)
			}

			// released checks what stays once the tunnel is gone: no rule, no
			// guard, and the incoming connections.
			released := func() {
				t.Helper()
				w.noRuleLeft()
				if len(w.e.returnGuard.Sources) != 0 {
					t.Errorf("%s: the guard outlives its rules", moment)
				}
				w.knows(moment, leakHost4)
				w.outside.answeredFrom(moment, "tcp4", leakClient4, leakHost4+":2000", "service saw "+leakClient4)
				w.outside.answeredFrom(moment, "tcp6", leakClient6, "["+leakHost6+"]:2006", "service saw "+leakClient6)
			}
			moment = "cancelled"
			w.drop()
			released()
			moment = "connected again"
			w.connectTunnel(c.ipv6)
			check(leakHost4, leakRouter4)
			moment = "service restarted under the tunnel"
			w.restart()
			w.host.sh("ip link del " + w.iface + " 2>/dev/null || true")
			released()
			moment = "disconnected"
			w.disconnect(disconnectTestUser, c.protocol)
			released()
			moment = "connected by another account"
			other := map[Protocol]Protocol{WireGuard: OpenVPN, OpenVPN: WireGuard}[c.protocol]
			w.prepare(leakOther, other, protections[c.options])
			w.connectTunnel(c.ipv6)
			check(leakHost4, leakRouter4)
			moment = "disconnected by the other account"
			w.disconnect(leakOther, other)
			released()
		})
	}
}

// A tunnel that carries only IPv4 refuses the IPv6 of this computer, of a
// container and of a client of the shared connection, and sends nothing of it
// anywhere, as long as it holds the routes: also while a connection of the other
// protocol is prepared. The first two are told at once; the client of the shared
// connection only when this computer may write to the local network.
func TestRootIPv4OnlyTunnelRefusesIPv6(t *testing.T) {
	for name, opts := range map[string]map[string]any{
		"kill switch":    leakOptions(),
		"no kill switch": leakOptions("killSwitch", false, "dnsProtection", false, "webRtcProtection", false),
		"exclusion":      leakExclusion(),
		"inclusion, no kill switch": leakOptions("killSwitch", false, "splitTunnelMode", string(firewall.SplitInclude),
			"splitTunnelRoutes", []string{"203.0.113.0/24", "2001:db8:5::/48"}),
	} {
		t.Run(name, func(t *testing.T) {
			if !leakNamespace(t) {
				return
			}
			w := newLeakNet(t, "eth0")
			client := w.share("1")
			w.docker()
			w.host.sh("ip addr add fd00:17::1/64 dev docker0 nodad")
			container := w.guest("veth1", "docker0", "172.17.0.2/16", "172.17.0.1")
			container.sh("ip addr add fd00:17::2/64 dev eth0 nodad; ip -6 route add default via fd00:17::1")
			w.reversePath("1")
			w.outside.serve("outside", "["+leakServer6+"]:443")
			w.outside.serve("outside", "["+leakServer6+"]:53")
			w.vpn.serve("vpn side", leakServer4+":443")
			w.vpn.serve("vpn side", "["+leakServer6+"]:443")
			w.prepare(disconnectTestUser, WireGuard, opts)
			w.connectTunnel(false)
			count := `nft -f - <<-'EOF'
				table inet seen {
					counter ipv6 { }
					chain received {
						type filter hook prerouting priority -400;
						iifname { "vpn0", "up0" } meta l4proto { tcp, udp } meta nfproto ipv6 counter name ipv6
					}
				}
				EOF`
			w.vpn.sh(count)
			w.outside.sh(count)
			check := func(moment string, carries bool) {
				t.Helper()
				for who, h := range map[string]*leakHost{"this computer": w.host, "a container": container, "a client of the shared connection": client} {
					who = moment + ", " + who
					limit := time.Second
					if h == client && name != "exclusion" {
						limit = 5 * time.Second
					}
					if err, took := h.tcpFrom("", "["+leakServer6+"]:443", 2*time.Second); err == nil || took > limit {
						t.Errorf("%s: IPv6 connection: %v after %v, want a refusal at once", who, err, took)
					}
					var err error
					start := time.Now()
					h.do(func() {
						var query net.Conn
						if query, err = net.Dial("udp6", "["+leakServer6+"]:53"); err != nil {
							return
						}
						defer query.Close()
						_ = query.SetDeadline(time.Now().Add(2 * time.Second))
						if _, err = query.Write([]byte("query")); err == nil {
							_, err = query.Read(make([]byte, 16))
						}
					})
					if took := time.Since(start); err == nil || took > limit {
						t.Errorf("%s: IPv6 DNS query: %v after %v, want a refusal at once", who, err, took)
					}
					if carries {
						h.answered(who, "tcp4", leakServer4+":443", "vpn side", leakTunnel4)
					}
				}
				// Bound to the physical address, IPv6 has no way out either.
				if err, _ := w.host.tcpFrom(leakHost6, "["+leakServer6+"]:443", leakRefusal); err == nil {
					t.Errorf("%s: IPv6 from the physical address left outside the tunnel", moment)
				}
				for who, h := range map[string]*leakHost{"the VPN": w.vpn, "the physical network": w.outside} {
					if out := h.sh("nft list counter inet seen ipv6"); !strings.Contains(out, "packets 0 ") {
						t.Errorf("%s: %s received IPv6: %s", moment, who, out)
					}
				}
			}
			check("connected", true)
			w.prepare(disconnectTestUser, OpenVPN, opts)
			check("other protocol prepared", opts["killSwitch"] == false)
		})
	}
}

// share makes this computer the router of a second network, without a bridge,
// as a Wi-Fi hot spot of NetworkManager does, and returns a client of it.
func (w *leakNet) share(reversePath string) *leakHost {
	w.t.Helper()
	client := newLeakHost(w.t)
	w.host.sh(fmt.Sprintf(`
		ip link add wlan1 type veth peer name eth0 netns %d
		ip link set wlan1 up
		ip addr add 10.42.0.1/24 dev wlan1
		ip addr add fd42::1/64 dev wlan1 nodad
		echo 1 >/proc/sys/net/ipv4/ip_forward
		echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
		nft -f - <<-'EOF'
		table inet nm-shared {
			chain postrouting {
				type nat hook postrouting priority 100;
				ip saddr 10.42.0.0/24 ip daddr != 10.42.0.0/24 masquerade
				ip6 saddr fd42::/64 ip6 daddr != fd42::/64 masquerade
			}
		}
		EOF`, client.tid))
	w.reversePath(reversePath)
	client.sh(`ip link set eth0 up; ip addr add 10.42.0.7/24 dev eth0; ip addr add fd42::7/64 dev eth0 nodad
		ip route add default via 10.42.0.1; ip -6 route add default via fd42::1`)
	return client
}

// The clients of a connection this computer shares without a bridge go through
// the tunnel, except towards an excluded range, get their address under the
// kill switch, also right after a restart of the service, and stay out of reach
// of the VPN side.
func TestRootSharedConnection(t *testing.T) {
	const excluded4, excluded6 = "192.0.2.50", "2001:db8:9::50"
	ranges := []string{"192.0.2.0/24", "2001:db8:9::/48"}
	for name, c := range map[string]struct {
		filter string
		opts   map[string]any
	}{
		"kill switch, strict filter":    {"1", leakOptions()},
		"kill switch, loose filter":     {"2", leakOptions()},
		"no kill switch, strict filter": {"1", leakOptions("killSwitch", false)},
		"local network, no filter":      {"0", leakExclusion("splitTunnelRoutes", ranges)},
		"exclusion, strict filter":      {"1", leakExclusion("splitTunnelLan", false, "splitTunnelRoutes", ranges)},
		"exclusion, loose filter":       {"2", leakExclusion("splitTunnelLan", false, "splitTunnelRoutes", ranges)},
	} {
		t.Run(name, func(t *testing.T) {
			if !leakNamespace(t) {
				return
			}
			w := newLeakNet(t, "eth0")
			client := w.share(c.filter)
			w.outside.sh("ip addr add " + excluded4 + "/32 dev lo; ip addr add " + excluded6 + "/128 dev lo nodad")
			w.outside.serve("outside", excluded4+":443")
			w.outside.serve("outside", "["+excluded6+"]:443")
			w.outside.serve("outside", leakServer4+":443")
			w.vpn.serve("vpn side", leakServer4+":443")
			client.serve("client", "10.42.0.7:80")
			w.prepare(disconnectTestUser, WireGuard, c.opts)
			w.changed()
			offers := func(moment string) {
				t.Helper()
				for _, to := range []string{"10.42.0.7", "255.255.255.255"} {
					if !dhcpOffer(t, w.host, "wlan1", "10.42.0.1", client, to) {
						t.Errorf("%s: DHCP offer to %s not received", moment, to)
					}
				}
			}
			offers("while connecting")
			w.connectTunnel(true)
			for _, moment := range []string{"connected", "neighbours forgotten", "service told of a change"} {
				switch moment {
				case "neighbours forgotten":
					w.host.sh("ip neigh flush dev wlan1")
					client.sh("ip neigh flush dev eth0")
				case "service told of a change":
					w.changed()
				}
				for _, network := range []string{"tcp", "udp"} {
					client.answered(moment, network+"4", leakServer4+":443", "vpn side", leakTunnel4)
					if c.opts["splitTunnelMode"] == string(firewall.SplitExclude) {
						client.answered(moment, network+"4", excluded4+":443", "outside", leakHost4)
						client.answered(moment, network+"6", "["+excluded6+"]:443", "outside", leakHost6)
					}
				}
				offers(moment)
				for _, network := range []string{"tcp4", "udp4"} {
					if got := w.vpn.ask(network, "", "10.42.0.7:80", leakRefusal); got != "" {
						t.Errorf("%s: the VPN side reached a client: %q", moment, got)
					}
				}
			}
			// Not a way out by the physical network, unless it is allowed.
			if name != "local network, no filter" && dhcpOffer(t, w.host, "eth0", leakHost4, w.outside, leakRouter4) {
				t.Error("DHCP offer let out to the network of the gateway")
			}
			w.restart()
			offers("service restarted")
			w.noRuleLeft()
			// The unit that precedes the service at boot runs again with it.
			w.earlyBoot()
			offers("before the service starts")
			w.disconnect(disconnectTestUser, WireGuard)
			w.noRuleLeft()
		})
	}
}

// The interface that receives a packet applies its own reverse path filter to
// whatever address of this computer it is for, also one that lo holds.
func TestRootAddressOfLoopbackAnswersUnderAStrictFilter(t *testing.T) {
	if !leakNamespace(t) {
		return
	}
	const address = "198.18.7.1"
	w := newLeakNet(t, "eth0")
	w.reversePath("0")
	w.host.sh("echo 1 >/proc/sys/net/ipv4/conf/eth0/rp_filter; ip addr add " + address + "/32 dev lo")
	w.outside.sh("ip route add " + address + "/32 via " + leakHost4)
	w.host.serve("service", address+":2000")
	w.prepare(disconnectTestUser, WireGuard, leakOptions())
	w.connectTunnel(true)
	w.outside.answeredFrom("connected", "tcp4", leakClient4, address+":2000", "service saw "+leakClient4)
	w.outside.serve("outside", leakServer4+":443")
	if got := w.host.ask("tcp4", address, leakServer4+":443", leakRefusal); got != "" {
		t.Errorf("a connection from the address of lo left outside the tunnel: %q", got)
	}
}

// dhcpOffer sends a DHCP answer from address through device, as a DHCP server
// does, and reports whether to received it.
func dhcpOffer(t *testing.T, server *leakHost, device, address string, client *leakHost, to string) bool {
	t.Helper()
	listen := func(h *leakHost, host, port, device string) (conn net.PacketConn) {
		lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) (err error) {
			ctlErr := c.Control(func(fd uintptr) {
				err = errors.Join(unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1),
					unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1))
				if device != "" {
					err = errors.Join(err, unix.BindToDevice(int(fd), device))
				}
			})
			return errors.Join(err, ctlErr)
		}}
		var err error
		h.do(func() { conn, err = lc.ListenPacket(context.Background(), "udp4", net.JoinHostPort(host, port)) })
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	from := listen(server, address, "67", device)
	defer from.Close()
	at := listen(client, "0.0.0.0", "68", "")
	defer at.Close()
	// Refused by the policy, the sending fails: nothing is received then.
	_, _ = from.WriteTo([]byte("offer"), &net.UDPAddr{IP: net.ParseIP(to), Port: 68})
	_ = at.SetReadDeadline(time.Now().Add(leakRefusal))
	n, _, err := at.ReadFrom(make([]byte, 64))
	return err == nil && n == len("offer")
}

// The answers of the server that carries the tunnel over IPv6 pass the reverse
// path filter of firewalld, strict or loose.
func TestRootIPv6TransportPassesTheFirewalldReversePathFilter(t *testing.T) {
	entry := netip.MustParseAddrPort("[" + leakServer6 + "]:443")
	for name, c := range map[string]struct {
		filter string
		ipv6   bool
	}{
		"strict filter, dual-stack tunnel": {"fib saddr . mark . iif oif missing", true},
		"strict filter, IPv4-only tunnel":  {"fib saddr . mark . iif oif missing", false},
		"loose filter, dual-stack tunnel":  {"fib saddr . mark oif missing", true},
		"loose filter, IPv4-only tunnel":   {"fib saddr . mark oif missing", false},
	} {
		t.Run(name, func(t *testing.T) {
			if !leakNamespace(t) {
				return
			}
			w := newLeakNet(t, "eth0")
			w.outside.serve("outside", entry.String())
			w.host.sh(`nft -f - <<-'EOF'
				table inet other {
					chain rpfilter {
						type filter hook prerouting priority 10;
						icmpv6 type { nd-router-advert, nd-neighbor-solicit } accept
						meta nfproto ipv6 ` + c.filter + ` drop
					}
				}
				EOF`)
			w.prepare(disconnectTestUser, WireGuard, leakOptions())
			w.connectTunnel(c.ipv6)
			if strings.Contains(c.filter, "iif") && w.transport("tcp6", entry.String(), leakRefusal) != "" {
				t.Fatal("the filter lets everything through: the test proves nothing")
			}
			w.e.state.Lock()
			w.e.wgStealth = &stealthTunnel{entries: []netip.AddrPort{entry}}
			w.e.state.Unlock()
			w.reapply()
			if got := w.transport("tcp6", entry.String(), leakAnswer); !strings.HasPrefix(got, "outside saw ") {
				t.Errorf("Stealth entry answered %q", got)
			}
			w.e.state.Lock()
			w.e.wgStealth = nil
			w.e.endpoints = []firewall.Endpoint{{Addr: entry.Addr(), Port: entry.Port(), Protocol: "udp"}}
			w.e.state.Unlock()
			w.reapply()
			if got := w.transport("udp6", entry.String(), leakAnswer); !strings.HasPrefix(got, "outside saw ") {
				t.Errorf("UDP server answered %q", got)
			}
			// OpenVPN is prepared: the tunnel goes on until the connection.
			w.e.state.Lock()
			w.e.wgTunnel, w.e.wgOwner = &wg.Tunnel{}, disconnectTestUser.UID
			w.e.state.Unlock()
			w.prepare(disconnectTestUser, OpenVPN, leakOptions())
			if got := w.transport("udp6", entry.String(), leakAnswer); !strings.HasPrefix(got, "outside saw ") {
				t.Errorf("UDP server of the tunnel being replaced answered %q", got)
			}
			w.host.refused("tunnel being replaced, another program", "udp6", entry.String())
		})
	}
}

// A refresh of the routes that fails is tried again until it succeeds, without
// any other change of network.
func TestRootFailedRouteRefreshIsRetried(t *testing.T) {
	if !leakNamespace(t) {
		return
	}
	w := newLeakNet(t, "eth0")
	w.reversePath("1")
	w.prepare(disconnectTestUser, WireGuard, leakOptions())
	w.connectTunnel(true)
	w.host.sh("ip link set fuzevpn-wg down")
	w.move(leakHost4, "192.168.50.9", leakRouter4)
	if !w.e.routesDirty {
		t.Fatal("the refresh did not fail: the test proves nothing")
	}
	w.host.sh("ip link set fuzevpn-wg up; ip addr replace fd00:66::5/128 dev fuzevpn-wg nodad")
	w.e.watchdogPass(context.Background(), &watchdogState{tick: 1})
	if w.e.routesDirty {
		t.Fatal("the refresh was not tried again")
	}
	w.knows("after a pass of the watchdog", "192.168.50.9")
	w.vpn.serve("vpn side", leakServer4+":443")
	w.host.answered("after a pass of the watchdog", "tcp4", leakServer4+":443", "vpn side", leakTunnel4)
}

// IPv6 disabled by another program while a dual-stack tunnel is up: the tunnel
// goes on with IPv4, whose routing is still repaired, and IPv6 stays blocked.
func TestRootIPv6DisabledUnderTheTunnel(t *testing.T) {
	if !leakNamespace(t) {
		return
	}
	w := newLeakNet(t, "eth0")
	w.vpn.serve("vpn side", leakServer4+":443")
	w.prepare(disconnectTestUser, WireGuard, leakOptions("killSwitch", false))
	w.connectTunnel(true)
	w.host.sh("echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6; ip rule del priority 5269")
	w.e.watchdogPass(context.Background(), &watchdogState{tick: 1})
	w.host.answered("after a pass of the watchdog", "tcp4", leakServer4+":443", "vpn side", leakTunnel4)
	if out := w.host.sh("ip -6 route show table 26229"); !strings.Contains(out, "unreachable default") {
		t.Errorf("IPv6 is not unreachable: %q", out)
	}
	_, policy := w.e.firewallPolicy()
	if want := []netip.Addr{netip.MustParseAddr(leakTunnel4)}; policy.TunnelIPv6 || !slices.Equal(policy.TunnelAddresses, want) {
		t.Errorf("the policy still counts on IPv6: %v, addresses %v", policy.TunnelIPv6, policy.TunnelAddresses)
	}
	// IPv6 back on the computer, not on the tunnel.
	w.host.sh(`echo 0 >/proc/sys/net/ipv6/conf/all/disable_ipv6
		ip addr replace ` + leakHost6 + `/64 dev eth0 nodad; ip -6 route replace default via 2001:db8:50::1 dev eth0`)
	w.outside.serve("outside", "["+leakServer6+"]:443")
	w.host.refused("IPv6 enabled again", "tcp6", "["+leakServer6+"]:443")
	w.e.watchdogPass(context.Background(), &watchdogState{tick: 1})
	w.host.refused("IPv6 enabled again, after a pass", "tcp6", "["+leakServer6+"]:443")
}

// Another VPN whose rule comes first keeps the traffic: the connection is
// refused rather than announced.
func TestRootConnectionRefusedWhenAnotherVPNKeepsTheTraffic(t *testing.T) {
	if !leakNamespace(t) {
		return
	}
	w := newLeakNet(t, "eth0")
	w.host.sh(`ip link add ipsec0 type dummy; ip link set ipsec0 up
		ip route add default dev ipsec0 table 220; ip rule add priority 220 lookup 220
		ip link add fuzevpn-wg type dummy; ip link set fuzevpn-wg up; ip addr add 10.66.0.5/32 dev fuzevpn-wg`)
	w.prepare(disconnectTestUser, WireGuard, leakOptions())
	apply := func() error {
		w.e.mu.Lock()
		defer w.e.mu.Unlock()
		return w.e.applyRoutesLocked(netconf.RouteSpec{Interface: "fuzevpn-wg", Split: firewall.SplitOff,
			DNS: []netip.Addr{netip.MustParseAddr(leakPeer4)}})
	}
	if err := apply(); err == nil || !strings.Contains(err.Error(), "ipsec0") || !strings.Contains(err.Error(), "220") {
		t.Fatalf("routes under a rule of another VPN: %v", err)
	}
	w.host.sh("ip rule del priority 220")
	if err := apply(); err != nil {
		t.Fatalf("once the rule is gone: %v", err)
	}
}
