// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
)

// The network of the leak tests: this computer, in the network namespace of
// the test, with a physical link to the outside and an interface standing
// for the tunnel. The policy, the routing and the reading of the open
// connections are those of the engine; only the encryption is missing.
//
//	this computer                       outside (router, servers, clients)
//	eth0 192.168.50.2   ------------    192.168.50.1
//	     2001:db8:50::2                 2001:db8:50::1
//	                                    203.0.113.50, 2001:db8:5::50 (server)
//	                                    198.51.100.20, 2001:db8:6::20 (client)
//	fuzevpn-* 10.66.0.5 ------------    VPN side: 10.66.0.1, fd00:66::1,
//	     fd00:66::5                     and the same server addresses
const (
	leakServer4, leakServer6 = "203.0.113.50", "2001:db8:5::50"
	leakClient4, leakClient6 = "198.51.100.20", "2001:db8:6::20"
	leakHost4, leakHost6     = "192.168.50.2", "2001:db8:50::2"
	leakRouter4              = "192.168.50.1"
	leakTunnel4              = "10.66.0.5"
	leakPeer4                = "10.66.0.1"
)

const leakChild = "FUZEVPN_LEAK_TEST_CHILD"

// leakNamespace runs the rest of the test in a new, empty network namespace,
// in a copy of the test program, so that no case finds the connection
// tracking entries of another one. It returns false in the original. more
// names other namespaces, as options of unshare.
func leakNamespace(t *testing.T, more ...string) bool {
	t.Helper()
	disconnectTestRequireRoot(t)
	if os.Getenv(leakChild) == t.Name() {
		return true
	}
	if strings.Contains(t.Name(), "/") {
		t.Parallel() // each case has a process and a network of its own
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("needs unshare")
	}
	var pattern []string
	for _, part := range strings.Split(t.Name(), "/") {
		pattern = append(pattern, "^"+regexp.QuoteMeta(part)+"$")
	}
	args := append(more, "-n", os.Args[0], "-test.run", strings.Join(pattern, "/"), "-test.v", "-test.count=1")
	cmd := exec.Command(unshare, args...)
	cmd.Env = append(os.Environ(), leakChild+"="+t.Name())
	out, err := cmd.CombinedOutput()
	switch {
	case err == nil && strings.Contains(string(out), "--- SKIP: "+t.Name()):
		t.Skipf("in a new network namespace:\n%s", out)
	case err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()):
		t.Fatalf("in a new network namespace: %v\n%s", err, out)
	}
	return false
}

// leakHost is a computer of the test network: a thread in a network namespace
// of its own. Without a thread, it is the computer running the service.
type leakHost struct {
	t     *testing.T
	calls chan func()
	tid   int
}

func newLeakHost(t *testing.T) *leakHost {
	t.Helper()
	h := &leakHost{t: t, calls: make(chan func())}
	ready := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		h.tid = unix.Gettid()
		err := unix.Unshare(unix.CLONE_NEWNET)
		ready <- err
		if err != nil {
			return
		}
		for call := range h.calls {
			call()
		}
	}()
	if err := <-ready; err != nil {
		t.Skipf("cannot create a network namespace: %v", err)
	}
	t.Cleanup(func() { close(h.calls) })
	h.sh("ip link set lo up")
	return h
}

// do runs f in the network namespace of h.
func (h *leakHost) do(f func()) {
	if h.calls == nil {
		f()
		return
	}
	done := make(chan struct{})
	h.calls <- func() { defer close(done); f() }
	<-done
}

func (h *leakHost) sh(script string) string {
	h.t.Helper()
	var out []byte
	var err error
	h.do(func() { out, err = exec.Command("sh", "-ec", script).CombinedOutput() })
	if err != nil {
		h.t.Fatalf("%v: %s\n%s", err, script, out)
	}
	return string(out)
}

// serve answers every connection and datagram at address (host:port) with
// name, the address it sees the client at, and what it received.
func (h *leakHost) serve(name, address string) {
	h.t.Helper()
	var listener net.Listener
	var packets net.PacketConn
	var err error
	h.do(func() {
		if listener, err = net.Listen("tcp", address); err == nil {
			packets, err = net.ListenPacket("udp", address)
		}
	})
	if err != nil {
		h.t.Fatalf("service at %s: %v", address, err)
	}
	h.t.Cleanup(func() { listener.Close(); packets.Close() })
	reply := func(from net.Addr, data []byte) []byte {
		client := netip.MustParseAddrPort(from.String()).Addr().Unmap()
		return fmt.Appendf(nil, "%s saw %s: %s", name, client, data)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 512)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					_, _ = conn.Write(reply(conn.RemoteAddr(), buf[:n]))
				}
			}()
		}
	}()
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := packets.ReadFrom(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err == nil {
				_, _ = packets.WriteTo(reply(from, buf[:n]), from)
			}
		}
	}()
}

// A refusal is only told apart from a slow answer by waiting: answers take a
// few milliseconds here.
const (
	leakAnswer  = 4 * time.Second
	leakRefusal = 700 * time.Millisecond
)

// ask opens a new connection from h to address, from the address from when it
// is not empty ("dev eth0" binds it to an interface), and returns the answer,
// or "" when none came within wait.
func (h *leakHost) ask(network, from, address string, wait time.Duration) string {
	h.t.Helper()
	var conn net.Conn
	dialer := net.Dialer{Timeout: wait}
	if device, bound := strings.CutPrefix(from, "dev "); bound {
		from = ""
		dialer.Control = func(_, _ string, c syscall.RawConn) (err error) {
			ctlErr := c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), device) })
			return errors.Join(err, ctlErr)
		}
	}
	if from != "" {
		ip := net.ParseIP(from)
		if dialer.LocalAddr = net.Addr(&net.TCPAddr{IP: ip}); strings.HasPrefix(network, "udp") {
			dialer.LocalAddr = &net.UDPAddr{IP: ip}
		}
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		var err error
		if conn == nil {
			if h.do(func() { conn, err = dialer.Dial(network, address) }); err != nil {
				conn = nil
				time.Sleep(20 * time.Millisecond)
				continue
			}
			defer conn.Close()
		}
		_, _ = conn.Write([]byte("ping"))
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 512)
		if n, err := conn.Read(buf); err == nil {
			return string(buf[:n])
		}
	}
	return ""
}

// answered checks that a new connection is answered by the service name,
// which sees the client at seen.
func (h *leakHost) answered(what, network, address, name, seen string) {
	h.t.Helper()
	if got, want := h.ask(network, "", address, leakAnswer), name+" saw "+seen+": "; !strings.HasPrefix(got, want) {
		h.t.Errorf("%s: %s %s answered %q, want %q", what, network, address, got, want)
	}
}

func (h *leakHost) refused(what, network, address string) {
	h.t.Helper()
	if got := h.ask(network, "", address, leakRefusal); got != "" {
		h.t.Errorf("%s: %s %s answered %q, want nothing", what, network, address, got)
	}
}

// leakNet is the whole network, with the engine of the service.
type leakNet struct {
	t       *testing.T
	e       *Engine
	host    *leakHost
	outside *leakHost
	vpn     *leakHost
	iface   string
}

// newLeakNet builds the network; uplink is the interface of this computer on
// the physical network: eth0, or a bridge eth0 is attached to.
func newLeakNet(t *testing.T, uplink string) *leakNet {
	t.Helper()
	// The lookups of the API that precede the protection fail at once.
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return nil, errors.New("no answer") })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no resolver")
	}}
	w := &leakNet{t: t, host: &leakHost{t: t}, outside: newLeakHost(t), vpn: newLeakHost(t)}
	w.host.sh(fmt.Sprintf(`
		ip link set lo up
		for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 >$f; done
		echo 0 >/proc/sys/net/ipv4/conf/all/send_redirects
		echo 0 >/proc/sys/net/ipv4/conf/default/send_redirects
		ip link add eth0 type veth peer name up0
		ip link set up0 netns %d
		ip link set eth0 up
		if [ %[2]s != eth0 ]; then
			ip link add %[2]s address 02:00:00:00:50:02 type bridge
			ip link set eth0 master %[2]s
			ip link set %[2]s up
		fi
		ip addr add %[3]s/24 dev %[2]s
		ip addr add %[4]s/64 dev %[2]s nodad`, w.outside.tid, uplink, leakHost4, leakHost6))
	// The router looks for this computer from its link-local address. The one
	// the system makes is usable after one to two seconds, or more when many
	// networks are created at once, and a connection gives up after three.
	w.outside.sh(fmt.Sprintf(`
		ip link set up0 addrgenmode none up
		ip addr add fe80::50:1/64 dev up0 nodad
		ip addr add %s/24 dev up0
		ip addr add 2001:db8:50::1/64 dev up0 nodad
		ip addr add %s/32 dev lo; ip addr add %s/32 dev lo
		ip addr add %s/128 dev lo; ip addr add %s/128 dev lo`,
		leakRouter4, leakServer4, leakClient4, leakServer6, leakClient6))
	// An IPv6 address answers who looks for it a moment after it is added, and
	// later when many networks are created at once: a connection opened before
	// that finds no route to the host.
	const listens = `for i in $(seq 100); do ip -6 maddr show dev %s | grep -q 'ff02::1:ff00:%d\b' && exit; sleep 0.1; done; exit 1`
	w.host.sh(fmt.Sprintf(listens, uplink, 2))
	w.outside.sh(fmt.Sprintf(listens, "up0", 1))
	w.vpn.sh(fmt.Sprintf("ip addr add %s/32 dev lo; ip addr add %s/128 dev lo", leakServer4, leakServer6))
	w.host.sh(fmt.Sprintf("ip route add default via %s; ip -6 route add default via 2001:db8:50::1", leakRouter4))
	w.e = disconnectTestEngine(t)
	return w
}

// prepare arms the protection as the window and the command do, options
// missing from opts keeping their default, all on.
func (w *leakNet) prepare(caller ipc.Caller, protocol Protocol, opts map[string]any) {
	w.t.Helper()
	raw, err := json.Marshal(opts)
	if err != nil {
		w.t.Fatal(err)
	}
	w.e.refreshBridges() // what the network watch does at each change
	req := ipc.Request{Version: 1, Channel: string(protocol), Method: "prepareConnection", Args: raw}
	handle := w.e.handleWireGuard
	if protocol == OpenVPN {
		handle = w.e.handleOpenVPN
	}
	if _, ipcErr := handle(context.Background(), caller, req); ipcErr != nil {
		w.t.Fatalf("prepareConnection: %+v", ipcErr)
	}
}

// connect brings up a dual-stack tunnel with the routes and the protection
// of a connection under the armed options.
func (w *leakNet) connect() {
	w.t.Helper()
	w.connectTunnel(true)
}

// connectTunnel is connect with a tunnel that carries IPv6 or only IPv4.
func (w *leakNet) connectTunnel(ipv6 bool) {
	w.t.Helper()
	w.e.state.RLock()
	prot := *w.e.prot
	w.e.state.RUnlock()
	w.iface = "fuzevpn-wg"
	if prot.Protocol == OpenVPN {
		w.iface = "fuzevpn-ovpn"
	}
	// A tunnel has no link addresses: without ARP, and with the same address
	// on both ends, a pair of virtual Ethernet interfaces needs none either.
	w.host.sh(fmt.Sprintf(`
		ip link add %[1]s address 02:00:00:00:66:01 type veth peer name vpn0 address 02:00:00:00:66:01
		ip link set %[1]s arp off addrgenmode none
		ip link set vpn0 arp off addrgenmode none
		ip link set vpn0 netns %[2]d
		ip addr add %[3]s/32 dev %[1]s
		ip link set %[1]s up`, w.iface, w.vpn.tid, leakTunnel4))
	addrs := []netip.Addr{netip.MustParseAddr(leakTunnel4)}
	if ipv6 {
		w.host.sh("ip addr add fd00:66::5/128 dev " + w.iface + " nodad")
		addrs = append(addrs, netip.MustParseAddr("fd00:66::5"))
	}
	w.vpn.sh(fmt.Sprintf(`
		ip link set vpn0 up
		ip addr add %s/32 dev vpn0; ip addr add fd00:66::1/128 dev vpn0 nodad
		ip route add default dev vpn0; ip -6 route add default dev vpn0`, leakPeer4))
	w.e.mu.Lock()
	defer w.e.mu.Unlock()
	if err := w.e.applyRoutesLocked(netconf.RouteSpec{
		Interface: w.iface, TunnelIPv6: ipv6, DNS: []netip.Addr{netip.MustParseAddr(leakPeer4)},
		Split: prot.Options.splitMode(), Ranges: prot.Options.prefixes(), AllowLAN: prot.Options.SplitLAN,
	}); err != nil {
		w.t.Fatalf("routes: %v", err)
	}
	if err := w.e.promoteLocked(context.Background(), w.iface, addrs, ipv6); err != nil {
		w.t.Fatalf("tunnel phase: %v", err)
	}
}

// drop goes back to the prepared phase, as a cancelled or lost connection.
func (w *leakNet) drop() {
	w.t.Helper()
	w.e.mu.Lock()
	defer w.e.mu.Unlock()
	w.e.lowerToPreparedLocked(context.Background())
	w.host.sh("ip link del " + w.iface)
}

func (w *leakNet) disconnect(caller ipc.Caller, protocol Protocol) {
	w.t.Helper()
	handle := w.e.handleWireGuard
	if protocol == OpenVPN {
		handle = w.e.handleOpenVPN
	}
	if _, ipcErr := handle(context.Background(), caller, ipc.Request{Version: 1, Channel: string(protocol), Method: "disconnect"}); ipcErr != nil {
		w.t.Fatalf("disconnect: %+v", ipcErr)
	}
}

// reapply renders the table again, as the watchdog does every minute.
func (w *leakNet) reapply() {
	w.t.Helper()
	if err := w.e.applyFirewall(context.Background()); err != nil {
		w.t.Fatal(err)
	}
}

// restart replaces the service with a new one, as after a crash: the table,
// the routing and the connections stay.
func (w *leakNet) restart() {
	w.t.Helper()
	next, err := New(w.e.cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	next.access.userState = w.e.access.userState
	w.t.Cleanup(next.Shutdown)
	next.Restore(context.Background())
	w.e = next
}

// earlyBoot runs the unit that precedes the service at each of its starts.
func (w *leakNet) earlyBoot() {
	w.t.Helper()
	early, err := New(w.e.cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := early.RestoreEarlyBoot(context.Background()); err != nil {
		w.t.Fatal(err)
	}
}

// talk is one end of a connection: it records all it receives.
type talk struct {
	send func(string)
	mu   sync.Mutex
	got  string
}

func (e *talk) record(data []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.got += string(data)
}

// received waits for text and reports whether it came.
func (e *talk) received(text string, wait time.Duration) bool {
	for deadline := time.Now().Add(wait); ; time.Sleep(10 * time.Millisecond) {
		e.mu.Lock()
		found := strings.Contains(e.got, text)
		e.mu.Unlock()
		if found || time.Now().After(deadline) {
			return found
		}
	}
}

func talkOver(t *testing.T, conn net.Conn) *talk {
	t.Cleanup(func() { conn.Close() })
	end := &talk{send: func(text string) { _, _ = conn.Write([]byte(text)) }}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := conn.Read(buf)
			end.record(buf[:n])
			if err != nil && (errors.Is(err, net.ErrClosed) || n == 0 && conn.LocalAddr().Network() == "tcp") {
				return
			}
		}
	}()
	return end
}

// session is an open connection between two hosts.
type session struct {
	name           string
	client, server *talk
	at             netip.AddrPort // the client, as the server sees it
}

// open connects client to a server at address, both ends having spoken. The
// client contacts another address when the server is behind a published port.
func (w *leakNet) open(name, network string, client *leakHost, from string, server *leakHost, address string, published ...string) *session {
	w.t.Helper()
	contact := address
	if len(published) > 0 {
		contact = published[0]
	}
	fail := func(err error) {
		w.t.Helper()
		w.t.Fatalf("%s: open %s %s: %v", name, network, address, err)
	}
	s := &session{name: name}
	var err error
	var conn net.Conn
	dialer := net.Dialer{Timeout: leakAnswer}
	dial := func() {
		if client.do(func() { conn, err = dialer.Dial(network, contact) }); err != nil {
			fail(err)
		}
		s.client = talkOver(w.t, conn)
	}
	if strings.HasPrefix(network, "udp") {
		if from != "" {
			dialer.LocalAddr = &net.UDPAddr{IP: net.ParseIP(from)}
		}
		var packets *net.UDPConn
		to := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(address))
		if server.do(func() { packets, err = net.ListenUDP(network, to) }); err != nil {
			fail(err)
		}
		w.t.Cleanup(func() { packets.Close() })
		dial()
		s.client.send("hello")
		buf := make([]byte, 2048)
		_ = packets.SetReadDeadline(time.Now().Add(leakAnswer))
		if _, s.at, err = packets.ReadFromUDPAddrPort(buf); err != nil {
			fail(err)
		}
		_ = packets.SetReadDeadline(time.Time{})
		s.server = &talk{send: func(text string) { _, _ = packets.WriteToUDPAddrPort([]byte(text), s.at) }}
		go func() {
			for {
				n, _, err := packets.ReadFromUDPAddrPort(buf)
				if errors.Is(err, net.ErrClosed) {
					return
				}
				s.server.record(buf[:n])
			}
		}()
	} else {
		if from != "" {
			dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(from)}
		}
		var listener net.Listener
		if server.do(func() { listener, err = net.Listen(network, address) }); err != nil {
			fail(err)
		}
		w.t.Cleanup(func() { listener.Close() })
		dial()
		accepted, err := listener.Accept()
		if err != nil {
			fail(err)
		}
		s.at = netip.MustParseAddrPort(accepted.RemoteAddr().String())
		s.server = talkOver(w.t, accepted)
		s.client.send("hello")
		if !s.server.received("hello", leakAnswer) {
			fail(errors.New("the server received nothing"))
		}
	}
	s.server.send("welcome")
	if !s.client.received("welcome", leakAnswer) {
		fail(errors.New("the client received nothing"))
	}
	return s
}

// silent checks that nothing the application (client end) writes from now on
// reaches the server through the physical network, the server speaking first
// when speaks is true.
func (w *leakNet) silent(moment string, speaks bool, sessions ...*session) {
	w.t.Helper()
	secret := "secret " + moment + ";"
	for range 3 {
		if speaks {
			for _, s := range sessions {
				s.server.send("news;")
			}
			time.Sleep(60 * time.Millisecond)
		}
		for _, s := range sessions {
			s.client.send(secret)
		}
		time.Sleep(60 * time.Millisecond)
	}
	time.Sleep(400 * time.Millisecond)
	for _, s := range sessions {
		if s.server.received(secret, 0) {
			w.t.Errorf("%s: %s: data written under the kill switch reached the server outside the tunnel", s.name, moment)
		}
	}
}

// alive checks that a session still carries data both ways. first is the end
// that speaks first.
func (w *leakNet) alive(moment string, first func(*session) (from, to *talk), sessions ...*session) {
	w.t.Helper()
	for _, s := range sessions {
		from, to := first(s)
		for i, step := range []struct{ from, to *talk }{{from, to}, {to, from}} {
			text := fmt.Sprintf("%s %d;", moment, i)
			step.from.send(text)
			if !step.to.received(text, leakAnswer) {
				w.t.Errorf("%s: %s: the session no longer carries data (step %d)", s.name, moment, i+1)
				break
			}
		}
	}
}

func failedOpenFlows(known []firewall.Flow) (firewall.OpenFlows, error) {
	return firewall.OpenFlows{InboundTCP: known}, errors.New("no socket diagnosis")
}

func clientFirst(s *session) (*talk, *talk) { return s.client, s.server }
func serverFirst(s *session) (*talk, *talk) { return s.server, s.client }

// bridgeNetfilter sets whether bridged frames cross the IP hooks, which
// needs the module br_netfilter.
func (w *leakNet) bridgeNetfilter(value int) {
	w.t.Helper()
	if _, err := os.Stat("/proc/sys/net/bridge/bridge-nf-call-iptables"); err != nil {
		if value != 0 {
			w.t.Skip("needs br_netfilter")
		}
		return
	}
	w.host.sh(fmt.Sprintf("echo %d >/proc/sys/net/bridge/bridge-nf-call-iptables; echo %[1]d >/proc/sys/net/bridge/bridge-nf-call-ip6tables", value))
}

// guest attaches a container or virtual machine to a bridge of this
// computer.
func (w *leakNet) guest(port, bridge, address, gateway string) *leakHost {
	w.t.Helper()
	guest := newLeakHost(w.t)
	w.host.sh(fmt.Sprintf(`
		ip link add %[1]s type veth peer name eth0 netns %[2]d
		ip link set %[1]s master %[3]s
		ip link set %[1]s up`, port, guest.tid, bridge))
	guest.sh(fmt.Sprintf("ip link set eth0 up; ip addr add %s dev eth0; ip route add default via %s", address, gateway))
	return guest
}

// docker sets up what a container engine does: a bridge, forwarding, the
// address translation of the guests, and the published port 8080 (TCP and
// UDP), redirected to port 80 of 172.17.0.2, and 8081 (TCP) to port 81.
// 10.43.0.10 is a service address answered by 172.17.0.3.
func (w *leakNet) docker() {
	w.t.Helper()
	w.host.sh(`
		ip link add docker0 type bridge
		ip addr add 172.17.0.1/16 dev docker0
		ip link set docker0 up
		echo 1 >/proc/sys/net/ipv4/ip_forward
		nft -f - <<-'EOF'
		table ip docker {
			chain prerouting {
				type nat hook prerouting priority -100;
				ip daddr 10.43.0.10 dnat to 172.17.0.3
				fib daddr type local tcp dport 8080 dnat to 172.17.0.2:80
				fib daddr type local tcp dport 8081 dnat to 172.17.0.2:81
				fib daddr type local udp dport 8080 dnat to 172.17.0.2:80
			}
			chain postrouting {
				type nat hook postrouting priority 100;
				ip saddr 172.17.0.0/16 oifname != "docker0" masquerade
				ip saddr 172.17.0.0/16 oifname "docker0" ct status dnat masquerade
			}
		}
		EOF`)
}

// leakOptions are the options of a protection, all on unless changed.
func leakOptions(changes ...any) map[string]any {
	opts := map[string]any{"killSwitch": true, "dnsProtection": true, "webRtcProtection": true}
	for i := 0; i+1 < len(changes); i += 2 {
		opts[changes[i].(string)] = changes[i+1]
	}
	return opts
}

// leakExclusion excludes a range and lets the local network through.
func leakExclusion(changes ...any) map[string]any {
	return leakOptions(append([]any{"splitTunnelMode", string(firewall.SplitExclude),
		"splitTunnelRoutes", []string{"192.0.2.0/24"}, "splitTunnelLan", true}, changes...)...)
}
