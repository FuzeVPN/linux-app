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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/stealth"
)

// Like the other root tests, these need root and a network namespace of
// their own, and are skipped otherwise. The Stealth engine is replaced by a
// UDP relay on its loopback port: Xray refuses, in this process, any
// connection but the one to the entry of its running engine, so no local
// server pair can run beside it. Everything else is real: kernel WireGuard to
// the loopback, the firewall with the guard of the port, the routing without
// the endpoint rule, and the WireGuard server, a peer interface in a
// second private namespace whose UDP transport stays on this loopback.

// stealthRootServer is the address of the WireGuard server, a public
// address given to the loopback of the namespace, so that it passes the
// checks of the endpoint and stays local.
const (
	stealthRootServer = "198.51.100.10"
	stealthRootPeer   = "fzvstealth-peer"
)

// stealthRelay stands for an engine: it carries the packets of WireGuard to
// the server, or, dead, reports its connection to the entry as failed.
type stealthRelay struct {
	attempt  stealth.Attempt
	conn     *net.UDPConn
	upstream *net.UDPConn
	closed   atomic.Bool
	// The frozen relay forwards the handshake but drops incoming data.
	frozen, handshake, data atomic.Bool
	// payloads are the packets received from other sources than the first
	// one, WireGuard.
	mu       sync.Mutex
	payloads []string
}

func (r *stealthRelay) Close() error {
	r.closed.Store(true)
	r.conn.Close()
	if r.upstream != nil {
		r.upstream.Close()
	}
	return nil
}

func (r *stealthRelay) others() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.payloads...)
}

// listenReusePort binds addr with SO_REUSEPORT, as Xray binds its inbound:
// the relay joins the reservation of the port, as an engine does.
func listenReusePort(addr netip.AddrPort) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if controlErr := c.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}); controlErr != nil {
			return controlErr
		}
		return err
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", addr.String())
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func startStealthRelay(cfg stealth.StartConfig, dead bool) (*stealthRelay, error) {
	conn, err := listenReusePort(cfg.Listen)
	if err != nil {
		return nil, err
	}
	r := &stealthRelay{attempt: cfg.Attempt, conn: conn}
	if !dead {
		if r.upstream, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(cfg.Destination)); err != nil {
			conn.Close()
			return nil, err
		}
	}
	var wireguard atomic.Pointer[net.UDPAddr]
	go func() {
		buf := make([]byte, 2048)
		reported := false
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if first := wireguard.Load(); first != nil && first.Port != from.Port {
				r.mu.Lock()
				r.payloads = append(r.payloads, string(buf[:n]))
				r.mu.Unlock()
				continue
			}
			wireguard.Store(from)
			if dead {
				if !reported {
					reported = true
					go cfg.OnDial(errors.New("connection refused"))
				}
				continue
			}
			_, _ = r.upstream.Write(buf[:n])
		}
	}()
	if !dead {
		go func() {
			buf := make([]byte, 2048)
			for {
				n, err := r.upstream.Read(buf)
				if err != nil {
					return
				}
				if n > 0 && buf[0] == 2 { // WireGuard handshake response
					r.handshake.Store(true)
				}
				if n > 32 && buf[0] == 4 { // encrypted IP packet, not a keepalive
					r.data.Store(true)
					if r.frozen.Load() {
						continue
					}
				}
				if to := wireguard.Load(); to != nil {
					_, _ = conn.WriteToUDP(buf[:n], to)
				}
			}
		}()
	}
	return r, nil
}

// stealthRootRelays replaces the engine by relays, dead for the attempts
// dead selects, and returns the relays started.
func stealthRootRelays(t *testing.T, server stealthRootTarget, dead func(stealth.Attempt) bool) func() []*stealthRelay {
	t.Helper()
	var mu sync.Mutex
	var relays []*stealthRelay
	stubStealthRoutes(t, func(netip.AddrPort) bool { return true })
	saved := startStealth
	startStealth = func(_ context.Context, cfg stealth.StartConfig) (stealthEngine, error) {
		if cfg.Mark != 0x6675 || !cfg.Listen.Addr().IsLoopback() || cfg.Destination != server.endpoint {
			t.Errorf("engine started with %+v", cfg)
		}
		r, err := startStealthRelay(cfg, dead(cfg.Attempt))
		if err != nil {
			return nil, err
		}
		mu.Lock()
		relays = append(relays, r)
		mu.Unlock()
		return r, nil
	}
	t.Cleanup(func() { startStealth = saved })
	return func() []*stealthRelay {
		mu.Lock()
		defer mu.Unlock()
		return append([]*stealthRelay(nil), relays...)
	}
}

// stealthRootNamespace gives the server address to the loopback and the
// DNS of the tunnel to nobody (the namespace shares the resolver
// configuration of the host).
func stealthRootNamespace(t *testing.T) {
	t.Helper()
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(stealthRootServer).To4(), Mask: net.CIDRMask(32, 32)}}
	if err := netlink.AddrAdd(lo, addr); err != nil && !errors.Is(err, unix.EEXIST) {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.AddrDel(lo, addr) })
	saved := applyWireGuardDNS
	applyWireGuardDNS = func(*netconf.DNS, string, []netip.Addr) error { return nil }
	t.Cleanup(func() { applyWireGuardDNS = saved })
}

type stealthRootTarget struct {
	publicKey wgtypes.Key
	endpoint  netip.AddrPort
}

// The failure-only relays never dial a server or bind this destination.
func stealthRootDeadPeer(t *testing.T) stealthRootTarget {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return stealthRootTarget{key.PublicKey(), netip.MustParseAddrPort(stealthRootServer + ":51820")}
}

// stealthRootPeerUp starts the WireGuard server for the identity of the test
// account and returns its public key and kernel-assigned endpoint.
func stealthRootPeerUp(t *testing.T, e *Engine) stealthRootTarget {
	t.Helper()
	id, err := e.wgIDs.Load(disconnectTestUser.UID)
	if err != nil {
		t.Fatal(err)
	}
	key, err := id.Key()
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = stealthRootPeer
	if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs}); err != nil {
		t.Skipf("no kernel WireGuard for the test peer: %v", err)
	}
	t.Cleanup(func() { _ = netconf.DeleteLink(stealthRootPeer) })
	client, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.ConfigureDevice(stealthRootPeer, wgtypes.Config{
		PrivateKey: &theirs,
		Peers:      []wgtypes.PeerConfig{{PublicKey: key.PublicKey(), AllowedIPs: ipNetsForTest(t, "10.66.0.2/32")}},
	}); err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName(stealthRootPeer)
	if err != nil {
		t.Fatal(err)
	}
	// A UDP reply from the same namespace as the client would take a local
	// route instead of crossing the tunnel. Move only the server interface.
	var dns *net.UDPConn
	var port uint16
	ready := make(chan struct{})
	go func() {
		defer close(ready)
		dns, port, err = stealthRootDNS(t, link)
	}()
	<-ready
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dns.Close() })
	go func() {
		var buf [512]byte
		for {
			n, from, err := dns.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			if n >= 12 {
				buf[2], buf[3] = 0x81, 0x80 // response with no answers
				_, _ = dns.WriteToUDP(buf[:n], from)
			}
		}
	}()
	return stealthRootTarget{theirs.PublicKey(), netip.AddrPortFrom(netip.MustParseAddr(stealthRootServer), port)}
}

// The peer lives in a private namespace, but WireGuard binds its UDP
// socket in the namespace where the interface was created.
func stealthRootDNS(t *testing.T, link netlink.Link) (*net.UDPConn, uint16, error) {
	runtime.LockOSThread()
	client, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, 0, err
	}
	defer client.Close()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return nil, 0, err
	}
	ns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return nil, 0, err
	}
	defer ns.Close()
	// Keep a route socket in the peer's namespace. The original cleanup
	// can only find the link if setup fails before the move.
	server, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, 0, err
	}
	t.Cleanup(server.Close)
	if err := client.LinkSetNsFd(link, int(ns.Fd())); err != nil {
		return nil, 0, err
	}
	peer, err := server.LinkByName(stealthRootPeer)
	if err != nil {
		return nil, 0, err
	}
	t.Cleanup(func() {
		if err := server.LinkDel(peer); err != nil {
			t.Errorf("delete WireGuard test peer: %v", err)
		}
	})
	ip := net.ParseIP("10.66.0.1").To4()
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: net.CIDRMask(24, 32)}}
	if err := server.AddrAdd(peer, addr); err != nil {
		return nil, 0, err
	}
	if err := server.LinkSetUp(peer); err != nil {
		return nil, 0, fmt.Errorf("start WireGuard test peer: %w", err)
	}
	// A new WireGuard device picks a free port when it comes up. Read
	// that port on this thread, while it can still see the moved device.
	control, err := wgctrl.New()
	if err != nil {
		return nil, 0, err
	}
	defer control.Close()
	device, err := control.Device(stealthRootPeer)
	if err != nil {
		return nil, 0, err
	}
	if device.ListenPort == 0 {
		return nil, 0, errors.New("WireGuard test peer has no listen port")
	}
	dns, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: 53})
	return dns, uint16(device.ListenPort), err
}

func stealthRootArgs(t *testing.T, server stealthRootTarget) wgConnectArgs {
	t.Helper()
	args := wgRootTestArgs(t)
	args.ServerPublicKey = server.publicKey.String()
	args.Endpoint = server.endpoint.String()
	args.Stealth = stealthTestStealth(t)
	return args
}

// The peer interfaces live in separate namespaces, but their WireGuard
// sockets share the original one. Starting a second peer must not depend
// on the kernel finishing destruction of the first namespace.
func TestRootStealthPeerPortLifetime(t *testing.T) {
	e := disconnectTestEngine(t)
	stealthRootNamespace(t)
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	first := stealthRootPeerUp(t, e).endpoint
	var second netip.AddrPort
	if !t.Run("second peer", func(t *testing.T) {
		second = stealthRootPeerUp(t, e).endpoint
		if second == first {
			t.Fatalf("both peers use %s", first)
		}
	}) || !second.IsValid() { // The subtest may have skipped peer setup.
		return
	}
	// The first peer is still running. The second peer's cleanup must
	// already have released its socket in this namespace.
	conn, err := net.ListenPacket("udp4", second.String())
	if err != nil {
		t.Fatalf("reuse peer port after cleanup: %v", err)
	}
	conn.Close()
}

// stealthRootEndpointRule reports whether a routing rule of the endpoint
// (priority base + 1) is installed.
func stealthRootEndpointRule(t *testing.T, e *Engine) bool {
	t.Helper()
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := netlink.RuleList(family)
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range rules {
			if rule.Priority == e.cfg.RulePriority+1 {
				return true
			}
		}
	}
	return false
}

// sendMarked sends payload to the loopback port from a socket carrying mark
// (0: none). An error of the send is no error: the firewall may refuse it.
func sendMarked(t *testing.T, to netip.AddrPort, mark int, payload string) {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(to))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if mark != 0 {
		raw, err := conn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var markErr error
		if err := raw.Control(func(fd uintptr) { markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark) }); err != nil || markErr != nil {
			t.Fatalf("SO_MARK: %v %v", err, markErr)
		}
	}
	_, _ = conn.Write([]byte(payload))
}

// connectStealth brings WireGuard up through the engine on the loopback:
// the first attempt fails at once (its entry refuses), the second carries
// the handshake. Only WireGuard may feed the engine, the endpoint has no
// routing rule, and the disconnect stops the engine.
func TestRootStealthConnectsThroughTheLoopbackEngine(t *testing.T) {
	e := disconnectTestEngine(t)
	stealthRootNamespace(t)
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	server := stealthRootPeerUp(t, e)
	relays := stealthRootRelays(t, server, func(a stealth.Attempt) bool {
		return a.Entry.ID == "ent_a" && a.Transport.Type == stealth.TransportRaw
	})

	request := stealthRootArgs(t, server)
	start := time.Now()
	result, ipcErr := stealthTestCall(t, e, "connectStealth", stealthTestRequest(t, request))
	if ipcErr != nil {
		t.Fatalf("connectStealth: %+v", ipcErr)
	}
	elapsed := time.Since(start)
	answer, err := json.Marshal(result)
	if err != nil || string(answer) != `{"entryId":"ent_a","transport":"vless-reality-xhttp"}` {
		t.Fatalf("answer %s (%v)", answer, err)
	}
	t.Logf("connected in %v", elapsed)
	started := relays()
	if len(started) != 2 || !started[0].closed.Load() || started[1].closed.Load() {
		t.Fatalf("%d engines started, the first closed %v", len(started), len(started) > 0 && started[0].closed.Load())
	}
	if !e.wireGuardConnected() {
		t.Fatal("tunnel through the engine reported disconnected")
	}
	if got := e.tunnelTransport(); got["stealth"] != true || got["entryId"] != "ent_a" || got["transport"] != stealth.TransportXHTTP {
		t.Fatalf("tunnelTransport = %v", got)
	}
	if tunnel, _ := e.status(context.Background(), disconnectTestUser)["tunnel"].(map[string]any); tunnel["transport"] != "stealth" {
		t.Fatalf("status tunnel = %v", tunnel)
	}
	if stealthRootEndpointRule(t, e) {
		t.Fatal("routing rule of the endpoint installed for a stealth tunnel")
	}
	e.state.RLock()
	listen := e.wgStealth.listen
	endpoints := len(e.endpoints)
	e.state.RUnlock()
	if endpoints != 0 {
		t.Fatal("endpoint exception for a stealth tunnel")
	}
	out, err := exec.Command("nft", "list", "chain", "inet", "fuzevpn", "output").CombinedOutput()
	if err != nil || !strings.Contains(string(out), fmt.Sprintf(`oifname "lo" udp dport %d meta mark != 0x00006675 drop`, listen.Port())) {
		t.Fatalf("guard of the stealth port missing (%v):\n%s", err, out)
	}

	// Only marked packets reach the engine.
	sendMarked(t, listen, 0, "unmarked")
	sendMarked(t, listen, int(e.cfg.Mark), "marked")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(started[1].others()) == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if got := started[1].others(); len(got) != 1 || got[0] != "marked" {
		t.Fatalf("other packets received by the engine: %q, want only the marked one", got)
	}

	var last lastWireGuard
	if err := e.vault.ReadJSON(disconnectTestUser.UID, lastWireGuardRecord, &last); err != nil || last.Args.Stealth == nil {
		t.Fatalf("last configuration without its stealth arguments (%v)", err)
	}

	disconnectTestStop(t, e, WireGuard)
	if !started[1].closed.Load() {
		t.Fatal("engine left running after the disconnect")
	}
	if got := e.tunnelTransport(); got["stealth"] != false {
		t.Fatalf("tunnelTransport after the disconnect = %v", got)
	}
	e.state.RLock()
	defer e.state.RUnlock()
	if e.wgStealth != nil {
		t.Fatal("stealth state kept after the disconnect")
	}
}

// A handshake alone does not carry the DNS response. The next transport
// must negotiate a new session with the same peer and carry the reply.
func TestRootStealthRetriesFrozenHandshakeOnNextTransport(t *testing.T) {
	e := disconnectTestEngine(t)
	stealthRootNamespace(t)
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	server := stealthRootPeerUp(t, e)
	relays := stealthRootRelays(t, server, func(stealth.Attempt) bool { return false })
	relay := startStealth
	startStealth = func(ctx context.Context, cfg stealth.StartConfig) (stealthEngine, error) {
		engine, err := relay(ctx, cfg)
		if err == nil && cfg.Attempt.Transport.Type == stealth.TransportRaw {
			engine.(*stealthRelay).frozen.Store(true)
		}
		return engine, err
	}
	saved := initialTrafficTimeout
	initialTrafficTimeout = 2 * time.Second
	t.Cleanup(func() { initialTrafficTimeout = saved })

	request := stealthRootArgs(t, server)
	start := time.Now()
	_, ipcErr := stealthTestCall(t, e, "connectStealth", stealthTestRequest(t, request))
	if ipcErr != nil {
		t.Fatalf("connectStealth: %+v", ipcErr)
	}
	if elapsed := time.Since(start); elapsed < initialTrafficTimeout {
		t.Fatalf("frozen attempt ended after %s", elapsed)
	}
	started := relays()
	if len(started) != 2 || !started[0].closed.Load() || started[1].closed.Load() {
		t.Fatalf("want two attempts with only the second still running, got %d attempts", len(started))
	}
	for i, transport := range []string{stealth.TransportRaw, stealth.TransportXHTTP} {
		r := started[i]
		if r.attempt.Entry.ID != "ent_a" || r.attempt.Transport.Type != transport {
			t.Fatalf("attempt %d = %s/%s, want ent_a/%s", i, r.attempt.Entry.ID, r.attempt.Transport.Type, transport)
		}
		if !r.handshake.Load() || !r.data.Load() {
			t.Fatalf("attempt %d: handshake %v, incoming data %v", i, r.handshake.Load(), r.data.Load())
		}
	}
	if !e.wireGuardConnected() {
		t.Fatal("second transport failed to establish a working tunnel")
	}
	disconnectTestStop(t, e, WireGuard)
}

// When no entry carries a handshake, the connection fails with
// stealth_entries_failed and leaves the protection prepared, without tunnel
// or engine.
func TestRootStealthFailureLeavesNoEngine(t *testing.T) {
	e := disconnectTestEngine(t)
	stealthRootNamespace(t)
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	server := stealthRootDeadPeer(t)
	stealthTestBudgets(t, time.Second, time.Minute)
	calls := 0
	stubPortal(t, false, &calls)
	stubClock(t, time.Now(), false, false)
	relays := stealthRootRelays(t, server, func(stealth.Attempt) bool { return true })

	_, ipcErr := stealthTestCall(t, e, "connectStealth", stealthTestRequest(t, stealthRootArgs(t, server)))
	if ipcErr == nil || ipcErr.Code != errStealthFailed.Code {
		t.Fatalf("connectStealth = %+v, want %s", ipcErr, errStealthFailed.Code)
	}
	started := relays()
	if len(started) != 4 {
		t.Fatalf("%d attempts, want 4", len(started))
	}
	for i, r := range started {
		if !r.closed.Load() {
			t.Fatalf("engine %d left running", i)
		}
	}
	e.state.RLock()
	tunnel, transport, route := e.wgTunnel, e.wgStealth, e.route
	e.state.RUnlock()
	if tunnel != nil || transport != nil || route != nil {
		t.Fatalf("left after the failure: tunnel %v, stealth %v, routes %v", tunnel != nil, transport != nil, route != nil)
	}
	disconnectTestAssertProtected(t, e, WireGuard)
}

// Every connection starts again from the first entry (the node, as the API
// ranks it), each transport on IPv4 then IPv6, even when the relay carried
// the last tunnel.
func TestRootStealthStartsFromTheFirstEntryEveryTime(t *testing.T) {
	e := disconnectTestEngine(t)
	stealthRootNamespace(t)
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	server := stealthRootPeerUp(t, e)
	// The live relay waits for a handshake WireGuard retries every 5 s.
	stealthTestBudgets(t, 8*time.Second, time.Minute)
	dead := func(a stealth.Attempt) bool {
		return a.Entry.ID != "ent_b" || a.Transport.Type != stealth.TransportRaw
	}
	relays := stealthRootRelays(t, server, dead)
	// A dead entry refuses at once, without waiting for a packet.
	relay := startStealth
	startStealth = func(ctx context.Context, cfg stealth.StartConfig) (stealthEngine, error) {
		engine, err := relay(ctx, cfg)
		if err == nil && dead(cfg.Attempt) {
			go cfg.OnDial(errors.New("connection refused"))
		}
		return engine, err
	}
	t.Cleanup(func() { startStealth = relay })
	request := stealthRootArgs(t, server)
	request.Stealth.Entries[0].AddressIPv6 = "2001:db8::24"
	want := []stealthTestFamilyStep{
		{"ent_a", stealth.TransportRaw, "203.0.113.24"}, {"ent_a", stealth.TransportRaw, "2001:db8::24"},
		{"ent_a", stealth.TransportXHTTP, "203.0.113.24"}, {"ent_a", stealth.TransportXHTTP, "2001:db8::24"},
		{"ent_b", stealth.TransportRaw, "203.0.113.25"},
	}
	for round := range 2 {
		result, ipcErr := stealthTestCall(t, e, "connectStealth", stealthTestRequest(t, request))
		if ipcErr != nil {
			t.Fatalf("connection %d: %+v", round, ipcErr)
		}
		if answer, err := json.Marshal(result); err != nil || string(answer) != `{"entryId":"ent_b","transport":"vless-reality-raw"}` {
			t.Fatalf("connection %d: answer %s (%v)", round, answer, err)
		}
		started := relays()[round*len(want):]
		var attempts []stealth.Attempt
		for _, r := range started {
			attempts = append(attempts, r.attempt)
		}
		if got := stealthTestFamilySteps(attempts); !slices.Equal(got, want) {
			t.Fatalf("connection %d: attempts = %v, want %v", round, got, want)
		}
		disconnectTestStop(t, e, WireGuard)
	}
}

// A new connection over a running tunnel looks the routes to the entries up
// once that tunnel and its routing are gone: through its table, an address
// family the network lacks would look routable.
func TestRootStealthRoutesLookedUpWithoutTheOldTunnel(t *testing.T) {
	e := disconnectTestEngine(t)
	stealthRootNamespace(t)
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	server := stealthRootPeerUp(t, e)
	stealthRootRelays(t, server, func(a stealth.Attempt) bool {
		return a.Entry.ID != "ent_a" || a.Transport.Type != stealth.TransportRaw
	})
	request := stealthTestRequest(t, stealthRootArgs(t, server))
	if _, ipcErr := stealthTestCall(t, e, "connectStealth", request); ipcErr != nil {
		t.Fatalf("first connection: %+v", ipcErr)
	}
	lookups := 0
	stubStealthRoutes(t, func(netip.AddrPort) bool {
		lookups++
		e.state.RLock()
		tunnel, route := e.wgTunnel, e.route
		e.state.RUnlock()
		if tunnel != nil || route != nil {
			t.Errorf("route to an entry looked up beside the previous tunnel (tunnel %v, routes %v)", tunnel != nil, route != nil)
		}
		return true
	})
	if _, ipcErr := stealthTestCall(t, e, "connectStealth", request); ipcErr != nil {
		t.Fatalf("second connection: %+v", ipcErr)
	}
	if lookups == 0 {
		t.Fatal("no route looked up for the second connection")
	}
	disconnectTestStop(t, e, WireGuard)
}

// stealthBindEnv makes the test binary, run again as another account, try
// to bind the port it names (TestStealthBindHelper).
const stealthBindEnv = "FUZEVPN_TEST_STEALTH_BIND"

// Exit codes of TestStealthBindHelper.
const (
	stealthBindBound = 10
	stealthBindInUse = 11
	stealthBindError = 12
)

// TestStealthBindHelper is not a test: run as another account by
// bindAsNobody, it tries every way to bind the port of stealthBindEnv and
// exits with the result. Without stealthBindEnv it passes at once: a skip in
// both the regular and the root runs would fail tools/check-root-skips.sh.
func TestStealthBindHelper(t *testing.T) {
	addr := os.Getenv(stealthBindEnv)
	if addr == "" {
		return
	}
	listen, err := netip.ParseAddrPort(addr)
	if err != nil {
		os.Exit(stealthBindError)
	}
	for _, try := range []func(netip.AddrPort) (*net.UDPConn, error){
		listenReusePort,
		func(a netip.AddrPort) (*net.UDPConn, error) { return net.ListenUDP("udp4", net.UDPAddrFromAddrPort(a)) },
		func(a netip.AddrPort) (*net.UDPConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{Port: int(a.Port())})
		},
	} {
		conn, err := try(listen)
		if err == nil {
			conn.Close()
			os.Exit(stealthBindBound)
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			fmt.Println(err)
			os.Exit(stealthBindError)
		}
	}
	os.Exit(stealthBindInUse)
}

// stealthBind is the result of bindAsNobody.
type stealthBind struct {
	bound bool
	// problem tells why the helper gave no answer.
	problem string
}

// nobodyBinary copies the test binary where uid 65534 can run it. The binary
// usually sits under a directory nobody cannot traverse (the home of the CI
// runner, a private temporary directory), so running it in place is refused
// with EACCES before the helper even starts.
func nobodyBinary(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "fuzevpn-bind-helper-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := dir + "/engine.test"
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	// The umask may have removed the execute bits of other accounts.
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// bindAsNobody runs TestStealthBindHelper of binary (see nobodyBinary) as uid
// 65534 and reports whether it could bind listen. It may run outside the
// goroutine of the test.
func bindAsNobody(binary string, listen netip.AddrPort) stealthBind {
	cmd := exec.Command(binary, "-test.run=^TestStealthBindHelper$", "-test.count=1")
	cmd.Dir = "/"
	cmd.Env = append(os.Environ(), stealthBindEnv+"="+listen.String())
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return stealthBind{problem: fmt.Sprintf("test binary not run as nobody: %v %s", err, out)}
	}
	switch code := exit.ExitCode(); code {
	case stealthBindBound:
		return stealthBind{bound: true}
	case stealthBindInUse:
		return stealthBind{}
	default:
		return stealthBind{problem: fmt.Sprintf("exit %s: %s", strconv.Itoa(code), out)}
	}
}

// boundAsNobody is bindAsNobody on the goroutine of the test.
func boundAsNobody(t *testing.T, binary string, listen netip.AddrPort) bool {
	t.Helper()
	result := bindAsNobody(binary, listen)
	if result.problem != "" {
		t.Fatalf("bind as nobody: %s", result.problem)
	}
	return result.bound
}

// From the start of a stealth connection until its tunnel stops, another
// account can never bind the local port, not even between two engines,
// where none listens: the reservation of the service holds it.
func TestRootStealthPortHeldDuringFailover(t *testing.T) {
	e := disconnectTestEngine(t)
	stealthRootNamespace(t)
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	server := stealthRootDeadPeer(t)
	stealthTestBudgets(t, 500*time.Millisecond, time.Minute)
	calls := 0
	stubPortal(t, false, &calls)
	stubClock(t, time.Now(), false, false)
	relays := stealthRootRelays(t, server, func(stealth.Attempt) bool { return true })
	helper := nobodyBinary(t)
	// At every start of an engine, the previous one is stopped: no engine
	// listens on the port.
	var mu sync.Mutex
	var listens []netip.AddrPort
	var binds []stealthBind
	relay := startStealth
	startStealth = func(ctx context.Context, cfg stealth.StartConfig) (stealthEngine, error) {
		mu.Lock()
		listens = append(listens, cfg.Listen)
		binds = append(binds, bindAsNobody(helper, cfg.Listen))
		mu.Unlock()
		return relay(ctx, cfg)
	}
	t.Cleanup(func() { startStealth = relay })

	_, ipcErr := stealthTestCall(t, e, "connectStealth", stealthTestRequest(t, stealthRootArgs(t, server)))
	if ipcErr == nil || ipcErr.Code != errStealthFailed.Code {
		t.Fatalf("connectStealth = %+v, want %s", ipcErr, errStealthFailed.Code)
	}
	if started := relays(); len(started) != 4 || len(listens) != 4 {
		t.Fatalf("%d attempts, %d checks, want 4", len(started), len(listens))
	}
	for i := range listens {
		if listens[i] != listens[0] {
			t.Fatalf("attempt %d on %v, the first on %v", i, listens[i], listens[0])
		}
		if binds[i].problem != "" {
			t.Fatalf("bind as nobody before attempt %d: %s", i, binds[i].problem)
		}
		if binds[i].bound {
			t.Fatalf("another account bound the stealth port before attempt %d", i)
		}
	}
	// The stop of the tunnel frees the port: the same check now binds it.
	if !boundAsNobody(t, helper, listens[0]) {
		t.Fatal("stealth port still held after the tunnel stopped")
	}
}

// An engine that cannot listen on the local port stops the tunnel at once:
// its endpoint is that port.
func TestRootStealthPortLostStopsTheTunnel(t *testing.T) {
	e := disconnectTestEngine(t)
	stealthRootNamespace(t)
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	server := stealthRootDeadPeer(t)
	stealthTestBudgets(t, 500*time.Millisecond, time.Minute)
	relays := stealthRootRelays(t, server, func(stealth.Attempt) bool { return true })
	relay := startStealth
	startStealth = func(ctx context.Context, cfg stealth.StartConfig) (stealthEngine, error) {
		if cfg.Attempt.Transport.Type == stealth.TransportXHTTP {
			return nil, fmt.Errorf("stealth engine not started: %w", os.NewSyscallError("bind", syscall.EADDRINUSE))
		}
		return relay(ctx, cfg)
	}
	t.Cleanup(func() { startStealth = relay })

	_, ipcErr := stealthTestCall(t, e, "connectStealth", stealthTestRequest(t, stealthRootArgs(t, server)))
	if ipcErr == nil || ipcErr.Code != errTunnel.Code {
		t.Fatalf("connectStealth = %+v, want %s", ipcErr, errTunnel.Code)
	}
	if started := relays(); len(started) != 1 || !started[0].closed.Load() {
		t.Fatalf("%d engines started, want 1, stopped", len(started))
	}
	e.state.RLock()
	tunnel, transport := e.wgTunnel, e.wgStealth
	e.state.RUnlock()
	if tunnel != nil || transport != nil {
		t.Fatalf("left after the lost port: tunnel %v, stealth %v", tunnel != nil, transport != nil)
	}
	disconnectTestAssertProtected(t, e, WireGuard)
}
