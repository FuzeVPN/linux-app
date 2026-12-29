// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	clog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
)

const tunnelMark = 0x6675

func testAttempt(tr Transport, entry netip.AddrPort) Attempt {
	return Attempt{
		Entry:     Entry{ID: "ent_test", Address: entry.Addr(), Port: entry.Port(), Transports: []Transport{tr}},
		Transport: tr,
	}
}

func startTest(t *testing.T, cfg StartConfig) *Engine {
	t.Helper()
	e, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e
}

// Both transports start on the loopback and close, the local port can be
// used again at once by the next attempt, and Close may be repeated.
func TestEngineStartsAndCloses(t *testing.T) {
	listen := netip.MustParseAddrPort("127.0.0.1:0")
	for _, tr := range []Transport{testRaw, testXHTTP} {
		e, err := Start(context.Background(), StartConfig{
			Listen: listen, Destination: testDestination,
			Attempt: testAttempt(tr, netip.MustParseAddrPort("203.0.113.24:443")), Mark: tunnelMark,
		})
		if err != nil {
			t.Fatalf("%s: %v", tr.Type, err)
		}
		if !e.Listen().Addr().IsLoopback() || e.Listen().Port() == 0 {
			t.Fatalf("listen %v", e.Listen())
		}
		if listen.Port() != 0 && e.Listen() != listen {
			t.Fatalf("listen %v, want %v", e.Listen(), listen)
		}
		if _, err := Start(context.Background(), StartConfig{
			Listen: netip.MustParseAddrPort("127.0.0.1:0"), Destination: testDestination,
			Attempt: testAttempt(testRaw, netip.MustParseAddrPort("203.0.113.24:443")),
		}); !errors.Is(err, ErrBusy) {
			t.Fatalf("second engine: %v", err)
		}
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		if err := e.Close(); err != nil {
			t.Fatalf("second close: %v", err)
		}
		// The port is free again: the next attempt keeps it.
		conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(e.Listen()))
		if err != nil {
			t.Fatalf("port not released: %v", err)
		}
		conn.Close()
		listen = e.Listen()
	}
}

func TestStartRefusesInvalidConfigurations(t *testing.T) {
	entry := netip.MustParseAddrPort("203.0.113.24:443")
	valid := StartConfig{Listen: netip.MustParseAddrPort("127.0.0.1:0"), Destination: testDestination,
		Attempt: testAttempt(testRaw, entry)}
	for _, tc := range []struct {
		name   string
		change func(*StartConfig)
		field  string
	}{
		{"listen not on the loopback", func(c *StartConfig) { c.Listen = netip.MustParseAddrPort("0.0.0.0:51821") }, "local address"},
		{"no listen address", func(c *StartConfig) { c.Listen = netip.AddrPort{} }, "local address"},
		{"no destination", func(c *StartConfig) { c.Destination = netip.AddrPort{} }, "destination"},
		{"destination port 0", func(c *StartConfig) { c.Destination = netip.MustParseAddrPort("198.51.100.7:0") }, "destination"},
		{"unspecified destination", func(c *StartConfig) { c.Destination = netip.MustParseAddrPort("0.0.0.0:51820") }, "destination"},
		{"no entry address", func(c *StartConfig) { c.Attempt.Entry.Address = netip.Addr{} }, "entry address"},
		{"entry port 0", func(c *StartConfig) { c.Attempt.Entry.Port = 0 }, "entry address"},
		{"multicast entry", func(c *StartConfig) { c.Attempt.Entry.Address = netip.MustParseAddr("224.0.0.1") }, "entry address"},
		{"four connections", func(c *StartConfig) { c.MaxConnections = 4 }, "connection limit"},
		{"negative connections", func(c *StartConfig) { c.MaxConnections = -1 }, "connection limit"},
		{"malformed transport", func(c *StartConfig) { c.Attempt.Transport.PublicKey = "x" }, "public key"},
		{"unknown transport", func(c *StartConfig) { c.Attempt.Transport.Type = "vless-reality-grpc" }, "transport type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid
			tc.change(&cfg)
			e, err := Start(context.Background(), cfg)
			if err == nil {
				e.Close()
				t.Fatal("started")
			}
			if !errors.Is(err, ErrInvalid) || err.Error() != "invalid stealth "+tc.field {
				t.Fatalf("error %v, want invalid %s", err, tc.field)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Start(ctx, valid); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled start: %v", err)
	}
}

// fakeEntry is a TCP listener standing for a stealth entry. It is not
// REALITY: the engine connects, then its handshake never completes. The
// connections stay open until the end of the test: only the engine closes
// them.
func fakeEntry(t *testing.T) (netip.AddrPort, <-chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{}, 16)
	conns := make(chan net.Conn, 64)
	t.Cleanup(func() {
		l.Close()
		for {
			select {
			case c := <-conns:
				c.Close()
			default:
				return
			}
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			select {
			case conns <- c:
			default:
				c.Close()
			}
			select {
			case accepted <- struct{}{}:
			default:
			}
		}
	}()
	return l.Addr().(*net.TCPAddr).AddrPort(), accepted
}

// sendHandshake sends what WireGuard would: a packet to the local inbound.
func sendHandshake(t *testing.T, listen netip.AddrPort) {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(listen))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(make([]byte, 148)); err != nil { // a handshake initiation
		t.Fatal(err)
	}
}

func dialResult(t *testing.T, results <-chan error) error {
	t.Helper()
	select {
	case err := <-results:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the engine did not dial the entry")
		return nil
	}
}

// markWorks tells whether this process can mark its sockets.
func markWorks() bool {
	return runtime.GOOS != "linux" || os.Geteuid() == 0
}

// A packet sent to the local inbound makes the engine connect to the entry
// through the dial hook, which reports the connect, for both transports and
// with no Internet access.
func TestPacketDialsEntryThroughHook(t *testing.T) {
	for _, tr := range []Transport{testRaw, testXHTTP} {
		t.Run(tr.Type, func(t *testing.T) {
			entry, accepted := fakeEntry(t)
			results := make(chan error, 16)
			var mark uint32
			if markWorks() {
				mark = tunnelMark
			}
			e := startTest(t, StartConfig{
				Listen: netip.MustParseAddrPort("127.0.0.1:0"), Destination: testDestination,
				Attempt: testAttempt(tr, entry), Mark: mark, OnDial: func(err error) { results <- err },
			})
			sendHandshake(t, e.Listen())
			if err := dialResult(t, results); err != nil {
				t.Fatalf("connect: %v", err)
			}
			select {
			case <-accepted:
			case <-time.After(5 * time.Second):
				t.Fatal("the entry saw no connection")
			}
			e.Close()
			// Once closed, the engine reports nothing more.
			select {
			case err := <-results:
				if err != nil {
					t.Logf("report before close: %v", err)
				}
			default:
			}
		})
	}
}

// An entry that refuses the connection fails its attempt at once: the hook
// reports the error instead of letting Xray retry for a minute.
func TestRefusedEntryReported(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().(*net.TCPAddr).AddrPort()
	l.Close()
	results := make(chan error, 16)
	start := time.Now()
	e := startTest(t, StartConfig{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Destination: testDestination,
		Attempt: testAttempt(testRaw, closed), OnDial: func(err error) { results <- err },
	})
	sendHandshake(t, e.Listen())
	if err := dialResult(t, results); err == nil {
		t.Fatal("connect to a closed port reported as a success")
	}
	if elapsed := time.Since(start); elapsed > dialTimeout+time.Second {
		t.Fatalf("failure reported after %v", elapsed)
	}
}

// As root the socket carries the tunnel mark; without CAP_NET_ADMIN the
// kernel refuses the mark and the connection is refused too, never sent
// unmarked (it would loop into the tunnel).
func TestDialEnforcesMark(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("socket marks exist on Linux only")
	}
	entry, accepted := fakeEntry(t)
	results := make(chan error, 16)
	e := startTest(t, StartConfig{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Destination: testDestination,
		Attempt: testAttempt(testRaw, entry), Mark: tunnelMark, OnDial: func(err error) { results <- err },
	})
	sendHandshake(t, e.Listen())
	err := dialResult(t, results)
	if os.Geteuid() == 0 {
		if err != nil {
			t.Fatalf("marked connect as root: %v", err)
		}
		<-accepted
		return
	}
	if err == nil || !strings.Contains(err.Error(), "not marked") {
		t.Fatalf("unmarked connect: %v", err)
	}
}

// Xray goes on trying for seconds the connection of a session whose engine is
// closed. The next engine, often to the same address, neither makes that
// connection nor hears of it.
func TestLateDialsOfAClosedEngineStayWithIt(t *testing.T) {
	for _, tr := range []Transport{testRaw, testXHTTP} {
		t.Run(tr.Type, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			entry := l.Addr().(*net.TCPAddr).AddrPort()
			l.Close()
			first := make(chan error, 16)
			closed := startTest(t, StartConfig{
				Listen: netip.MustParseAddrPort("127.0.0.1:0"), Destination: testDestination,
				Attempt: testAttempt(tr, entry), OnDial: func(err error) { first <- err },
			})
			sendHandshake(t, closed.Listen())
			if err := dialResult(t, first); err == nil {
				t.Fatal("connect to a closed port reported as a success")
			}
			closed.Close()

			// The entry answers from now on.
			if l, err = net.Listen("tcp", entry.String()); err != nil {
				t.Skipf("the port was taken meanwhile: %v", err)
			}
			defer l.Close()
			accepted := make(chan struct{}, 16)
			go func() {
				for {
					conn, err := l.Accept()
					if err != nil {
						return
					}
					conn.Close()
					accepted <- struct{}{}
				}
			}()
			second := make(chan error, 16)
			startTest(t, StartConfig{
				Listen: closed.Listen(), Destination: testDestination,
				Attempt: testAttempt(testXHTTP, entry), OnDial: func(err error) { second <- err },
			})
			select {
			case err := <-second:
				t.Fatalf("no packet was sent to the second engine, and it is told of a connection: %v", err)
			case <-accepted:
				t.Fatal("the closed engine connected to the entry")
			case <-time.After(2500 * time.Millisecond): // the attempts of Xray last 2 s
			}
		})
	}
}

// The hook only ever connects to the entry of the running engine.
func TestHookRefusesOtherDestinations(t *testing.T) {
	entry, _ := fakeEntry(t)
	other, otherAccepted := fakeEntry(t)
	dest := func(ap netip.AddrPort, network xnet.Network) xnet.Destination {
		return xnet.Destination{Network: network, Address: xnet.IPAddress(ap.Addr().AsSlice()), Port: xnet.Port(ap.Port())}
	}
	if _, err := (dialHook{}).Dial(context.Background(), nil, dest(entry, xnet.Network_TCP), nil); !errors.Is(err, errNotEntry) {
		t.Fatalf("dial without an engine: %v", err)
	}
	results := make(chan error, 16)
	e := startTest(t, StartConfig{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Destination: testDestination,
		Attempt: testAttempt(testRaw, entry), OnDial: func(err error) { results <- err },
	})
	for _, d := range []xnet.Destination{
		dest(other, xnet.Network_TCP),
		dest(entry, xnet.Network_UDP),
		dest(netip.AddrPortFrom(entry.Addr(), entry.Port()+1), xnet.Network_TCP),
		{Network: xnet.Network_TCP, Address: xnet.DomainAddress("localhost"), Port: xnet.Port(entry.Port())},
	} {
		if conn, err := (dialHook{}).Dial(e.ctx, nil, d, nil); !errors.Is(err, errNotEntry) {
			if conn != nil {
				conn.Close()
			}
			t.Fatalf("dial to %v: %v", d, err)
		}
	}
	select {
	case <-otherAccepted:
		t.Fatal("connected to another destination")
	case err := <-results:
		t.Fatalf("refused dial reported: %v", err)
	default:
	}
	if _, err := (dialHook{}).Dial(context.Background(), nil, dest(entry, xnet.Network_TCP), nil); !errors.Is(err, errNotEntry) {
		t.Fatalf("dial that no engine makes: %v", err)
	}
	conn, err := (dialHook{}).Dial(e.ctx, nil, dest(entry, xnet.Network_TCP), nil)
	if err != nil {
		t.Fatalf("dial to the entry: %v", err)
	}
	if err := dialResult(t, results); err != nil {
		t.Fatalf("report %v", err)
	}
	// Close also closes the connections of the engine (XHTTP keeps them in a
	// global pool), and a later dial is refused.
	e.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("connection to the entry left open: %v", err)
	}
	if _, err := (dialHook{}).Dial(e.ctx, nil, dest(entry, xnet.Network_TCP), nil); !errors.Is(err, errNotEntry) {
		t.Fatalf("dial after close: %v", err)
	}
	select {
	case err := <-results:
		t.Fatalf("report after close: %v", err)
	default:
	}
}

func TestCongestionOnlyWhenOffered(t *testing.T) {
	dir := t.TempDir()
	previous := congestionControls
	t.Cleanup(func() { congestionControls = previous })
	for _, tc := range []struct{ content, want string }{
		{"reno cubic bbr\n", "bbr"},
		{"reno cubic\n", ""},
		{"reno cubic bbr2\n", ""},
	} {
		congestionControls = filepath.Join(dir, "controls")
		if err := os.WriteFile(congestionControls, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := congestion(); got != tc.want {
			t.Fatalf("%q: %q, want %q", tc.content, got, tc.want)
		}
	}
	congestionControls = filepath.Join(dir, "missing")
	if got := congestion(); got != "" {
		t.Fatalf("missing file: %q", got)
	}
}

// Xray's warnings go to the logger of the running engine, with its entry
// and transport; access messages (destinations) never do.
func TestEngineLogsToSlog(t *testing.T) {
	var buffer bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buffer, &slog.HandlerOptions{Level: slog.LevelDebug}))
	startTest(t, StartConfig{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Destination: testDestination,
		Attempt: testAttempt(testRaw, netip.MustParseAddrPort("203.0.113.24:443")), Logger: logger,
	})
	clog.Record(&clog.GeneralMessage{Severity: clog.Severity_Warning, Content: "test warning"})
	clog.Record(&clog.AccessMessage{From: "127.0.0.1:1", To: "udp:198.51.100.99:1", Status: clog.AccessAccepted})
	out := buffer.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "xray: test warning") ||
		!strings.Contains(out, "entry=ent_test") || !strings.Contains(out, "transport=vless-reality-raw") {
		t.Fatalf("log:\n%s", out)
	}
	if strings.Contains(out, "198.51.100.99") {
		t.Fatalf("access message logged:\n%s", out)
	}
}

// F-29: Xray abandons, without closing it, the socket of a TLS or REALITY
// handshake that failed, and counts on the garbage collector to close it.
// The engine does not hold such a connection: it is closed while the engine
// runs, and the engine forgets it, instead of keeping every socket and its
// descriptor until the tunnel stops.
func TestEngineLetsGoOfAbandonedConnections(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// Each connection accepted reports when its peer closed it.
	closed := make(chan struct{}, 16)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = conn.Read(make([]byte, 1))
				closed <- struct{}{}
			}()
		}
	}()
	entry := listener.Addr().(*net.TCPAddr).AddrPort()
	e := startTest(t, StartConfig{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Destination: testDestination,
		Attempt: testAttempt(testRaw, entry),
	})
	dest := xnet.Destination{Network: xnet.Network_TCP, Address: xnet.IPAddress(entry.Addr().AsSlice()), Port: xnet.Port(entry.Port())}
	dial := func() net.Conn {
		conn, err := (dialHook{}).Dial(e.ctx, nil, dest, nil)
		if err != nil {
			t.Fatalf("dial to the entry: %v", err)
		}
		return conn
	}
	tracked := func() (live, listed int) {
		e.connsMu.Lock()
		defer e.connsMu.Unlock()
		for _, ref := range e.conns {
			if ref.Value() != nil {
				live++
			}
		}
		return live, len(e.conns) + len(e.others)
	}

	kept := dial()
	const abandoned = 4
	for range abandoned {
		// Dropped as Xray drops it: no Close, no reference left.
		_ = dial()
	}
	deadline := time.Now().Add(10 * time.Second)
	for seen := 0; seen < abandoned; {
		runtime.GC()
		select {
		case <-closed:
			seen++
		case <-time.After(50 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatalf("%d of %d abandoned connections closed: the engine holds the others open", seen, abandoned)
			}
		}
	}
	if live, _ := tracked(); live != 1 {
		t.Fatalf("%d connections held, want the one still in use", live)
	}
	// The next connection clears the list of those that are gone.
	second := dial()
	if live, listed := tracked(); live != 2 || listed != 2 {
		t.Fatalf("%d connections listed, %d of them alive, want the two in use", listed, live)
	}
	// Those in use are still closed with the engine.
	e.Close()
	for _, conn := range []net.Conn{kept, second} {
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("connection in use left open by Close: %v", err)
		}
	}
}
