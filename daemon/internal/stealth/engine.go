// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

// StartConfig is what one engine runs.
type StartConfig struct {
	// Listen is the UDP inbound, a loopback address. Port 0 picks a free
	// port (Engine.Listen tells which); the next attempt can reuse it. The
	// port of a Reservation of this process is joined, not refused.
	Listen netip.AddrPort
	// Destination is the WireGuard endpoint of the node, where the entry
	// sends the packets.
	Destination netip.AddrPort
	Attempt     Attempt
	// Mark is set on every socket to the entry (the tunnel mark). 0 only in
	// tests: a production engine without it would loop into the tunnel.
	Mark uint32
	// MaxConnections bounds the XHTTP connections (1 to 3, 0 for 3).
	MaxConnections int
	// Logger receives the warnings of the engine; nil for slog.Default.
	Logger *slog.Logger
	// OnDial, when set, receives the result of every TCP connect to the
	// entry: nil once connected, the error otherwise (refused, timed out,
	// unmarked). It runs on a goroutine of the engine and must not block.
	OnDial func(error)
}

// Engine is a running Xray engine. One runs at a time.
type Engine struct {
	instance *core.Instance
	listen   netip.AddrPort
	entry    netip.AddrPort
	mark     uint32
	onDial   func(error)
	logger   *slog.Logger
	closed   atomic.Bool
	// ctx is the one of everything the instance does, until stop.
	ctx  context.Context
	stop context.CancelFunc

	connsMu sync.Mutex
	// conns are the connections to the entry that something still uses,
	// closed with the engine. Weak references: Xray drops the socket of a
	// TLS or REALITY handshake that failed without closing it and counts on
	// the garbage collector, which a reference kept here would hold off for
	// as long as the tunnel lives, one socket and its descriptor at a time.
	conns []weak.Pointer[net.TCPConn]
	// others are connections of another type, which the system dialer does
	// not return for TCP: kept, so that Close closes them all the same.
	others []net.Conn

	closeOnce sync.Once
	closeErr  error
}

// ErrBusy is returned by Start while another engine runs.
var ErrBusy = errors.New("a stealth engine is already running")

// dialTimeout bounds each TCP connect to the entry: Xray waits 16 s, and
// retries 5 times, before it gives up on an entry that drops the SYN.
var dialTimeout = 4 * time.Second

// congestionControls lists the TCP congestion controls the kernel offers.
var congestionControls = "/proc/sys/net/ipv4/tcp_available_congestion_control"

// engineKey is the key, in the context of a dial, of the engine that makes it.
type engineKey struct{}

var (
	// startMu serializes Start and Close; current is the running engine,
	// which the process-global log handler serves.
	startMu  sync.Mutex
	current  atomic.Pointer[Engine]
	hookOnce sync.Once
)

// Start builds and starts the engine of one attempt. ctx bounds the start
// only: the engine runs until Close.
func Start(ctx context.Context, cfg StartConfig) (*Engine, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	transport, err := cfg.Attempt.Transport.Normalized()
	if err != nil {
		return nil, err
	}
	entry := cfg.Attempt.Entry
	if !validHost(entry.Address) || entry.Port == 0 {
		return nil, invalidError("entry address")
	}
	if !validHost(cfg.Destination.Addr()) || cfg.Destination.Port() == 0 {
		return nil, invalidError("destination")
	}
	if !cfg.Listen.Addr().Unmap().IsLoopback() {
		return nil, invalidError("local address")
	}
	maxConnections := cfg.MaxConnections
	if maxConnections == 0 {
		maxConnections = DefaultMaxConnections
	}
	if maxConnections < 1 || maxConnections > DefaultMaxConnections {
		return nil, invalidError("connection limit")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	listen := cfg.Listen
	if listen.Port() == 0 {
		port, err := freeUDPPort(listen.Addr())
		if err != nil {
			return nil, err
		}
		listen = netip.AddrPortFrom(listen.Addr(), port)
	}
	p := plan{
		listen:         listen,
		destination:    cfg.Destination,
		entry:          netip.AddrPortFrom(entry.Address.Unmap(), entry.Port),
		transport:      transport,
		mark:           cfg.Mark,
		congestion:     congestion(),
		maxConnections: int32(maxConnections),
	}
	config, err := p.config()
	if err != nil {
		return nil, err
	}

	startMu.Lock()
	defer startMu.Unlock()
	if current.Load() != nil {
		return nil, ErrBusy
	}
	// Process-global: installed before the first engine exists, never
	// replaced (Xray reads it without a lock).
	hookOnce.Do(func() { internet.UseAlternativeSystemDialer(dialHook{}) })
	e := &Engine{
		listen: listen, entry: p.entry, mark: cfg.Mark, onDial: cfg.OnDial,
		logger: logger.With("entry", entry.ID, "transport", transport.Type),
	}
	e.ctx, e.stop = context.WithCancel(context.WithValue(context.Background(), engineKey{}, e))
	// Current before the instance: its log handler serves this engine.
	current.Store(e)
	instance, err := core.NewWithContext(e.ctx, config)
	if err == nil {
		e.instance = instance
		if err = instance.Start(); err != nil {
			instance.Close()
		}
	}
	if err != nil {
		e.closed.Store(true)
		e.stop()
		current.Store(nil)
		return nil, fmt.Errorf("stealth engine not started: %w", err)
	}
	return e, nil
}

// Listen is the UDP address WireGuard sends its packets to.
func (e *Engine) Listen() netip.AddrPort { return e.listen }

// Close stops the engine, frees its local port and closes its connections
// to the entry. It may be called more than once.
func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		startMu.Lock()
		defer startMu.Unlock()
		// No report of a dial after this point: a later attempt may run.
		e.closed.Store(true)
		// The sessions of the instance outlive it otherwise.
		e.stop()
		e.closeErr = e.instance.Close()
		// XHTTP keeps idle connections in a global pool for minutes after
		// the instance is gone: close them, so that a failover never
		// exceeds the connection limit of the entry.
		e.connsMu.Lock()
		conns, others := e.conns, e.others
		e.conns, e.others = nil, nil
		e.connsMu.Unlock()
		for _, ref := range conns {
			if conn := ref.Value(); conn != nil {
				conn.Close()
			}
		}
		for _, conn := range others {
			conn.Close()
		}
		current.CompareAndSwap(e, nil)
		e.logger.Info("stealth engine stopped")
	})
	return e.closeErr
}

// DropStale closes the connections to the entry that left from an address this
// computer no longer uses to reach it, and returns their number. The network
// changed: nothing can come back on them, and the next packet of WireGuard
// opens another one at once instead of waiting for TCP to give up.
//
// Without a route to the entry nothing is closed: the same network may come
// back. A connection is also kept when its address still belongs to the
// interface the route leaves by, which holds several (the temporary addresses
// of IPv6 follow one another without a cut).
func (e *Engine) DropStale() int {
	source, routed := routeSource(e.entry, e.mark)
	if !routed {
		return 0
	}
	owner := addressOwners()
	stale := func(conn net.Conn) bool {
		local, ok := conn.LocalAddr().(*net.TCPAddr)
		if !ok {
			return false
		}
		from := local.AddrPort().Addr().Unmap()
		iface, held := owner[from]
		return from != source && !(held && iface == owner[source])
	}
	e.connsMu.Lock()
	var dead []net.Conn
	e.conns = slices.DeleteFunc(e.conns, func(ref weak.Pointer[net.TCPConn]) bool {
		conn := ref.Value()
		if conn == nil || !stale(conn) {
			return conn == nil
		}
		dead = append(dead, conn)
		return true
	})
	e.connsMu.Unlock()
	for _, conn := range dead {
		conn.Close()
	}
	return len(dead)
}

// routeSource is RouteSource, replaced by tests.
var routeSource = RouteSource

// addressOwners returns the index of the interface that holds each address of
// this computer.
func addressOwners() map[netip.Addr]int {
	owners := map[netip.Addr]int{}
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
				owners[prefix.Addr().Unmap()] = iface.Index
			}
		}
	}
	return owners
}

func (e *Engine) report(err error) {
	if e.onDial != nil && !e.closed.Load() {
		e.onDial(err)
	}
}

func (e *Engine) track(conn net.Conn) bool {
	e.connsMu.Lock()
	defer e.connsMu.Unlock()
	if e.closed.Load() {
		return false
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		e.others = append(e.others, conn)
		return true
	}
	// Those the collector closed meanwhile are forgotten: the list holds
	// the connections in use, not every connection the engine ever made.
	e.conns = slices.DeleteFunc(e.conns, func(ref weak.Pointer[net.TCPConn]) bool { return ref.Value() == nil })
	e.conns = append(e.conns, weak.Make(tcp))
	return true
}

// errNotEntry refuses a dial that no running engine makes to its entry.
var errNotEntry = errors.New("stealth engine: connection refused, not to the current entry")

// dialHook replaces Xray's system dialer for the whole process: it bounds
// the connect, enforces the mark and reports each connect to the engine that
// makes it, so that an unreachable entry fails its attempt in seconds.
type dialHook struct{}

func (dialHook) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	// Not the running engine: a closed one may still try again, and the next
	// one may have the same entry.
	e, _ := ctx.Value(engineKey{}).(*Engine)
	// The only outbound is the entry: anything else (a closed engine, a
	// stray destination) never leaves the computer.
	if e == nil || e.closed.Load() || !e.isEntry(dest) {
		return nil, errNotEntry
	}
	if e.mark != 0 && (sockopt == nil || uint32(sockopt.Mark) != e.mark) {
		if sockopt == nil {
			sockopt = &internet.SocketConfig{}
		} else {
			sockopt = proto.Clone(sockopt).(*internet.SocketConfig)
		}
		sockopt.Mark = int32(e.mark)
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	// XHTTP dials with the values of the context alone: Close ends that too.
	defer context.AfterFunc(e.ctx, cancel)()
	conn, err := (&internet.DefaultSystemDialer{}).Dial(ctx, src, dest, sockopt)
	if err == nil && e.mark != 0 {
		// Xray only logs a failed SO_MARK: an unmarked connection would be
		// routed into the tunnel it carries.
		if err = checkMark(conn, e.mark); err != nil {
			conn.Close()
			conn = nil
		}
	}
	if err == nil && !e.track(conn) {
		conn.Close()
		conn, err = nil, errNotEntry
	}
	e.report(err)
	return conn, err
}

func (dialHook) DestIpAddress() net.IP { return nil }

func (e *Engine) isEntry(dest xnet.Destination) bool {
	if dest.Network != xnet.Network_TCP || dest.Address == nil || !dest.Address.Family().IsIP() {
		return false
	}
	addr, ok := netip.AddrFromSlice(dest.Address.IP())
	return ok && addr.Unmap() == e.entry.Addr() && uint16(dest.Port) == e.entry.Port()
}

// validHost accepts a unicast address an engine may send to or receive
// for: the API and the engine check that it is public.
func validHost(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsValid() && !addr.IsUnspecified() && !addr.IsMulticast() && addr.Zone() == ""
}

// congestion returns "bbr" when the kernel offers it: it holds the
// throughput of the envelope better on a lossy path. The default otherwise.
func congestion() string {
	data, err := os.ReadFile(congestionControls)
	if err != nil {
		return ""
	}
	for _, name := range strings.Fields(string(data)) {
		if name == "bbr" {
			return name
		}
	}
	return ""
}

// freeUDPPort returns a UDP port free on addr at the time of the call.
func freeUDPPort(addr netip.Addr) (uint16, error) {
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 0)))
	if err != nil {
		return 0, fmt.Errorf("no local port for the stealth engine: %w", err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}
