// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// listenUDP binds addr with the socket options of opts (SO_REUSEADDR,
// SO_REUSEPORT), as another program could.
func listenUDP(addr netip.AddrPort, opts ...int) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if controlErr := c.Control(func(fd uintptr) {
			for _, opt := range opts {
				if err == nil {
					err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, opt, 1)
				}
			}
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

// assertTaken checks that no socket without SO_REUSEPORT can bind the port,
// whatever its options and address: Linux would refuse the same sockets of
// another account with SO_REUSEPORT too (root test of the engine).
func assertTaken(t *testing.T, port uint16) {
	t.Helper()
	for _, addr := range []netip.AddrPort{
		netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
		netip.AddrPortFrom(netip.IPv4Unspecified(), port),
	} {
		for _, opts := range [][]int{nil, {unix.SO_REUSEADDR}} {
			conn, err := listenUDP(addr, opts...)
			if err == nil {
				conn.Close()
				t.Fatalf("%v bound beside the reservation (options %v)", addr, opts)
			}
			if !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatalf("%v: %v, want EADDRINUSE", addr, err)
			}
		}
	}
}

// The reservation holds its port through the changes of engine: the engines
// join it and receive WireGuard's packets, nothing else binds the port, and
// Close frees it.
func TestReservationHoldsThePortForTheEngines(t *testing.T) {
	if _, err := ReservePort(netip.MustParseAddr("192.0.2.1")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reservation off the loopback: %v", err)
	}
	r, err := ReservePort(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	listen := r.Addr()
	if listen.Addr() != netip.MustParseAddr("127.0.0.1") || listen.Port() == 0 {
		t.Fatalf("reserved %v", listen)
	}
	assertTaken(t, listen.Port())

	// A member of the group, as an engine binds: it receives every packet,
	// from any source port, never the reservation.
	member, err := listenUDP(listen, unix.SO_REUSEPORT)
	if err != nil {
		t.Fatalf("engine socket refused by the reservation: %v", err)
	}
	const senders = 32
	for i := range senders {
		conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(listen))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	got := 0
	buf := make([]byte, 16)
	for got < senders {
		member.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := member.ReadFromUDP(buf); err != nil {
			break
		}
		got++
	}
	member.Close()
	if got != senders {
		t.Fatalf("engine socket received %d of %d packets", got, senders)
	}

	// Real engines, one after the other on the reserved port: each starts,
	// carries a packet to its entry, and the port stays taken between them.
	entry, accepted := fakeEntry(t)
	for i := range 2 {
		results := make(chan error, 16)
		e, err := Start(context.Background(), StartConfig{
			Listen: listen, Destination: testDestination, Attempt: testAttempt(testRaw, entry),
			OnDial: func(err error) { results <- err },
		})
		if err != nil {
			t.Fatalf("engine %d on the reserved port: %v", i, err)
		}
		sendHandshake(t, listen)
		if err := dialResult(t, results); err != nil {
			e.Close()
			t.Fatalf("engine %d: connect: %v", i, err)
		}
		select {
		case <-accepted:
		case <-time.After(5 * time.Second):
			t.Fatalf("engine %d: the entry saw no connection", i)
		}
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		assertTaken(t, listen.Port())
	}

	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	conn, err := listenUDP(listen)
	if err != nil {
		t.Fatalf("port not freed by Close: %v", err)
	}
	conn.Close()
}

// An engine that cannot bind its port says so: EADDRINUSE reaches the
// caller through the errors of Xray, which stops the tunnel on it.
func TestStartReportsAPortInUse(t *testing.T) {
	conn, err := listenUDP(netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	e, err := Start(context.Background(), StartConfig{
		Listen: conn.LocalAddr().(*net.UDPAddr).AddrPort(), Destination: testDestination,
		Attempt: testAttempt(testRaw, netip.MustParseAddrPort("203.0.113.24:443")),
	})
	if err == nil {
		e.Close()
		t.Fatal("engine started on a port in use")
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("error %v, want EADDRINUSE", err)
	}
}
