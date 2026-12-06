// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// ReservePort reserves a free UDP port on addr, an IPv4 loopback address,
// for the engines of one connection (Reservation).
func ReservePort(addr netip.Addr) (*Reservation, error) {
	addr = addr.Unmap()
	if !addr.Is4() || !addr.IsLoopback() {
		return nil, invalidError("local address")
	}
	// SO_REUSEPORT before the bind: only then may the engines join. Never
	// SO_REUSEADDR, which would let a socket of any account share the port.
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if controlErr := c.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}); controlErr != nil {
			return controlErr
		}
		return err
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", netip.AddrPortFrom(addr, 0).String())
	if err != nil {
		return nil, fmt.Errorf("no local port for the stealth engine: %w", err)
	}
	conn := pc.(*net.UDPConn)
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	// Connected to itself: the only datagrams it could receive come from its
	// own port, which only the engines of the service hold, and they never
	// send to it. The group then gives WireGuard's to the engine.
	raw, err := conn.SyscallConn()
	if err == nil {
		controlErr := raw.Control(func(fd uintptr) {
			err = unix.Connect(int(fd), &unix.SockaddrInet4{Port: int(local.Port()), Addr: local.Addr().As4()})
		})
		if err == nil {
			err = controlErr
		}
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("stealth port not reserved: %w", err)
	}
	return &Reservation{conn: conn, addr: local}, nil
}
