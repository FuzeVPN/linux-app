// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// checkMark verifies that the socket of conn carries mark: setting SO_MARK
// needs CAP_NET_ADMIN, and Xray goes on without it.
func checkMark(conn net.Conn, mark uint32) error {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return errors.New("stealth engine: socket mark unreadable")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var got int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		got, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
	}); err != nil {
		return err
	}
	if sockErr != nil {
		return fmt.Errorf("stealth engine: socket mark unreadable: %w", sockErr)
	}
	if uint32(got) != mark {
		return errors.New("stealth engine: socket not marked (CAP_NET_ADMIN missing?)")
	}
	return nil
}

// Routable reports whether a socket carrying mark has a route to addr, with
// a global source address: connecting a UDP socket looks the route up and
// sends nothing. An address of a family the network lacks (no IPv6 default
// route, IPv6 disabled, only a link-local IPv6 address) is not routable.
// Without CAP_NET_ADMIN the mark is not set and the lookup goes unmarked.
func Routable(addr netip.AddrPort, mark uint32) bool {
	ip := addr.Addr().Unmap()
	var family int
	var sa unix.Sockaddr
	switch {
	case ip.Is4():
		family, sa = unix.AF_INET, &unix.SockaddrInet4{Port: int(addr.Port()), Addr: ip.As4()}
	case ip.Is6() && ip.Zone() == "":
		family, sa = unix.AF_INET6, &unix.SockaddrInet6{Port: int(addr.Port()), Addr: ip.As16()}
	default:
		return false
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	if mark != 0 {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark))
	}
	if unix.Connect(fd, sa) != nil {
		return false
	}
	local, err := unix.Getsockname(fd)
	if err != nil {
		return false
	}
	var source netip.Addr
	switch local := local.(type) {
	case *unix.SockaddrInet4:
		source = netip.AddrFrom4(local.Addr)
	case *unix.SockaddrInet6:
		source = netip.AddrFrom16(local.Addr)
	}
	return source.Unmap().IsGlobalUnicast()
}
