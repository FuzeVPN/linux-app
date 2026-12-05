// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"errors"
	"fmt"
	"net"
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
