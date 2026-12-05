// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"net"
	"net/netip"
)

// Reservation holds the local UDP port of the engines of one connection
// while no engine, or several in turn, listen on it.
//
// Every engine binds its inbound with SO_REUSEPORT (Xray sets it on all its
// listeners), and Linux lets a socket join the group of a port only when it
// has SO_REUSEPORT too and the same owner. The reservation is the first
// member of that group, created by the service (root): an engine of the
// service joins it, any other account gets EADDRINUSE, before, between and
// after the engines, until Close. The reservation is connected to its own
// address, so that the kernel never gives it a datagram of WireGuard: a
// connected member of a group only receives the datagrams of its peer.
type Reservation struct {
	conn *net.UDPConn
	addr netip.AddrPort
}

// Addr is the reserved address, where the engines listen.
func (r *Reservation) Addr() netip.AddrPort { return r.addr }

// Close frees the port.
func (r *Reservation) Close() error { return r.conn.Close() }
