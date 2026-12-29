// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// The kernel's TCP socket tables (replaced by tests).
var (
	procNetTCP  = "/proc/net/tcp"
	procNetTCP6 = "/proc/net/tcp6"
)

var loopbackAddr = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// loopbackPeerOwnedByCurrentUser reports whether the client socket that
// connected from peer to 127.0.0.1:serverPort belongs to the account running
// the command, as the kernel lists it in /proc/net/tcp, then tcp6 (a
// dual-stack socket appears there with an IPv4-mapped address). It ports the
// check of the interface (BrowserAuthAttempt.peerOwnedByCurrentUser). Any
// doubt refuses: an unreadable table, a peer other than 127.0.0.1, or no
// matching entry.
func loopbackPeerOwnedByCurrentUser(peer netip.AddrPort, serverPort int) bool {
	if peer.Addr().Unmap() != loopbackAddr {
		return false
	}
	uid := os.Getuid()
	for _, table := range []string{procNetTCP, procNetTCP6} {
		data, err := os.ReadFile(table)
		if err != nil {
			return false
		}
		if owner, ok := loopbackSocketOwner(string(data), int(peer.Port()), serverPort); ok {
			return owner == uid
		}
	}
	return false
}

// tcpEstablished is the only state in which the entry of a client names its
// owner for sure. A connection the client has closed (FIN_WAIT, TIME_WAIT...)
// has none left and is listed as uid 0, root's; a browser waiting for its
// answer still holds its end open.
const tcpEstablished = "01"

// loopbackSocketOwner returns the uid owning the open socket connected from
// 127.0.0.1:peerPort to 127.0.0.1:serverPort in the text of a /proc/net/tcp
// or tcp6 table. Fields are whitespace separated: the local and remote
// endpoints as hexadecimal ADDRESS:PORT (address words in host byte order,
// IPv4-mapped in tcp6), the state, and the uid as the eighth field.
func loopbackSocketOwner(table string, peerPort, serverPort int) (int, bool) {
	lines := strings.Split(table, "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[3] != tcpEstablished {
			continue
		}
		local, ok := loopbackEndpointPort(fields[1])
		if !ok || local != peerPort {
			continue
		}
		remote, ok := loopbackEndpointPort(fields[2])
		if !ok || remote != serverPort {
			continue
		}
		uid, err := strconv.Atoi(fields[7])
		if err != nil || uid < 0 {
			return 0, false
		}
		return uid, true
	}
	return 0, false
}

// IPv4-mapped addresses (::ffff:0:0/96) as tcp6 prints their first three
// words, on little- and big-endian hosts.
var mappedPrefixes = []string{"0000000000000000FFFF0000", "00000000000000000000FFFF"}

// loopbackEndpointPort returns the port of a table endpoint whose address is
// 127.0.0.1, in either byte order.
func loopbackEndpointPort(endpoint string) (int, bool) {
	address, port, ok := strings.Cut(endpoint, ":")
	if !ok {
		return 0, false
	}
	address = strings.ToUpper(address)
	switch len(address) {
	case 8:
	case 32:
		mapped := false
		for _, prefix := range mappedPrefixes {
			if address[:24] == prefix {
				mapped = true
			}
		}
		if !mapped {
			return 0, false
		}
		address = address[24:]
	default:
		return 0, false
	}
	if address != "0100007F" && address != "7F000001" {
		return 0, false
	}
	value, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return 0, false
	}
	return int(value), true
}
