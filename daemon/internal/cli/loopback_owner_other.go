// SPDX-License-Identifier: MPL-2.0

//go:build !linux

package cli

import "net/netip"

// loopbackPeerOwnedByCurrentUser cannot read the owner of a loopback socket
// outside Linux, so it refuses every browser callback there (fail closed):
// the sign-in then goes through fuzevpn login --email.
func loopbackPeerOwnedByCurrentUser(netip.AddrPort, int) bool { return false }
