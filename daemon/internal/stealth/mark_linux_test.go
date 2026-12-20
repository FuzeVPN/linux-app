// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"net/netip"
	"testing"
)

// An entry is routable only through a global source address: the loopback
// never carries an attempt.
func TestRoutableNeedsAGlobalSource(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:443", "[::1]:443"} {
		if _, ok := RouteSource(netip.MustParseAddrPort(addr), 0); ok {
			t.Errorf("%s routable", addr)
		}
	}
}
