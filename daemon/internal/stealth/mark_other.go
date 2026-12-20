// SPDX-License-Identifier: MPL-2.0

//go:build !linux

package stealth

import (
	"net"
	"net/netip"
)

// checkMark: socket marks exist on Linux only, the one system the service
// runs on. Other systems build the package for its tests.
func checkMark(net.Conn, uint32) error { return nil }

// RouteSource: every address is tried on other systems.
func RouteSource(netip.AddrPort, uint32) (netip.Addr, bool) { return netip.Addr{}, true }
