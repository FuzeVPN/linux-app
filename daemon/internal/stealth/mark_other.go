// SPDX-License-Identifier: MPL-2.0

//go:build !linux

package stealth

import "net"

// checkMark: socket marks exist on Linux only, the one system the service
// runs on. Other systems build the package for its tests.
func checkMark(net.Conn, uint32) error { return nil }
