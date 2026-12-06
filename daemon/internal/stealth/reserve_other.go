// SPDX-License-Identifier: MPL-2.0

//go:build !linux

package stealth

import (
	"errors"
	"net/netip"
)

// ReservePort: the reservation relies on the SO_REUSEPORT rules of Linux,
// the one system the service runs on. Other systems build the package for
// its tests.
func ReservePort(netip.Addr) (*Reservation, error) {
	return nil, errors.New("stealth port reservation: Linux only")
}
