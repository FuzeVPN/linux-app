// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestStableAddress(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ip        string
		flags     int
		ok        bool
		preferred bool
	}{
		{"IPv4", "198.51.100.7", 0, true, true},
		{"IPv4 permanent", "198.51.100.7", unix.IFA_F_PERMANENT, true, true},
		// For IPv4 this bit means a secondary address.
		{"IPv4 secondary", "198.51.100.8", unix.IFA_F_SECONDARY, true, true},
		{"IPv4 deprecated", "198.51.100.7", unix.IFA_F_DEPRECATED, true, false},
		{"IPv4-mapped", "::ffff:198.51.100.7", unix.IFA_F_SECONDARY, true, true},
		{"IPv6 stable", "2001:db8::1", 0, true, true},
		{"IPv6 managed temporary addresses", "2001:db8::1", unix.IFA_F_MANAGETEMPADDR, true, true},
		{"IPv6 privacy", "2001:db8::abcd", unix.IFA_F_TEMPORARY, false, false},
		{"IPv6 privacy deprecated", "2001:db8::abcd", unix.IFA_F_TEMPORARY | unix.IFA_F_DEPRECATED, false, false},
		{"IPv6 tentative", "2001:db8::1", unix.IFA_F_TENTATIVE, false, false},
		{"IPv6 duplicate", "2001:db8::1", unix.IFA_F_DADFAILED | unix.IFA_F_TENTATIVE, false, false},
		{"IPv6 deprecated", "2001:db8::1", unix.IFA_F_DEPRECATED, true, false},
		{"link-local", "fe80::1", 0, false, false},
		{"loopback", "127.0.0.1", 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, preferred, ok := stableAddress(net.ParseIP(tc.ip), tc.flags)
			if ok != tc.ok || preferred != tc.preferred {
				t.Fatalf("stableAddress(%s, %#x) = %v, preferred %v; want %v, preferred %v", tc.ip, tc.flags, ok, preferred, tc.ok, tc.preferred)
			}
			if ok && addr != netip.MustParseAddr(tc.ip).Unmap() {
				t.Fatalf("address %s, want %s", addr, tc.ip)
			}
		})
	}
}

func addrWatchTestState(up []int, addrs map[string]bool) networkState {
	state := networkState{up: map[int]bool{}, addrs: map[addrKey]bool{}}
	for _, index := range up {
		state.up[index] = true
	}
	for text, preferred := range addrs {
		state.addrs[addrKey{2, netip.MustParseAddr(text)}] = preferred
	}
	return state
}

func TestNetworkStateGained(t *testing.T) {
	stable := map[string]bool{"192.0.2.10": true, "2001:db8::1": true}
	for _, tc := range []struct {
		name           string
		previous, next networkState
		want           bool
	}{
		{"nothing changed", addrWatchTestState([]int{2}, stable), addrWatchTestState([]int{2}, stable), false},
		{"link up", addrWatchTestState(nil, stable), addrWatchTestState([]int{2}, stable), true},
		{"new address", addrWatchTestState([]int{2}, map[string]bool{"2001:db8::1": true}),
			addrWatchTestState([]int{2}, stable), true},
		{"address lost", addrWatchTestState([]int{2}, stable),
			addrWatchTestState([]int{2}, map[string]bool{"192.0.2.10": true}), false},
		{"address deprecated", addrWatchTestState([]int{2}, stable),
			addrWatchTestState([]int{2}, map[string]bool{"192.0.2.10": true, "2001:db8::1": false}), false},
		{"deprecated address preferred again", addrWatchTestState([]int{2}, map[string]bool{"192.0.2.10": true, "2001:db8::1": false}),
			addrWatchTestState([]int{2}, stable), false},
		{"new deprecated address", addrWatchTestState([]int{2}, map[string]bool{"192.0.2.10": true}),
			addrWatchTestState([]int{2}, map[string]bool{"192.0.2.10": true, "2001:db8::2": false}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.previous.gained(tc.next); got != tc.want {
				t.Fatalf("gained = %v, want %v", got, tc.want)
			}
		})
	}
}

// The kernel replaces the IPv6 privacy address about once a day on the same
// network: the state seen by the watch must not change, or the interface
// rebuilds a healthy tunnel.
func TestNewPrivacyAddressIsNotANewNetwork(t *testing.T) {
	read := func(addrs []struct {
		ip    string
		flags int
	}) networkState {
		state := networkState{up: map[int]bool{2: true}, addrs: map[addrKey]bool{}}
		for _, a := range addrs {
			if ip, preferred, ok := stableAddress(net.ParseIP(a.ip), a.flags); ok {
				state.addrs[addrKey{2, ip}] = preferred
			}
		}
		return state
	}
	before := read([]struct {
		ip    string
		flags int
	}{
		{"192.0.2.10", 0},
		{"2001:db8::1", unix.IFA_F_MANAGETEMPADDR},
		{"2001:db8::aaaa", unix.IFA_F_TEMPORARY},
	})
	after := read([]struct {
		ip    string
		flags int
	}{
		{"192.0.2.10", 0},
		{"2001:db8::1", unix.IFA_F_MANAGETEMPADDR},
		{"2001:db8::aaaa", unix.IFA_F_TEMPORARY | unix.IFA_F_DEPRECATED},
		{"2001:db8::bbbb", unix.IFA_F_TEMPORARY},
	})
	if before.gained(after) {
		t.Fatal("a new privacy address counted as a new network")
	}
}
