// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestDumpStartsAgainWhenInterrupted(t *testing.T) {
	other := errors.New("other error")
	for _, c := range []struct {
		name    string
		answers []error
		want    error
		calls   int
	}{
		{"complete", []error{nil}, nil, 1},
		{"interrupted twice", []error{netlink.ErrDumpInterrupted, netlink.ErrDumpInterrupted, nil}, nil, 3},
		{"always interrupted", []error{netlink.ErrDumpInterrupted, netlink.ErrDumpInterrupted, netlink.ErrDumpInterrupted, nil}, netlink.ErrDumpInterrupted, 3},
		{"other error", []error{other, nil}, other, 1},
	} {
		calls := 0
		items, err := Dump(func() ([]int, error) {
			calls++
			return []int{1}, c.answers[calls-1]
		})
		if !errors.Is(err, c.want) || calls != c.calls || (err == nil) != (len(items) == 1) {
			t.Errorf("%s: %v, %v after %d calls, want %v after %d", c.name, items, err, calls, c.want, c.calls)
		}
	}
}

// A local bridge whose addresses cannot be read is an error, never a bridge
// that is gone or without subnets: the protection would cut its containers
// off.
func TestLocalBridgesOfAnInterruptedReading(t *testing.T) {
	enterTestNetns(t)
	bridgeTestAdd(t, "br-local", "172.30.0.1/24")
	savedLinks, savedAddrs := listLinks, listAddrs
	t.Cleanup(func() { listLinks, listAddrs = savedLinks, savedAddrs })
	interrupted := 0
	interrupt := func() error {
		if interrupted > 0 {
			interrupted--
			return netlink.ErrDumpInterrupted
		}
		return nil
	}
	listLinks = func() ([]netlink.Link, error) {
		if err := interrupt(); err != nil {
			return nil, err
		}
		return savedLinks()
	}
	listAddrs = func(link netlink.Link, family int) ([]netlink.Addr, error) {
		if err := interrupt(); err != nil {
			return nil, err
		}
		return savedAddrs(link, family)
	}
	read := func() bool {
		t.Helper()
		bridges, _, err := Bridges()
		if err != nil {
			return false
		}
		if len(bridges) != 1 || !slices.Contains(bridges[0].Prefixes, netip.MustParsePrefix("172.30.0.0/24")) {
			t.Fatalf("incomplete reading taken for the bridges: %+v", bridges)
		}
		return true
	}
	interrupted = 2
	if !read() {
		t.Fatal("bridges not read again after an interruption")
	}
	interrupted = 1 << 20
	if read() {
		t.Fatal("bridges read while every reading is interrupted")
	}
	// The links are read, their addresses never.
	listLinks, interrupted = savedLinks, 1<<20
	if read() {
		t.Fatal("bridges read without their addresses")
	}
}
