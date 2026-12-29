// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The tunnel interface is complete when it exists, is up and has its
// addresses; RestoreLink puts back what another program took away, IPv6
// addresses included, which the kernel removes with the interface down.
func TestRestoreLinkPutsTheTunnelInterfaceBack(t *testing.T) {
	enterTestNetns(t)
	const name = "fuzevpn-t1"
	addresses := []netip.Addr{netip.MustParseAddr("10.66.0.7"), netip.MustParseAddr("fd00:66::7")}
	check := func(want string) {
		t.Helper()
		err := CheckLink(name, addresses)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("CheckLink = %v, want %q", err, want)
		}
	}
	check("not found")
	if err := CheckLink(name, addresses); errors.Is(err, ErrUnread) {
		t.Fatalf("an interface that does not exist was not read: %v", err)
	}
	if _, err := (Routing{Table: 51821}).Verify(RouteSpec{Interface: name}); err == nil || errors.Is(err, ErrUnread) {
		t.Fatalf("routes of an interface that does not exist: %v", err)
	}
	if err := RestoreLink(name, addresses); err == nil {
		t.Fatal("an interface that does not exist was restored")
	}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = name
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = DeleteLink(name) })
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	restore := func() {
		t.Helper()
		if err := RestoreLink(name, addresses); err != nil {
			t.Fatal(err)
		}
		check("")
	}
	check("is down")
	restore()
	if err := netlink.LinkSetDown(link); err != nil {
		t.Fatal(err)
	}
	check("is down")
	restore()
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		addrs, err := netlink.AddrList(link, family)
		if err != nil {
			t.Fatal(err)
		}
		for i := range addrs {
			if err := netlink.AddrDel(link, &addrs[i]); err != nil {
				t.Fatal(err)
			}
		}
		check(map[int]string{unix.AF_INET: "10.66.0.7", unix.AF_INET6: "fd00:66::7"}[family])
		restore()
	}
}
