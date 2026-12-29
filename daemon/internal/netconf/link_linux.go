// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
)

// ErrUnread marks a state of the kernel that could not be read: nothing is
// known to be missing or broken.
var ErrUnread = errors.New("not read")

// findLink returns the interface name. The error is ErrUnread unless the
// kernel answered that no interface has this name.
func findLink(name string) (netlink.Link, error) {
	link, err := netlink.LinkByName(name)
	var notFound netlink.LinkNotFoundError
	if err != nil && !errors.As(err, &notFound) {
		return nil, fmt.Errorf("%w: %w", ErrUnread, err)
	}
	return link, err
}

// CheckLink reports what keeps the tunnel interface name from carrying
// traffic with addresses: it does not exist, is down, or lacks some of them.
// The addresses AddAddresses leaves out (IPv6 without an IPv6 stack) are not
// expected. An error that is ErrUnread says nothing of the interface.
func CheckLink(name string, addresses []netip.Addr) error {
	link, err := findLink(name)
	if err != nil {
		return fmt.Errorf("interface %s: %w", name, err)
	}
	if link.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("interface %s is down", name)
	}
	present, err := addressesOf(link)
	if err != nil {
		return err
	}
	var missing []string
	ipv6 := IPv6StackPresent()
	for _, addr := range addresses {
		if addr = addr.Unmap(); (addr.Is4() || ipv6) && !slices.Contains(present, addr) {
			missing = append(missing, addr.String())
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("interface %s lost its address %s", name, strings.Join(missing, ", "))
	}
	return nil
}

func addressesOf(link netlink.Link) ([]netip.Addr, error) {
	var present []netip.Addr
	for _, family := range activeFamilies() {
		addrs, err := Dump(func() ([]netlink.Addr, error) { return netlink.AddrList(link, family) })
		if err != nil {
			return nil, fmt.Errorf("addresses of %s: %w: %w", link.Attrs().Name, ErrUnread, err)
		}
		for _, addr := range addrs {
			if ip, ok := netip.AddrFromSlice(addr.IP); ok {
				present = append(present, ip.Unmap())
			}
		}
	}
	return present, nil
}

// LinkAddresses returns the addresses the interface name holds, none when it
// does not exist or cannot be read.
func LinkAddresses(name string) []netip.Addr {
	link, err := findLink(name)
	if err != nil {
		return nil
	}
	addresses, _ := addressesOf(link)
	return addresses
}

// RestoreLink gives the tunnel interface name its addresses again, each as a
// host address, and brings it up.
func RestoreLink(name string, addresses []netip.Addr) error {
	prefixes := make([]netip.Prefix, 0, len(addresses))
	for _, addr := range addresses {
		prefixes = append(prefixes, hostPrefix(addr))
	}
	if err := AddAddresses(name, prefixes); err != nil {
		return err
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("link up: %w", err)
	}
	return nil
}
