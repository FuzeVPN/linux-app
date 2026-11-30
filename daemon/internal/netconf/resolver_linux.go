// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// publicResolvers are used when the system resolver is local (a stub such as
// systemd-resolved, whose own upstream queries are not marked and would be
// blocked by the kill switch) or unavailable.
var publicResolvers = []string{"1.1.1.1:53", "9.9.9.9:53", "8.8.8.8:53", "[2606:4700:4700::1111]:53"}

// MarkedDialer returns a dialer whose sockets carry mark, so the FuzeVPN
// firewall lets them through while the kill switch is active.
func MarkedDialer(mark uint32, timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
}

func systemNameservers() []string {
	data, err := os.ReadFile(resolvConf)
	if err != nil {
		return nil
	}
	var servers []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil || addr.IsLoopback() {
			continue
		}
		servers = append(servers, net.JoinHostPort(addr.String(), "53"))
	}
	return servers
}

// Resolve looks up host with the daemon's own marked DNS transport. It never
// relies on another process (resolver stub), so it works while every other
// DNS packet is blocked. TLS still authenticates whatever is reached with
// the answer; DNS only selects the address.
func Resolve(ctx context.Context, host string, mark uint32) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return nil, errors.New("invalid address")
		}
		return []netip.Addr{addr.Unmap()}, nil
	}
	servers := append(systemNameservers(), publicResolvers...)
	var lastErr error
	for _, server := range servers {
		server := server
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return MarkedDialer(mark, 3*time.Second).DialContext(ctx, network, server)
			},
		}
		attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
		addrs, err := resolver.LookupNetIP(attempt, "ip", host)
		cancel()
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		var result []netip.Addr
		seen := map[netip.Addr]bool{}
		for _, a := range addrs {
			a = a.Unmap()
			if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsPrivate() || a.IsLinkLocalUnicast() || seen[a] {
				continue
			}
			seen[a] = true
			result = append(result, a)
		}
		if len(result) == 0 {
			lastErr = errors.New("no public address")
			continue
		}
		sort.SliceStable(result, func(i, j int) bool { return result[i].Is4() && !result[j].Is4() })
		if len(result) > 8 {
			result = result[:8]
		}
		return result, nil
	}
	if lastErr == nil {
		lastErr = errors.New("resolution failed")
	}
	return nil, lastErr
}
