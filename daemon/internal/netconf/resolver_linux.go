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

// publicResolvers are used after the DNS servers of the network, or alone
// when none is known (a local stub other than systemd-resolved, whose own
// upstream queries are not marked and would be blocked by the kill switch).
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

// resolvedUpstream is written by systemd-resolved: the servers it queries
// itself, learnt from every link (DHCP, NetworkManager, systemd-networkd).
const resolvedUpstream = "/run/systemd/resolve/resolv.conf"

// maxSystemNameservers bounds the servers tried before the public ones, as
// the C library does: each one costs up to 4 s when it does not answer.
const maxSystemNameservers = 3

// systemNameservers returns the DNS servers of the network. When
// /etc/resolv.conf only names a local stub, whose own upstream queries are
// not marked, the stub's upstream servers are queried directly instead:
// those of systemd-resolved, the default of Ubuntu and Fedora.
func systemNameservers() []string {
	return nameserversFrom(resolvConf, resolvedUpstream)
}

func nameserversFrom(resolvConfPath, upstreamPath string) []string {
	servers, stub := readNameservers(resolvConfPath)
	if len(servers) == 0 && stub {
		servers, _ = readNameservers(upstreamPath)
	}
	if len(servers) > maxSystemNameservers {
		servers = servers[:maxSystemNameservers]
	}
	return servers
}

// readNameservers lists the non-local servers of a resolv.conf file and
// reports whether it also names a local one (a stub).
func readNameservers(path string) (servers []string, stub bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	seen := map[netip.Addr]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() {
			stub = true
			continue
		}
		if addr.IsUnspecified() || addr.IsMulticast() || seen[addr] {
			continue
		}
		seen[addr] = true
		servers = append(servers, net.JoinHostPort(addr.String(), "53"))
	}
	return servers, stub
}

// Resolve looks up host with the daemon's own marked DNS transport. It never
// relies on another process (resolver stub), so it works while every other
// DNS packet is blocked. TLS still authenticates whatever is reached with
// the answer; DNS only selects the address. Only public addresses are
// returned, IPv4 first, at most 8.
func Resolve(ctx context.Context, host string, mark uint32) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return nil, errors.New("invalid address")
		}
		return []netip.Addr{addr.Unmap()}, nil
	}
	result, err := lookupMarked(ctx, host, mark, publicAddress)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].Is4() && !result[j].Is4() })
	if len(result) > 8 {
		result = result[:8]
	}
	return result, nil
}

func publicAddress(a netip.Addr) bool {
	return !a.IsLoopback() && !a.IsUnspecified() && !a.IsMulticast() && !a.IsPrivate() && !a.IsLinkLocalUnicast()
}

// lookupMarked asks the DNS servers of the network, then the public
// resolvers, with marked sockets. It returns the answers of the first server
// that gives at least one address keep accepts.
func lookupMarked(ctx context.Context, host string, mark uint32, keep func(netip.Addr) bool) ([]netip.Addr, error) {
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
			if !a.IsValid() || a.Zone() != "" || seen[a] || !keep(a) {
				continue
			}
			seen[a] = true
			result = append(result, a)
		}
		if len(result) == 0 {
			lastErr = errors.New("no usable address")
			continue
		}
		return result, nil
	}
	if lastErr == nil {
		lastErr = errors.New("resolution failed")
	}
	return nil, lastErr
}
