// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Connectivity is whether this computer reaches the Internet, as
// system.connectivity reports it to the clients: they tell "no Internet
// connection" from "the FuzeVPN service cannot be reached".
type Connectivity string

const (
	ConnectivityOnline        Connectivity = "online"
	ConnectivityOffline       Connectivity = "offline"
	ConnectivityCaptivePortal Connectivity = "captivePortal"
	// ConnectivityUnknown: the caller's context ended before the probe.
	ConnectivityUnknown Connectivity = "unknown"
)

// connectivityChecks are fetched together: two connectivity checks of the
// desktops, on two operators, so the outage of one is not taken for an
// offline computer.
var connectivityChecks = []connectivityCheck{
	networkManagerCheck,
	{host: "connectivity-check.ubuntu.com", path: "/"},
}

// connectivityCacheLife reuses a probe: the clients ask after each failed
// API request.
const connectivityCacheLife = 10 * time.Second

// connectivityState holds the last probe and the probe in flight, as
// portalState does: its mutex is never held across network I/O.
var connectivityState struct {
	sync.Mutex
	until   time.Time
	result  Connectivity
	running chan struct{} // closed when the probe in flight has stored its result
}

// Indirections the tests replace.
var (
	localNetworkDown  = kernelNetworkDown
	connectivityProbe = probeConnectivity
)

// CheckConnectivity reports whether this computer reaches the Internet.
// Offline when the kernel alone tells (localNetworkDown), otherwise from
// the connectivity checks, fetched with marked sockets like the portal
// probe, so the answer is the same with or without a protection or a
// tunnel: an expected answer means online, a redirection or other content
// a sign-in page, no answer at all offline. A caller whose context ends
// before the probe gets ConnectivityUnknown.
func CheckConnectivity(ctx context.Context, mark uint32) Connectivity {
	if localNetworkDown() {
		return ConnectivityOffline
	}
	connectivityState.Lock()
	if time.Now().Before(connectivityState.until) {
		result := connectivityState.result
		connectivityState.Unlock()
		return result
	}
	done := connectivityState.running
	if done == nil {
		done = make(chan struct{})
		connectivityState.running = done
		go runConnectivityProbe(mark, done)
	}
	connectivityState.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
		return ConnectivityUnknown
	}
	connectivityState.Lock()
	defer connectivityState.Unlock()
	return connectivityState.result
}

// runConnectivityProbe runs one probe, bounded by portalTimeout whoever
// waits for it, and stores its result.
func runConnectivityProbe(mark uint32, done chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), portalTimeout)
	defer cancel()
	result := connectivityProbe(ctx, mark)
	connectivityState.Lock()
	connectivityState.result = result
	connectivityState.until = time.Now().Add(connectivityCacheLife)
	connectivityState.running = nil
	connectivityState.Unlock()
	close(done)
}

func probeConnectivity(ctx context.Context, mark uint32) Connectivity {
	return probeChecks(ctx, connectivityChecks, func(ctx context.Context, check connectivityCheck) (bool, error) {
		return probeCheck(ctx, mark, check)
	})
}

// probeChecks fetches every check at once with probe, which reports a
// sign-in page or an error when nothing answered. One expected answer is
// enough: online at once. Otherwise a sign-in page answered one of them, or
// nothing answered at all (offline).
func probeChecks(ctx context.Context, checks []connectivityCheck, probe func(context.Context, connectivityCheck) (bool, error)) Connectivity {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan Connectivity, len(checks))
	for _, check := range checks {
		go func() {
			portal, err := probe(ctx, check)
			switch {
			case err != nil:
				results <- ConnectivityOffline
			case portal:
				results <- ConnectivityCaptivePortal
			default:
				results <- ConnectivityOnline
			}
		}()
	}
	result := ConnectivityOffline
	for range checks {
		switch <-results {
		case ConnectivityOnline:
			return ConnectivityOnline
		case ConnectivityCaptivePortal:
			result = ConnectivityCaptivePortal
		}
	}
	return result
}

// kernelNetworkDown reports, from the kernel alone and without any packet,
// that this computer cannot reach the Internet: no link up with a global
// address apart from the loopback and the FuzeVPN interfaces, or no default
// route in the main table (where the marked sockets of the daemon go, rule
// 5260). It reports false when the kernel cannot be asked: the probe
// decides then.
func kernelNetworkDown() bool {
	links, err := dump(netlink.LinkList)
	if err != nil {
		return false
	}
	if !slices.ContainsFunc(links, linkCarriesTraffic) {
		return true
	}
	for _, family := range activeFamilies() {
		routes, err := dump(func() ([]netlink.Route, error) {
			return netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		})
		if err != nil {
			if absentFamily(err) {
				continue
			}
			return false
		}
		for _, route := range routes {
			if route.Type == unix.RTN_UNICAST && ipNetPrefix(route.Dst, family).Bits() == 0 {
				return false
			}
		}
	}
	return true
}

// linkCarriesTraffic reports a link that is up and holds a global address,
// other than the loopback and the interfaces of FuzeVPN. Interfaces without
// carrier detection (tun, ppp) report an unknown operational state.
func linkCarriesTraffic(link netlink.Link) bool {
	attrs := link.Attrs()
	if attrs == nil || attrs.Name == "lo" || attrs.Flags&net.FlagLoopback != 0 || strings.HasPrefix(attrs.Name, "fuzevpn-") ||
		attrs.Flags&net.FlagUp == 0 || (attrs.OperState != netlink.OperUp && attrs.OperState != netlink.OperUnknown) {
		return false
	}
	addrs, err := netlink.AddrList(link, unix.AF_UNSPEC)
	if err != nil {
		// Unreadable: counted, the probe decides.
		return true
	}
	for _, a := range addrs {
		if a.IPNet == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(a.IP); ok && addr.Unmap().IsGlobalUnicast() {
			return true
		}
	}
	return false
}
