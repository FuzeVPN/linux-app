// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Connectivity is whether this computer reaches the Internet, as
// system.connectivity reports it to the clients: they tell "no Internet
// connection" from "the FuzeVPN service cannot be reached".
type Connectivity string

const (
	ConnectivityOnline Connectivity = "online"
	// ConnectivityOffline: the kernel alone tells, no link or no default
	// route. Nothing the network sends or withholds gives this state.
	ConnectivityOffline       Connectivity = "offline"
	ConnectivityCaptivePortal Connectivity = "captivePortal"
	// ConnectivityNoAnswer: a link and a route exist, but neither the API
	// nor a connectivity check answered. The network may be down further
	// away, or it may drop these requests on purpose: unlike offline, this
	// state stops no connection attempt.
	ConnectivityNoAnswer Connectivity = "noAnswer"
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
// API request, and the service after each failed connection.
const connectivityCacheLife = 10 * time.Second

// connectivityAnchor tells the host whose verified TLS handshake proves
// that this computer reaches the Internet: the FuzeVPN API
// (SetConnectivityAnchor).
var connectivityAnchor atomic.Pointer[func() string]

// SetConnectivityAnchor gives the function that names the host the
// connectivity probe authenticates (the API of the service), or "" while it
// must authenticate none. The checks of the desktops travel in clear:
// whoever holds the network answers them as it likes, or drops them. A TLS
// handshake that verifies the certificate of the host cannot be forged, so
// it settles the state whatever the checks say.
//
// The function is asked at every check, under the lock of the shared probe:
// it must be short and must not call CheckConnectivity. The engine answers
// "" while a tunnel is up: the name of the API then travels inside the
// tunnel only, and a handshake outside it would show it to the local
// network (DNS query and SNI). ConnectivityAnchorChanged stops a probe
// already in flight.
func SetConnectivityAnchor(anchor func() string) {
	if anchor == nil {
		connectivityAnchor.Store(nil)
		return
	}
	connectivityAnchor.Store(&anchor)
}

// ConnectivityAnchor returns the host the connectivity probe authenticates
// now, or "" for none.
func ConnectivityAnchor() string {
	if anchor := connectivityAnchor.Load(); anchor != nil {
		return (*anchor)()
	}
	return ""
}

// anchorTimeout bounds the proof, resolution included: behind a sign-in
// page that drops the connection to the API, the verdict waits for it.
const anchorTimeout = 5 * time.Second

// anchorRoots replaces the roots of the system in the tests.
var anchorRoots *x509.CertPool

// connectivityRun is one probe.
type connectivityRun struct {
	anchor string             // the host it authenticates, "" for none
	stop   context.CancelFunc // ends it: nothing more of it leaves
	done   chan struct{}      // closed once result is set
	result Connectivity
	// stale: stopped because the anchor changed meanwhile (a tunnel came up
	// or went down). Its result is nobody's: those who waited ask again.
	stale bool
}

// connectivityState holds the last probe and the probe in flight. A result
// answers only the callers whose anchor is the one it was made with: what
// the plain checks said alone while a tunnel was up is never the verdict of
// a connection that failed afterwards, and the reverse. Its mutex is never
// held across network I/O.
var connectivityState struct {
	sync.Mutex
	until   time.Time
	result  Connectivity
	anchor  string // the anchor of result
	running *connectivityRun
}

// Indirections the tests replace.
var (
	localNetworkDown  = kernelNetworkDown
	connectivityProbe = probeConnectivity
)

// CheckConnectivity reports whether this computer reaches the Internet.
// Offline when the kernel alone tells (localNetworkDown), and only then.
// Otherwise from a probe made with marked sockets, which leave by the
// physical interface with or without a protection or a tunnel: the
// connectivity checks and, unless a tunnel is up (SetConnectivityAnchor), a
// verified TLS handshake with the API. The handshake or one expected answer
// means online; failing both, a redirection or other content means a
// sign-in page, an HTTP error of a check online (something answered), and no
// answer at all ConnectivityNoAnswer. A caller whose context ends before the
// probe gets ConnectivityUnknown.
func CheckConnectivity(ctx context.Context, mark uint32) Connectivity {
	for {
		if localNetworkDown() {
			return ConnectivityOffline
		}
		connectivityState.Lock()
		anchor := ConnectivityAnchor()
		stopStaleProbeLocked(anchor)
		if time.Now().Before(connectivityState.until) && connectivityState.anchor == anchor {
			result := connectivityState.result
			connectivityState.Unlock()
			return result
		}
		run := connectivityState.running
		if run == nil {
			run = &connectivityRun{anchor: anchor, done: make(chan struct{})}
			var probeCtx context.Context
			probeCtx, run.stop = context.WithTimeout(context.Background(), portalTimeout)
			connectivityState.running = run
			go runConnectivityProbe(probeCtx, mark, run)
		}
		connectivityState.Unlock()
		select {
		case <-run.done:
		case <-ctx.Done():
			return ConnectivityUnknown
		}
		if !run.stale {
			return run.result
		}
	}
}

// ConnectivityAnchorChanged stops the probe in flight when it authenticates
// a host that is no longer the anchor. The engine calls it when a tunnel
// comes up: a handshake with the API begun before must not go on outside
// the tunnel. The callers that waited for that probe get one made with the
// current anchor. The results are left alone: each is tied to its anchor
// (connectivityState).
func ConnectivityAnchorChanged() {
	connectivityState.Lock()
	defer connectivityState.Unlock()
	stopStaleProbeLocked(ConnectivityAnchor())
}

// stopStaleProbeLocked stops and forgets the probe in flight unless it
// authenticates anchor.
func stopStaleProbeLocked(anchor string) {
	if run := connectivityState.running; run != nil && run.anchor != anchor {
		run.stale = true
		run.stop()
		connectivityState.running = nil
	}
}

// runConnectivityProbe runs one probe under ctx, bounded by portalTimeout
// whoever waits for it, and stores its result unless it was stopped.
func runConnectivityProbe(ctx context.Context, mark uint32, run *connectivityRun) {
	defer run.stop()
	run.result = connectivityProbe(ctx, mark, run.anchor)
	connectivityState.Lock()
	if connectivityState.running == run {
		connectivityState.result = run.result
		connectivityState.anchor = run.anchor
		connectivityState.until = time.Now().Add(connectivityCacheLife)
		connectivityState.running = nil
	}
	connectivityState.Unlock()
	close(run.done)
}

// probeConnectivity fetches the checks and, when host is not empty, proves
// the connectivity by a TLS handshake with it.
func probeConnectivity(ctx context.Context, mark uint32, host string) Connectivity {
	lookup, roots := currentLookup(), anchorRoots
	return probeChecks(ctx, connectivityChecks, func(ctx context.Context, check connectivityCheck) (checkAnswer, error) {
		return probeCheck(ctx, lookup, mark, check)
	}, func(ctx context.Context) bool {
		return probeAnchor(ctx, lookup, roots, mark, host)
	})
}

// probeChecks fetches every check at once with probe, which classifies the
// answer or reports an error when nothing answered, and runs proof beside
// them, which reports an authenticated answer. The proof or one expected
// answer is enough: online at once. Otherwise a sign-in page that answered
// one of the checks decides. An HTTP error only counts without one: online,
// since something answered.
func probeChecks(ctx context.Context, checks []connectivityCheck, probe func(context.Context, connectivityCheck) (checkAnswer, error), proof func(context.Context) bool) Connectivity {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		answer checkAnswer
		silent bool
	}
	results := make(chan outcome, len(checks)+1)
	go func() {
		if proof != nil && proof(ctx) {
			results <- outcome{answer: checkExpected}
			return
		}
		results <- outcome{silent: true}
	}()
	for _, check := range checks {
		go func() {
			answer, err := probe(ctx, check)
			results <- outcome{answer: answer, silent: err != nil}
		}()
	}
	result := ConnectivityNoAnswer
	for range len(checks) + 1 {
		switch got := <-results; {
		case got.silent:
		case got.answer == checkExpected:
			return ConnectivityOnline
		case got.answer == checkPortal:
			result = ConnectivityCaptivePortal
		case result == ConnectivityNoAnswer:
			result = ConnectivityOnline
		}
	}
	return result
}

// probeAnchor reports whether host answers a TLS handshake with a
// certificate this computer verifies for its name, on marked sockets: the
// name is resolved like the API's, and the handshake asks for what the API
// client asks (TLS 1.2 at least, the roots of the system). Nothing else is
// sent: no HTTP request, no account data. One address of each family is
// tried, together.
func probeAnchor(ctx context.Context, lookup markedLookup, roots *x509.CertPool, mark uint32, host string) bool {
	if host == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, anchorTimeout)
	defer cancel()
	addrs, err := lookup.resolve(ctx, host, mark)
	if err != nil {
		return false
	}
	targets := onePerFamily(addrs)
	results := make(chan bool, len(targets))
	for _, target := range targets {
		go func() {
			conn, err := lookup.dial(ctx, mark, "tcp", netip.AddrPortFrom(target, 443).String())
			if err != nil {
				results <- false
				return
			}
			defer conn.Close()
			client := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: roots})
			results <- client.HandshakeContext(ctx) == nil
		}()
	}
	for range targets {
		if <-results {
			return true
		}
	}
	return false
}

// kernelNetworkDown reports, from the kernel alone and without any packet,
// that this computer cannot reach the Internet: no link up with a global
// address apart from the loopback and the FuzeVPN interfaces, or no default
// route in the main table (where the marked sockets of the daemon go, rule
// 5260) that leaves by a link up. An address and a default route set by hand
// outlive the carrier of their link, and a local bridge (docker0) is a link
// up with a global address: neither makes an unplugged computer online. It
// reports false when the kernel cannot be asked: the probe decides then.
func kernelNetworkDown() bool {
	links, err := Dump(netlink.LinkList)
	if err != nil {
		return false
	}
	if !slices.ContainsFunc(links, linkCarriesTraffic) {
		return true
	}
	for _, family := range activeFamilies() {
		routes, err := Dump(func() ([]netlink.Route, error) {
			return netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		})
		if err != nil {
			if absentFamily(err) {
				continue
			}
			return false
		}
		for _, route := range routes {
			if route.Type == unix.RTN_UNICAST && ipNetPrefix(route.Dst, family).Bits() == 0 && leavesByLinkUp(route, links) {
				return false
			}
		}
	}
	return true
}

// leavesByLinkUp reports whether route, or one next hop of a multipath route,
// leaves by a link of links that is up. A next hop whose link is not listed
// counts: the probe decides.
func leavesByLinkUp(route netlink.Route, links []netlink.Link) bool {
	usable := func(index, flags int) bool {
		if flags&(unix.RTNH_F_LINKDOWN|unix.RTNH_F_DEAD) != 0 {
			return false
		}
		i := slices.IndexFunc(links, func(link netlink.Link) bool { return link.Attrs() != nil && link.Attrs().Index == index })
		return i < 0 || linkUp(links[i].Attrs())
	}
	if len(route.MultiPath) == 0 {
		return usable(route.LinkIndex, route.Flags)
	}
	return slices.ContainsFunc(route.MultiPath, func(hop *netlink.NexthopInfo) bool { return usable(hop.LinkIndex, hop.Flags) })
}

// linkUp reports a link that is up. Interfaces without carrier detection
// (tun, ppp) report an unknown operational state.
func linkUp(attrs *netlink.LinkAttrs) bool {
	return attrs.Flags&net.FlagUp != 0 && (attrs.OperState == netlink.OperUp || attrs.OperState == netlink.OperUnknown)
}

// linkCarriesTraffic reports a link that is up and holds a global address,
// other than the loopback and the interfaces of FuzeVPN.
func linkCarriesTraffic(link netlink.Link) bool {
	attrs := link.Attrs()
	if attrs == nil || attrs.Name == "lo" || attrs.Flags&net.FlagLoopback != 0 || strings.HasPrefix(attrs.Name, "fuzevpn-") ||
		!linkUp(attrs) {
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
