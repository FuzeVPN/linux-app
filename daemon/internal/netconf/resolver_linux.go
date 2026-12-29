// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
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

// markedDial opens a marked socket to address.
type markedDial func(ctx context.Context, mark uint32, network, address string) (net.Conn, error)

// dialMarked is the markedDial of the service. The tests replace it: a
// socket mark needs CAP_NET_ADMIN.
var dialMarked markedDial = func(ctx context.Context, mark uint32, network, address string) (net.Conn, error) {
	return MarkedDialer(mark, 3*time.Second).DialContext(ctx, network, address)
}

// resolvedUpstream is written by systemd-resolved: the servers it queries
// itself, learnt from every link (DHCP, NetworkManager, systemd-networkd).
const resolvedUpstream = "/run/systemd/resolve/resolv.conf"

// maxSystemNameservers bounds the servers tried before the public ones, as
// the C library does.
const maxSystemNameservers = 3

// tunnelDNS is what the DNS manager has in place while a tunnel is up
// (DNS.Apply, DNS.Revert): the DNS servers of the VPN, and where the
// resolv.conf of the network was saved. The marked resolver must not take
// these servers for those of the network: its sockets leave by the main
// table, so the query would go in clear to whoever holds that address on
// the physical network.
var tunnelDNS struct {
	sync.Mutex
	servers []netip.Addr
	backup  string
}

func setTunnelDNS(servers []netip.Addr, backup string) {
	tunnelDNS.Lock()
	defer tunnelDNS.Unlock()
	tunnelDNS.servers = nil
	for _, server := range servers {
		tunnelDNS.servers = append(tunnelDNS.servers, server.Unmap())
	}
	tunnelDNS.backup = backup
}

// systemNameservers returns the DNS servers of the network. When
// /etc/resolv.conf only names a local stub, whose own upstream queries are
// not marked, the stub's upstream servers are queried directly instead:
// those of systemd-resolved, the default of Ubuntu and Fedora.
func systemNameservers() []string {
	tunnelDNS.Lock()
	exclude, backup := slices.Clone(tunnelDNS.servers), tunnelDNS.backup
	tunnelDNS.Unlock()
	return nameserversFrom(resolvConf, resolvedUpstream, backup, exclude)
}

// nameserversFrom reads the servers of the network. A resolv.conf FuzeVPN
// wrote (generatedHeader) names the servers of the VPN, never those of the
// network, whether this run or a previous one wrote it: those of the
// network are then read in the configuration saved at backupPath (empty
// when unknown). The servers in exclude, the DNS servers of the VPN the
// upstream file of resolved lists with those of the other links, are left
// out before the list is bounded.
func nameserversFrom(resolvConfPath, upstreamPath, backupPath string, exclude []netip.Addr) []string {
	var servers []netip.Addr
	stub := false
	if data, err := os.ReadFile(resolvConfPath); err == nil {
		if isGenerated(data) {
			servers, stub = savedNameservers(resolvConfPath, backupPath)
		} else {
			servers, stub = parseNameservers(data)
		}
	}
	if len(servers) == 0 && stub {
		if data, err := os.ReadFile(upstreamPath); err == nil {
			servers, _ = parseNameservers(data)
		}
	}
	var result []string
	for _, server := range servers {
		if slices.Contains(exclude, server) {
			continue
		}
		if len(result) == maxSystemNameservers {
			break
		}
		result = append(result, net.JoinHostPort(server.String(), "53"))
	}
	return result
}

// savedNameservers reads the servers of the resolv.conf the DNS manager
// saved before it wrote its own: its content, or the file its symbolic link
// pointed to (the stub of resolved, for instance).
func savedNameservers(resolvConfPath, backupPath string) (servers []netip.Addr, stub bool) {
	if backupPath == "" {
		return nil, false
	}
	data, err := os.ReadFile(backupPath)
	if err != nil {
		return nil, false
	}
	var backup resolvBackup
	if err := json.Unmarshal(data, &backup); err != nil {
		return nil, false
	}
	switch {
	case backup.Symlink != "":
		target := backup.Symlink
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(resolvConfPath), target)
		}
		data, err := os.ReadFile(target)
		if err != nil || isGenerated(data) {
			return nil, false
		}
		return parseNameservers(data)
	case len(backup.Content) != 0 && !isGenerated(backup.Content):
		return parseNameservers(backup.Content)
	}
	return nil, false
}

// parseNameservers lists the non-local servers of a resolv.conf and reports
// whether it also names a local one (a stub).
func parseNameservers(data []byte) (servers []netip.Addr, stub bool) {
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
		if addr.IsUnspecified() || addr.IsMulticast() || slices.Contains(servers, addr) {
			continue
		}
		servers = append(servers, addr)
	}
	return servers, stub
}

// Resolve looks up host with the daemon's own marked DNS transport. It never
// relies on another process (resolver stub), so it works while every other
// DNS packet is blocked. TLS still authenticates whatever is reached with
// the answer; DNS only selects the address. Only public addresses are
// returned, IPv4 first, at most 8.
func Resolve(ctx context.Context, host string, mark uint32) ([]netip.Addr, error) {
	return currentLookup().resolve(ctx, host, mark)
}

func (l markedLookup) resolve(ctx context.Context, host string, mark uint32) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return nil, errors.New("invalid address")
		}
		return []netip.Addr{addr.Unmap()}, nil
	}
	result, err := l.lookup(ctx, host, mark, publicAddress)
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

// The pace of lookupMarked. The resolver of Go only sends a query again
// after the timeout of resolv.conf (5 s by default), and waits for both
// families: a lost datagram, or a server that ignores AAAA queries, cost
// the whole server. Here each family is asked on its own, a query that
// gets no answer within the time of one try is sent again (twice in all), and
// the next server is asked as soon as the first query to the previous one
// went unanswered: a caller with 8 s (the connectivity probes) reaches four
// servers, and the seven servers of the longest list are done in 16 s.
type lookupPace struct {
	try   time.Duration
	tries int
	// grace is how long the other family may still answer once one gave an
	// address.
	grace time.Duration
}

// Variables for the tests.
var (
	lookupTiming = lookupPace{try: 2 * time.Second, tries: 2, grace: 250 * time.Millisecond}
	// lookupServers lists the servers to ask, in order.
	lookupServers = func() []string { return append(systemNameservers(), publicResolvers...) }
)

// markedLookup is what a lookup works with: the servers to ask, the pace
// and the dialer. currentLookup reads them once; what a probe then runs
// beside its caller never reads the variables above again.
type markedLookup struct {
	servers []string
	pace    lookupPace
	dial    markedDial
}

func currentLookup() markedLookup {
	return markedLookup{servers: lookupServers(), pace: lookupTiming, dial: dialMarked}
}

type lookupAnswer struct {
	addrs []netip.Addr
	err   error
}

// lookupMarked asks the DNS servers of the network, then the public
// resolvers, with marked sockets. It returns the answers of the first server
// that gives at least one address keep accepts.
func lookupMarked(ctx context.Context, host string, mark uint32, keep func(netip.Addr) bool) ([]netip.Addr, error) {
	return currentLookup().lookup(ctx, host, mark, keep)
}

func (l markedLookup) lookup(ctx context.Context, host string, mark uint32, keep func(netip.Addr) bool) ([]netip.Addr, error) {
	servers, pace, dial := l.servers, l.pace, l.dial
	// Ends the queries still in flight once an answer is returned.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	answers := make(chan lookupAnswer, len(servers))
	next, pending := 0, 0
	var following <-chan time.Time
	ask := func() {
		server := servers[next]
		next++
		pending++
		go func() {
			addrs, err := lookupServer(ctx, pace, dial, host, mark, server, keep)
			answers <- lookupAnswer{addrs, err}
		}()
		following = nil
		if next < len(servers) {
			following = time.After(pace.try)
		}
	}
	if len(servers) > 0 {
		ask()
	}
	lastErr := errors.New("resolution failed")
	for pending > 0 {
		select {
		case answer := <-answers:
			pending--
			if answer.err == nil {
				return answer.addrs, nil
			}
			lastErr = answer.err
			if next < len(servers) {
				ask()
			}
		case <-following:
			ask()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

// lookupServer asks one server for the IPv4 and IPv6 addresses of host, each
// family on its own. The first family that gives an address keep accepts
// decides; the other one is waited for pace.grace more.
func lookupServer(ctx context.Context, pace lookupPace, dial markedDial, host string, mark uint32, server string, keep func(netip.Addr) bool) ([]netip.Addr, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	exchange := func(ctx context.Context, network string) (net.Conn, error) {
		return dial(ctx, mark, network, server)
	}
	families := []string{"ip4", "ip6"}
	answers := make(chan lookupAnswer, len(families))
	for _, family := range families {
		go func() {
			addrs, err := lookupFamily(ctx, pace, exchange, family, host)
			answers <- lookupAnswer{addrs, err}
		}()
	}
	var result []netip.Addr
	var grace <-chan time.Time
	lastErr := errors.New("no usable address")
	for pending := len(families); pending > 0; {
		select {
		case answer := <-answers:
			pending--
			if answer.err != nil {
				lastErr = answer.err
				continue
			}
			for _, a := range answer.addrs {
				a = a.Unmap()
				if a.IsValid() && a.Zone() == "" && !slices.Contains(result, a) && keep(a) {
					result = append(result, a)
				}
			}
			if len(result) > 0 && grace == nil {
				grace = time.After(pace.grace)
			}
		case <-grace:
			return result, nil
		case <-ctx.Done():
			if len(result) > 0 {
				return result, nil
			}
			return nil, ctx.Err()
		}
	}
	if len(result) == 0 {
		return nil, lastErr
	}
	return result, nil
}

// lookupFamily asks for one family, through the connections dial opens to one
// server, and sends the query again when no answer came in time. An answer,
// even a negative one, is never asked again (serverExchange).
//
// The resolver of Go follows /etc/resolv.conf, its search list included: the
// final dot keeps to the name asked for. A wildcard in the domain of the
// network would otherwise answer for a name its server refused.
func lookupFamily(ctx context.Context, pace lookupPace, dial func(ctx context.Context, network string) (net.Conn, error), family, host string) ([]netip.Addr, error) {
	if !strings.HasSuffix(host, ".") {
		host += "."
	}
	var err error
	for try := 0; try < pace.tries; try++ {
		resolver := &net.Resolver{PreferGo: true, Dial: (&serverExchange{dial: dial}).connect}
		attempt, cancel := context.WithTimeout(ctx, pace.try)
		var addrs []netip.Addr
		addrs, err = resolver.LookupNetIP(attempt, family, host)
		cancel()
		if err == nil {
			return addrs, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var dnsErr *net.DNSError
		if !(errors.As(err, &dnsErr) && dnsErr.IsTimeout) && !errors.Is(err, context.DeadlineExceeded) {
			break
		}
	}
	return nil, err
}

// serverExchange opens the connections of one query for the resolver of Go,
// all to the same server. After a SERVFAIL that resolver asks again for each
// server and each attempt of /etc/resolv.conf: once this server has answered,
// it gets no other connection. Used by one lookup at a time.
type serverExchange struct {
	dial     func(ctx context.Context, network string) (net.Conn, error)
	network  string // of the last connection
	answered bool   // the server answered on it
}

func (e *serverExchange) connect(ctx context.Context, network, _ string) (net.Conn, error) {
	// Only a truncated datagram is asked again, over TCP.
	if e.answered && !(e.network == "udp" && network == "tcp") {
		return nil, errors.New("the DNS server gave no usable answer")
	}
	e.network, e.answered = network, false
	conn, err := e.dial(ctx, network)
	if err != nil {
		return nil, err
	}
	noted := answerConn{conn, &e.answered}
	// The resolver frames its messages after the type of the connection.
	if packets, ok := conn.(net.PacketConn); ok {
		return struct {
			answerConn
			net.PacketConn
		}{noted, packets}, nil
	}
	return noted, nil
}

// answerConn notes that something was read from its connection.
type answerConn struct {
	net.Conn
	answered *bool
}

func (c answerConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == nil {
		*c.answered = true
	}
	return n, err
}
