// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// stubConnectivity replaces the kernel check and the probe, and clears the
// shared result.
func stubConnectivity(t *testing.T, down bool, probe func(ctx context.Context, mark uint32, anchor string) Connectivity) {
	t.Helper()
	reset := func() {
		connectivityState.Lock()
		connectivityState.until = time.Time{}
		connectivityState.result = ""
		connectivityState.anchor = ""
		connectivityState.running = nil
		connectivityState.Unlock()
	}
	savedDown, savedProbe := localNetworkDown, connectivityProbe
	localNetworkDown = func() bool { return down }
	connectivityProbe = probe
	reset()
	t.Cleanup(func() {
		localNetworkDown, connectivityProbe = savedDown, savedProbe
		reset()
	})
}

// stubAnchor makes the probe authenticate the host anchor names, until the
// end of the test.
func stubAnchor(t *testing.T, anchor func() string) {
	t.Helper()
	saved := connectivityAnchor.Load()
	SetConnectivityAnchor(anchor)
	t.Cleanup(func() { connectivityAnchor.Store(saved) })
}

// movingAnchor is an anchor the test changes, as the engine does when a
// tunnel comes up ("") or goes down (the API).
type movingAnchor struct{ host atomic.Pointer[string] }

func (a *movingAnchor) set(host string) { a.host.Store(&host) }
func (a *movingAnchor) get() string     { return *a.host.Load() }

// The decision taken on F-27: while a tunnel is up, the probe authenticates
// nothing, and the plain checks decide alone. Such a verdict is the word of
// the local network: it is never the one of a connection that fails after
// the tunnel went down, and a verdict proved before the tunnel is not what
// the checks say alone once it is up. Each anchor has its own result.
func TestConnectivityVerdictBelongsToItsAnchor(t *testing.T) {
	var anchor movingAnchor
	anchor.set("api.example")
	stubAnchor(t, anchor.get)
	var mu sync.Mutex
	var asked []string
	stubConnectivity(t, false, func(_ context.Context, _ uint32, host string) Connectivity {
		mu.Lock()
		asked = append(asked, host)
		mu.Unlock()
		if host == "" {
			// What a network that answers like a sign-in page obtains.
			return ConnectivityCaptivePortal
		}
		return ConnectivityOnline
	})
	bounded, release := context.WithTimeout(context.Background(), 10*time.Second)
	defer release()
	check := func(step string, want Connectivity, probes ...string) {
		t.Helper()
		if got := CheckConnectivity(bounded, 1); got != want {
			t.Fatalf("%s: %s, want %s", step, got, want)
		}
		mu.Lock()
		defer mu.Unlock()
		if strings.Join(asked, ",") != strings.Join(probes, ",") {
			t.Fatalf("%s: probes with the anchors %q, want %q", step, asked, probes)
		}
	}
	check("before the tunnel", ConnectivityOnline, "api.example")
	check("before the tunnel, again", ConnectivityOnline, "api.example")
	anchor.set("")
	check("tunnel up", ConnectivityCaptivePortal, "api.example", "")
	check("tunnel up, again", ConnectivityCaptivePortal, "api.example", "")
	anchor.set("api.example")
	check("back in the prepared phase", ConnectivityOnline, "api.example", "", "api.example")
}

// A proof begun before the tunnel came up is stopped when it comes up, not
// left to send its handshake outside the tunnel for the seconds it has
// left; those who waited for it get the verdict of a probe that leaves the
// API alone. The engine says so (ConnectivityAnchorChanged), and the next
// caller would have stopped it too.
func TestTunnelComingUpStopsTheProofInFlight(t *testing.T) {
	var anchor movingAnchor
	anchor.set("api.example")
	stubAnchor(t, anchor.get)
	proofs := make(chan context.Context, 4)
	stubConnectivity(t, false, func(ctx context.Context, _ uint32, host string) Connectivity {
		if host == "" {
			return ConnectivityNoAnswer
		}
		proofs <- ctx
		<-ctx.Done()
		// What a stopped probe concludes reaches nobody.
		return ConnectivityOnline
	})
	bounded, release := context.WithTimeout(context.Background(), 10*time.Second)
	defer release()
	// Well under portalTimeout, after which a probe ends by itself.
	const prompt = 2 * time.Second

	for _, c := range []struct {
		name string
		up   func()
	}{
		{"the engine tells", ConnectivityAnchorChanged},
		{"the next caller", func() {
			// Answered from the result of the first case, kept under "".
			if got := CheckConnectivity(bounded, 1); got != ConnectivityNoAnswer {
				t.Errorf("the next caller: %s, want what a probe without the API says", got)
			}
		}},
	} {
		anchor.set("api.example")
		waiter := make(chan Connectivity, 1)
		go func() { waiter <- CheckConnectivity(bounded, 1) }()
		var proof context.Context
		select {
		case proof = <-proofs:
		case <-bounded.Done():
			t.Fatalf("%s: no probe started", c.name)
		}
		anchor.set("")
		c.up()
		select {
		case <-proof.Done():
		case <-time.After(prompt):
			t.Fatalf("%s: the proof in flight went on after the tunnel came up", c.name)
		}
		select {
		case got := <-waiter:
			if got != ConnectivityNoAnswer {
				t.Fatalf("%s: the caller that waited got %s, want what a probe without the API says", c.name, got)
			}
		case <-bounded.Done():
			t.Fatalf("%s: the caller that waited got no answer", c.name)
		}
	}
	// A stopped probe stores nothing, whenever it ends: here one that is no
	// longer the probe in flight, ending now. The result kept is the one
	// made without the API.
	stopped, stop := context.WithCancel(context.Background())
	stop()
	runConnectivityProbe(stopped, 1, &connectivityRun{anchor: "api.example", stop: stop, done: make(chan struct{}), stale: true})
	connectivityState.Lock()
	result, kept := connectivityState.result, connectivityState.anchor
	connectivityState.Unlock()
	if result != ConnectivityNoAnswer || kept != "" {
		t.Fatalf("result kept: %s with the anchor %q", result, kept)
	}
}

// The answers of the checks, served by local servers: an expected answer
// means online, even when the other check is held by a sign-in page or does
// not answer; a sign-in page held answers otherwise; nothing answering is
// "no answer", never offline (F-27: dropping the checks is in the power of
// the network, and offline ends the connection attempts). The authenticated
// proof, when it comes, settles online whatever the checks say.
func TestConnectivityChecksAgainstLocalServers(t *testing.T) {
	if ln, err := net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Skipf("no loopback network: %v", err)
	} else {
		ln.Close()
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/online":
			_, _ = w.Write([]byte(portalExpected + "\n"))
		case "/no-content":
			w.WriteHeader(http.StatusNoContent)
		case "/empty":
		case "/redirect":
			http.Redirect(w, r, "http://portal.example/login", http.StatusFound)
		case "/sign-in":
			w.WriteHeader(http.StatusNetworkAuthenticationRequired)
			_, _ = w.Write([]byte("<html>sign in</html>"))
		case "/login-page":
			_, _ = w.Write([]byte("<html><form action=/login></form></html>"))
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "/unavailable":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/hang":
			<-r.Context().Done()
		default:
			t.Errorf("unexpected request %s", r.URL)
		}
	}))
	defer server.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closedAddress := strings.TrimPrefix(closed.URL, "http://")
	closed.Close()

	probe := func(ctx context.Context, check connectivityCheck) (checkAnswer, error) {
		address := strings.TrimPrefix(server.URL, "http://")
		if check.host == "closed.test" {
			address = closedAddress
		}
		client := portalClient(func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", address)
		})
		return probePortal(ctx, client, check)
	}
	gnome := func(path string) connectivityCheck {
		return connectivityCheck{host: "gnome.test", path: path, expected: portalExpected}
	}
	ubuntu := func(path string) connectivityCheck { return connectivityCheck{host: "ubuntu.test", path: path} }
	noAnswer := connectivityCheck{host: "closed.test", path: "/online", expected: portalExpected}

	proven := func(context.Context) bool { return true }
	unproven := func(context.Context) bool { return false }
	cases := []struct {
		name   string
		checks []connectivityCheck
		want   Connectivity
	}{
		{"both answer", []connectivityCheck{gnome("/online"), ubuntu("/no-content")}, ConnectivityOnline},
		{"empty answer without expected content", []connectivityCheck{noAnswer, ubuntu("/empty")}, ConnectivityOnline},
		{"one held, one answers", []connectivityCheck{gnome("/redirect"), ubuntu("/no-content")}, ConnectivityOnline},
		{"one does not answer", []connectivityCheck{noAnswer, gnome("/online")}, ConnectivityOnline},
		{"redirection", []connectivityCheck{gnome("/redirect"), noAnswer}, ConnectivityCaptivePortal},
		{"network authentication required", []connectivityCheck{gnome("/sign-in"), ubuntu("/sign-in")}, ConnectivityCaptivePortal},
		{"other content", []connectivityCheck{gnome("/login-page"), noAnswer}, ConnectivityCaptivePortal},
		{"content where none is expected", []connectivityCheck{noAnswer, ubuntu("/login-page")}, ConnectivityCaptivePortal},
		{"nothing answers", []connectivityCheck{noAnswer, noAnswer}, ConnectivityNoAnswer},
		// An HTTP error proves that something answers, and does not hide the
		// sign-in page that holds the other check.
		{"redirection and a refusal", []connectivityCheck{gnome("/redirect"), ubuntu("/forbidden")}, ConnectivityCaptivePortal},
		{"redirection and a server error", []connectivityCheck{gnome("/redirect"), ubuntu("/unavailable")}, ConnectivityCaptivePortal},
		{"both refused", []connectivityCheck{gnome("/forbidden"), ubuntu("/forbidden")}, ConnectivityOnline},
		{"one refused, one does not answer", []connectivityCheck{noAnswer, ubuntu("/unavailable")}, ConnectivityOnline},
		{"one refused, one answers", []connectivityCheck{gnome("/forbidden"), ubuntu("/no-content")}, ConnectivityOnline},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := probeChecks(context.Background(), c.checks, probe, unproven); got != c.want {
				t.Fatalf("connectivity = %s, want %s", got, c.want)
			}
			// Without a host to authenticate, the checks decide alone.
			if got := probeChecks(context.Background(), c.checks, probe, nil); got != c.want {
				t.Fatalf("connectivity without proof = %s, want %s", got, c.want)
			}
			// The API answered over TLS: online, whatever the checks say.
			if got := probeChecks(context.Background(), c.checks, probe, proven); got != ConnectivityOnline {
				t.Fatalf("connectivity with the proof = %s, want online", got)
			}
		})
	}

	// An expected answer concludes at once, without waiting for a check or
	// a proof that hangs, and so does the proof; a probe whose time is up
	// concludes that nothing answered.
	hanging := func(ctx context.Context) bool {
		<-ctx.Done()
		return false
	}
	// Bounded, so that a regression fails this test instead of hanging it.
	bounded, release := context.WithTimeout(context.Background(), 10*time.Second)
	defer release()
	started := time.Now()
	if got := probeChecks(bounded, []connectivityCheck{gnome("/hang"), ubuntu("/no-content")}, probe, hanging); got != ConnectivityOnline {
		t.Fatalf("one hangs: %s", got)
	}
	if got := probeChecks(bounded, []connectivityCheck{gnome("/hang"), ubuntu("/hang")}, probe, proven); got != ConnectivityOnline {
		t.Fatalf("both hang, the API answers: %s", got)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("waited %v for a hanging check", elapsed)
	}
	// A sign-in page is only concluded once the proof has failed.
	slow, stop := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer stop()
	started = time.Now()
	if got := probeChecks(slow, []connectivityCheck{gnome("/redirect"), ubuntu("/sign-in")}, probe, hanging); got != ConnectivityCaptivePortal {
		t.Fatalf("sign-in page behind a proof that fails late: %s", got)
	}
	if elapsed := time.Since(started); elapsed < 200*time.Millisecond {
		t.Fatalf("sign-in page concluded after %v, before the proof ended", elapsed)
	}
	short, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if got := probeChecks(short, []connectivityCheck{gnome("/hang"), ubuntu("/hang")}, probe, hanging); got != ConnectivityNoAnswer {
		t.Fatalf("no answer in time: %s", got)
	}
}

// The probe fetches both checks of the desktops, the second one expecting
// no content (204).
func TestConnectivityChecks(t *testing.T) {
	if len(connectivityChecks) != 2 || connectivityChecks[0] != networkManagerCheck {
		t.Fatalf("checks = %+v", connectivityChecks)
	}
	ubuntu := connectivityChecks[1]
	if ubuntu.url() != "http://connectivity-check.ubuntu.com/" || ubuntu.expected != "" {
		t.Fatalf("second check = %+v", ubuntu)
	}
	for _, c := range []struct {
		status int
		body   string
		want   checkAnswer
	}{
		{http.StatusNoContent, "", checkExpected},
		{http.StatusOK, "", checkExpected},
		{http.StatusOK, "<html>sign in</html>", checkPortal},
		{http.StatusFound, "", checkPortal},
		{http.StatusForbidden, "", checkRefused},
		{http.StatusProxyAuthRequired, "", checkRefused},
		{http.StatusServiceUnavailable, "", checkRefused},
	} {
		if got := ubuntu.classify(c.status, []byte(c.body)); got != c.want {
			t.Errorf("classify(%d, %q) = %v, want %v", c.status, c.body, got, c.want)
		}
	}
	// The NetworkManager check keeps wanting its text.
	if networkManagerCheck.classify(http.StatusOK, nil) != checkPortal {
		t.Error("an empty answer to the NetworkManager check is not a sign-in page")
	}
}

// When the kernel alone tells, no packet is sent; otherwise concurrent
// callers share one probe, its result is reused, and a caller whose context
// ends stops waiting at once with an unknown state.
func TestCheckConnectivitySharesOneProbe(t *testing.T) {
	var probes atomic.Int32
	stubConnectivity(t, true, func(context.Context, uint32, string) Connectivity {
		probes.Add(1)
		return ConnectivityOnline
	})
	if got := CheckConnectivity(context.Background(), 1); got != ConnectivityOffline || probes.Load() != 0 {
		t.Fatalf("no link: %s after %d probes", got, probes.Load())
	}

	release := make(chan struct{})
	stubConnectivity(t, false, func(_ context.Context, mark uint32, _ string) Connectivity {
		if mark != 0x6675 {
			t.Errorf("probe mark %#x", mark)
		}
		probes.Add(1)
		<-release
		return ConnectivityCaptivePortal
	})
	probes.Store(0)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if got := CheckConnectivity(cancelled, 0x6675); got != ConnectivityUnknown {
		t.Fatalf("cancelled caller: %s", got)
	}
	var wg sync.WaitGroup
	results := make([]Connectivity, 4)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = CheckConnectivity(context.Background(), 0x6675)
		}(i)
	}
	short, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer stop()
	started := time.Now()
	if got := CheckConnectivity(short, 0x6675); got != ConnectivityUnknown || time.Since(started) > 2*time.Second {
		t.Fatalf("a caller waited past its deadline: %s", got)
	}
	close(release)
	wg.Wait()
	for i, got := range results {
		if got != ConnectivityCaptivePortal {
			t.Fatalf("caller %d: %s", i, got)
		}
	}
	if n := probes.Load(); n != 1 {
		t.Fatalf("%d probes for concurrent callers", n)
	}
	if got := CheckConnectivity(context.Background(), 0x6675); got != ConnectivityCaptivePortal || probes.Load() != 1 {
		t.Fatal("result not reused")
	}
	connectivityState.Lock()
	life := time.Until(connectivityState.until)
	connectivityState.Unlock()
	if life <= 0 || life > connectivityCacheLife {
		t.Fatalf("result kept for %v", life)
	}
	// A link lost meanwhile is seen at once, whatever the cached result.
	localNetworkDown = func() bool { return true }
	if got := CheckConnectivity(context.Background(), 0x6675); got != ConnectivityOffline {
		t.Fatalf("link lost: %s", got)
	}
}

// The kernel check, in a network namespace of its own: the FuzeVPN
// interfaces and the loopback do not count, a link needs a global address
// and the main table a default route.
func TestKernelNetworkDown(t *testing.T) {
	enterTestNetns(t) // fuzevpn-wg, up with 10.64.0.2/32
	fuzevpn, err := netlink.LinkByName(testInterface)
	if err != nil {
		t.Fatal(err)
	}
	route := func(link netlink.Link) {
		t.Helper()
		if err := netlink.RouteReplace(&netlink.Route{LinkIndex: link.Attrs().Index, Scope: netlink.SCOPE_LINK,
			Dst: prefixToIPNet(netip.MustParsePrefix("0.0.0.0/0")), Table: unix.RT_TABLE_MAIN}); err != nil {
			t.Fatal(err)
		}
	}
	route(fuzevpn)
	if !kernelNetworkDown() {
		t.Fatal("online through a FuzeVPN interface only")
	}

	const name = "fztest-eth"
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
		t.Fatalf("dummy link: %v", err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	if !kernelNetworkDown() {
		t.Fatal("online through a link without address")
	}
	if err := AddAddresses(name, []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}); err != nil {
		t.Fatal(err)
	}
	// The default route goes through the FuzeVPN interface: still a route
	// of the main table, so only the link counts here.
	if kernelNetworkDown() {
		t.Fatal("offline with a usable link and a default route")
	}
	if err := netlink.LinkDel(fuzevpn); err != nil {
		t.Fatal(err)
	}
	if !kernelNetworkDown() {
		t.Fatal("online without a default route")
	}
	route(link)
	if kernelNetworkDown() {
		t.Fatal("offline with a usable link and its default route")
	}
	if err := netlink.LinkSetDown(link); err != nil {
		t.Fatal(err)
	}
	if !kernelNetworkDown() {
		t.Fatal("online with the link down")
	}
}

// An unplugged cable is offline whatever else is up: an address and a default
// route set by hand stay on a link that lost its carrier, and a local bridge
// with a running container is a link up with a global address.
func TestKernelNetworkDownWithoutCarrier(t *testing.T) {
	enterTestNetns(t)
	// The end of a veth pair loses its carrier when the other end goes down,
	// as a card does with its cable.
	pair := func(name, peer string) (netlink.Link, netlink.Link) {
		t.Helper()
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: peer}); err != nil {
			t.Skipf("no veth pair: %v", err)
		}
		var ends [2]netlink.Link
		for i, end := range []string{name, peer} {
			link, err := netlink.LinkByName(end)
			if err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkSetUp(link); err != nil {
				t.Fatal(err)
			}
			ends[i] = link
		}
		return ends[0], ends[1]
	}
	expect := func(step string, want bool) {
		t.Helper()
		// The operational state follows the carrier in a kernel worker.
		deadline := time.Now().Add(5 * time.Second)
		for kernelNetworkDown() != want {
			if time.Now().After(deadline) {
				t.Fatalf("%s: offline = %v, want %v", step, !want, want)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	card, cable := pair("fztest-eth", "fztest-cable")
	if err := AddAddresses("fztest-eth", []netip.Prefix{netip.MustParsePrefix("192.0.2.2/24")}); err != nil {
		t.Fatal(err)
	}
	gateway := net.IPv4(192, 0, 2, 1)
	defaultRoute := prefixToIPNet(netip.MustParsePrefix("0.0.0.0/0"))
	// AddAddresses adds no route to the network of the address.
	const onlink = int(netlink.FLAG_ONLINK)
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: card.Attrs().Index, Gw: gateway, Dst: defaultRoute, Table: unix.RT_TABLE_MAIN, Flags: onlink}); err != nil {
		t.Fatal(err)
	}
	expect("cable in", false)

	// docker0, with a container attached.
	const bridge = "fztest-docker"
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: bridge}}); err != nil {
		t.Skipf("no bridge: %v", err)
	}
	docker, err := netlink.LinkByName(bridge)
	if err != nil {
		t.Fatal(err)
	}
	if err := AddAddresses(bridge, []netip.Prefix{netip.MustParsePrefix("172.17.0.1/16")}); err != nil {
		t.Fatal(err)
	}
	port, _ := pair("fztest-port", "fztest-guest")
	if err := netlink.LinkSetMaster(port, docker); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(docker); err != nil {
		t.Fatal(err)
	}
	expect("cable in, with a container", false)

	if err := netlink.LinkSetDown(cable); err != nil {
		t.Fatal(err)
	}
	routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(routes, func(route netlink.Route) bool { return route.Gw.Equal(gateway) }) {
		t.Fatal("the kernel did not keep the default route: nothing is tested")
	}
	expect("cable out, with a container", true)

	// One next hop left is enough.
	if err := netlink.RouteReplace(&netlink.Route{Dst: defaultRoute, Table: unix.RT_TABLE_MAIN, MultiPath: []*netlink.NexthopInfo{
		{LinkIndex: card.Attrs().Index, Gw: gateway, Flags: onlink},
		{LinkIndex: docker.Attrs().Index, Gw: net.IPv4(172, 17, 0, 2), Flags: onlink},
	}}); err != nil {
		t.Fatal(err)
	}
	expect("one next hop with a carrier", false)
	if err := netlink.LinkSetDown(docker); err != nil {
		t.Fatal(err)
	}
	expect("no next hop with a carrier", true)
}
