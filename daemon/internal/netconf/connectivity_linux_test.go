// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
func stubConnectivity(t *testing.T, down bool, probe func(ctx context.Context, mark uint32) Connectivity) {
	t.Helper()
	reset := func() {
		connectivityState.Lock()
		connectivityState.until = time.Time{}
		connectivityState.result = ""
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

// The answers of the checks, served by local servers: an expected answer
// means online, even when the other check is held by a sign-in page or does
// not answer; a sign-in page held answers otherwise; nothing answering
// means offline.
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

	probe := func(ctx context.Context, check connectivityCheck) (bool, error) {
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
		{"nothing answers", []connectivityCheck{noAnswer, noAnswer}, ConnectivityOffline},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := probeChecks(context.Background(), c.checks, probe); got != c.want {
				t.Fatalf("connectivity = %s, want %s", got, c.want)
			}
		})
	}

	// An expected answer concludes at once, without waiting for a check
	// that hangs; a probe whose time is up concludes offline.
	started := time.Now()
	if got := probeChecks(context.Background(), []connectivityCheck{gnome("/hang"), ubuntu("/no-content")}, probe); got != ConnectivityOnline {
		t.Fatalf("one hangs: %s", got)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("waited %v for a hanging check", elapsed)
	}
	short, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if got := probeChecks(short, []connectivityCheck{gnome("/hang"), ubuntu("/hang")}, probe); got != ConnectivityOffline {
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
		portal bool
	}{
		{http.StatusNoContent, "", false},
		{http.StatusOK, "", false},
		{http.StatusOK, "<html>sign in</html>", true},
		{http.StatusFound, "", true},
		{http.StatusServiceUnavailable, "", false},
	} {
		if got := ubuntu.portal(c.status, []byte(c.body)); got != c.portal {
			t.Errorf("portal(%d, %q) = %v", c.status, c.body, got)
		}
	}
	// The NetworkManager check keeps wanting its text.
	if !networkManagerCheck.portal(http.StatusOK, nil) {
		t.Error("an empty answer to the NetworkManager check is not a sign-in page")
	}
}

// When the kernel alone tells, no packet is sent; otherwise concurrent
// callers share one probe, its result is reused, and a caller whose context
// ends stops waiting at once with an unknown state.
func TestCheckConnectivitySharesOneProbe(t *testing.T) {
	var probes atomic.Int32
	stubConnectivity(t, true, func(context.Context, uint32) Connectivity {
		probes.Add(1)
		return ConnectivityOnline
	})
	if got := CheckConnectivity(context.Background(), 1); got != ConnectivityOffline || probes.Load() != 0 {
		t.Fatalf("no link: %s after %d probes", got, probes.Load())
	}

	release := make(chan struct{})
	stubConnectivity(t, false, func(_ context.Context, mark uint32) Connectivity {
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
