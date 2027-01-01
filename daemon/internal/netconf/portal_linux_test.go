// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The portal verdict is the result of the connectivity probe: concurrent
// callers share one probe, a caller whose context ends stops waiting at
// once, and no lock is held while the probe runs.
func TestPortalProbeIsSharedAndCancellable(t *testing.T) {
	release := make(chan struct{})
	var probes atomic.Int32
	stubConnectivity(t, false, func(context.Context, uint32, string) Connectivity {
		probes.Add(1)
		<-release
		return ConnectivityCaptivePortal
	})

	// A cancelled caller returns without waiting for the probe.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if CaptivePortalSuspected(ctx, 1) {
		t.Fatal("a cancelled caller reports a portal")
	}

	var wg sync.WaitGroup
	results := make([]bool, 4)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = CaptivePortalSuspected(context.Background(), 1)
		}(i)
	}
	// While the probe hangs, a caller with a deadline gives up on time.
	short, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer stop()
	started := time.Now()
	if CaptivePortalSuspected(short, 1) || time.Since(started) > 2*time.Second {
		t.Fatal("a caller waited past its deadline")
	}
	close(release)
	wg.Wait()
	for i, got := range results {
		if !got {
			t.Fatalf("caller %d missed the shared result", i)
		}
	}
	if n := probes.Load(); n != 1 {
		t.Fatalf("%d probes for concurrent callers", n)
	}
	// The result is reused, and it is the one system.connectivity gives:
	// a failed connection pays one probe for both questions.
	if !CaptivePortalSuspected(context.Background(), 1) || probes.Load() != 1 {
		t.Fatal("result not reused")
	}
	if got := CheckConnectivity(context.Background(), 1); got != ConnectivityCaptivePortal || probes.Load() != 1 {
		t.Fatalf("connectivity %s after %d probes, want the shared result", got, probes.Load())
	}
}

// Only the verdict of a sign-in page is one: a network that answers
// nothing, an online one and a computer without link are not, and the
// first is remembered too, so callers on a network that answers nothing do
// not each wait for a new probe.
func TestPortalSuspectedOnlyOnTheVerdictOfTheProbe(t *testing.T) {
	for _, state := range []Connectivity{ConnectivityNoAnswer, ConnectivityOnline} {
		var probes atomic.Int32
		stubConnectivity(t, false, func(context.Context, uint32, string) Connectivity {
			probes.Add(1)
			return state
		})
		for i := 0; i < 3; i++ {
			if CaptivePortalSuspected(context.Background(), 1) {
				t.Fatalf("%s reports a portal", state)
			}
		}
		if n := probes.Load(); n != 1 {
			t.Fatalf("%s: %d probes", state, n)
		}
	}
	// Without link or route no packet is sent, and nothing is suspected.
	var probes atomic.Int32
	stubConnectivity(t, true, func(context.Context, uint32, string) Connectivity {
		probes.Add(1)
		return ConnectivityCaptivePortal
	})
	if CaptivePortalSuspected(context.Background(), 1) || probes.Load() != 0 {
		t.Fatalf("portal suspected without link, after %d probes", probes.Load())
	}
}

// answerRaw serves each connection of a loopback server with answer, once the
// request has been read, and returns its address and the requests.
func answerRaw(t *testing.T, answer string) (string, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback network: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	requests := make(chan string, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var request strings.Builder
			reader := bufio.NewReader(conn)
			for {
				line, err := reader.ReadString('\n')
				request.WriteString(line)
				if err != nil || line == "\r\n" {
					break
				}
			}
			requests <- request.String()
			_, _ = conn.Write([]byte(answer))
			conn.Close()
		}
	}()
	return listener.Addr().String(), requests
}

func probeAt(address string, check connectivityCheck) (checkAnswer, error) {
	return probePortal(context.Background(), portalClient(func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", address)
	}), check)
}

// The checks leave outside the tunnel, in clear: nothing in the request tells
// the local network or the check server that FuzeVPN sent it.
func TestProbeRequestDoesNotNameTheService(t *testing.T) {
	address, requests := answerRaw(t, "HTTP/1.1 204 No Content\r\n\r\n")
	for _, check := range connectivityChecks {
		if answer, err := probeAt(address, check); err != nil || answer != checkExpected {
			t.Fatalf("%s: answer=%v err=%v", check.url(), answer, err)
		}
		want := "GET " + check.path + " HTTP/1.1\r\nHost: " + check.host + "\r\nAccept: */*\r\nConnection: close\r\n\r\n"
		if got := <-requests; got != want {
			t.Errorf("request %q, want %q", got, want)
		}
	}
}

// A redirection or a 511 is a sign-in page even when its body is cut short;
// the body of a success decides, so a cut one concludes nothing.
func TestCutAnswerIsClassifiedByItsStatus(t *testing.T) {
	for _, c := range []struct {
		status string
		want   checkAnswer
		fails  bool
	}{
		{"302 Found", checkPortal, false},
		{"511 Network Authentication Required", checkPortal, false},
		{"503 Service Unavailable", checkRefused, false},
		{"200 OK", checkRefused, true},
	} {
		address, _ := answerRaw(t, fmt.Sprintf("HTTP/1.1 %s\r\nLocation: http://portal.example/\r\nContent-Length: 200\r\n\r\nshort", c.status))
		answer, err := probeAt(address, networkManagerCheck)
		if answer != c.want || (err != nil) != c.fails {
			t.Errorf("%s: answer=%v err=%v, want %v (error: %v)", c.status, answer, err, c.want, c.fails)
		}
	}
}

// Each check reaches its server by the family the network has: IPv6 as soon
// as IPv4 has no route, or when IPv4 stays silent; not beside an IPv4 that
// answers, which a sign-in page may hold alone.
func TestProbeTriesBothFamilies(t *testing.T) {
	names := startFakeDNS(t, func(dnsQuestion) dnsReply {
		return dnsReply{addrs: []netip.Addr{lookupTestV4, lookupTestV6}}
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(portalExpected))
	}))
	defer server.Close()
	portal := httptest.NewServer(http.RedirectHandler("http://portal.example/", http.StatusFound))
	defer portal.Close()
	connect := func(server *httptest.Server) func(context.Context) (net.Conn, error) {
		return func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", strings.TrimPrefix(server.URL, "http://"))
		}
	}
	unreachable := func(context.Context) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: unix.ENETUNREACH}
	}
	silent := func(ctx context.Context) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	for _, c := range []struct {
		name     string
		ipv4     func(context.Context) (net.Conn, error)
		ipv6     func(context.Context) (net.Conn, error)
		want     checkAnswer
		fails    bool
		ipv6Used bool
	}{
		{"no IPv4 route", unreachable, connect(server), checkExpected, false, true},
		{"silent IPv4", silent, connect(server), checkExpected, false, true},
		{"IPv4 held by a sign-in page", connect(portal), connect(server), checkPortal, false, false},
		{"neither", unreachable, unreachable, checkRefused, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubLookup(t, lookupPace{try: 3 * time.Second, tries: 1, grace: 2 * time.Second}, nil, names)
			if !c.ipv6Used {
				// However long the connection takes on a busy computer.
				saved := familyHeadStart
				familyHeadStart = time.Minute
				t.Cleanup(func() { familyHeadStart = saved })
			}
			resolve := dialMarked
			var ipv6Used atomic.Bool
			dialMarked = func(ctx context.Context, mark uint32, network, address string) (net.Conn, error) {
				switch address {
				case netip.AddrPortFrom(lookupTestV4, 80).String():
					return c.ipv4(ctx)
				case netip.AddrPortFrom(lookupTestV6, 80).String():
					ipv6Used.Store(true)
					return c.ipv6(ctx)
				}
				return resolve(ctx, mark, network, address)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			start := time.Now()
			answer, err := probeCheck(ctx, currentLookup(), 1, networkManagerCheck)
			elapsed := time.Since(start)
			if answer != c.want || (err != nil) != c.fails {
				t.Fatalf("answer=%v err=%v, want %v (error: %v)", answer, err, c.want, c.fails)
			}
			if ipv6Used.Load() != c.ipv6Used {
				t.Fatalf("IPv6 tried: %v, want %v", ipv6Used.Load(), c.ipv6Used)
			}
			if c.name == "silent IPv4" && elapsed < 200*time.Millisecond {
				t.Fatalf("IPv6 tried after %v: IPv4 no longer goes first", elapsed)
			}
		})
	}
}
