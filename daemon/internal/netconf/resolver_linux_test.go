// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeResolvConf(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// With the stub of systemd-resolved, the marked resolver must ask the servers
// resolved learnt from the network, not only the public resolvers.
func TestNameserversFollowTheResolvedStub(t *testing.T) {
	dir := t.TempDir()
	stub := writeResolvConf(t, dir, "stub.conf", "# managed by resolved\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch lan\n")
	upstream := writeResolvConf(t, dir, "upstream.conf",
		"nameserver 192.168.1.1\nnameserver fe80::1%wlan0\nnameserver 192.168.1.1\nnameserver 0.0.0.0\nnameserver 10.0.0.53\nnameserver 10.0.0.54\n")
	got := nameserversFrom(stub, upstream, "", nil)
	want := []string{"192.168.1.1:53", "[fe80::1%wlan0]:53", "10.0.0.53:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("servers = %v, want %v", got, want)
	}
}

func TestNameserversPreferAPlainResolvConf(t *testing.T) {
	dir := t.TempDir()
	plain := writeResolvConf(t, dir, "plain.conf", "nameserver 127.0.0.53\nnameserver 9.9.9.10\n")
	upstream := writeResolvConf(t, dir, "upstream.conf", "nameserver 192.168.1.1\n")
	if got := nameserversFrom(plain, upstream, "", nil); !reflect.DeepEqual(got, []string{"9.9.9.10:53"}) {
		t.Fatalf("servers = %v", got)
	}
	// No stub named: the file of resolved is not a source.
	empty := writeResolvConf(t, dir, "empty.conf", "search lan\n")
	if got := nameserversFrom(empty, upstream, "", nil); len(got) != 0 {
		t.Fatalf("servers = %v", got)
	}
	// resolved stopped: nothing but the public resolvers.
	if got := nameserversFrom(writeResolvConf(t, dir, "stub.conf", "nameserver 127.0.0.53\n"), filepath.Join(dir, "missing"), "", nil); len(got) != 0 {
		t.Fatalf("servers = %v", got)
	}
}

func TestPortalResponses(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   checkAnswer
	}{
		{"online", http.StatusOK, portalExpected + "\n", checkExpected},
		{"no content", http.StatusNoContent, "", checkExpected},
		{"redirect", http.StatusFound, "", checkPortal},
		{"temporary redirect", http.StatusTemporaryRedirect, "", checkPortal},
		{"authentication required", http.StatusNetworkAuthenticationRequired, "<html>sign in</html>", checkPortal},
		{"login page", http.StatusOK, "<html><form action=/login></form></html>", checkPortal},
		{"check server error", http.StatusServiceUnavailable, "", checkRefused},
		{"filtered", http.StatusForbidden, "<html>blocked</html>", checkRefused},
		{"proxy authentication", http.StatusProxyAuthRequired, "", checkRefused},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := networkManagerCheck.classify(c.status, []byte(c.body)); got != c.want {
				t.Fatalf("classify(%d, %q) = %v, want %v", c.status, c.body, got, c.want)
			}
		})
	}
}

// The probe never follows the redirection of a portal, sends no cookie or
// account data, and connects where the dialer says whatever the URL.
func TestProbePortalAgainstLocalServers(t *testing.T) {
	if ln, err := net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Skipf("no loopback network: %v", err)
	} else {
		ln.Close()
	}
	type seen struct{ host, cookie, authorization string }
	requests := make(chan seen, 4)
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- seen{r.Host, r.Header.Get("Cookie"), r.Header.Get("Authorization")}
		if r.URL.Path == portalPath {
			http.Redirect(w, r, "http://portal.example/login", http.StatusFound)
			return
		}
		t.Errorf("redirection followed to %s", r.URL)
	}))
	defer portal.Close()
	online := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(portalExpected + "\n"))
	}))
	defer online.Close()

	dialTo := func(address string) func(ctx context.Context, network, _ string) (net.Conn, error) {
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", address)
		}
	}
	check := networkManagerCheck
	answer, err := probePortal(context.Background(), portalClient(dialTo(strings.TrimPrefix(portal.URL, "http://"))), check)
	if err != nil || answer != checkPortal {
		t.Fatalf("portal: answer=%v err=%v", answer, err)
	}
	if got := <-requests; got != (seen{host: portalHost}) || len(requests) != 0 {
		t.Fatalf("unexpected probe request: %+v (%d more)", got, len(requests))
	}
	answer, err = probePortal(context.Background(), portalClient(dialTo(strings.TrimPrefix(online.URL, "http://"))), check)
	if err != nil || answer != checkExpected {
		t.Fatalf("online: answer=%v err=%v", answer, err)
	}
	// Nothing answers: inconclusive, never a portal.
	closed := httptest.NewServer(http.NotFoundHandler())
	address := strings.TrimPrefix(closed.URL, "http://")
	closed.Close()
	if answer, err := probePortal(context.Background(), portalClient(dialTo(address)), check); err == nil {
		t.Fatalf("closed: answer=%v err=%v", answer, err)
	}
}
