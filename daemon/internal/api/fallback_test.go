// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stalledAPI is two addresses of the API on the same port: silent accepts
// the TCP connection and never answers the TLS handshake, as a network that
// takes an IPv6 connection it cannot carry; answering is the API.
type stalledAPI struct {
	port     string
	accepted atomic.Int32
	requests atomic.Int32
	pool     *http.Client
}

const (
	stalledAPISilent    = "127.0.0.2"
	stalledAPIAnswering = "127.0.0.1"
)

func startStalledAPI(t *testing.T) *stalledAPI {
	t.Helper()
	api := &stalledAPI{}
	var silent, answering net.Listener
	for attempt := 0; ; attempt++ {
		var err error
		if silent, err = net.Listen("tcp", net.JoinHostPort(stalledAPISilent, "0")); err != nil {
			t.Skipf("no second loopback address here: %v", err)
		}
		_, api.port, _ = net.SplitHostPort(silent.Addr().String())
		if answering, err = net.Listen("tcp", net.JoinHostPort(stalledAPIAnswering, api.port)); err == nil {
			break
		}
		silent.Close()
		if attempt == 20 {
			t.Fatalf("no port free on both loopback addresses: %v", err)
		}
	}
	var held sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			api.accepted.Add(1)
			held.Lock()
			conns = append(conns, conn)
			held.Unlock()
		}
	}()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.requests.Add(1)
		_, _ = fmt.Fprint(w, `{"user_id":"u1"}`)
	}))
	server.Listener.Close()
	server.Listener = answering
	server.StartTLS()
	api.pool = server.Client()
	t.Cleanup(func() {
		server.Close()
		silent.Close()
		held.Lock()
		for _, conn := range conns {
			conn.Close()
		}
		held.Unlock()
	})
	return api
}

// client returns a client of the API whose certificate is the one of the
// test server, issued for example.com.
func (a *stalledAPI) client(t *testing.T, resolve func(ctx context.Context) ([]string, error)) *Client {
	t.Helper()
	c := New(goodToken, "test", resolve)
	c.BaseURL = "https://example.com:" + a.port
	c.tlsConfig.RootCAs = a.pool.Transport.(*http.Transport).TLSClientConfig.RootCAs
	t.Cleanup(c.DropConnections)
	return c
}

func stalledAPIStagger(t *testing.T, delay time.Duration) {
	t.Helper()
	saved := handshakeStagger
	handshakeStagger = delay
	t.Cleanup(func() { handshakeStagger = saved })
}

// Bench, point 5: during a WireGuard or OpenVPN connection `fuzevpn devices`
// and `fuzevpn connect` failed with "TLS handshake timeout". The first
// address of the API, an IPv6 one, accepted the TCP connection and never
// answered: the client waited ten seconds on it and gave up, although the
// next address, an IPv4 one, answered at once. The client now tries the next
// address beside the one that stalls.
func TestClientFallsBackWhenTheFirstAddressStallsInTLS(t *testing.T) {
	for _, tc := range []struct {
		name    string
		service bool
	}{
		{"addresses given by the service", true},
		{"addresses of the system resolver", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stalledAPIStagger(t, 100*time.Millisecond)
			api := startStalledAPI(t)
			addresses := []string{stalledAPISilent, stalledAPIAnswering}
			var resolve func(ctx context.Context) ([]string, error)
			if tc.service {
				resolve = func(context.Context) ([]string, error) { return addresses, nil }
			} else {
				saved := lookupHost
				lookupHost = func(_ context.Context, host string) ([]string, error) {
					if host != "example.com" {
						return nil, errors.New("unexpected host " + host)
					}
					return addresses, nil
				}
				t.Cleanup(func() { lookupHost = saved })
				// What the service answers when nothing blocks DNS.
				resolve = func(context.Context) ([]string, error) { return nil, nil }
			}
			c := api.client(t, resolve)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			started := time.Now()
			me, err := c.Me(ctx)
			if err != nil {
				t.Fatalf("request failed although the second address answers: %v", err)
			}
			if me.UserID != "u1" || api.requests.Load() != 1 {
				t.Fatalf("answer %+v after %d requests", me, api.requests.Load())
			}
			if api.accepted.Load() == 0 {
				t.Fatal("the first address was never tried")
			}
			if took := time.Since(started); took > 5*time.Second {
				t.Fatalf("the answer took %s: the client waited for the stalled address", took)
			}
		})
	}
}

// An address that answers at once is used alone: the next one is not
// contacted for nothing.
func TestClientDoesNotRaceAnAddressThatAnswers(t *testing.T) {
	stalledAPIStagger(t, 5*time.Second)
	api := startStalledAPI(t)
	c := api.client(t, func(context.Context) ([]string, error) {
		return []string{stalledAPIAnswering, stalledAPISilent}, nil
	})
	if _, err := c.Me(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.accepted.Load() != 0 {
		t.Fatal("the second address was contacted although the first answered")
	}
}

// When no address completes the handshake, the failure still says so, as a
// timeout, within the delay of one handshake.
func TestClientReportsAHandshakeTimeoutWhenEveryAddressStalls(t *testing.T) {
	stalledAPIStagger(t, 50*time.Millisecond)
	saved := handshakeTimeout
	handshakeTimeout = 500 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = saved })
	api := startStalledAPI(t)
	c := api.client(t, func(context.Context) ([]string, error) { return []string{stalledAPISilent}, nil })
	started := time.Now()
	_, err := c.Me(context.Background())
	var netErr net.Error
	if err == nil || !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("got %v, want a timeout", err)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Fatalf("the failure took %s", took)
	}
	if want := "TLS handshake timeout with " + net.JoinHostPort(stalledAPISilent, api.port); !strings.Contains(err.Error(), want) {
		t.Fatalf("got %q, want it to name the address: %q", err, want)
	}
}

// The next address may be refused long before the preferred one runs out of
// time: the failure reported is still that of the preferred address.
func TestClientReportsTheFailureOfThePreferredAddress(t *testing.T) {
	stalledAPIStagger(t, 20*time.Millisecond)
	saved := handshakeTimeout
	handshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = saved })
	api := startStalledAPI(t)
	c := api.client(t, func(context.Context) ([]string, error) {
		// Nothing listens on the second address.
		return []string{stalledAPISilent, "127.0.0.3"}, nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	_, err := c.Me(ctx)
	if want := "TLS handshake timeout with " + net.JoinHostPort(stalledAPISilent, api.port); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want it to name the first address: %q", err, want)
	}
}
