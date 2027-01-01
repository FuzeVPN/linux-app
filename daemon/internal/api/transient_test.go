// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fastTransientRetries keeps the repetitions of the tests short.
func fastTransientRetries(t *testing.T) {
	t.Helper()
	delays, budget := transientDelays, transientBudget
	transientDelays = []time.Duration{time.Millisecond, time.Millisecond}
	transientBudget = 5 * time.Second
	t.Cleanup(func() { transientDelays, transientBudget = delays, budget })
}

// A single 500 on the WireGuard profile of a shared device, as the API
// answered once on Debian (CLI-214) and on Rocky (CLI-221), no longer fails
// the connection: the route replays the same key and returns the profile.
func TestTransientServerFailureIsRepeatedOnRepeatableRoutes(t *testing.T) {
	fastTransientRetries(t)
	for _, tc := range []struct {
		name, route string
		call        func(*Client) error
	}{
		{"profile", "POST /v1/devices/dev-1/profiles/wireguard", func(c *Client) error {
			_, err := c.AttachWireGuardProfile(t.Context(), "dev-1", "key", nil)
			return err
		}},
		{"registration", "POST /v1/devices", func(c *Client) error {
			_, err := c.RegisterDevice(t.Context(), "name", "key", "loc", nil)
			return err
		}},
		{"devices", "GET /v1/devices", func(c *Client) error { _, err := c.Devices(t.Context()); return err }},
		{"account", "GET /v1/me", func(c *Client) error { _, err := c.Me(t.Context()); return err }},
		{"catalogue", "GET /v1/locations", func(c *Client) error { _, err := c.Locations(t.Context()); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			var mu sync.Mutex
			var bodies []string
			c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method+" "+r.URL.Path != tc.route {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				raw, _ := io.ReadAll(r.Body)
				mu.Lock()
				bodies = append(bodies, string(raw))
				mu.Unlock()
				if calls.Add(1) == 1 {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = io.WriteString(w, `{"error":"internal_error"}`)
					return
				}
				switch tc.name {
				case "profile", "registration":
					_ = json.NewEncoder(w).Encode(DeviceConfiguration{DeviceID: "dev-1"})
				case "devices":
					_, _ = io.WriteString(w, `{"limit":5,"devices":[]}`)
				case "account":
					_, _ = io.WriteString(w, `{"user_id":"u1"}`)
				case "catalogue":
					_, _ = io.WriteString(w, `{"locations":[]}`)
				}
			})
			if err := tc.call(c); err != nil || calls.Load() != 2 {
				t.Fatalf("got %v after %d requests", err, calls.Load())
			}
			if bodies[0] != bodies[1] {
				t.Fatalf("the repeated request differs: %q, %q", bodies[0], bodies[1])
			}
		})
	}
}

// A failure that persists is returned with its stage and the number of
// attempts; nothing is sent beyond the bound.
func TestPersistentServerFailureKeepsItsDiagnostic(t *testing.T) {
	fastTransientRetries(t)
	var calls atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	_, err := c.AttachWireGuardProfile(t.Context(), "dev-1", "key", nil)
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusInternalServerError || calls.Load() != 3 ||
		err.Error() != "HTTP 500 while requesting the WireGuard profile, after 3 attempts" {
		t.Fatalf("got %v after %d requests", err, calls.Load())
	}
}

// Definite answers, long waits and writes whose replay is not neutral are
// never repeated.
func TestDefiniteAnswersAreNotRepeated(t *testing.T) {
	fastTransientRetries(t)
	for _, tc := range []struct {
		name       string
		status     int
		body       string
		retryAfter string
		call       func(*Client) error
	}{
		{"IPv6 exhausted", 503, `{"error":"ipv6_unavailable"}`, "", nil},
		{"node", 503, `{"error":"node_unavailable"}`, "", nil},
		{"conflict", 409, `{"error":"device_identity_revoked"}`, "", nil},
		{"long wait", 503, `{"error":"server_error"}`, "30", nil},
		{"rate limit without delay", 429, `{"error":"rate_limited"}`, "", nil},
		{"long rate limit", 429, `{"error":"rate_limited"}`, "90", nil},
		{"OpenVPN profile", 500, `{"error":"internal_error"}`, "", func(c *Client) error {
			_, err := c.OpenVPNProfile(t.Context(), "dev-1", "csr", nil, false)
			return err
		}},
		{"location change", 500, `{"error":"internal_error"}`, "", func(c *Client) error {
			return c.MigrateDevice(t.Context(), "dev-1", "a", "b")
		}},
		{"sign-in", 500, `{"error":"internal_error"}`, "", func(c *Client) error {
			_, err := c.Login(t.Context(), "e", "p")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if tc.retryAfter != "" {
					w.Header().Set("Retry-After", tc.retryAfter)
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			call := tc.call
			if call == nil {
				call = func(c *Client) error {
					_, err := c.AttachWireGuardProfile(t.Context(), "dev-1", "key", nil)
					return err
				}
			}
			err := call(c)
			if err == nil || calls.Load() != 1 || strings.Contains(err.Error(), "attempts") {
				t.Fatalf("got %v after %d requests", err, calls.Load())
			}
		})
	}
}

// A short Retry-After is waited for, then the request succeeds.
func TestShortRetryAfterIsWaitedFor(t *testing.T) {
	fastTransientRetries(t)
	maximum := maxTransientRetryAfter
	maxTransientRetryAfter = 2 * time.Second
	t.Cleanup(func() { maxTransientRetryAfter = maximum })
	var calls atomic.Int32
	var first time.Time
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			first = time.Now()
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if time.Since(first) < 900*time.Millisecond {
			t.Error("Retry-After not respected")
		}
		_, _ = io.WriteString(w, `{"limit":5,"devices":[]}`)
	})
	if _, err := c.Devices(t.Context()); err != nil || calls.Load() != 2 {
		t.Fatalf("got %v after %d requests", err, calls.Load())
	}
}

// A connection closed before the answer (a reset by the network, as when
// the API was momentarily unreachable on Rocky in M4) is dialled again.
func TestClosedConnectionIsDialledAgain(t *testing.T) {
	fastTransientRetries(t)
	var calls atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		_ = json.NewEncoder(w).Encode(DeviceConfiguration{DeviceID: "dev-1"})
	})
	if _, err := c.AttachWireGuardProfile(t.Context(), "dev-1", "key", nil); err != nil || calls.Load() != 2 {
		t.Fatalf("got %v after %d requests", err, calls.Load())
	}
}

// A transport failure that persists keeps its type, so that the command
// line still diagnoses an unreachable API, and says how often it was tried.
func TestPersistentTransportFailureKeepsItsType(t *testing.T) {
	fastTransientRetries(t)
	var calls atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
	})
	_, err := c.AttachWireGuardProfile(t.Context(), "private-device", "key", nil)
	if !transientTransport(err) || calls.Load() != 3 || !strings.HasSuffix(err.Error(), "(after 3 attempts)") ||
		strings.Contains(err.Error(), "private-device") || !strings.Contains(err.Error(), "requesting the WireGuard profile") {
		t.Fatalf("got %v after %d requests", err, calls.Load())
	}
}

// The first attempt has the normal HTTP timeout. A server that stalls on
// the second request must not keep the command waiting another minute. The
// refusal it gave before stays the outcome.
func TestTransientBudgetIncludesWaitingForTheRetryResponse(t *testing.T) {
	fastTransientRetries(t)
	transientBudget = 1500 * time.Millisecond
	var calls atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
			_, _ = io.WriteString(w, `{"limit":5,"devices":[]}`)
		}
	})
	started := time.Now()
	_, err := c.Devices(t.Context())
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Status != http.StatusBadGateway || refusal.attempts != 2 ||
		calls.Load() != 2 || time.Since(started) > 3*time.Second {
		t.Fatalf("got %v after %d attempts in %v", err, calls.Load(), time.Since(started))
	}
}

// The API that answered 503 is reached: later attempts cut by the network
// do not turn its refusal into an unreachable API. An answer that comes
// after the refusal replaces it, and the cancellation of the caller stays
// what it is.
func TestRefusalSurvivesLaterAttemptsWithoutAnAnswer(t *testing.T) {
	fastTransientRetries(t)
	cut := func(w http.ResponseWriter) {
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
	}
	for _, tc := range []struct {
		name    string
		answers []int // 0 cuts the connection.
		status  int   // 0: no refusal kept.
	}{
		{"cut after a refusal", []int{503, 0, 0}, 503},
		{"cut, refused, cut", []int{0, 502, 0}, 502},
		{"a later answer replaces it", []int{503, 0, 403}, 403},
		{"never answered", []int{0, 0, 0}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				status := tc.answers[calls.Add(1)-1]
				if status == 0 {
					cut(w)
					return
				}
				// The HTTP library replays a read by itself when a reused
				// connection closes: every attempt dials here.
				w.Header().Set("Connection", "close")
				w.WriteHeader(status)
			})
			_, err := c.Locations(t.Context())
			var refusal *Error
			if errors.As(err, &refusal) != (tc.status != 0) || calls.Load() != 3 {
				t.Fatalf("got %v after %d requests", err, calls.Load())
			}
			if tc.status != 0 && (refusal.Status != tc.status || refusal.attempts != 3) {
				t.Fatalf("got %v", err)
			}
		})
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		cancel()
		<-r.Context().Done()
	})
	if _, err := c.Locations(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: got %v", err)
	}
}

// A refusal that ends a write proves that nothing was done only when every
// request of it that was sent got one.
func TestRefusalAfterALostWriteLeavesADoubt(t *testing.T) {
	fastTransientRetries(t)
	register := func(c *Client) error {
		_, err := c.RegisterDevice(t.Context(), "name", "key", "loc", nil)
		return err
	}
	move := func(c *Client) error { return c.MigrateDevice(t.Context(), "dev-1", "a", "b") }
	for _, tc := range []struct {
		name string
		call func(*Client) error
		// "cut": the answer is lost; "short": it is not complete;
		// "unreachable", only first: no connection.
		answers []string
		want    bool
	}{
		{"refused", register, []string{"409 server_full"}, false},
		{"limited, then refused", register, []string{"429 rate_limited", "409 server_full"}, false},
		{"never sent, then refused", register, []string{"unreachable", "409 server_full"}, false},
		{"no capacity", register, []string{"503 node_unavailable"}, false},
		{"server failure", register, []string{"503 internal_error", "503 internal_error", "503 internal_error"}, true},
		{"server failure, then refused", register, []string{"500 server_error", "409 server_full"}, true},
		{"server failure, then cut", register, []string{"503 server_error", "cut", "cut"}, true},
		{"limited, then cut", register, []string{"429 rate_limited", "cut", "cut"}, true},
		{"cut, then limited", register, []string{"cut", "429 "}, true},
		{"cut, session renewed, refused", register, []string{"cut", "401 unauthorized", "409 server_full"}, true},
		{"cut, session refused", register, []string{"cut", "401 unauthorized", "401 unauthorized"}, true},
		{"incomplete", register, []string{"short"}, true},
		{"move refused", move, []string{"409 device_location_locked"}, false},
		{"move, server failure", move, []string{"503 internal_error"}, true},
		{"read", func(c *Client) error { _, err := c.Devices(t.Context()); return err }, []string{"cut", "403 forbidden"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				answer := tc.answers[calls.Add(1)-1]
				w.Header().Set("Connection", "close")
				switch answer {
				case "cut":
					panic(http.ErrAbortHandler)
				case "short":
					cutAnswer(w, http.StatusConflict)
					return
				}
				code, name, _ := strings.Cut(answer, " ")
				status, _ := strconv.Atoi(code)
				if name == "rate_limited" {
					w.Header().Set("Retry-After", "0")
				}
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"error":"`+name+`"}`)
			})
			c.Token = "session"
			c.Renew = func(context.Context, string) (string, error) { return "renewed", nil }
			if tc.answers[0] == "unreachable" {
				reachable := c.BaseURL
				closed, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				c.BaseURL = "http://" + closed.Addr().String()
				closed.Close()
				calls.Add(1)
				c.BeforeRetry = func(context.Context) error { c.BaseURL = reachable; return nil }
			}
			err := tc.call(c)
			if err == nil || int(calls.Load()) != len(tc.answers) {
				t.Fatalf("got %v after %d requests", err, calls.Load())
			}
			if Unsettled(err) != tc.want {
				t.Fatalf("doubt %v on %v", !tc.want, err)
			}
		})
	}
}

// cutAnswer announces a longer body than it sends, then closes.
func cutAnswer(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Length", "500")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"locations":[`)
}

// A successful answer cut while its body is read is a transport failure: a
// read is sent again, and a cut that persists keeps its cause and shows as
// interrupted. A request that may not be replayed is not sent again, and
// its outcome stays unknown (Incomplete).
func TestAnswerCutWhileItIsRead(t *testing.T) {
	fastTransientRetries(t)
	var calls atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			cutAnswer(w, http.StatusOK)
			return
		}
		_, _ = io.WriteString(w, `{"locations":[]}`)
	})
	if _, err := c.Locations(t.Context()); err != nil || calls.Load() != 2 {
		t.Fatalf("got %v after %d requests", err, calls.Load())
	}

	calls.Store(0)
	c, _ = testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		status := http.StatusOK
		if strings.HasSuffix(r.URL.Path, "/profiles/openvpn/renew") {
			status = http.StatusCreated
		}
		cutAnswer(w, status)
	})
	_, err := c.Locations(t.Context())
	var failure *Error
	if !errors.As(err, &failure) || !failure.Interrupted() || !errors.Is(err, io.ErrUnexpectedEOF) || calls.Load() != 3 ||
		!strings.Contains(err.Error(), "after 3 attempts") {
		t.Fatalf("got %v after %d requests", err, calls.Load())
	}
	calls.Store(0)
	_, err = c.OpenVPNProfile(t.Context(), "private-device", "csr", nil, true)
	if !errors.As(err, &failure) || failure.Status != http.StatusCreated || !failure.Incomplete || calls.Load() != 1 ||
		strings.Contains(err.Error(), "private-device") {
		t.Fatalf("got %v after %d requests", err, calls.Load())
	}

	// A body beyond the limit was received: it is invalid, not cut.
	c, _ = testClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat(" ", 1<<20+1))
	})
	if _, err := c.Locations(t.Context()); !errors.As(err, &failure) || failure.Interrupted() || !IsCode(err, "invalid_api_response") {
		t.Fatalf("oversized body: got %v", err)
	}
}

// The system resolver, used while no protection is in place, may fail for a
// moment after a change of network. A name it does not know is an answer.
func TestTemporaryResolverFailureIsRepeated(t *testing.T) {
	fastTransientRetries(t)
	api := startStalledAPI(t)
	saved := lookupHost
	t.Cleanup(func() { lookupHost = saved })
	for _, tc := range []struct {
		name    string
		failure net.DNSError
		repeats bool
	}{
		{"server failure", net.DNSError{Err: "server misbehaving", IsTemporary: true}, true},
		{"timeout", net.DNSError{Err: "i/o timeout", IsTimeout: true}, true},
		{"unknown name", net.DNSError{Err: "no such host", IsNotFound: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var lookups atomic.Int32
			lookupHost = func(context.Context, string) ([]string, error) {
				if lookups.Add(1) == 1 {
					return nil, &tc.failure
				}
				return []string{stalledAPIAnswering}, nil
			}
			c := api.client(t, func(context.Context) ([]string, error) { return nil, nil })
			_, err := c.Me(t.Context())
			want := int32(1)
			if tc.repeats {
				want = 2
			}
			if (err == nil) != tc.repeats || lookups.Load() != want {
				t.Fatalf("got %v after %d lookups", err, lookups.Load())
			}
		})
	}
}

// A 401 still permits one replay after renewal. It cannot grant an
// additional pair of transient retries.
func TestRenewalDoesNotResetTransientRetries(t *testing.T) {
	fastTransientRetries(t)
	var calls atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 2 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
			return
		}
		w.WriteHeader(http.StatusBadGateway)
	})
	c.Token = "original"
	renewals := 0
	c.Renew = func(context.Context, string) (string, error) {
		renewals++
		return "renewed", nil
	}
	_, err := c.Devices(t.Context())
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Status != http.StatusBadGateway || calls.Load() != 4 ||
		renewals != 1 || refusal.attempts != 4 {
		t.Fatalf("got %v after %d requests and %d renewals", err, calls.Load(), renewals)
	}
}

// Cancellation ends the wait at once, and the deadline of the caller is
// never exceeded by a wait.
func TestRepetitionRespectsTheCaller(t *testing.T) {
	delays := transientDelays
	transientDelays = []time.Duration{time.Hour, time.Hour}
	t.Cleanup(func() { transientDelays = delays })
	var calls atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	started := time.Now()
	if _, err := c.Devices(ctx); err == nil || calls.Load() != 1 || time.Since(started) > 10*time.Second {
		t.Fatalf("budget: got %v after %d requests", err, calls.Load())
	}

	transientDelays = []time.Duration{20 * time.Second, 20 * time.Second}
	budget := transientBudget
	transientBudget = time.Minute
	t.Cleanup(func() { transientBudget = budget })
	ctx, cancel = context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	started = time.Now()
	if _, err := c.Devices(ctx); err == nil || time.Since(started) > 10*time.Second {
		t.Fatalf("cancellation: got %v", err)
	}

	ctx, cancel = context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	calls.Store(0)
	started = time.Now()
	if _, err := c.Devices(ctx); err == nil || calls.Load() != 1 || time.Since(started) > time.Second {
		t.Fatalf("deadline: got %v after %d requests", err, calls.Load())
	}
}
