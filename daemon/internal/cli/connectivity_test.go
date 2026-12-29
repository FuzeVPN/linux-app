// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// closedAPI points the API at a port where nothing listens: every request
// fails at the transport level.
func closedAPI(t *testing.T) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + listener.Addr().String()
	listener.Close()
	previous := apiBaseURL
	apiBaseURL = closed
	t.Cleanup(func() { apiBaseURL = previous })
}

// connectivityAnswer answers system.connectivity with state, or with
// not_implemented (a service that predates it) when state is empty, and
// counts the calls.
type connectivityAnswer struct {
	mu    sync.Mutex
	state string
	calls int
}

func (c *connectivityAnswer) install(d *fakeDaemon) {
	d.handle("system.connectivity", func(json.RawMessage) (any, *ipc.Error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.calls++
		if c.state == "" {
			return nil, &ipc.Error{Code: "not_implemented", Message: "unknown method"}
		}
		return map[string]string{"state": c.state}, nil
	})
}

func (c *connectivityAnswer) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// After an API transport failure the command asks the service whether the
// computer is online: offline says so, online says the API seems blocked,
// and any other answer (an older service included) keeps the old message.
func TestAPITransportFailureTellsOfflineFromBlocked(t *testing.T) {
	closedAPI(t)
	const offline = "This computer is not connected to the Internet."
	cases := []struct {
		state string
		want  string
	}{
		{"offline", offline},
		{"online", apiBlockedMessage},
		{"captivePortal", "The FuzeVPN API cannot be reached: "},
		{"unknown", "The FuzeVPN API cannot be reached: "},
		{"", "The FuzeVPN API cannot be reached: "},
	}
	for _, c := range cases {
		d, app := startFakeDaemon(t)
		probe := &portalProbe{}
		probe.install(d)
		connectivity := &connectivityAnswer{state: c.state}
		connectivity.install(d)
		if status := app.Run([]string{"locations"}); status != 1 {
			t.Fatalf("%q: exit %d", c.state, status)
		}
		got := errOut(app)
		if !strings.Contains(got, c.want) {
			t.Errorf("%q: got %q, want %q", c.state, got, c.want)
		}
		// The cause of the failure stays in every message.
		if c.state != "offline" && !strings.Contains(got, "dial tcp") {
			t.Errorf("%q: cause missing from %q", c.state, got)
		}
		if c.state != "online" && strings.Contains(got, "although the Internet connection works") {
			t.Errorf("%q: blocked message in %q", c.state, got)
		}
		if probe.count() != 1 || connectivity.count() != 1 {
			t.Errorf("%q: %d portal probes and %d connectivity checks, want 1 and 1", c.state, probe.count(), connectivity.count())
		}
	}

	// The service found the computer offline itself (marked resolution
	// under a protection): no other question.
	d, app := startFakeDaemon(t)
	probe := &portalProbe{answer: &ipc.Error{Code: "network_unavailable", Message: "This computer is not connected to the Internet."}}
	probe.install(d)
	connectivity := &connectivityAnswer{state: "online"}
	connectivity.install(d)
	if status := app.Run([]string{"locations"}); status != 1 || !strings.Contains(errOut(app), offline) {
		t.Errorf("offline service: exit %d, %q", status, errOut(app))
	}
	if connectivity.count() != 0 {
		t.Errorf("%d connectivity checks after the service said offline", connectivity.count())
	}
	// A refusal of the service that says offline gets the same message.
	if got := describe(&ipc.Error{Code: "network_unavailable"}); got != offline {
		t.Errorf("network_unavailable: %q", got)
	}
}

// An answer cut on its way is a failure of the network, diagnosed as such. An
// API that answered 503 first is not unreachable, whatever cut the attempts
// that followed.
func TestCutAnswersAndServerFailuresAreToldApart(t *testing.T) {
	for _, tc := range []struct {
		name         string
		refusedFirst bool
		want, never  string
		probes       int
	}{
		{"answers cut", false, apiBlockedMessage, "FuzeVPN API error", 1},
		{"refused, then cut", true, "FuzeVPN API error: HTTP 503 while listing locations, after 3 attempts", "cannot be reached", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := startFakeDaemon(t)
			probe := &portalProbe{}
			probe.install(d)
			(&connectivityAnswer{state: "online"}).install(d)
			var calls atomic.Int32
			startAPI(t, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
				w.Header().Set("Connection", "close")
				if calls.Add(1) == 1 && tc.refusedFirst {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Content-Length", "500")
				_, _ = w.Write([]byte(`{"locations":[`))
			})
			code := app.Run([]string{"locations"})
			said := errOut(app)
			if code != 1 || calls.Load() != 3 || !strings.Contains(said, tc.want) || strings.Contains(said, tc.never) || probe.count() != tc.probes {
				t.Fatalf("exit %d after %d requests and %d probes: %q", code, calls.Load(), probe.count(), said)
			}
		})
	}
}

// Online, a TLS failure (a wrong clock, an intercepting proxy) keeps its
// cause next to the blocked message: the network is not always to blame.
func TestBlockedMessageKeepsTheCause(t *testing.T) {
	cause := &url.Error{Op: "Get", URL: "https://api.example.test/v1/locations", Err: x509.CertificateInvalidError{Reason: x509.Expired, Detail: "current time is before the validity"}}
	got := describe(&apiUnreachable{err: cause, connectivity: "online"})
	if !strings.HasPrefix(got, apiBlockedMessage) || !strings.Contains(got, "expired or not yet valid: check the date and time") {
		t.Fatalf("message %q", got)
	}
	// A cause that is not a certificate keeps its own text.
	reset := &url.Error{Op: "Get", URL: "https://api.example.test/v1/locations", Err: errors.New("connection reset by peer")}
	if got := describe(&apiUnreachable{err: reset, connectivity: "online"}); !strings.Contains(got, "connection reset by peer") {
		t.Fatalf("message %q", got)
	}
}

// F-31: whoever intercepts the connection to the API chooses the names of
// the certificate it presents, and the text of the error quotes them. No
// part of them reaches the terminal: neither an escape sequence, nor a
// printable name that reads as the outcome of the command.
func TestDescribePrintsNothingAnInterceptingCertificateChose(t *testing.T) {
	const fake = "Connected to Paris."
	hostile := "\x1b[2K\r" + fake + "\x07\x1b]52;c;ZXZpbA==\x07"
	certificate := &x509.Certificate{DNSNames: []string{hostile}, Subject: pkix.Name{CommonName: hostile}}
	wrap := func(cause error) error {
		return &url.Error{Op: "Get", URL: "https://api.example.test/v1/me",
			Err: &tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{certificate}, Err: cause}}
	}
	hostname := x509.HostnameError{Certificate: certificate, Host: "api.example.test"}
	if text := wrap(hostname).Error(); !strings.Contains(text, fake) || !strings.Contains(text, "\x1b") {
		t.Fatalf("the error does not quote the certificate: this test proves nothing (%q)", text)
	}
	causes := map[string]error{
		certificateHostCause:      hostname,
		certificateAuthorityCause: x509.UnknownAuthorityError{Cert: certificate},
		certificateInvalidCause:   x509.CertificateInvalidError{Cert: certificate, Reason: x509.CANotAuthorizedForThisName, Detail: hostile},
		certificateExpiredCause:   x509.CertificateInvalidError{Cert: certificate, Reason: x509.Expired, Detail: hostile},
	}
	for want, cause := range causes {
		for name, err := range map[string]error{
			"bare":      wrap(cause),
			"diagnosed": &apiUnreachable{err: wrap(cause)},
			"blocked":   &apiUnreachable{err: wrap(cause), connectivity: "online"},
			"silent":    &apiUnreachable{err: wrap(cause), connectivity: "noAnswer"},
			"renewal":   renewalFailure(wrap(cause)),
		} {
			got := describe(err)
			if strings.Contains(got, fake) || strings.ContainsAny(got, "\x1b\x07\r\n") || !strings.Contains(got, want) {
				t.Errorf("%s, %T: %q, want %q and nothing of the certificate", name, cause, got, want)
			}
		}
	}
	// A verification failure of a kind not listed says nothing of the
	// certificate either.
	if got := describe(wrap(errors.New("x509: " + hostile))); strings.Contains(got, fake) || !strings.Contains(got, certificateInvalidCause) {
		t.Errorf("unlisted verification failure: %q", got)
	}
	// Any other transport error loses what a terminal would interpret.
	other := &url.Error{Op: "Get", URL: "https://api.example.test/v1/me", Err: errors.New("tls: \x1b[31mbad\x1b[0m record\r\nConnected")}
	if got := describe(other); strings.ContainsAny(got, "\x1b\r\n") || !strings.Contains(got, "bad") {
		t.Errorf("unlisted transport error: %q", got)
	}
	// So does a message of the service, and nothing is unbounded.
	if got := describe(&ipc.Error{Code: "some_code", Message: "odd\x1b[2J message"}); strings.Contains(got, "\x1b") || !strings.Contains(got, "(some_code)") {
		t.Errorf("service message: %q", got)
	}
	if n := len([]rune(describe(errors.New(strings.Repeat("a", 5000))))); n > describeLimit+10 {
		t.Errorf("unbounded message: %d characters", n)
	}
}

// Report the connectivity result without ever starting OpenVPN in auto.
// A silent probe on a network with a link and route does not prove offline.
func TestConnectStopsWhenOffline(t *testing.T) {
	interceptingAPI(t)
	for _, state := range []string{"offline", "online", "noAnswer"} {
		probe := &portalProbe{}
		d, app := connectingDaemon(t, probe)
		(&connectivityAnswer{state: state}).install(d)
		if status := app.Run([]string{"connect", "paris", "--protocol", "auto"}); status != 1 {
			t.Fatalf("%s: exit %d", state, status)
		}
		got := errOut(app)
		if d.called("openvpn.isAvailable") || d.called("openvpn.prepareConnection") || strings.Contains(got, "trying OpenVPN") {
			t.Errorf("%s: automatic OpenVPN attempt: %q", state, got)
		}
		switch state {
		case "offline":
			if !strings.Contains(got, "This computer is not connected to the Internet.") {
				t.Errorf("offline: %q", got)
			}
		case "online":
			if !strings.Contains(got, apiBlockedMessage) {
				t.Errorf("online: %q", got)
			}
		case "noAnswer":
			if !strings.Contains(got, apiSilentMessage) ||
				strings.Contains(got, "not connected to the Internet") {
				t.Errorf("no answer: %q", got)
			}
		}
	}
	// A state this version does not know keeps the messages of before.
	d, app := startFakeDaemon(t)
	(&connectivityAnswer{state: "somethingNew"}).install(d)
	if got := app.connectivity(context.Background()); got != "" {
		t.Errorf("unknown state kept: %q", got)
	}
}

// The Stealth preference of the interface is kept, can be set, and connect
// refuses it clearly before arming anything or asking the API.
func TestStealthPreferenceIsKeptAndRefused(t *testing.T) {
	const refusal = "Stealth mode is available in the FuzeVPN app; the command line does not support it yet."
	fake := startAPI(t, func(_ http.ResponseWriter, r *http.Request, _ map[string]string) {
		t.Errorf("API asked: %s", r.URL)
	})

	d, app := startFakeDaemon(t)
	d.set("access_token", "classic-session")
	d.set("vpn_protocol", "stealth")
	if got, err := app.protocolPreference(context.Background()); err != nil || got != "stealth" {
		t.Fatalf("preference = %q, error = %v", got, err)
	}
	if status := app.Run([]string{"connect", "paris"}); status != 1 || !strings.Contains(errOut(app), refusal) {
		t.Errorf("stored stealth: exit %d, %q", status, errOut(app))
	}

	d, app = startFakeDaemon(t)
	d.set("access_token", "classic-session")
	if status := app.Run([]string{"connect", "paris", "--protocol", "stealth"}); status != 2 || !strings.Contains(errOut(app), refusal) {
		t.Errorf("--protocol stealth: exit %d, %q", status, errOut(app))
	}
	if d.called("wireguard.prepareConnection") || d.called("openvpn.isAvailable") {
		t.Error("connection prepared for stealth")
	}
	if seen := fake.seen(); len(seen) != 0 {
		t.Errorf("API requests: %v", seen)
	}

	// set protocol stores it, and settings shows it.
	d, app = startFakeDaemon(t)
	if status := app.Run([]string{"set", "protocol", "stealth"}); status != 0 {
		t.Fatalf("set protocol stealth: exit %d, %q", status, errOut(app))
	}
	if got := d.get("vpn_protocol"); got != "stealth" {
		t.Fatalf("vpn_protocol = %q", got)
	}
	d.handle("system.status", statusWith(nil, nil))
	if err := app.settings(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out(app), "protocol") || !strings.Contains(out(app), "stealth") {
		t.Errorf("settings:\n%s", out(app))
	}
	if status := app.Run([]string{"set", "protocol", "furtif"}); status != 2 || !strings.Contains(errOut(app), "auto, wireguard, openvpn, stealth or amneziawg") {
		t.Errorf("unknown protocol: exit %d, %q", status, errOut(app))
	}
	if !strings.Contains(usage, "--protocol auto|wireguard|openvpn|stealth|amneziawg") || !strings.Contains(usage, "protocol auto|wireguard|openvpn|stealth|amneziawg") {
		t.Error("usage does not name stealth")
	}
}

// Saving a protocol that connect refuses says so, and the refusal of the
// saved one tells how to connect. An explicit choice needs no such advice.
func TestUnsupportedSavedProtocolComesWithARemedy(t *testing.T) {
	const remedy = "Use fuzevpn connect --protocol wireguard, or change the saved protocol with: fuzevpn set protocol auto\n"
	for protocol, refusal := range map[string]error{"stealth": errStealthUnsupported, "amneziawg": errAmneziaWGUnsupported} {
		_, app := startFakeDaemon(t)
		want := "protocol set to " + protocol + ". Only the FuzeVPN app can use it: fuzevpn connect will refuse it. " + remedy
		if code := app.Run([]string{"set", "protocol", protocol}); code != 0 || out(app) != want {
			t.Errorf("set %s: exit %d, %q", protocol, code, out(app))
		}
		if code := app.Run([]string{"connect", "paris"}); code != 1 || !strings.HasSuffix(errOut(app), "Error: "+refusal.Error()+" This is the saved protocol. "+remedy) {
			t.Errorf("saved %s: exit %d, %q", protocol, code, errOut(app))
		}
		app.Err.(*strings.Builder).Reset()
		if code := app.Run([]string{"connect", "paris", "--protocol", protocol}); code != 2 || errOut(app) != "Error: "+refusal.Error()+"\n" {
			t.Errorf("explicit %s: exit %d, %q", protocol, code, errOut(app))
		}
	}
	for _, protocol := range []string{"auto", "wireguard", "openvpn"} {
		_, app := startFakeDaemon(t)
		if app.Run([]string{"set", "protocol", protocol}); out(app) != "protocol set to "+protocol+". It applies to the next connection.\n" {
			t.Errorf("set %s: %q", protocol, out(app))
		}
	}
}

// The AmneziaWG preference of the interface is kept, can be set, and
// connect refuses it clearly before arming anything or asking the API.
func TestAmneziaWGPreferenceIsKeptAndRefused(t *testing.T) {
	const refusal = "AmneziaWG is available in the FuzeVPN app; the command line does not support it yet."
	fake := startAPI(t, func(_ http.ResponseWriter, r *http.Request, _ map[string]string) {
		t.Errorf("API asked: %s", r.URL)
	})

	d, app := startFakeDaemon(t)
	d.set("access_token", "classic-session")
	d.set("vpn_protocol", "amneziawg")
	if got, err := app.protocolPreference(context.Background()); err != nil || got != "amneziawg" {
		t.Fatalf("preference = %q, error = %v", got, err)
	}
	if status := app.Run([]string{"connect", "paris"}); status != 1 || !strings.Contains(errOut(app), refusal) {
		t.Errorf("stored amneziawg: exit %d, %q", status, errOut(app))
	}

	d, app = startFakeDaemon(t)
	d.set("access_token", "classic-session")
	if status := app.Run([]string{"connect", "paris", "--protocol", "amneziawg"}); status != 2 || !strings.Contains(errOut(app), refusal) {
		t.Errorf("--protocol amneziawg: exit %d, %q", status, errOut(app))
	}
	if d.called("wireguard.prepareConnection") || d.called("openvpn.isAvailable") {
		t.Error("connection prepared for amneziawg")
	}
	if seen := fake.seen(); len(seen) != 0 {
		t.Errorf("API requests: %v", seen)
	}

	d, app = startFakeDaemon(t)
	if status := app.Run([]string{"set", "protocol", "amneziawg"}); status != 0 {
		t.Fatalf("set protocol amneziawg: exit %d, %q", status, errOut(app))
	}
	if got := d.get("vpn_protocol"); got != "amneziawg" {
		t.Fatalf("vpn_protocol = %q", got)
	}
}

// status names a WireGuard tunnel that goes through the Stealth engine, or
// runs on the AmneziaWG one.
func TestStatusNamesTheStealthTransport(t *testing.T) {
	for transport, want := range map[string]string{"stealth": "wireguard (stealth)", "amneziawg": "wireguard (amneziawg)", "direct": "wireguard", "": "wireguard"} {
		d, app := startFakeDaemon(t)
		tunnel := map[string]any{"protocol": "wireguard", "interface": "fuzevpn-wg", "connected": true}
		if transport != "" {
			tunnel["transport"] = transport
		}
		d.handle("system.status", statusWith(map[string]any{"protocol": "wireguard", "phase": "connected", "killSwitch": true, "enforced": true}, tunnel))
		d.handle("wireguard.networkProtectionStatus", func(json.RawMessage) (any, *ipc.Error) {
			return map[string]any{"active": true, "phase": "connected"}, nil
		})
		if err := app.status(context.Background()); err != nil {
			t.Fatal(err)
		}
		var line string
		for _, l := range strings.Split(out(app), "\n") {
			if strings.HasPrefix(l, "Protocol:") {
				line = strings.TrimSpace(strings.TrimPrefix(l, "Protocol:"))
			}
		}
		if line != want {
			t.Errorf("transport %q: protocol %q, want %q", transport, line, want)
		}
	}
}
