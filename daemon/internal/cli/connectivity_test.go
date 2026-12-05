// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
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

// Online, a TLS failure (a wrong clock, an intercepting proxy) keeps its
// cause next to the blocked message: the network is not always to blame.
func TestBlockedMessageKeepsTheCause(t *testing.T) {
	cause := &url.Error{Op: "Get", URL: "https://api.example.test/v1/locations", Err: x509.CertificateInvalidError{Reason: x509.Expired, Detail: "current time is before the validity"}}
	got := describe(&apiUnreachable{err: cause, connectivity: "online"})
	if !strings.HasPrefix(got, apiBlockedMessage) || !strings.Contains(got, "x509: certificate has expired or is not yet valid") {
		t.Fatalf("message %q", got)
	}
}

// Offline, the connection stops after WireGuard: OpenVPN needs the same
// network. Online, OpenVPN is still tried once and the API is named as
// blocked.
func TestConnectStopsWhenOffline(t *testing.T) {
	interceptingAPI(t)
	for _, state := range []string{"offline", "online"} {
		probe := &portalProbe{}
		d, app := connectingDaemon(t, probe)
		(&connectivityAnswer{state: state}).install(d)
		if status := app.Run([]string{"connect", "paris", "--protocol", "auto"}); status != 1 {
			t.Fatalf("%s: exit %d", state, status)
		}
		got := errOut(app)
		tried := d.called("openvpn.prepareConnection")
		switch state {
		case "offline":
			if tried || strings.Contains(got, "trying OpenVPN") || !strings.Contains(got, "This computer is not connected to the Internet.") {
				t.Errorf("offline: OpenVPN tried %v, %q", tried, got)
			}
		case "online":
			if !tried || !strings.Contains(got, "trying OpenVPN once") || !strings.Contains(got, apiBlockedMessage) {
				t.Errorf("online: OpenVPN tried %v, %q", tried, got)
			}
		}
	}
	if !otherProtocolCannotHelp(errNetworkUnavailable) {
		t.Error("network_unavailable lets the other protocol be tried")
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
	if got := app.protocolPreference(context.Background()); got != "stealth" {
		t.Fatalf("preference = %q", got)
	}
	if status := app.Run([]string{"connect", "paris"}); status != 1 || !strings.Contains(errOut(app), refusal) {
		t.Errorf("stored stealth: exit %d, %q", status, errOut(app))
	}

	d, app = startFakeDaemon(t)
	d.set("access_token", "classic-session")
	if status := app.Run([]string{"connect", "paris", "--protocol", "stealth"}); status != 1 || !strings.Contains(errOut(app), refusal) {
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
	if err := app.settings(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out(app), "protocol") || !strings.Contains(out(app), "stealth") {
		t.Errorf("settings:\n%s", out(app))
	}
	if status := app.Run([]string{"set", "protocol", "furtif"}); status != 1 || !strings.Contains(errOut(app), "auto, wireguard, openvpn or stealth") {
		t.Errorf("unknown protocol: exit %d, %q", status, errOut(app))
	}
	if !strings.Contains(usage, "--protocol auto|wireguard|openvpn|stealth") || !strings.Contains(usage, "protocol auto|wireguard|openvpn|stealth") {
		t.Error("usage does not name stealth")
	}
}

// status names a WireGuard tunnel that goes through the Stealth engine.
func TestStatusNamesTheStealthTransport(t *testing.T) {
	for transport, want := range map[string]string{"stealth": "wireguard (stealth)", "direct": "wireguard", "": "wireguard"} {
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
