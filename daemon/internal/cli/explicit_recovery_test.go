// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// CLI-247, CLI-211 and CLI-223 run in this order on one logical device.
// Neither a failed offline request nor a previous explicit choice should
// select another device or override the stored preference.
func TestExplicitConnectionsRecoverAfterOfflineAttempt(t *testing.T) {
	d, app := connectingDaemon(t, &portalProbe{})
	d.set("vpn_protocol", "auto")
	d.set("current_device_id", "dev-1")
	d.set("amneziawg_profile", "cached")
	d.set("selected_location", dualStackLocation.ID)
	d.handle("system.status", statusWith(nil, nil))
	d.handle("wireguard.disconnectAll", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
	(&connectivityAnswer{state: "offline"}).install(d)
	closedAPI(t)
	if code := app.Run([]string{"connect", dualStackLocation.ID}); code != 1 ||
		!strings.Contains(errOut(app), "not connected to the Internet") ||
		d.called("wireguard.prepareConnection") || d.called("openvpn.prepareConnection") {
		t.Fatalf("offline: exit %d, %q", code, errOut(app))
	}
	if app.Run([]string{"disconnect"}) != 0 {
		t.Fatal("disconnect after offline attempt failed")
	}
	assertSharedDeviceIntact(t, d)

	// A two-word city and an unambiguous country exercise CLI-214 and
	// CLI-216 even when the real device cannot move to such a location.
	location := dualStackLocation
	location.City, location.DisplayName = "Le Havre", "Le Havre"
	startAPI(t, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/me":
			_ = json.NewEncoder(w).Encode(api.Profile{UserID: "u1"})
		case "GET /v1/locations":
			_ = json.NewEncoder(w).Encode(map[string]any{"locations": []api.Location{location}})
		case "GET /v1/devices":
			sharedDeviceList(w, dualStackLocation.ID, true)
		case "POST /v1/devices/dev-1/profiles/wireguard":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1", Address: "10.1.1.2/32"})
		case "POST /v1/devices/dev-1/profiles/openvpn":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(issued("cert", longValidity).body)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	})
	connect := func(args json.RawMessage) (any, *ipc.Error) {
		var opt struct {
			ExpectedDeviceID string
			KillSwitch       bool
			DNSProtection    bool
		}
		if json.Unmarshal(args, &opt) != nil || opt.ExpectedDeviceID != "dev-1" || !opt.KillSwitch || !opt.DNSProtection {
			t.Error("device binding or default protections lost")
		}
		return nil, nil
	}
	var wgCalls, ovpnCalls atomic.Int32
	d.handle("wireguard.connect", func(args json.RawMessage) (any, *ipc.Error) {
		wgCalls.Add(1)
		return connect(args)
	})
	d.handle("openvpn.getOrCreateCsr", func(json.RawMessage) (any, *ipc.Error) { return "csr", nil })
	d.handle("openvpn.importAndConnect", func(args json.RawMessage) (any, *ipc.Error) {
		ovpnCalls.Add(1)
		return connect(args)
	})
	for _, args := range [][]string{
		{"connect", location.ID, "--protocol", "wireguard"},
		{"connect", "fr"},
		{"connect", "le", "havre"},
		{"connect", location.ID, "--protocol", "openvpn"},
	} {
		app.Out, app.Err = &strings.Builder{}, &strings.Builder{}
		code := app.Run(args)
		wg, ovpn := wgCalls.Swap(0), ovpnCalls.Swap(0)
		if code != 0 || !strings.Contains(out(app), "Connected to Le Havre.") || errOut(app) != "" ||
			wg+ovpn != 1 || (ovpn == 1) != (args[len(args)-1] == "openvpn") {
			t.Fatalf("%v: exit %d, WG=%d, OpenVPN=%d, stdout=%q, stderr=%q", args, code, wg, ovpn, out(app), errOut(app))
		}
		if app.Run([]string{"disconnect"}) != 0 || d.get("vpn_protocol") != "auto" ||
			d.get("selected_location") != dualStackLocation.ID {
			t.Fatalf("unexpected state after %v", args)
		}
		assertSharedDeviceIntact(t, d)
	}
}

// A transient response does not authorize another write after a concurrent
// disconnect, or after the GUI has bound this computer to another device.
func TestTransientRetryRequiresCurrentAttempt(t *testing.T) {
	for _, change := range []string{"stop", "binding"} {
		t.Run(change, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			var stopped atomic.Bool
			d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
				generation := "current"
				if stopped.Load() {
					generation = "stopped"
				}
				return map[string]string{"stopGeneration": generation}, nil
			})
			d.handle("wireguard.prepareConnection", func(json.RawMessage) (any, *ipc.Error) {
				return map[string]string{"stopGeneration": "current"}, nil
			})
			var posts atomic.Int32
			connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/devices":
					if change == "stop" {
						legacyDeviceList(w, "dev-1")
					} else {
						sharedDeviceList(w, dualStackLocation.ID, true)
					}
					return
				case "POST /v1/devices":
					stopped.Store(true)
				case "POST /v1/devices/dev-1/profiles/wireguard":
					d.set("current_device_id", "dev-2")
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				posts.Add(1)
				w.WriteHeader(http.StatusBadGateway)
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", "wireguard"})
			if posts.Load() != 1 || d.called("wireguard.connect") ||
				(change == "stop" && !hasServiceCode(err, "operation_cancelled")) ||
				(change == "binding" && !errors.Is(err, errDeviceChanged)) {
				t.Fatalf("obsolete attempt: %v after %d POSTs", err, posts.Load())
			}
		})
	}
}

// HTTP 500 after "Connecting to" can come from several requests. Name
// the failing operation, without logging any part of the private URL.
// Requests whose replay returns the same record are tried three times; the
// OpenVPN profile, which the API counts, is never sent again.
func TestExplicitConnectionServerFailureStage(t *testing.T) {
	for _, tc := range []struct {
		protocol, fail, want string
		attempts             int
	}{
		{"wireguard", "GET /v1/devices", "listing devices", 3},
		{"wireguard", "POST /v1/devices", "registering the device", 3},
		{"wireguard", "POST /v1/devices/dev-1/profiles/wireguard", "requesting the WireGuard profile", 3},
		{"openvpn", "POST /v1/devices/dev-1/profiles/openvpn", "requesting the OpenVPN profile", 1},
	} {
		t.Run(tc.want, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			d.handle("openvpn.getOrCreateCsr", func(json.RawMessage) (any, *ipc.Error) { return "private-csr", nil })
			fake := connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method+" "+r.URL.Path == tc.fail {
					w.WriteHeader(http.StatusInternalServerError)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "internal_error", "detail": "private text"})
					return
				}
				if r.Method == "GET" && r.URL.Path == "/v1/devices" {
					if tc.fail == "POST /v1/devices" {
						legacyDeviceList(w, "dev-1")
					} else {
						sharedDeviceList(w, dualStackLocation.ID, true)
					}
					return
				}
				t.Errorf("unexpected request %s %s", r.Method, r.URL)
				http.NotFound(w, r)
			})
			code := app.Run([]string{"connect", dualStackLocation.ID, "--protocol", tc.protocol})
			got := errOut(app)
			if code != 1 || !strings.Contains(got, "HTTP 500") || !strings.Contains(got, tc.want) ||
				strings.Contains(got, "dev-1") || strings.Contains(got, "private") ||
				!strings.Contains(got, "kill switch keeps blocking") {
				t.Fatalf("exit %d, stderr=%q", code, got)
			}
			failed := 0
			for _, request := range fake.seen() {
				if strings.HasPrefix(request, tc.fail+" ") {
					failed++
				}
			}
			if failed != tc.attempts || (tc.attempts > 1) != strings.Contains(got, "after 3 attempts") {
				t.Fatalf("%d attempts, stderr=%q", failed, got)
			}
			if d.get("current_device_id") != "dev-1" ||
				d.called("wireguard.connect") || d.called("openvpn.importAndConnect") || d.called("wireguard.disconnectAll") {
				t.Fatalf("unexpected operation after refusal: %v", fake.seen())
			}
		})
	}
}

// A maintenance delay above the retry threshold must reach the user, even
// if the API returned no machine-readable code.
func TestExplicitConnectionReportsLongRetryAfter(t *testing.T) {
	d, app := connectingDaemon(t, &portalProbe{})
	var calls atomic.Int32
	connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "90")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	code := app.Run([]string{"connect", dualStackLocation.ID, "--protocol", "wireguard"})
	got := errOut(app)
	if code != 1 || calls.Load() != 1 || d.called("wireguard.connect") ||
		!strings.Contains(got, "HTTP 503 while registering the device") || !strings.Contains(got, "Retry in 90 s.") {
		t.Fatalf("exit %d, %d requests, stderr=%q", code, calls.Load(), got)
	}
}

// CLI-214 on Debian and CLI-221 on Rocky failed on a single HTTP 500 to the
// WireGuard profile request of the shared device, and M4 on Rocky on an API
// connection that failed once right after the protection was armed. Each
// passed when the bench tried again. The command now repeats these
// requests itself: the connection succeeds on the same device, with one
// profile attached and no portal diagnosis.
func TestConnectionSurvivesOneTransientAPIFailure(t *testing.T) {
	for _, fail := range []string{"POST /v1/devices/dev-1/profiles/wireguard", "GET /v1/devices"} {
		t.Run(fail, func(t *testing.T) {
			probe := &portalProbe{}
			d, app := connectingDaemon(t, probe)
			d.set("current_device_id", "dev-1")
			d.set("amneziawg_profile", "cached")
			d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			var failed atomic.Bool
			fake := connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				route := r.Method + " " + r.URL.Path
				if route == fail && failed.CompareAndSwap(false, true) {
					if route == "GET /v1/devices" {
						// The connection closes before any answer.
						if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
							conn.Close()
						}
						return
					}
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				switch route {
				case "GET /v1/devices":
					sharedDeviceList(w, dualStackLocation.ID, true)
				case "POST /v1/devices/dev-1/profiles/wireguard":
					_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1", Address: "10.1.1.2/32"})
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			})
			code := app.Run([]string{"connect", dualStackLocation.ID, "--protocol", "wireguard"})
			if code != 0 || !strings.Contains(out(app), "Connected to") || errOut(app) != "" ||
				!failed.Load() || probe.count() != 0 || !d.called("wireguard.connect") {
				t.Fatalf("exit %d, stdout=%q, stderr=%q, requests %v", code, out(app), errOut(app), fake.seen())
			}
			assertSharedDeviceIntact(t, d)
		})
	}
}
