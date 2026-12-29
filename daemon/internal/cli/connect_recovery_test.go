// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// Exercise the command, the local service and HTTP together.
func connectionAPI(t *testing.T, answer http.HandlerFunc) *fakeAPI {
	t.Helper()
	return startAPI(t, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		switch r.URL.Path {
		case "/v1/me":
			_ = json.NewEncoder(w).Encode(api.Profile{UserID: "u1"})
		case "/v1/locations":
			_ = json.NewEncoder(w).Encode(map[string]any{"locations": []api.Location{dualStackLocation}})
		default:
			answer(w, r)
		}
	})
}

func TestConnectRequiresConfirmedChoices(t *testing.T) {
	for _, key := range []string{"vpn_protocol", "selected_location"} {
		t.Run(key, func(t *testing.T) {
			d, app := startFakeDaemon(t)
			d.handle("store.read", func(raw json.RawMessage) (any, *ipc.Error) {
				var arg struct{ Key string }
				_ = json.Unmarshal(raw, &arg)
				if arg.Key == key {
					return nil, &ipc.Error{Code: "broker_busy"}
				}
				return nil, nil
			})
			if err := app.connect(t.Context(), nil); !hasServiceCode(err, "broker_busy") {
				t.Fatalf("read %s: %v", key, err)
			}
			if d.called("wireguard.prepareConnection") || d.called("store.write") {
				t.Fatal("an unreadable choice was replaced")
			}
		})
	}
	d, app := startFakeDaemon(t)
	if protocol, err := app.protocolPreference(t.Context()); err != nil || protocol != "auto" {
		t.Fatalf("first run: %s %v", protocol, err)
	}
	d.set("vpn_protocol", "unknown")
	if _, err := app.protocolPreference(t.Context()); err == nil {
		t.Fatal("unknown protocol treated as the default")
	}
}

func TestConnectRejectsEmptyQueriesBeforeReadingTheStore(t *testing.T) {
	for _, args := range [][]string{{""}, {"  "}, {"--protocol="}, {"paris", "--protocol", ""}} {
		d, app := startFakeDaemon(t)
		if err := app.connect(t.Context(), args); err == nil || d.called("store.read") || d.called("system.status") {
			t.Errorf("args %q: err=%v, read store=%v, status=%v", args, err, d.called("store.read"), d.called("system.status"))
		}
	}
	if _, ok := matchLocation([]api.Location{dualStackLocation}, "  ", nil); ok {
		t.Fatal("empty search matched a location")
	}
}

func TestConnectDistinguishesStoredIDsFromExplicitQueries(t *testing.T) {
	for _, c := range []struct {
		saved string
		args  []string
		ok    bool
	}{
		{"fr-par-0", nil, false},
		{"FR-PAR-01", nil, false},
		{"Paris", nil, false},
		{"fr-par-01", nil, true},
		{"fr-par-0", []string{"fr-par-0"}, true},
	} {
		t.Run(fmt.Sprint(c.saved, c.args), func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("selected_location", c.saved)
			d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				if !c.ok || r.URL.Path != "/v1/devices" {
					t.Errorf("unexpected request %s", r.URL)
				}
				_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1"})
			})
			err := app.connect(t.Context(), c.args)
			if (err == nil) != c.ok || d.called("wireguard.connect") != c.ok {
				t.Fatalf("connect: %v, want success=%v", err, c.ok)
			}
			if !c.ok && (d.called("wireguard.prepareConnection") || d.get("selected_location") != c.saved) {
				t.Fatal("prepared a connection or replaced a retired ID")
			}
		})
	}
}

func TestConnectStopsAfterCommonFailure(t *testing.T) {
	for _, failure := range []string{"operation_cancelled", "storage_failure", "rate_limited", "device_identity_revoked"} {
		t.Run(failure, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) {
				return nil, &ipc.Error{Code: "operation_cancelled"}
			})
			d.handle("wireguard.recreateIdentityForAccount", func(json.RawMessage) (any, *ipc.Error) {
				return nil, nil
			})
			if failure == "storage_failure" {
				d.handle("store.compareAndSet", func(raw json.RawMessage) (any, *ipc.Error) {
					var arg struct{ Key string }
					_ = json.Unmarshal(raw, &arg)
					if arg.Key == "current_device_id" {
						return nil, &ipc.Error{Code: "storage_failure"}
					}
					return nil, nil
				})
			}
			var posts atomic.Int32
			connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/v1/devices" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				posts.Add(1)
				switch failure {
				case "rate_limited":
					w.Header().Set("Retry-After", "90")
					w.WriteHeader(http.StatusTooManyRequests)
				case "device_identity_revoked":
					w.WriteHeader(http.StatusConflict)
				default:
					_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1"})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"error": failure})
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", "auto"})
			if !hasServiceCode(err, failure) && !api.IsCode(err, failure) {
				t.Fatalf("failure replaced: %v", err)
			}
			if failure == "rate_limited" && !strings.Contains(describe(err), "Retry in 90 s.") {
				t.Fatalf("expected delay, got %q", describe(err))
			}
			want := int32(1)
			if failure == "device_identity_revoked" {
				want = 2
			}
			if posts.Load() != want || d.called("openvpn.prepareConnection") || d.called("wireguard.connect") != (failure == "operation_cancelled") {
				t.Fatalf("registrations=%d, WireGuard=%v, OpenVPN=%v", posts.Load(), d.called("wireguard.connect"), d.called("openvpn.prepareConnection"))
			}
		})
	}
}

func TestTruncatedRateLimitStopsAutomaticFallback(t *testing.T) {
	d, app := connectingDaemon(t, &portalProbe{})
	var posts atomic.Int32
	connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/devices" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		posts.Add(1)
		w.Header().Set("Retry-After", "90")
		w.Header().Set("Content-Length", "64")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate`))
	})
	err := app.connect(t.Context(), []string{"paris", "--protocol", "auto"})
	var refusal *api.Error
	if !errors.As(err, &refusal) || refusal.Status != http.StatusTooManyRequests || !refusal.HasRetryAfter ||
		refusal.RetryAfter != 90*time.Second || !strings.Contains(describe(err), "Retry in 90 s.") {
		t.Fatalf("lost rate limit: %v", err)
	}
	if posts.Load() != 1 || d.called("openvpn.prepareConnection") {
		t.Fatalf("registrations=%d, OpenVPN=%v", posts.Load(), d.called("openvpn.prepareConnection"))
	}
}

func TestRegistrationRefusalIsNotRetriedWithOpenVPN(t *testing.T) {
	for _, tc := range []struct {
		status     int
		body, code string
		short      bool
	}{
		{409, `{"error":"device_exists"}`, "device_exists", false},
		{409, `{"error":"manual_configuration_managed"}`, "manual_configuration_managed", false},
		{409, `{"error":"location_migration_pending"}`, "location_migration_pending", false},
		{409, `{"error":"location_migration_blocked"}`, "location_migration_blocked", false},
		{409, `{"error":"new_conflict"}`, "new_conflict", false},
		{201, `{`, "invalid_api_response", false},
		{201, `{"device_id":"dev-1"}`, "invalid_api_response", true},
		{202, `{"device_id":"dev-1"}`, "invalid_api_response", false},
		{503, `{"error":"node_unavailable"}`, "node_unavailable", true},
		{503, `{"error":"node_unavailable"}`, "node_unavailable", false},
	} {
		t.Run(fmt.Sprintf("%d_%s_short=%t", tc.status, tc.code, tc.short), func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			var posts atomic.Int32
			connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/v1/devices" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				posts.Add(1)
				if tc.short {
					w.Header().Set("Content-Length", "128")
				}
				if tc.status == 503 {
					w.Header().Set("Retry-After", "90")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", "auto"})
			var failure *api.Error
			if !errors.As(err, &failure) || failure.Status != tc.status || failure.Code != tc.code {
				t.Fatalf("wrong API error: %v", err)
			}
			if tc.status == 503 && (failure.RetryAfter != 90*time.Second || !strings.Contains(describe(err), "Retry in 90 s.")) {
				t.Fatalf("lost delay: %s", describe(err))
			}
			// The registration replays the same key: an answer cut on its way
			// is asked for again, as a connection cut before it.
			want := int32(1)
			if tc.status == 201 && tc.short {
				want = 3
			}
			if posts.Load() != want || d.called("openvpn.prepareConnection") || d.called("wireguard.connect") {
				t.Fatalf("refused registration replayed or used, posts=%d", posts.Load())
			}
		})
	}
}

// A refusal of the account before any tunnel does not leave the network cut
// by the protection the command armed. A protection the command found in
// place stays, and so does one after a refused location or a tunnel that
// did not come up (CLI-225).
func TestAccountRefusalReleasesOnlyTheProtectionTheCommandArmed(t *testing.T) {
	for _, tc := range []struct {
		name          string
		status        int
		code          string
		armed, tunnel bool
		released      bool
	}{
		{"device limit 403", http.StatusForbidden, "device_limit", true, false, true},
		{"device limit 409", http.StatusConflict, "device_limit", true, false, true},
		{"subscription", http.StatusForbidden, "subscription_required", true, false, true},
		{"protection found in place", http.StatusConflict, "device_limit", false, false, false},
		{"location refused", http.StatusServiceUnavailable, "node_unavailable", true, false, false},
		{"tunnel failed", http.StatusCreated, "", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.handle("wireguard.prepareConnection", func(json.RawMessage) (any, *ipc.Error) {
				return map[string]any{"stopGeneration": "g1", "armed": tc.armed}, nil
			})
			d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) {
				return nil, &ipc.Error{Code: "tunnel_handshake_timeout"}
			})
			var stop atomic.Value
			d.handle("wireguard.disconnectAll", func(raw json.RawMessage) (any, *ipc.Error) {
				stop.Store(string(raw))
				d.handle("system.status", statusWith(nil, nil))
				return nil, nil
			})
			connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/v1/devices" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				w.WriteHeader(tc.status)
				if tc.tunnel {
					_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1"})
					return
				}
				fmt.Fprintf(w, `{"error":%q}`, tc.code)
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", "auto"})
			if tc.tunnel != hasServiceCode(err, "tunnel_handshake_timeout") || !tc.tunnel && !api.IsCode(err, tc.code) {
				t.Fatalf("wrong error: %v", err)
			}
			raw, _ := stop.Load().(string)
			if released := raw != ""; released != tc.released {
				t.Fatalf("released = %t, want %t", released, tc.released)
			}
			if tc.released && raw != `{"stopGeneration":"g1"}` {
				t.Fatalf("the release is not conditional on this preparation: %s", raw)
			}
			if kept := strings.Contains(errOut(app), "The kill switch keeps blocking"); kept == tc.released {
				t.Fatalf("protection message after the failure: %q", errOut(app))
			}
		})
	}
}

// The renewal of a certificate the VPN server refused is a request to the API
// that follows a tunnel: a refusal of the account then keeps the protection,
// even one this command armed.
func TestAccountRefusalAfterATunnelKeepsTheProtection(t *testing.T) {
	for code, cause := range map[string]string{
		"subscription_required":       "An active subscription is required.",
		"email_verification_required": "Verify your e-mail address before using the VPN.",
	} {
		t.Run(code, func(t *testing.T) {
			b := newAccountBench(t)
			b.d.handle("openvpn.prepareConnection", func(json.RawMessage) (any, *ipc.Error) {
				return map[string]any{"stopGeneration": "g1", "armed": true}, nil
			})
			b.d.handle("openvpn.renewCsr", func(json.RawMessage) (any, *ipc.Error) { return "csr-2", nil })
			b.d.handle("openvpn.importAndConnect", func(json.RawMessage) (any, *ipc.Error) {
				return nil, &ipc.Error{Code: "openvpn_client_certificate_rejected"}
			})
			b.d.handle("wireguard.disconnectAll", func(json.RawMessage) (any, *ipc.Error) {
				b.d.handle("system.status", statusWith(nil, nil))
				return nil, nil
			})
			b.refusals["POST /v1/devices/dev-1/profiles/openvpn/renew"] = refusal(http.StatusForbidden, code)
			status, _, said := b.run("connect", "paris", "--protocol", "openvpn")
			if status != 1 || !b.d.called("openvpn.importAndConnect") || !b.d.called("openvpn.renewCsr") {
				t.Fatalf("exit %d without a tunnel then a renewal: %s", status, said)
			}
			if b.d.called("wireguard.disconnectAll") {
				t.Error("the protection was lifted after a tunnel was tried")
			}
			lines := strings.Split(strings.TrimSpace(said), "\n")
			if len(lines) != 2 || !strings.HasPrefix(lines[0], "The kill switch keeps blocking") || !strings.HasPrefix(lines[1], cause) {
				t.Errorf("said %q", lines)
			}
		})
	}
}

func TestEnrollmentRequiresAConfirmedBinding(t *testing.T) {
	for _, readFailure := range []bool{false, true} {
		t.Run(fmt.Sprintf("readFailure=%v", readFailure), func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "original")
			if readFailure {
				d.handle("store.read", func(raw json.RawMessage) (any, *ipc.Error) {
					var arg struct{ Key string }
					_ = json.Unmarshal(raw, &arg)
					switch arg.Key {
					case "current_device_id":
						return nil, &ipc.Error{Code: "storage_failure"}
					case "access_token":
						return "classic-session", nil
					}
					return nil, nil
				})
			}
			connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				if readFailure || r.URL.Path != "/v1/devices" {
					t.Errorf("unexpected request %s", r.URL)
				}
				if r.Method == http.MethodGet {
					legacyDeviceList(w, "original")
					return
				}
				_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{Address: "10.1.1.1/32"})
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", "auto"})
			if readFailure && !hasServiceCode(err, "storage_failure") || !readFailure && !errors.Is(err, api.ErrInvalidDeviceID) {
				t.Fatalf("got %v", err)
			}
			if d.get("current_device_id") != "original" || d.called("wireguard.connect") || d.called("openvpn.prepareConnection") {
				t.Fatal("current device changed or connection attempted without a confirmed binding")
			}
		})
	}
}

func TestStopGenerationFollowsRegistrationAndManualProfile(t *testing.T) {
	const generation = "test-run:4"
	for _, tc := range []struct{ protocol, stop string }{
		{"auto", "during registration"}, {"auto", "none"},
		{"openvpn", "during registration"}, {"openvpn", "during profile"}, {"openvpn", "none"},
	} {
		t.Run(tc.protocol+"/"+tc.stop, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			var stopped, prepared, connected atomic.Bool
			d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
				token := "before"
				if prepared.Load() {
					token = generation
				}
				if stopped.Load() {
					token = "after"
				}
				return map[string]string{"stopGeneration": token}, nil
			})
			check := func(raw json.RawMessage, prepare bool) *ipc.Error {
				var opts struct {
					New   bool   `json:"newAttempt"`
					Track bool   `json:"trackStop"`
					Token string `json:"stopGeneration"`
				}
				if err := json.Unmarshal(raw, &opts); err != nil {
					t.Error(err)
				}
				if opts.Track != prepare || opts.New != prepare || (prepare && opts.Token != "before") || (!prepare && opts.Token != generation) {
					t.Errorf("unexpected stop tracking arguments %s", raw)
				}
				if stopped.Load() && opts.Token == generation {
					return &ipc.Error{Code: "operation_cancelled"}
				}
				return nil
			}
			for _, protocol := range []string{"wireguard", "openvpn"} {
				d.handle(protocol+".prepareConnection", func(raw json.RawMessage) (any, *ipc.Error) {
					prepared.Store(true)
					return map[string]string{"stopGeneration": generation}, check(raw, true)
				})
			}
			d.handle("wireguard.connect", func(raw json.RawMessage) (any, *ipc.Error) {
				if err := check(raw, false); err != nil {
					return nil, err
				}
				connected.Store(true)
				return nil, nil
			})
			d.handle("openvpn.getOrCreateCsr", func(json.RawMessage) (any, *ipc.Error) { return "csr", nil })
			d.handle("openvpn.importAndConnect", func(raw json.RawMessage) (any, *ipc.Error) {
				if err := check(raw, false); err != nil {
					return nil, err
				}
				connected.Store(true)
				return nil, nil
			})
			connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/devices":
					if tc.stop == "during registration" {
						stopped.Store(true)
					}
					_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1"})
				case "/v1/devices/dev-1/profiles/openvpn":
					if tc.stop == "during registration" {
						t.Error("profile requested after stop")
					}
					if tc.stop == "during profile" {
						stopped.Store(true)
					}
					activation := issued("cert", longValidity).body.(api.OpenVPNActivation)
					activation.IPFamilies = dualStack
					activation.Addresses = append(activation.Addresses, "fd00::2/128")
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(activation)
				default:
					t.Errorf("unexpected request %s", r.URL)
					http.NotFound(w, r)
				}
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", tc.protocol})
			if tc.stop == "none" {
				if err != nil || !connected.Load() {
					t.Fatalf("ordinary connection failed: %v", err)
				}
			} else if !hasServiceCode(err, "operation_cancelled") || connected.Load() {
				t.Fatalf("stop ignored: %v, connected=%v", err, connected.Load())
			}
			if d.called("openvpn.prepareConnection") != (tc.protocol == "openvpn") ||
				d.called("wireguard.prepareConnection") != (tc.protocol == "auto") {
				t.Error("attempted the wrong protocol")
			}
		})
	}
}

func TestOpenVPNReleaseFailureNeverTouchesAmneziaWG(t *testing.T) {
	for _, c := range []struct {
		status int
		code   string
	}{
		{http.StatusServiceUnavailable, "unavailable"},
		{http.StatusTooManyRequests, "rate_limited"},
		{http.StatusNotFound, "device_not_found"},
		{http.StatusAccepted, "invalid_api_response"},
	} {
		t.Run(c.code, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			fake := connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/devices":
					legacyDeviceList(w, "dev-1")
				case "POST /v1/devices":
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "device_location_locked"})
				case "DELETE /v1/devices/dev-1/profiles/openvpn":
					w.WriteHeader(c.status)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": c.code})
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					w.WriteHeader(http.StatusNoContent)
				}
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", "auto"})
			if !api.IsCode(err, c.code) || d.called("openvpn.deleteProfile") || d.called("openvpn.prepareConnection") ||
				d.called("wireguard.resetAmneziaWGIdentity") || d.called("store.delete") || len(fake.seen()) != 5 {
				t.Fatalf("got %v, requests=%v", err, fake.seen())
			}
		})
	}
}

func TestRevokedDeviceStartsFreshAndIsRecreatedOnceInAuto(t *testing.T) {
	d, app := connectingDaemon(t, &portalProbe{})
	d.set("current_device_id", "old")
	var identities, attempts atomic.Int32
	d.handle("wireguard.recreateIdentityForAccount", func(json.RawMessage) (any, *ipc.Error) {
		identities.Add(1)
		return nil, nil
	})
	d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) {
		return nil, &ipc.Error{Code: "tunnel_handshake_timeout"}
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/me":
			_ = json.NewEncoder(w).Encode(api.Profile{UserID: "u1"})
		case "/v1/locations":
			_ = json.NewEncoder(w).Encode(map[string]any{"locations": []api.Location{dualStackLocation}})
		case "/v1/devices":
			if r.Method == http.MethodGet {
				legacyDeviceList(w, "old")
				return
			}
			var body struct {
				Families []string `json:"ip_families"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if attempts.Add(1) == 2 {
				if d.get("current_device_id") != "" || !reflect.DeepEqual(body.Families, dualStack) {
					t.Errorf("new registration retained the old device: %q, families=%v", d.get("current_device_id"), body.Families)
				}
				_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "new"})
				return
			}
			if len(body.Families) > 0 {
				t.Errorf("existing device requested families %v", body.Families)
			}
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "device_identity_revoked"})
		default:
			t.Errorf("unexpected request %s", r.URL)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	saved := apiBaseURL
	apiBaseURL = server.URL
	defer func() { apiBaseURL = saved }()
	err := app.connect(t.Context(), []string{"paris", "--protocol", "auto"})
	if !hasServiceCode(err, "tunnel_handshake_timeout") || identities.Load() != 1 || attempts.Load() != 2 ||
		d.get("current_device_id") != "new" || d.called("openvpn.prepareConnection") {
		t.Fatalf("got %v, identities=%d, registrations=%d", err, identities.Load(), attempts.Load())
	}
}

func TestOpenVPNPendingContract(t *testing.T) {
	for _, c := range []struct {
		name, delay string
		renew, ipv6 bool
		want        int32
	}{
		{"counted creation", "", false, false, 1},
		{"counted renewal", "", true, true, 1},
		{"initial dual stack", "", false, true, 2},
		{"ready now", "0", true, false, 2},
		{"short wait", "1", false, false, 2},
		{"long wait", "90", true, false, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			var count atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if count.Add(1) == 1 {
					if c.delay != "" {
						w.Header().Set("Retry-After", c.delay)
					}
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "openvpn_operation_pending"})
					return
				}
				activation := issued("cert", longValidity).body.(api.OpenVPNActivation)
				if c.ipv6 {
					activation.IPFamilies = dualStack
					activation.Addresses = append(activation.Addresses, "fd00::2/128")
				}
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(activation)
			}))
			defer server.Close()
			client := api.New("token", "test", nil)
			client.BaseURL = server.URL
			var families []string
			if c.ipv6 {
				families = dualStack
			}
			var app App
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			start := time.Now()
			_, err := app.openVPNProfile(ctx, client, "dev-1", "csr", families, c.renew)
			if count.Load() != c.want || (c.want == 1 && !api.IsCode(err, "openvpn_operation_pending")) || (c.want == 2 && err != nil) {
				t.Fatalf("got %d requests, error %v", count.Load(), err)
			}
			if c.delay == "1" && time.Since(start) < time.Second {
				t.Error("did not wait for Retry-After")
			}
		})
	}
}

func TestOldOpenVPNActivationMustStillBeUsable(t *testing.T) {
	const pending = "openvpn_operation_pending"
	for _, c := range []struct {
		name        string
		response    openVPNAnswer
		validity    time.Duration
		attempts    int
		usePrevious bool
	}{
		{"stored renewal", openVPNAnswer{409, map[string]any{"error": pending, "retry_after_seconds": 0}}, time.Hour, 6, false},
		{"counted renewal", refusal(409, pending), time.Hour, 1, true},
		{"expired", refusal(503, "unavailable"), -time.Hour, 1, false},
		{"refused", refusal(409, "openvpn_profile_revoked"), time.Hour, 1, false},
		{"transient", refusal(503, "unavailable"), time.Hour, 1, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newOpenVPNHarness(t, map[string]openVPNAnswer{
				"create csr-1": issued("old-cert", c.validity),
				"renew csr-2":  c.response,
			}).withIdentity(false)
			err := h.connect(t)
			if (err == nil) != c.usePrevious {
				t.Fatalf("renewal returned %v, expected previous activation=%v", err, c.usePrevious)
			}
			requests := []string{"create csr-1"}
			for range c.attempts {
				requests = append(requests, "renew csr-2")
			}
			var imported []string
			if c.usePrevious {
				imported = []string{"old-cert"}
			}
			h.expect(t, requests, 0, imported)
		})
	}
}

func TestPendingRenewalSurvivesALaterTransientError(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "openvpn_operation_pending"})
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unavailable"})
	}))
	defer server.Close()
	client := api.New("token", "test", nil)
	client.BaseURL = server.URL
	var app App
	_, err := app.openVPNProfile(t.Context(), client, "dev-1", "csr", nil, true)
	if !api.IsCode(err, "unavailable") || canKeepOpenVPNActivation(err) || calls.Load() != 2 {
		t.Fatalf("a later transient error hid a stored renewal: got %v after %d calls", err, calls.Load())
	}
}

func TestIncompleteOpenVPNRenewalDoesNotImportOldActivation(t *testing.T) {
	for _, tc := range []struct {
		status      int
		body, delay string
	}{
		{409, `{"error":"openvpn_operation_pending"}`, "90"},
		{409, `{"error":"openvpn_operation_pending"}`, ""},
		{409, `{"error":"openvpn_operation_pend`, "90"},
		{409, `{"error":"openvpn_renewal_expired"}`, ""},
		{201, `{"device_id":"dev-1"`, ""},
	} {
		t.Run(fmt.Sprintf("%d_delay=%s", tc.status, tc.delay), func(t *testing.T) {
			h := newOpenVPNHarness(t, nil).withIdentity(false)
			var renewals atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/devices":
					legacyDeviceList(w, "dev-1")
				case "POST /v1/devices":
					_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1"})
				case "POST /v1/devices/dev-1/profiles/openvpn":
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(issued("old-cert", time.Hour).body)
				case "POST /v1/devices/dev-1/profiles/openvpn/renew":
					renewals.Add(1)
					w.Header().Set("Content-Length", "128")
					if tc.delay != "" {
						w.Header().Set("Retry-After", tc.delay)
					}
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			h.client.BaseURL = server.URL
			err := h.connect(t)
			var failure *api.Error
			if !errors.As(err, &failure) || failure.Status != tc.status || canKeepOpenVPNActivation(err) {
				t.Fatalf("ambiguous response lost: %v", err)
			}
			if tc.delay != "" && failure.RetryAfter != 90*time.Second {
				t.Fatal("lost Retry-After")
			}
			if renewals.Load() != 1 || h.d.called("openvpn.importAndConnect") || h.d.called("openvpn.deleteProfile") {
				t.Fatalf("unexpected activation after %d renewal requests", renewals.Load())
			}
		})
	}
}
