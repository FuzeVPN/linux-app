// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

func sharedDeviceList(w http.ResponseWriter, location string, withWireGuard bool) {
	profiles := []api.DeviceProfile{{Protocol: "future", Status: "active"}, {Protocol: "amneziawg", Status: "active"}}
	if withWireGuard {
		profiles = append(profiles, api.DeviceProfile{Protocol: "wireguard", Status: "active"})
	}
	// No quota remains. Only dev-1 may be used, even with no local cache.
	_ = json.NewEncoder(w).Encode(map[string]any{
		"limit": 2,
		"devices": []any{
			map[string]string{"device_id": "other", "kind": "vpn"},
			map[string]any{"device_id": "dev-1", "kind": "vpn", "location": map[string]string{"id": location}, "profiles": profiles},
		},
	})
}

func assertSharedDeviceIntact(t *testing.T, d *fakeDaemon) {
	t.Helper()
	if d.get("current_device_id") != "dev-1" || d.get("amneziawg_profile") != "cached" ||
		d.called("wireguard.resetAmneziaWGIdentity") || d.called("openvpn.deleteProfile") || d.called("store.delete") {
		t.Fatal("the shared device or another profile changed")
	}
}

func TestSharedDeviceEnrollment(t *testing.T) {
	for _, protocol := range []string{"wireguard", "openvpn", "auto"} {
		t.Run(protocol, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			d.handle("wireguard.connect", func(args json.RawMessage) (any, *ipc.Error) {
				var activation struct{ DeviceID, Address string }
				if err := json.Unmarshal(args, &activation); err != nil || activation.DeviceID != "dev-1" || activation.Address != "10.1.1.2/32" {
					t.Errorf("WireGuard args %s", args)
				}
				return nil, nil
			})
			d.handle("openvpn.getOrCreateCsr", func(args json.RawMessage) (any, *ipc.Error) {
				var csr struct{ DeviceID, AccountID string }
				if err := json.Unmarshal(args, &csr); err != nil || csr.DeviceID != "dev-1" || csr.AccountID != "u1" {
					t.Errorf("OpenVPN identity %s", args)
				}
				return "csr", nil
			})
			d.handle("openvpn.importAndConnect", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			var attaches atomic.Int32
			fake := connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/devices":
					sharedDeviceList(w, dualStackLocation.ID, attaches.Load() > 0)
				case "POST /v1/devices/dev-1/profiles/wireguard":
					attaches.Add(1)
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
			err := app.connect(t.Context(), []string{"paris", "--protocol", protocol})
			if err != nil || d.get("current_device_id") != "dev-1" || d.called("wireguard.connect") != (protocol != "openvpn") ||
				d.called("openvpn.importAndConnect") != (protocol == "openvpn") || (attaches.Load() == 1) != (protocol != "openvpn") ||
				(protocol == "openvpn" && d.called("wireguard.getOrCreatePublicKey")) {
				t.Fatalf("got %v, requests %v", err, fake.seen())
			}
		})
	}
}

func TestSharedDeviceRefusalStopsBothProtocols(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
	}{
		{404, "not_found"}, {409, "device_exists"}, {409, "wireguard_profile_exists"},
		{409, "device_location_locked"}, {409, "device_limit"}, {409, "manual_configuration_managed"},
		{409, "server_full"}, {503, "node_unavailable"}, {503, "capacity_unavailable"},
		{503, "ipv6_unavailable"}, {429, "rate_limited"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			d.set("amneziawg_profile", "cached")
			fake := connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/devices":
					sharedDeviceList(w, dualStackLocation.ID, tc.code == "wireguard_profile_exists")
				case "POST /v1/devices/dev-1/profiles/wireguard":
					if tc.code == "ipv6_unavailable" || tc.status == 429 {
						w.Header().Set("Retry-After", "45")
					}
					w.WriteHeader(tc.status)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": tc.code})
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", "auto"})
			if !api.IsCode(err, tc.code) || !errors.Is(err, errDeviceUpdate) || len(fake.seen()) != 4 ||
				d.called("openvpn.prepareConnection") || d.called("wireguard.connect") || d.called("wireguard.recreateIdentityForAccount") {
				t.Fatalf("got %v, requests %v", err, fake.seen())
			}
			assertSharedDeviceIntact(t, d)
		})
	}
}

const releaseAmnezia = "DELETE /v1/devices/dev-1/profiles/amneziawg"

// movingBench is a computer whose device is in Frankfurt with an AmneziaWG
// profile of the window.
func movingBench(t *testing.T) (*accountBench, *benchDevice) {
	b := newAccountBench(t)
	device := b.add("u1", "key-1", "frankfurt-01")
	device.amnezia = true
	b.d.set("current_device_id", device.id)
	b.d.set("selected_location", "frankfurt-01")
	b.d.set("amneziawg_profile", "cached")
	b.d.set("amneziawg_device_id", device.id)
	b.d.set("stealth_cache", "cached")
	return b, device
}

// The API keeps a device at its location while it has an AmneziaWG profile:
// the command gives it back for the location that the user asks for.
func TestAmneziaWGProfileIsGivenBackForAnotherLocation(t *testing.T) {
	const migrate = "POST /v1/devices/dev-1/location-migrations"
	const attach = "POST /v1/devices/dev-1/profiles/wireguard"
	for _, protocol := range []string{"wireguard", "openvpn", "auto"} {
		for _, tc := range []struct {
			name          string
			openVPN, bare bool
			device        string
			before        []string // the requests until the device is there
		}{
			{"with WireGuard", false, false, "dev-1", []string{releaseAmnezia, migrate}},
			{"with every profile", true, false, "dev-1", []string{releaseAmnezia, migrate}},
			{"with OpenVPN only", true, true, "dev-1", []string{attach, releaseAmnezia, migrate}},
			{"alone", false, true, "dev-2", []string{releaseAmnezia, "POST /v1/devices"}},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				b, device := movingBench(t)
				device.openVPN, device.bare = tc.openVPN, tc.bare
				b.before["POST /v1/devices"] = func() {
					if b.d.get("device_removed") != "" || b.d.get("stealth_cache") != "" {
						t.Error("the device that left was treated as removed by someone")
					}
				}
				code, _, said := b.run("connect", "paris", "--protocol", protocol)
				if code != 0 || b.sent.Endpoint != "paris-01:51820" || b.sent.LocationID != "paris-01" || b.sent.ExpectedDeviceID != tc.device {
					t.Fatalf("exit %d, sent %+v, %s", code, b.sent, said)
				}
				if len(b.requests) < len(tc.before) || !slices.Equal(b.requests[:len(tc.before)], tc.before) || slices.Contains(b.requests[len(tc.before):], releaseAmnezia) {
					t.Errorf("requests %q, want first %q", b.requests, tc.before)
				}
				if devices := b.devices["u1"]; len(devices) != 1 || devices[0].id != tc.device || devices[0].city != "paris-01" || devices[0].amnezia {
					t.Errorf("devices of the account %+v", devices)
				}
				if tc.device == "dev-2" && !b.dual {
					t.Error("registered again without IPv6")
				}
				want := map[string]string{"current_device_id": tc.device, "selected_location": "paris-01", "amneziawg_profile": "", "amneziawg_device_id": "", "device_removed": ""}
				for key, value := range want {
					if got := b.d.get(key); got != value {
						t.Errorf("%s = %q, want %q", key, got, value)
					}
				}
				if !b.d.called("wireguard.resetAmneziaWGIdentity") || b.d.called("wireguard.disconnectAll") || b.d.called("wireguard.disconnect") {
					t.Error("the revoked key stayed, or the protection was released")
				}
			})
		}
	}
}

// The device stays where it was, and nothing of this computer changes, while
// the API did not say that the profile is gone.
func TestAmneziaWGProfileThatCannotBeGivenBack(t *testing.T) {
	for _, tc := range []struct {
		name     string
		answer   openVPNAnswer
		bare     bool
		requests int
		kept     bool // the location asked for stays the next selection
	}{
		{"refused", refusal(409, "openvpn_operation_pending"), false, 1, false},
		{"unavailable", refusal(503, "service_unavailable"), false, 1, false},
		{"alone, unavailable", refusal(503, "service_unavailable"), true, 1, false},
		{"server failure", refusal(500, ""), false, 3, true},
		{"not an answer of the API", refusal(404, ""), false, 1, true},
		{"another success", openVPNAnswer{http.StatusAccepted, map[string]string{}}, false, 1, true},
		{"no answer", openVPNAnswer{}, false, 3, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, device := movingBench(t)
			device.bare = tc.bare
			var asked atomic.Int32
			b.before[releaseAmnezia] = func() {
				asked.Add(1)
				if tc.answer.status == 0 {
					panic(http.ErrAbortHandler)
				}
			}
			b.refusals[releaseAmnezia] = tc.answer
			code, _, said := b.run("connect", "paris", "--protocol", "wireguard")
			if code != 1 || said == "" || int(asked.Load()) != tc.requests || len(b.heard()) != 0 || device.city != "frankfurt-01" {
				t.Errorf("exit %d, asked %d times, heard %q, %s", code, asked.Load(), b.heard(), said)
			}
			for _, method := range []string{"wireguard.resetAmneziaWGIdentity", "wireguard.connect", "wireguard.disconnectAll", "store.delete"} {
				if b.d.called(method) {
					t.Errorf("%s was called", method)
				}
			}
			selection := "frankfurt-01"
			if tc.kept {
				selection = "paris-01"
			}
			if b.d.get("current_device_id") != "dev-1" || b.d.get("amneziawg_profile") != "cached" || b.d.get("selected_location") != selection {
				t.Errorf("device %q, next selection %q", b.d.get("current_device_id"), b.d.get("selected_location"))
			}
		})
	}
}

// The API took the profile back, and its answer was lost: the same request
// is sent again, and gets the same answer.
func TestAmneziaWGProfileGivenBackWithoutAnAnswer(t *testing.T) {
	b, device := movingBench(t)
	var asked atomic.Int32
	b.before[releaseAmnezia] = func() {
		if asked.Add(1) == 1 {
			b.mu.Lock()
			device.amnezia = false
			b.mu.Unlock()
			panic(http.ErrAbortHandler)
		}
	}
	code, _, said := b.run("connect", "paris", "--protocol", "wireguard")
	if code != 0 || asked.Load() != 2 || device.city != "paris-01" || b.sent.Endpoint != "paris-01:51820" {
		t.Fatalf("exit %d, asked %d times, %s", code, asked.Load(), said)
	}
}

// Nothing is asked of the API after a stop. A profile that is already gone
// takes its key and its activation with it.
func TestStopWhileTheAmneziaWGProfileIsGivenBack(t *testing.T) {
	for request, released := range map[string]bool{"GET /v1/devices": false, releaseAmnezia: true} {
		t.Run(request, func(t *testing.T) {
			b, device := movingBench(t)
			var stopped atomic.Bool
			b.before[request] = func() { stopped.Store(true) }
			b.d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
				generation := "g"
				if stopped.Load() {
					generation = "stopped"
				}
				return map[string]any{"tunnel": nil, "protection": nil, "stopGeneration": generation}, nil
			})
			b.d.handle("wireguard.prepareConnection", func(json.RawMessage) (any, *ipc.Error) { return map[string]any{"stopGeneration": "g"}, nil })
			code, _, said := b.run("connect", "paris", "--protocol", "wireguard")
			if code != 1 || !strings.Contains(said, "The VPN operation was cancelled.") || len(b.moves) != 0 || device.city != "frankfurt-01" {
				t.Errorf("exit %d, heard %q, %s", code, b.moves, said)
			}
			if device.amnezia == released || b.d.called("wireguard.resetAmneziaWGIdentity") != released || (b.d.get("amneziawg_profile") == "") != released {
				t.Errorf("given back %v, activation %q", !device.amnezia, b.d.get("amneziawg_profile"))
			}
		})
	}
}

// The server has the profile no more, and this computer could not forget it.
func TestAmneziaWGCleanupThatFailsIsSaid(t *testing.T) {
	b, device := movingBench(t)
	b.d.handle("wireguard.resetAmneziaWGIdentity", func(json.RawMessage) (any, *ipc.Error) { return nil, &ipc.Error{Code: "storage_failure"} })
	code, _, said := b.run("connect", "paris", "--protocol", "wireguard")
	if code != 1 || !strings.Contains(said, "Local cleanup was not confirmed") || len(b.moves) != 0 || device.city != "frankfurt-01" {
		t.Fatalf("exit %d, heard %q, %s", code, b.moves, said)
	}
}

func TestSharedDeviceIdentityAndIPv6RecoveryStayOnTheSameRoute(t *testing.T) {
	d, app := connectingDaemon(t, &portalProbe{})
	d.set("current_device_id", "dev-1")
	d.set("amneziawg_profile", "cached")
	var generation, requests atomic.Int32
	d.handle("wireguard.recreateIdentityForAccount", func(json.RawMessage) (any, *ipc.Error) { generation.Add(1); return nil, nil })
	d.handle("wireguard.getOrCreatePublicKey", func(json.RawMessage) (any, *ipc.Error) { return fmt.Sprintf("key-%d", generation.Load()), nil })
	d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
	startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/me":
			_ = json.NewEncoder(w).Encode(api.Profile{UserID: "u1"})
		case "GET /v1/locations":
			_ = json.NewEncoder(w).Encode(map[string]any{"locations": []api.Location{dualStackLocation}})
		case "GET /v1/devices":
			sharedDeviceList(w, dualStackLocation.ID, false)
		case "POST /v1/devices/dev-1/profiles/wireguard":
			i := requests.Add(1)
			_, dual := body["ip_families"]
			if dual != (i <= 2) || body["public_key"] != fmt.Sprintf("key-%d", min(i-1, 1)) || d.get("current_device_id") != "dev-1" {
				t.Errorf("attempt %d, body %v", i, body)
			}
			switch i {
			case 1:
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"error":"device_identity_revoked"}`)
			case 2:
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":"ipv6_unavailable"}`)
			default:
				_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1"})
			}
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	})
	err := app.connect(t.Context(), []string{"paris", "--protocol", "wireguard"})
	if err != nil || generation.Load() != 1 || requests.Load() != 3 || !d.called("wireguard.connect") {
		t.Fatalf("got %v, generations=%d, requests=%d", err, generation.Load(), requests.Load())
	}
	assertSharedDeviceIntact(t, d)
}

func TestSharedDeviceUnconfirmedBinding(t *testing.T) {
	for _, tc := range []string{"lookup failed", "missing location", "device changed"} {
		t.Run(tc, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			d.set("amneziawg_profile", "cached")
			fake := connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/devices" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
					return
				}
				switch tc {
				case "lookup failed":
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
				case "missing location":
					sharedDeviceList(w, "", false)
				case "device changed":
					d.set("current_device_id", "other")
					sharedDeviceList(w, dualStackLocation.ID, false)
				}
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", "auto"})
			// An unexplained 503 on the list is read three times.
			requests := 3
			if tc == "lookup failed" {
				requests = 5
			}
			if errors.Is(err, errDeviceUpdate) == (tc == "device changed") || errors.Is(err, errDeviceChanged) != (tc == "device changed") || len(fake.seen()) != requests || d.called("wireguard.connect") || d.called("openvpn.prepareConnection") {
				t.Fatalf("got %v, requests %s", err, strings.Join(fake.seen(), ", "))
			}
			if tc != "device changed" {
				assertSharedDeviceIntact(t, d)
			}
		})
	}
}

func TestAmneziaWGDeviceHintAfterSignIn(t *testing.T) {
	for _, tc := range []struct {
		name string
		want string
	}{
		{"same account", "dev-1"},
		{"other account", "fresh"},
		{"inactive", "fresh"},
		{"unknown protocol", "fresh"},
		{"old service", "fresh"},
		{"lookup unavailable", ""},
		{"restore failed", ""},
		{"hint replaced", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("amneziawg_device_id", "dev-1")
			d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			if tc.name == "old service" {
				d.handle("store.read", func(raw json.RawMessage) (any, *ipc.Error) {
					var arg struct{ Key string }
					_ = json.Unmarshal(raw, &arg)
					switch arg.Key {
					case "amneziawg_device_id":
						return nil, &ipc.Error{Code: "invalid_argument"}
					case "access_token":
						return "classic-session", nil
					case "current_device_id":
						if id := d.get(arg.Key); id != "" {
							return id, nil
						}
					}
					return nil, nil
				})
			}
			if tc.name == "restore failed" {
				d.handle("store.compareAndSet", func(raw json.RawMessage) (any, *ipc.Error) {
					var arg struct{ Key string }
					_ = json.Unmarshal(raw, &arg)
					if arg.Key == "current_device_id" {
						return nil, &ipc.Error{Code: "storage_failure"}
					}
					return nil, nil
				})
			}
			fake := connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/devices":
					switch tc.name {
					case "other account":
						legacyDeviceList(w, "another")
					case "inactive":
						_, _ = io.WriteString(w, `{"limit":5,"devices":[{"device_id":"dev-1","kind":"vpn","profiles":[{"protocol":"amneziawg","status":"revoked"}]}]}`)
					case "unknown protocol":
						_, _ = io.WriteString(w, `{"limit":5,"devices":[{"device_id":"dev-1","kind":"vpn","profiles":[{"protocol":"unknown","status":"active"}]}]}`)
					case "lookup unavailable":
						http.Error(w, "unavailable", http.StatusServiceUnavailable)
					case "hint replaced":
						d.set("amneziawg_device_id", "dev-2")
						sharedDeviceList(w, dualStackLocation.ID, false)
					case "old service":
						t.Error("device lookup without a hint")
					default:
						sharedDeviceList(w, dualStackLocation.ID, false)
					}
				case "POST /v1/devices/dev-1/profiles/wireguard":
					if tc.want != "dev-1" || d.get("current_device_id") != "dev-1" {
						t.Error("attached to unconfirmed device")
					}
					_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1"})
				case "POST /v1/devices":
					if tc.want != "fresh" {
						t.Error("unexpected registration")
					}
					_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "fresh"})
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", "auto"})
			if (err == nil) != (tc.want != "") || d.get("current_device_id") != tc.want || d.called("wireguard.connect") != (tc.want != "") || d.called("openvpn.prepareConnection") {
				t.Fatalf("got %v, device %q, requests %v", err, d.get("current_device_id"), fake.seen())
			}
		})
	}
}
