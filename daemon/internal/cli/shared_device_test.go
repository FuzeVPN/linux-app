// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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

func TestSharedDeviceMoveNeverReleasesProfiles(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		hasWG    bool
	}{
		{"auto", false}, {"wireguard", true}, {"openvpn", false},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			d.set("amneziawg_profile", "cached")
			fake := connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/devices":
					sharedDeviceList(w, "source", tc.hasWG)
				case "POST /v1/devices/dev-1/location-migrations":
					w.WriteHeader(http.StatusConflict)
					_, _ = io.WriteString(w, `{"error":"device_location_locked"}`)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", tc.protocol})
			if !api.IsCode(err, "device_location_locked") || len(fake.seen()) != 4 || d.called("wireguard.prepareIdentityForAccount") || d.called("openvpn.getOrCreateCsr") {
				t.Fatalf("got %v, requests %v", err, fake.seen())
			}
			assertSharedDeviceIntact(t, d)
		})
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
	for _, tc := range []string{"lookup failed", "missing device", "missing location", "device changed"} {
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
				case "missing device":
					legacyDeviceList(w, "other")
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
			if !errors.Is(err, errDeviceUpdate) || len(fake.seen()) != requests || d.called("wireguard.connect") || d.called("openvpn.prepareConnection") {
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
