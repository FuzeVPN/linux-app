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

func TestStopWhileLoadingSavedConnection(t *testing.T) {
	for _, key := range []string{"current_device_id", "vpn_protocol", "selected_location"} {
		t.Run(key, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("vpn_protocol", "wireguard")
			d.set("selected_location", dualStackLocation.ID)
			var stopped atomic.Bool
			d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
				generation := "before"
				if stopped.Load() {
					generation = "after"
				}
				return map[string]string{"stopGeneration": generation}, nil
			})
			d.handle("wireguard.disconnectAll", func(json.RawMessage) (any, *ipc.Error) {
				stopped.Store(true)
				return nil, nil
			})
			d.handle("store.read", func(raw json.RawMessage) (any, *ipc.Error) {
				var arg struct{ Key string }
				if err := json.Unmarshal(raw, &arg); err != nil {
					t.Error(err)
				}
				if arg.Key == key && !stopped.Load() {
					if err := app.daemon.Call(t.Context(), "wireguard", "disconnectAll", nil, nil); err != nil {
						t.Error(err)
					}
				}
				if value := d.get(arg.Key); value != "" {
					return value, nil
				}
				return nil, nil
			})
			server := startAPI(t, func(_ http.ResponseWriter, r *http.Request, _ map[string]string) {
				t.Errorf("unexpected API request after stop: %s", r.URL)
			})
			err := app.connect(t.Context(), nil)
			if !stopped.Load() || !hasServiceCode(err, "operation_cancelled") || len(server.seen()) != 0 ||
				d.called("store.write") || d.called("wireguard.prepareConnection") || d.called("wireguard.connect") {
				t.Fatalf("stop during %s ignored: %v", key, err)
			}
		})
	}
}

func TestStopBeforePreparationAndDuringLegacyRelease(t *testing.T) {
	for _, stage := range []string{"me", "locations", "registration", "release", "none"} {
		t.Run(stage, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			var generation atomic.Value
			generation.Store("before")
			stop := func(point string) {
				if point == stage {
					generation.Store("stopped")
				}
			}
			d.handle("system.status", func(raw json.RawMessage) (any, *ipc.Error) {
				var opts struct{ TrackStop bool }
				if json.Unmarshal(raw, &opts) != nil || !opts.TrackStop {
					return nil, nil
				}
				return map[string]any{"stopGeneration": generation.Load()}, nil
			})
			d.handle("wireguard.prepareConnection", func(raw json.RawMessage) (any, *ipc.Error) {
				var cmd struct {
					NewAttempt     bool
					StopGeneration string
				}
				if json.Unmarshal(raw, &cmd) != nil || !cmd.NewAttempt || cmd.StopGeneration != "before" {
					t.Errorf("initial preparation: %s", raw)
				}
				if !generation.CompareAndSwap(cmd.StopGeneration, "prepared") {
					return nil, ipc.Errorf("operation_cancelled", "stale")
				}
				return map[string]string{"stopGeneration": "prepared"}, nil
			})
			for _, name := range []string{"openvpn.deleteProfile", "wireguard.connect"} {
				d.handle(name, func(raw json.RawMessage) (any, *ipc.Error) {
					var cmd struct{ ExpectedDeviceID, StopGeneration string }
					if json.Unmarshal(raw, &cmd) != nil || cmd.ExpectedDeviceID != "dev-1" || cmd.StopGeneration != "prepared" {
						t.Errorf("%s lost its preconditions: %s", name, raw)
					}
					return nil, nil
				})
			}
			var posts, deletes atomic.Int32
			startAPI(t, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/me":
					stop("me")
					_ = json.NewEncoder(w).Encode(api.Profile{UserID: "u1"})
				case "GET /v1/locations":
					stop("locations")
					_ = json.NewEncoder(w).Encode(map[string]any{"locations": []api.Location{dualStackLocation}})
				case "GET /v1/devices":
					legacyDeviceList(w, "dev-1")
				case "POST /v1/devices":
					if posts.Add(1) == 1 {
						stop("registration")
						w.WriteHeader(http.StatusConflict)
						_ = json.NewEncoder(w).Encode(map[string]string{"error": "device_location_locked"})
						return
					}
					_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1"})
				case "DELETE /v1/devices/dev-1/profiles/openvpn":
					deletes.Add(1)
					stop("release")
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", "auto"})
			if stage == "none" {
				if err != nil || posts.Load() != 2 || deletes.Load() != 1 || !d.called("wireguard.connect") || !d.called("openvpn.deleteProfile") {
					t.Fatalf("ordinary release: %v, %d posts, %d deletes", err, posts.Load(), deletes.Load())
				}
				return
			}
			wantPosts := int32(0)
			if stage == "registration" || stage == "release" {
				wantPosts = 1
			}
			if !hasServiceCode(err, "operation_cancelled") || posts.Load() != wantPosts || (deletes.Load() != 0) != (stage == "release") ||
				d.called("openvpn.deleteProfile") || d.called("wireguard.connect") || d.called("openvpn.prepareConnection") {
				t.Fatalf("stale recovery: %v, %d posts, %d deletes", err, posts.Load(), deletes.Load())
			}
			if strings.Contains(errOut(app), "Local cleanup was not confirmed") != (stage == "release") {
				t.Fatalf("incorrect remote release report: %q", errOut(app))
			}
		})
	}
}

func TestDeviceBindingChangesDuringEnrollment(t *testing.T) {
	for _, stage := range []string{"registration", "identity revoked", "release", "openvpn", "conditional write"} {
		t.Run(stage, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			protocol := "auto"
			if stage == "openvpn" {
				protocol = "openvpn"
				d.handle("openvpn.getOrCreateCsr", func(json.RawMessage) (any, *ipc.Error) { return "csr", nil })
			}
			if stage == "conditional write" {
				d.handle("store.compareAndSet", func(raw json.RawMessage) (any, *ipc.Error) {
					d.set("current_device_id", "dev-2")
					return d.compareAndSet(raw)
				})
			}
			connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/devices":
					if stage == "openvpn" {
						sharedDeviceList(w, dualStackLocation.ID, false)
					} else {
						legacyDeviceList(w, "dev-1")
					}
				case "POST /v1/devices":
					switch stage {
					case "registration":
						d.set("current_device_id", "dev-2")
						_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1"})
					case "identity revoked":
						d.set("current_device_id", "dev-2")
						w.WriteHeader(http.StatusConflict)
						_ = json.NewEncoder(w).Encode(map[string]string{"error": "device_identity_revoked"})
					case "release":
						w.WriteHeader(http.StatusConflict)
						_ = json.NewEncoder(w).Encode(map[string]string{"error": "device_location_locked"})
					case "conditional write":
						_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-3"})
					}
				case "DELETE /v1/devices/dev-1/profiles/openvpn":
					d.set("current_device_id", "dev-2")
					w.WriteHeader(http.StatusNoContent)
				case "POST /v1/devices/dev-1/profiles/openvpn":
					d.set("current_device_id", "dev-2")
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(issued("cert", longValidity).body)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", protocol})
			if !errors.Is(err, errDeviceChanged) || d.get("current_device_id") != "dev-2" || d.called("wireguard.connect") ||
				d.called("openvpn.importAndConnect") || d.called("openvpn.deleteProfile") || d.called("wireguard.recreateIdentityForAccount") {
				t.Fatalf("obsolete result: %v, binding %s", err, d.get("current_device_id"))
			}
		})
	}
}

func TestOpenVPNAvailabilityOnlyCheckedForManualSelection(t *testing.T) {
	for _, tc := range []struct {
		name     string
		saved    string
		override string
		dual     bool
		want     string
	}{
		{"manual busy", "", "openvpn", false, "busy"},
		{"manual absent", "openvpn", "", false, "absent"},
		{"saved manual", "openvpn", "", false, "OpenVPN"},
		{"manual overrides auto", "auto", "openvpn", false, "OpenVPN"},
		{"first run OpenVPN only", "", "", false, "manual required"},
		{"auto overrides saved OpenVPN", "openvpn", "auto", false, "manual required"},
		{"saved auto", "auto", "", false, "manual required"},
		{"WireGuard offered", "", "auto", true, "WireGuard"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.handle("openvpn.getOrCreateCsr", func(json.RawMessage) (any, *ipc.Error) { return "csr", nil })
			d.handle("openvpn.importAndConnect", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			d.handle("openvpn.isAvailable", func(json.RawMessage) (any, *ipc.Error) {
				if tc.want == "OpenVPN" {
					return true, nil
				}
				if tc.want == "absent" {
					return false, nil
				}
				return nil, &ipc.Error{Code: "broker_busy"}
			})
			d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			startAPI(t, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
				switch r.URL.Path {
				case "/v1/me":
					_ = json.NewEncoder(w).Encode(api.Profile{UserID: "u1"})
				case "/v1/locations":
					location := dualStackLocation
					if !tc.dual {
						location.SupportedProtocols = []string{"openvpn"}
						location.SupportedIPFamilies = []string{"ipv4"}
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"locations": []api.Location{location}})
				case "/v1/devices":
					_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1"})
				case "/v1/devices/dev-1/profiles/openvpn":
					if tc.want != "OpenVPN" {
						t.Error("unexpected OpenVPN profile request")
					}
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(issued("cert", longValidity).body)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
			})
			if tc.saved != "" {
				d.set("vpn_protocol", tc.saved)
			}
			args := []string{"paris"}
			if tc.override != "" {
				args = append(args, "--protocol", tc.override)
			}
			err := app.connect(t.Context(), args)
			wg, ovpn := tc.want == "WireGuard", tc.want == "OpenVPN"
			if (err == nil) != (wg || ovpn) || d.called("wireguard.connect") != wg ||
				d.called("openvpn.isAvailable") != (ovpn || tc.want == "busy" || tc.want == "absent") ||
				d.called("openvpn.prepareConnection") != ovpn || d.called("openvpn.importAndConnect") != ovpn ||
				d.called("store.write") != (wg || ovpn) || d.get("vpn_protocol") != tc.saved {
				t.Fatalf("unexpected protocol choice: %v", err)
			}
			if hasServiceCode(err, "broker_busy") != (tc.want == "busy") ||
				errors.Is(err, errOpenVPNMissing) != (tc.want == "absent") ||
				(err != nil && strings.Contains(describe(err), "--protocol openvpn")) != (tc.want == "manual required") {
				t.Fatalf("unexpected advice: %v", err)
			}
		})
	}
}

func TestStopVPNNeverSplitsAnAtomicStop(t *testing.T) {
	for _, code := range []string{"", "broker_busy", "not_implemented"} {
		t.Run(code, func(t *testing.T) {
			d, app := startFakeDaemon(t)
			d.handle("wireguard.disconnectAll", func(json.RawMessage) (any, *ipc.Error) {
				if code != "" {
					return nil, &ipc.Error{Code: code}
				}
				return nil, nil
			})
			for _, channel := range []string{"wireguard", "openvpn"} {
				d.handle(channel+".disconnect", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			}
			first, last := app.stopVPN(t.Context())
			legacy := code == "not_implemented"
			if first != nil || (last != nil) != (code == "broker_busy") || !d.called("wireguard.disconnectAll") ||
				d.called("wireguard.disconnect") != legacy || d.called("openvpn.disconnect") != legacy {
				t.Fatalf("unexpected stop result: %v, %v", first, last)
			}
		})
	}
}
