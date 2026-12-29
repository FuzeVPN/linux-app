// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// lockedLocationAPI refuses every registration with device_location_locked,
// for a device that only has a WireGuard profile: there is no OpenVPN
// profile whose release would lift the lock. before, when set, runs before
// the refusal is sent.
func lockedLocationAPI(t *testing.T, before func()) *fakeAPI {
	t.Helper()
	return connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/devices":
			_ = json.NewEncoder(w).Encode(api.DeviceList{Limit: 5, Devices: []api.Device{{
				DeviceID: "dev-1", Kind: "vpn", Profiles: []api.DeviceProfile{{Protocol: "wireguard", Status: "active"}},
			}}})
		case "POST /v1/devices":
			if before != nil {
				before()
			}
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "device_location_locked"})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	})
}

// Bench CLI-222 and P22: connected, `fuzevpn connect frankfurt-01` is
// refused with "The device cannot change location right now." The location
// the device cannot use must not stay as the next selection: a later
// `fuzevpn connect` without a location, or the window, would ask for it
// again.
func TestRefusedLocationChangeKeepsThePreviousSelection(t *testing.T) {
	for _, tc := range []struct{ name, previous string }{
		{"a previous selection", "gravelines-03"},
		{"no previous selection", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			if tc.previous != "" {
				d.set("selected_location", tc.previous)
			}
			lockedLocationAPI(t, func() {
				// The attempt itself runs with the location asked for.
				if got := d.get("selected_location"); got != dualStackLocation.ID {
					t.Errorf("selection during the attempt = %q, want %q", got, dualStackLocation.ID)
				}
			})
			err := app.connect(t.Context(), []string{"paris", "--protocol", "wireguard"})
			if !api.IsCode(err, "device_location_locked") {
				t.Fatalf("got %v, want device_location_locked", err)
			}
			if got := d.get("selected_location"); got != tc.previous {
				t.Fatalf("next selection = %q after the refusal, want %q", got, tc.previous)
			}
		})
	}
}

// A selection made elsewhere during the attempt (the window) is newer than
// the one the refusal would bring back: it stays.
func TestRefusedLocationChangeKeepsANewerSelection(t *testing.T) {
	d, app := connectingDaemon(t, &portalProbe{})
	d.set("current_device_id", "dev-1")
	d.set("selected_location", "gravelines-03")
	lockedLocationAPI(t, func() { d.set("selected_location", "roubaix-01") })
	if err := app.connect(t.Context(), []string{"paris", "--protocol", "wireguard"}); !api.IsCode(err, "device_location_locked") {
		t.Fatalf("got %v, want device_location_locked", err)
	}
	if got := d.get("selected_location"); got != "roubaix-01" {
		t.Fatalf("next selection = %q, want the one chosen meanwhile", got)
	}
}

// Any other failure leaves the choice of the user in place for the next
// attempt: only a location the device cannot use is taken back.
func TestFailedConnectionKeepsTheChosenLocation(t *testing.T) {
	d, app := connectingDaemon(t, &portalProbe{})
	d.set("current_device_id", "dev-1")
	d.set("selected_location", "gravelines-03")
	d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) {
		return nil, &ipc.Error{Code: "tunnel_handshake_timeout"}
	})
	connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/devices":
			legacyDeviceList(w, "dev-1")
		case "POST /v1/devices":
			_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1", Address: "10.8.0.2/32"})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	if err := app.connect(t.Context(), []string{"paris", "--protocol", "wireguard"}); err == nil {
		t.Fatal("the connection succeeded")
	}
	if got := d.get("selected_location"); got != dualStackLocation.ID {
		t.Fatalf("next selection = %q, want the location the user chose", got)
	}
}

// Whatever the reason for which the API refuses to place the device at the
// location asked for, that location does not stay as the next selection.
// Without a refusal the device may be there, or the user may want to try
// again: the choice stays.
func TestSelectionFollowsTheAnswerOfTheAPI(t *testing.T) {
	const register, migrate = "POST /v1/devices", "POST /v1/devices/dev-1/location-migrations"
	const attach = "POST /v1/devices/dev-1/profiles/wireguard"
	refused := func(status int, code string) func(*accountBench) {
		return func(b *accountBench) {
			b.refusals[register], b.refusals[migrate] = refusal(status, code), refusal(status, code)
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(b *accountBench)
		kept  bool
		only  string // the only kind of device concerned
	}{
		{"locked", refused(409, "device_location_locked"), false, ""},
		{"no capacity", refused(409, "capacity_unavailable"), false, ""},
		{"unavailable", refused(503, "node_unavailable"), false, ""},
		{"unknown there", refused(400, "invalid_location"), false, ""},
		{"account refused", refused(403, "subscription_required"), false, ""},
		{"another move in progress", refused(409, "location_migration_pending"), false, ""},
		{"server failure with a code", refused(500, "internal_error"), false, ""},
		{"server failure without a code", refused(502, ""), true, ""},
		{"no answer", func(b *accountBench) {
			cut := func() { panic(http.ErrAbortHandler) }
			b.before[register], b.before[migrate] = cut, cut
		}, true, ""},
		{"stopped", func(b *accountBench) {
			refused(409, "device_location_locked")(b)
			var stopped atomic.Bool
			stop := func() { stopped.Store(true) }
			b.before[register], b.before[migrate] = stop, stop
			b.d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
				generation := "g"
				if stopped.Load() {
					generation = "stopped"
				}
				return map[string]any{"tunnel": nil, "protection": nil, "stopGeneration": generation}, nil
			})
			b.d.handle("wireguard.prepareConnection", func(json.RawMessage) (any, *ipc.Error) { return map[string]any{"stopGeneration": "g"}, nil })
		}, true, "wireguard"},
		{"accepted, then lost", func(b *accountBench) {
			b.refusals[migrate] = openVPNAnswer{http.StatusAccepted, map[string]string{"migration_id": "move", "device_id": "dev-1",
				"source_location_id": "frankfurt-01", "target_location_id": "paris-01", "status": "draining"}}
			b.refusals["GET /v1/devices/dev-1/location-migrations/move"] = refusal(http.StatusNotFound, "not_found")
		}, true, "amneziawg"},
		{"moved, profile refused", func(b *accountBench) { b.refusals[attach] = refusal(409, "capacity_unavailable") }, true, "amneziawg"},
		{"moved, tunnel failed", func(b *accountBench) {
			b.d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) {
				return nil, &ipc.Error{Code: "tunnel_handshake_timeout"}
			})
		}, true, ""},
	} {
		for _, kind := range []string{"wireguard", "amneziawg"} {
			if tc.only != "" && tc.only != kind {
				continue
			}
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				b := newAccountBench(t)
				device := b.add("u1", "key-1", "frankfurt-01")
				device.amnezia = kind == "amneziawg"
				b.d.set("current_device_id", device.id)
				b.d.set("selected_location", "frankfurt-01")
				tc.setup(b)
				code, _, said := b.run("connect", "paris", "--protocol", "wireguard")
				want := "frankfurt-01"
				if tc.kept {
					want = "paris-01"
				}
				if got := b.d.get("selected_location"); code != 1 || got != want {
					t.Errorf("exit %d, next selection %q, want %q (%s)", code, got, want, said)
				}
			})
		}
	}
}

// A device that cannot leave its location is told which one it is, and how
// to connect there.
func TestLocationLockNamesTheLocationOfTheDevice(t *testing.T) {
	const unknown = "This device is tied to its current location (see fuzevpn devices). If trying again later gives the same answer, remove this device in the FuzeVPN app to use another location."
	named := func(city, id string) string {
		return "This device is tied to its current location: " + city + ". Connect to it with: fuzevpn connect " + id + ". If trying again later gives the same answer, remove this device in the FuzeVPN app to use another location."
	}
	type location = map[string]string
	for _, tc := range []struct {
		name     string
		location location
		profile  string
		want     string
	}{
		{"city", location{"id": "frankfurt-01", "city": "Frankfurt", "display_name": "Germany"}, "wireguard", named("Frankfurt", "frankfurt-01")},
		{"shared device", location{"id": "frankfurt-01", "city": "Frankfurt"}, "amneziawg", named("Frankfurt", "frankfurt-01")},
		{"displayed name only", location{"id": "frankfurt-01", "display_name": "Frankfurt am Main"}, "wireguard", named("Frankfurt am Main", "frankfurt-01")},
		{"what a terminal would interpret", location{"id": "frankfurt-01\u202e", "city": "Frank\x1bfurt"}, "wireguard", named("Frankfurt", "frankfurt-01")},
		{"no name", location{"id": "frankfurt-01"}, "wireguard", unknown},
		{"no identifier", location{"city": "Frankfurt"}, "wireguard", unknown},
		{"no location", nil, "wireguard", unknown},
		// The list contradicts the refusal: it does not tell where to go.
		{"the location refused", location{"id": dualStackLocation.ID, "city": "Paris"}, "wireguard", unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					device := map[string]any{"device_id": "dev-1", "kind": "vpn", "profiles": []api.DeviceProfile{{Protocol: tc.profile, Status: "active"}}}
					if tc.location != nil {
						device["location"] = tc.location
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"limit": 5, "devices": []any{device}})
					return
				}
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "device_location_locked"})
			})
			if code := app.Run([]string{"connect", "paris", "--protocol", "wireguard"}); code != 1 {
				t.Fatalf("exit %d", code)
			}
			if !strings.HasSuffix(errOut(app), "\n"+tc.want+"\n") {
				t.Errorf("said %q, want %q last", errOut(app), tc.want)
			}
		})
	}
}

// Whatever a connection fails on, the user reads what stays blocked, once,
// then the cause. A mistake in the command itself comes before anything is
// asked of the service.
func TestFailedConnectionSaysWhatStaysBlockedThenTheCause(t *testing.T) {
	const blocked = "The kill switch keeps blocking traffic outside the VPN. `fuzevpn disconnect` restores the normal connection."
	refused := func(status int, request, code string) func(*accountBench) {
		return func(b *accountBench) { b.refusals[request] = refusal(status, code) }
	}
	connected := func(b *accountBench) {
		b.d.handle("system.status", statusWith(map[string]any{"protocol": "wireguard", "phase": "tunnel", "killSwitch": true}, map[string]any{"protocol": "wireguard", "connected": true}))
	}
	for _, tc := range []struct {
		name  string
		args  string
		setup func(b *accountBench)
		want  []string
	}{
		{"session ended", "paris", refused(401, "GET /v1/me", "unauthorized"), []string{blocked, "Your session has expired. Run: fuzevpn login"}},
		{"locations refused", "paris", refused(403, "GET /v1/locations", "email_verification_required"), []string{blocked, "Verify your e-mail address before using the VPN."}},
		{"saved location gone", "", func(b *accountBench) { b.d.set("selected_location", "gravelines-03") }, []string{blocked, "Error: the saved location is no longer available."}},
		{"unknown location", "atlantis", nil, []string{blocked, "Unknown location. List them with: fuzevpn locations"}},
		{"OpenVPN missing", "paris --protocol openvpn", func(b *accountBench) {
			b.d.handle("openvpn.isAvailable", func(json.RawMessage) (any, *ipc.Error) { return false, nil })
		}, []string{blocked, "Error: OpenVPN is not installed"}},
		{"registration refused", "paris", refused(409, "POST /v1/devices", "server_full"), []string{blocked, "This location is full. Choose another one."}},
		{"tunnel failed", "paris --protocol wireguard", func(b *accountBench) {
			b.d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) {
				return nil, &ipc.Error{Code: "tunnel_handshake_timeout"}
			})
		}, []string{blocked, "The VPN server did not confirm the connection."}},
		{"connected tunnel", "atlantis", connected, []string{"Unknown location. List them with: fuzevpn locations"}},
		{"mistake in the command", "paris --protocol pigeon", nil, []string{"Error: protocol is auto, wireguard, openvpn, stealth or amneziawg"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newAccountBench(t)
			if tc.setup != nil {
				tc.setup(b)
			}
			code, _, said := b.run(append([]string{"connect"}, strings.Fields(tc.args)...)...)
			lines := strings.Split(strings.TrimSuffix(said, "\n"), "\n")
			mistake := tc.name == "mistake in the command"
			if (code != 1) != mistake || (code != 2) == mistake || len(lines) != len(tc.want) {
				t.Fatalf("exit %d, said %q, want %q", code, lines, tc.want)
			}
			for i, want := range tc.want {
				if !strings.HasPrefix(lines[i], want) {
					t.Errorf("line %d: %q, want %q", i+1, lines[i], want)
				}
			}
			if mistake && b.d.called("system.status") {
				t.Error("the service was asked")
			}
		})
	}
}
