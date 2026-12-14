// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"encoding/json"
	"net/http"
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
