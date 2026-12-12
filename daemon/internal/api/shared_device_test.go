// SPDX-License-Identifier: MPL-2.0

package api

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
)

func TestAttachWireGuardUsesClosedBodyAndConfirmsDevice(t *testing.T) {
	for _, tc := range []struct {
		status   int
		id       string
		families []string
		ok       bool
	}{
		{201, "device", []string{"ipv4", "ipv6"}, true},
		{200, "device", nil, true},
		{202, "device", nil, false},
		{200, "other", nil, false},
		{201, "", nil, false},
	} {
		client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/devices/device/profiles/wireguard" {
				t.Errorf("unexpected request %s %s", r.Method, r.URL)
			}
			var body map[string]any
			want := map[string]any{"public_key": "wg-key"}
			if tc.families != nil {
				want["ip_families"] = []any{"ipv4", "ipv6"}
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !reflect.DeepEqual(body, want) {
				t.Errorf("unexpected payload %v (%v)", body, err)
			}
			w.WriteHeader(tc.status)
			_ = json.NewEncoder(w).Encode(DeviceConfiguration{DeviceID: tc.id, Address: "10.8.0.2/32"})
		})
		cfg, err := client.AttachWireGuardProfile(t.Context(), "device", "wg-key", tc.families)
		if tc.ok && (err != nil || cfg.DeviceID != "device" || cfg.Address == "") ||
			!tc.ok && (!IsCode(err, "invalid_api_response") || cfg.DeviceID != "") {
			t.Errorf("status %d device %q got %v, %v", tc.status, tc.id, cfg, err)
		}
	}
}

func TestMoveConfirmsReadyOnTheSameMigration(t *testing.T) {
	for _, tc := range []struct {
		last string
		ok   bool
	}{
		{`{"migration_id":"move","device_id":"dev","source_location_id":"a","target_location_id":"b","status":"ready"}`, true},
		{`{"migration_id":"move","device_id":"dev","source_location_id":"a","target_location_id":"b","status":"blocked"}`, false},
		{`{"migration_id":"other","device_id":"dev","source_location_id":"a","target_location_id":"b","status":"ready"}`, false},
		{`{"migration_id":"move","device_id":"other","source_location_id":"a","target_location_id":"b","status":"ready"}`, false},
		{`{"migration_id":"move","device_id":"dev","source_location_id":"a","target_location_id":"c","status":"ready"}`, false},
	} {
		var count atomic.Int32
		client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "0")
			switch count.Add(1) {
			case 1:
				body, _ := io.ReadAll(r.Body)
				if r.Method != http.MethodPost || r.URL.Path != "/v1/devices/dev/location-migrations" || string(body) != `{"location_id":"b"}` {
					t.Errorf("start %s %s %s", r.Method, r.URL, body)
				}
				w.WriteHeader(http.StatusAccepted)
				_, _ = io.WriteString(w, `{"migration_id":"move","device_id":"dev","source_location_id":"a","target_location_id":"b","status":"draining"}`)
			case 2, 3:
				if r.Method != http.MethodGet || r.URL.Path != "/v1/devices/dev/location-migrations/move" {
					t.Errorf("poll %s %s", r.Method, r.URL)
				}
				if count.Load() == 2 {
					_, _ = io.WriteString(w, `{"migration_id":"move","device_id":"dev","source_location_id":"a","target_location_id":"b","status":"activating"}`)
				} else {
					_, _ = io.WriteString(w, tc.last)
				}
			default:
				t.Error("unexpected extra request")
				http.NotFound(w, r)
			}
		})
		err := client.MigrateDevice(t.Context(), "dev", "a", "b")
		if (err == nil) != tc.ok || count.Load() != 3 {
			t.Errorf("%s got %v, calls %d", tc.last, err, count.Load())
		}
	}
}
