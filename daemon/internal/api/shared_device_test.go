// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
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

// The API accepted the move: a read of its state that fails for a moment is
// sent again, never the request that started it. A refusal of the read, or a
// failure that lasts, ends the wait within its bound.
func TestMoveSurvivesAFailedReadOfItsState(t *testing.T) {
	const move = `{"migration_id":"move","device_id":"dev","source_location_id":"a","target_location_id":"b","status":`
	for _, tc := range []struct {
		name       string
		status     int // 0 cuts the answer, repeated without a Retry-After.
		retryAfter string
		body       string
		lasting    bool
		reads      int32 // 0: more than one.
		ok         bool
	}{
		{name: "server failure", status: 502, retryAfter: "0", reads: 2, ok: true},
		{name: "definite server code", status: 503, retryAfter: "0", body: `{"error":"node_unavailable"}`, reads: 2, ok: true},
		{name: "rate limit", status: 429, retryAfter: "1", body: `{"error":"rate_limited"}`, reads: 2, ok: true},
		{name: "answer cut", reads: 2, ok: true},
		{name: "unknown move", status: 404, body: `{"error":"not_found"}`, reads: 1},
		{name: "wait beyond the bound", status: 429, retryAfter: "90", body: `{"error":"rate_limited"}`, reads: 1},
		{name: "lasting failure", status: 502, retryAfter: "1", lasting: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.lasting {
				saved := migrationBudget
				migrationBudget = 2500 * time.Millisecond
				t.Cleanup(func() { migrationBudget = saved })
			}
			var posts, reads, guards atomic.Int32
			client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts.Add(1)
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusAccepted)
					_, _ = io.WriteString(w, move+`"draining"}`)
					return
				}
				if reads.Add(1) > 1 && !tc.lasting {
					_, _ = io.WriteString(w, move+`"ready"}`)
					return
				}
				if tc.status == 0 {
					cutAnswer(w, http.StatusOK)
					return
				}
				if tc.retryAfter != "" {
					w.Header().Set("Retry-After", tc.retryAfter)
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			client.BeforeRetry = func(context.Context) error { guards.Add(1); return nil }
			started := time.Now()
			err := client.MigrateDevice(t.Context(), "dev", "a", "b")
			if (err == nil) != tc.ok || posts.Load() != 1 || time.Since(started) > 10*time.Second ||
				(tc.reads != 0 && reads.Load() != tc.reads) || (tc.reads == 0 && reads.Load() < 2) {
				t.Fatalf("got %v after %d starts and %d reads", err, posts.Load(), reads.Load())
			}
			if guards.Load() != reads.Load()-1 {
				t.Errorf("%d checks of the attempt for %d reads", guards.Load(), reads.Load())
			}
			var refusal *Error
			if tc.status != 0 && !tc.ok && (!errors.As(err, &refusal) || refusal.Status != tc.status) {
				t.Errorf("the reason was lost: %v", err)
			}
		})
	}

	// Another failure of the caller's conditions ends the wait.
	stopped := errors.New("stopped")
	var reads atomic.Int32
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "0")
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, move+`"draining"}`)
			return
		}
		reads.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	})
	client.BeforeRetry = func(context.Context) error { return stopped }
	if err := client.MigrateDevice(t.Context(), "dev", "a", "b"); !errors.Is(err, stopped) || reads.Load() != 1 {
		t.Fatalf("got %v after %d reads", err, reads.Load())
	}
}

// A read that never gets its answer is held to the same bound.
func TestMoveIsBoundedWhenAReadStalls(t *testing.T) {
	saved := migrationBudget
	migrationBudget = 500 * time.Millisecond
	t.Cleanup(func() { migrationBudget = saved })
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, `{"migration_id":"move","device_id":"dev","source_location_id":"a","target_location_id":"b","status":"draining"}`)
			return
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	started := time.Now()
	if err := client.MigrateDevice(t.Context(), "dev", "a", "b"); !errors.Is(err, errMigrationInProgress) || time.Since(started) > 3*time.Second {
		t.Fatalf("got %v after %v", err, time.Since(started))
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
		if (err == nil) != tc.ok || MoveAccepted(err) == tc.ok || count.Load() != 3 {
			t.Errorf("%s got %v, accepted %v, calls %d", tc.last, err, MoveAccepted(err), count.Load())
		}
	}
	client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":"device_location_locked"}`)
	})
	if err := client.MigrateDevice(t.Context(), "dev", "a", "b"); !IsCode(err, "device_location_locked") || MoveAccepted(err) {
		t.Errorf("a refusal: %v, accepted %v", err, MoveAccepted(err))
	}
}
