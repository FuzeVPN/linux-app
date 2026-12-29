// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

func TestStoreCompareAndSet(t *testing.T) {
	e := apiTestEngine(t)
	call := func(raw string) (any, *ipc.Error) {
		return e.Handle(t.Context(), ipc.Caller{}, ipc.Request{
			Channel: "store", Method: "compareAndSet", Args: json.RawMessage(raw),
		})
	}
	for _, args := range []string{
		`{"key":"theme_mode","expected":null,"value":"light"}`,
		`{"key":"current_device_id","expected":null}`,
		`{"key":"current_device_id","value":"dev-1"}`,
		`{"key":"current_device_id","expected":true,"value":"dev-1"}`,
		`{"key":"current_device_id","expected":null,"value":{}}`,
		`{"key":"split_tunnel_settings","expected":null,"value":null}`,
		`{"key":"security_settings","expected":null,"value":null}`,
		`{"key":"security_settings","expected":"v3|1|1|1|1","value":null}`,
		`{"key":"security_settings","value":"v3|1|1|1|1"}`,
		`{"key":"selected_location","expected":null,"value":null}`,
		`{"key":"selected_location","value":"paris-01"}`,
	} {
		if got, err := call(args); got != nil || err == nil || err.Code != "invalid_argument" {
			t.Errorf("%s: got %v, %v, want invalid_argument", args, got, err)
		}
	}
	for _, tc := range []struct {
		args string
		want bool
	}{
		{`{"key":"split_tunnel_settings","expected":"","value":"a"}`, false},
		{`{"key":"split_tunnel_settings","expected":null,"value":""}`, true},
		{`{"key":"split_tunnel_settings","expected":null,"value":"b"}`, false},
		{`{"key":"split_tunnel_settings","expected":"","value":"a"}`, true},
		{`{"key":"split_tunnel_settings","expected":"","value":"b"}`, false},
		{`{"key":"security_settings","expected":"","value":"v3|1|1|1|1"}`, false},
		{`{"key":"security_settings","expected":null,"value":"v3|1|1|1|1"}`, true},
		{`{"key":"security_settings","expected":null,"value":"v3|0|1|1|1"}`, false},
		{`{"key":"security_settings","expected":"v3|1|1|1|1","value":"v3|1|1|0|1"}`, true},
		{`{"key":"security_settings","expected":"v3|1|1|1|1","value":"v3|0|1|1|1"}`, false},
		{`{"key":"current_device_id","expected":null,"value":"dev-1"}`, true},
		{`{"key":"current_device_id","expected":"dev-1","value":"dev-2"}`, true},
		{`{"key":"current_device_id","expected":"dev-1","value":null}`, false},
		{`{"key":"current_device_id","expected":"dev-2","value":null}`, true},
	} {
		if got, err := call(tc.args); err != nil || got != tc.want {
			t.Fatalf("%s: got %v, %v, want %v", tc.args, got, err, tc.want)
		}
	}
	if v, ok, err := e.store.Read(0, "split_tunnel_settings"); err != nil || !ok || v != "a" {
		t.Fatalf("stale edit changed the setting: %q, %v, %v", v, ok, err)
	}
	if v, ok, err := e.store.Read(0, "security_settings"); err != nil || !ok || v != "v3|1|1|0|1" {
		t.Fatalf("stale edit changed the security settings: %q, %v, %v", v, ok, err)
	}
	if _, ok, err := e.store.Read(0, "current_device_id"); err != nil || ok {
		t.Fatalf("device still present after conditional delete: %v, %v", ok, err)
	}
}

func TestStoreCompareAndSetLocationPreservesNewerSelection(t *testing.T) {
	e := apiTestEngine(t)
	for _, step := range []struct {
		method string
		args   string
		want   any
	}{
		{"compareAndSet", `{"key":"selected_location","expected":null,"value":"frankfurt-01"}`, true},
		{"compareAndSet", `{"key":"selected_location","expected":"frankfurt-01","value":"frankfurt-02"}`, true},
		// During a migration, the CLI chooses another destination.
		{"write", `{"key":"selected_location","value":"paris-01"}`, nil},
		{"compareAndSet", `{"key":"selected_location","expected":"frankfurt-02","value":"frankfurt-03"}`, false},
		{"compareAndSet", `{"key":"selected_location","expected":null,"value":"frankfurt-03"}`, false},
		{"read", `{"key":"selected_location"}`, "paris-01"},
	} {
		got, err := e.Handle(t.Context(), ipc.Caller{}, ipc.Request{
			Channel: "store", Method: step.method, Args: json.RawMessage(step.args),
		})
		if err != nil || got != step.want {
			t.Fatalf("%s %s: got %v, %v, want %v", step.method, step.args, got, err, step.want)
		}
	}
}

func TestStoreCompareAndSetDeviceAfterStop(t *testing.T) {
	e := apiTestEngine(t)
	req := ipc.Request{
		Channel: "store", Method: "compareAndSet",
		Args: json.RawMessage(`{"key":"current_device_id","expected":null,"value":"dev-1","stopGeneration":"` + e.stopGeneration(0) + `"}`),
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.handleStore(ctx, ipc.Caller{}, req); err != errCancelled {
		t.Fatalf("abandoned client: %v", err)
	}
	e.mu.Lock()
	e.stops.Add(1)
	e.mu.Unlock()
	if _, err := e.Handle(t.Context(), ipc.Caller{}, req); err != errCancelled {
		t.Fatalf("obsolete generation: %v", err)
	}
	if _, ok, err := e.store.Read(0, "current_device_id"); err != nil || ok {
		t.Fatalf("device written after cancellation: %v, %v", ok, err)
	}
}
