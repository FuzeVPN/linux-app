// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// preferenceTestWait asks for the next event after seq as a client that
// follows the events does, and gives up after limit.
func preferenceTestWait(t *testing.T, e *Engine, caller ipc.Caller, seq int64, limit time.Duration) waitEventResult {
	t.Helper()
	return e.events.waitEvent(context.Background(), caller, waitEventArgs{After: &seq, Epoch: e.events.epoch, Sync: true}, limit)
}

// Bench P06: `fuzevpn set protocol auto` from a terminal, and the open
// window went on showing the previous protocol until its next action:
// nothing told it that another client had written the preference.
func TestSharedPreferenceChangeIsAnnouncedToTheOtherClients(t *testing.T) {
	e := apiTestEngine(t)
	cli := ipc.Caller{UID: 1000, PID: 4242}
	window := ipc.Caller{UID: 1000, PID: 4141}
	other := ipc.Caller{UID: 1001, PID: 5151}
	store := func(caller ipc.Caller, method, args string) any {
		t.Helper()
		// After the access check of Handle, which these accounts of the
		// test would not pass.
		result, err := e.handleStore(t.Context(), caller, ipc.Request{Channel: "store", Method: method, Args: json.RawMessage(args)})
		if err != nil {
			t.Fatalf("%s %s: %+v", method, args, err)
		}
		return result
	}
	seq := int64(0)
	expect := func(step string) {
		t.Helper()
		got := preferenceTestWait(t, e, window, seq, 10*time.Second)
		if got.Event != "preferencesChanged" || got.Own == nil || *got.Own {
			t.Fatalf("%s: the window got %q (own=%v), want preferencesChanged from another client", step, got.Event, got.Own)
		}
		// The client that wrote it knows already.
		if echo := preferenceTestWait(t, e, cli, seq, 10*time.Second); echo.Event != "preferencesChanged" || echo.Own == nil || !*echo.Own {
			t.Fatalf("%s: the writer got %q (own=%v), want its own echo", step, echo.Event, echo.Own)
		}
		// Another account learns nothing of it, and waits for its delay.
		if leaked := preferenceTestWait(t, e, other, seq, 50*time.Millisecond); leaked.Event != "none" {
			t.Fatalf("%s: another account got %q", step, leaked.Event)
		}
		seq = got.Seq
	}
	store(cli, "write", `{"key":"vpn_protocol","value":"auto"}`)
	expect("write")
	store(cli, "compareAndSet", `{"key":"selected_location","expected":null,"value":"frankfurt-01"}`)
	expect("conditional write")
	store(cli, "delete", `{"key":"vpn_protocol"}`)
	expect("delete")

	// A conditional write that changed nothing, a session and a device
	// binding are not preferences to read again.
	if saved := store(cli, "compareAndSet", `{"key":"selected_location","expected":"paris-01","value":"paris-02"}`); saved != false {
		t.Fatalf("stale conditional write saved: %v", saved)
	}
	store(cli, "write", `{"key":"access_token","value":"session"}`)
	store(cli, "write", `{"key":"theme_mode","value":"dark"}`)
	if got := preferenceTestWait(t, e, window, seq, 50*time.Millisecond); got.Event != "none" {
		t.Fatalf("announced %q for a write that is not a shared preference", got.Event)
	}
	// An event for everyone published after one of another account still
	// reaches the clients that skipped it.
	store(other, "write", `{"key":"vpn_protocol","value":"openvpn"}`)
	e.events.publish("networkAvailable")
	if got := preferenceTestWait(t, e, window, seq, 10*time.Second); got.Event != "networkAvailable" {
		t.Fatalf("after an event of another account: %q, want networkAvailable", got.Event)
	}
}

// Bench CLI-222: the command line takes back the location it selected for
// an attempt the API refused. When there was none before, the selection is
// removed, but only while it still is the refused one.
func TestStoreRemovesTheSelectedLocationOnlyWhileItIsTheExpectedOne(t *testing.T) {
	e := apiTestEngine(t)
	for _, step := range []struct {
		method string
		args   string
		want   any
	}{
		{"write", `{"key":"selected_location","value":"frankfurt-01"}`, nil},
		// The window selected another location meanwhile.
		{"write", `{"key":"selected_location","value":"paris-01"}`, nil},
		{"compareAndSet", `{"key":"selected_location","expected":"frankfurt-01","value":null}`, false},
		{"read", `{"key":"selected_location"}`, "paris-01"},
		{"compareAndSet", `{"key":"selected_location","expected":"paris-01","value":null}`, true},
		{"read", `{"key":"selected_location"}`, nil},
	} {
		got, err := e.Handle(t.Context(), ipc.Caller{}, ipc.Request{
			Channel: "store", Method: step.method, Args: json.RawMessage(step.args),
		})
		if err != nil || got != step.want {
			t.Fatalf("%s %s: got %v, %v, want %v", step.method, step.args, got, err, step.want)
		}
	}
	// Removing whatever is there, or another setting, stays refused.
	for _, args := range []string{
		`{"key":"selected_location","expected":null,"value":null}`,
		`{"key":"split_tunnel_settings","expected":"a","value":null}`,
	} {
		_, err := e.Handle(t.Context(), ipc.Caller{}, ipc.Request{Channel: "store", Method: "compareAndSet", Args: json.RawMessage(args)})
		if err == nil || err.Code != "invalid_argument" {
			t.Fatalf("%s: %v, want invalid_argument", args, err)
		}
	}
}
