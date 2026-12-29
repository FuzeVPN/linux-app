// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/prefs"
)

func TestDeviceRemovalRechecksBindingAfterLookup(t *testing.T) {
	for _, scenario := range []string{"current", "changed", "hint changed", "read failed", "different"} {
		t.Run(scenario, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			if scenario == "current" {
				d.set("current_device_id", "dev-1")
			}
			if scenario == "different" {
				d.set("current_device_id", "dev-2")
			}
			var reads, hints atomic.Int32
			d.handle("store.read", func(raw json.RawMessage) (any, *ipc.Error) {
				var arg struct{ Key string }
				if err := json.Unmarshal(raw, &arg); err != nil {
					t.Error(err)
				}
				switch arg.Key {
				case "current_device_id":
					if reads.Add(1) > 1 && scenario == "read failed" {
						return nil, &ipc.Error{Code: "storage_failure"}
					}
				case "amneziawg_device_id":
					if scenario == "changed" {
						d.set("current_device_id", "dev-1")
					}
					if hints.Add(1) > 1 && scenario == "hint changed" {
						return "dev-1", nil
					}
				}
				if v := d.get(arg.Key); v != "" {
					return v, nil
				}
				return nil, nil
			})
			api := startAPI(t, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
				if r.Method != http.MethodDelete || r.URL.Path != "/v1/devices/dev-1" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				w.WriteHeader(http.StatusNoContent)
			})
			code := app.Run([]string{"devices", "remove", "dev-1"})
			want := 0
			if scenario == "different" {
				want = 1
			}
			if len(api.seen()) != want || (code == 0) != (want == 1) {
				t.Fatalf("exit %d, requests %v, stderr %q", code, api.seen(), errOut(app))
			}
		})
	}
}

func TestDeviceRemovalRechecksBindingBeforeRetry(t *testing.T) {
	for _, changed := range []bool{false, true} {
		d, base := connectingDaemon(t, &portalProbe{})
		app, _, _ := testApp(base.daemon)
		d.set("renewable_session", renewableRecord(t, accessOld, testNow.Add(time.Hour), refreshOld, nil))
		d.set("current_device_id", "dev-2")
		var requests atomic.Int32
		startAPI(t, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			switch r.URL.Path {
			case "/v1/auth/session/refresh":
				if changed {
					d.set("current_device_id", "dev-1")
				}
				writeTokens(w, accessNew, refreshNew)
			case "/v1/devices/dev-1":
				if requests.Add(1) == 1 {
					unauthorized(w)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				t.Errorf("unexpected request %s", r.URL.Path)
				http.NotFound(w, r)
			}
		})
		rc := app.Run([]string{"devices", "remove", "dev-1"})
		want := int32(2)
		if changed {
			want = 1
		}
		if (rc != 0) != changed || requests.Load() != want {
			t.Errorf("changed %v, exit %d, attempts %d, stderr %q", changed, rc, requests.Load(), errOut(app))
		}
	}
}

func TestConcurrentSplitEdits(t *testing.T) {
	for _, other := range []string{"split add 10.2.0.0/16", "set lan on", "set split-mode include"} {
		t.Run(other, func(t *testing.T) {
			d, first := startFakeDaemon(t)
			second, _, _ := testApp(first.daemon)
			var writes atomic.Int32
			d.handle("store.compareAndSet", func(raw json.RawMessage) (any, *ipc.Error) {
				// Deliver a second client's update between read and commit.
				if writes.Add(1) == 1 {
					if rc := second.Run(strings.Fields(other)); rc != 0 {
						t.Errorf("concurrent edit failed: %s", errOut(second))
					}
				}
				return d.compareAndSet(raw)
			})
			rc := first.Run([]string{"split", "add", "10.1.0.0/16"})
			got, err := first.splitTunnel(t.Context())
			if err != nil || d.called("store.write") {
				t.Fatalf("read: %v, unconditional write: %v", err, d.called("store.write"))
			}
			switch other {
			case "set split-mode include":
				if rc == 0 || got.Mode != "include" || len(got.Include)+len(got.Exclude) != 0 {
					t.Fatalf("range silently redirected: %+v", got)
				}
			case "set lan on":
				if rc != 0 || !got.LAN || !slices.Equal(got.Exclude, []string{"10.1.0.0/16"}) {
					t.Fatalf("lost LAN setting or range: %+v", got)
				}
			default:
				if rc != 0 || !slices.Equal(got.Exclude, []string{"10.2.0.0/16", "10.1.0.0/16"}) {
					t.Fatalf("lost range: %+v", got)
				}
			}
		})
	}
}

func TestSplitConflictAndUnsupportedDaemonNeverBlindlyOverwrite(t *testing.T) {
	for _, result := range []string{"conflict", "empty", "unsupported"} {
		t.Run(result, func(t *testing.T) {
			d, app := startFakeDaemon(t)
			var attempts atomic.Int32
			d.handle("store.compareAndSet", func(json.RawMessage) (any, *ipc.Error) {
				attempts.Add(1)
				switch result {
				case "unsupported":
					return nil, &ipc.Error{Code: "not_implemented"}
				case "empty":
					return nil, nil
				}
				return false, nil
			})
			if app.Run([]string{"set", "lan", "on"}) == 0 || d.called("store.write") || attempts.Load() == 0 || attempts.Load() > 4 {
				t.Fatalf("attempts %d, stderr %q", attempts.Load(), errOut(app))
			}
		})
	}
}

func TestUnreadableSplitRequiresExplicitReset(t *testing.T) {
	original := `{"v":1,"enabled":true,"mode":"include","include":["10.1.0.0/16"],"exclude":[],"lan":false}`
	for _, bad := range []string{
		"{", "null", "{}",
		strings.Replace(original, `"v":1`, `"v":2`, 1),
		strings.Replace(original, `"v":1`, `"v":1,"future":true`, 1),
		strings.Replace(original, "true", `"yes"`, 1),
		strings.Replace(original, "false", "null", 1),
		strings.Replace(original, "[]", "null", 1),
		strings.Replace(original, "10.1.0.0/16", "invalid", 1),
		strings.Replace(original, `"include"`, `"automatic"`, 1),
	} {
		d, app := startFakeDaemon(t)
		d.set(prefs.SplitKey, bad)
		for _, command := range []string{"set lan on", "set split-mode exclude", "split add 10.2.0.0/16", "split reset"} {
			if app.Run(strings.Fields(command)) == 0 || d.get(prefs.SplitKey) != bad || d.called("store.compareAndSet") {
				t.Fatalf("%s changed or accepted %q", command, bad)
			}
		}
		if app.Run([]string{"split", "reset", "--confirm"}) != 0 {
			t.Fatal("explicit reset failed")
		}
		s, err := app.splitTunnel(t.Context())
		if err != nil || s.Enabled || s.Mode != "exclude" || s.LAN || len(s.Include)+len(s.Exclude) != 0 {
			t.Fatalf("bad reset: %+v, %v", s, err)
		}
	}
}

func TestLogoutReportsCleanupAndStopIndependently(t *testing.T) {
	for _, scenario := range []string{"optional unsupported", "cleanup failure", "session failure"} {
		t.Run(scenario, func(t *testing.T) {
			d, app := startFakeDaemon(t)
			d.set("access_token", "classic-session")
			d.set("current_device_id", "dev-1")
			d.handle("wireguard.disconnectAll", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			d.handle("system.status", statusWith(nil, nil))
			if scenario == "cleanup failure" {
				d.handle("system.status", statusWith(nil, map[string]any{"connected": true}))
			}
			var last atomic.Bool
			d.handle("store.delete", func(raw json.RawMessage) (any, *ipc.Error) {
				var arg struct{ Key string }
				if err := json.Unmarshal(raw, &arg); err != nil {
					t.Error(err)
				}
				if arg.Key == "amneziawg_profile" {
					last.Store(true)
				}
				if arg.Key == "stealth_cache" || arg.Key == "amneziawg_profile" {
					if scenario == "optional unsupported" {
						return nil, &ipc.Error{Code: "invalid_argument"}
					}
					if scenario == "cleanup failure" {
						return nil, &ipc.Error{Code: "storage_failure"}
					}
				}
				if arg.Key == "access_token" && scenario == "session failure" {
					return nil, &ipc.Error{Code: "storage_failure"}
				}
				d.mu.Lock()
				delete(d.store, arg.Key)
				d.mu.Unlock()
				return nil, nil
			})
			rc := app.Run([]string{"logout"})
			if !last.Load() || !d.called("system.status") || d.get("current_device_id") != "" || (rc == 0) != (scenario == "optional unsupported") {
				t.Fatalf("incomplete logout: exit %d, %s", rc, errOut(app))
			}
			if scenario == "cleanup failure" {
				for _, item := range []string{"stealth_cache", "amneziawg_profile", "storage_failure", "fuzevpn disconnect"} {
					if !strings.Contains(errOut(app), item) {
						t.Errorf("missing %s from %q", item, errOut(app))
					}
				}
			}
			if scenario == "session failure" && (strings.Contains(out(app), "Signed out") || !strings.Contains(out(app), "VPN stop confirmed")) {
				t.Errorf("misleading result %q", out(app))
			}
		})
	}
}

func TestDisconnectChecksFinalStateWithoutStoppingAgain(t *testing.T) {
	for _, state := range []string{"active", "prepared", "pending", "incomplete", "cleanup failed", "clean"} {
		t.Run(state, func(t *testing.T) {
			d, app := startFakeDaemon(t)
			var stops atomic.Int32
			d.handle("wireguard.disconnectAll", func(json.RawMessage) (any, *ipc.Error) {
				stops.Add(1)
				if state == "cleanup failed" {
					return nil, &ipc.Error{Code: "network_protection_failed"}
				}
				return nil, nil
			})
			d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
				reply := map[string]any{"tunnel": nil, "protection": nil}
				switch state {
				case "active":
					reply["tunnel"] = map[string]any{"connected": true}
				case "prepared":
					reply["protection"] = map[string]any{"phase": "prepared"}
				case "pending":
					reply["releasePending"] = true
				case "incomplete":
					delete(reply, "tunnel")
				}
				return reply, nil
			})
			rc := app.Run([]string{"disconnect"})
			if stops.Load() != 1 || d.called("openvpn.disconnect") || !d.called("system.status") ||
				(rc == 0) != (state == "clean") || strings.Contains(out(app), "connection is restored") != (state == "clean") {
				t.Fatalf("exit %d, stops %d, output %q, error %q", rc, stops.Load(), out(app), errOut(app))
			}
			for _, want := range []string{"the network stays blocked", "sudo systemctl stop fuzevpnd, then sudo fuzevpnd --recover-network"} {
				if strings.Contains(errOut(app), want) != (state == "pending") {
					t.Errorf("%q: %q", want, errOut(app))
				}
			}
		})
	}
}

func TestStatusRequiresExplicitFields(t *testing.T) {
	for _, field := range []string{"tunnel", "protection", "autoConnect", "null autoConnect", "complete"} {
		t.Run(field, func(t *testing.T) {
			d, app := startFakeDaemon(t)
			reply := map[string]any{"tunnel": nil, "protection": nil, "autoConnect": false}
			delete(reply, field)
			if field == "null autoConnect" {
				reply["autoConnect"] = nil
			}
			d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) { return reply, nil })
			rc := app.Run([]string{"status"})
			got := strings.Join(strings.Fields(out(app)), " ")
			if (rc == 0) != (field == "complete") ||
				strings.Contains(got, "Connect at startup: unknown") != strings.HasSuffix(field, "autoConnect") ||
				strings.Contains(got, "Status: unknown") != (field == "tunnel" || field == "protection") {
				t.Errorf("exit %d, output %q", rc, got)
			}
		})
	}
}

func TestSetAutoconnectReportsComputerStartup(t *testing.T) {
	d, app := startFakeDaemon(t)
	var enabled atomic.Bool
	d.handle("system.setAutoConnect", func(raw json.RawMessage) (any, *ipc.Error) {
		var arg struct{ Enabled bool }
		if err := json.Unmarshal(raw, &arg); err != nil {
			t.Error(err)
		}
		enabled.Store(arg.Enabled)
		return nil, nil
	})
	d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
		return map[string]any{"tunnel": nil, "protection": nil, "autoConnect": enabled.Load()}, nil
	})
	for _, on := range []bool{true, false} {
		app.Out.(*strings.Builder).Reset()
		if rc := app.Run([]string{"set", "autoconnect", yesNo(on)}); rc != 0 {
			t.Fatal(errOut(app))
		}
		state, err := app.daemonStatus(t.Context())
		if err != nil || !state.autoConnectKnown || state.AutoConnect != on ||
			!strings.Contains(out(app), "computer startup: "+yesNo(on)) || strings.Contains(out(app), "next connection") {
			t.Fatalf("state %+v, error %v, output %q", state, err, out(app))
		}
	}
}
