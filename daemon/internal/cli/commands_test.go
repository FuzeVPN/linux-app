// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/prefs"
)

func TestPendingOpenVPNProfileReportsRetryDelay(t *testing.T) {
	msg := describe(&api.Error{Code: "openvpn_operation_pending", RetryAfter: 90 * time.Second})
	if !strings.Contains(msg, "OpenVPN") || !strings.Contains(msg, "Retry in 90 s.") {
		t.Errorf("missing delay: %q", msg)
	}
}

func TestHelpAndUsageErrorsMakeNoRequests(t *testing.T) {
	api := startAPI(t, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		t.Errorf("unexpected API request %s", r.URL.Path)
	})
	d, app := startFakeDaemon(t)
	d.set("access_token", "classic-session")
	for _, command := range []string{"login", "logout", "connect", "c", "disconnect", "d", "status", "s", "locations", "account", "devices", "devices remove", "settings", "set lan", "split add", "diagnostics", "version"} {
		for _, flag := range []string{"--help", "-h"} {
			app.Out.(*strings.Builder).Reset()
			if rc := app.Run(append(strings.Fields(command), flag)); rc != 0 || !strings.Contains(out(app), "Usage:") {
				t.Errorf("%s %s: exit %d, output %q", command, flag, rc, out(app))
			}
		}
	}
	for _, args := range []string{
		"logout extra", "disconnect --bad", "d extra", "status extra", "account extra", "settings extra", "diagnostics extra", "version extra",
		"login --no-browser extra", "login --email=", "login --email --no-browser", "locations --bad", "connect --bad",
		"devices remove", "devices remove id extra", "devices remove id/id", "devices remove --bogus", "devices foo",
		"set lan bad", "set split-mode bad", "set split-tunnel bad", "set killswitch bad", "set autoconnect bad", "set protocol bad",
		"set bad on", "set lan", "split add x extra", "split add", "split add bad", "split remove 0.0.0.0/0", "split reset",
		"login bad", "connect --protocol bad", "connect --protocol stealth", "connect paris --protocol amneziawg", "connect --protocol=", "bad",
	} {
		app.Err.(*strings.Builder).Reset()
		if rc := app.Run(strings.Fields(args)); rc != 2 || !strings.HasPrefix(errOut(app), "Usage: fuzevpn ") && !strings.HasPrefix(errOut(app), "Error: ") && args != "bad" {
			t.Errorf("%s: exit %d, %q", args, rc, errOut(app))
		}
	}
	if rc := app.Run([]string{"connect", ""}); rc != 2 {
		t.Errorf("empty location: exit %d", rc)
	}
	if requests := api.seen(); len(requests) > 0 {
		t.Errorf("API calls %v", requests)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.calls) > 0 {
		t.Errorf("service calls %v", d.calls)
	}
}

// Failures that happen together are each said, on a line of their own.
func TestSimultaneousFailuresAreSaidApart(t *testing.T) {
	const startup, protocol = "Error: the service did not report the connection at startup\n", "Error: unknown saved protocol. Choose one with fuzevpn set protocol\n"
	const busy = "The FuzeVPN service is busy. Try again.\n"
	for _, tc := range []struct {
		command string
		status  any
		want    string
	}{
		{"settings", map[string]any{"autoConnect": nil}, startup + protocol},
		{"settings", nil, busy + protocol},
		{"status", map[string]any{}, "Error: the service did not report the tunnel and protection state\n" + startup},
	} {
		d, app := startFakeDaemon(t)
		d.set("vpn_protocol", "future")
		d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
			if tc.status == nil {
				return nil, &ipc.Error{Code: "broker_busy"}
			}
			return tc.status, nil
		})
		if rc := app.Run([]string{tc.command}); rc != 1 || errOut(app) != tc.want {
			t.Errorf("%s: exit %d, %q", tc.command, rc, errOut(app))
		}
	}

	// The API out of reach and a release that is pending, at the sign-out.
	d, app := connectingDaemon(t, &portalProbe{})
	d.set("renewable_session", renewableRecord(t, accessOld, testNow.Add(time.Hour), refreshOld, nil))
	closedAPI(t)
	for _, method := range []string{"wireguard.disconnectAll", "system.forgetAccount", "store.delete"} {
		d.handle(method, func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
	}
	d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
		return map[string]any{"tunnel": nil, "protection": nil, "releasePending": true}, nil
	})
	rc := app.Run([]string{"logout"})
	lines := strings.Split(strings.TrimSuffix(errOut(app), "\n"), "\n")
	if rc != 1 || len(lines) < 2 || !strings.HasSuffix(lines[len(lines)-2], "sudo fuzevpnd --recover-network") || !strings.HasPrefix(lines[len(lines)-1], "The FuzeVPN API cannot be reached") {
		t.Errorf("logout: exit %d, %q", rc, errOut(app))
	}

	// The same failure twice is said once, and an error that wraps two others
	// in its own sentence stays whole.
	unavailable := &ipc.Error{Code: "broker_unavailable"}
	if got := causes(errors.Join(unavailable, errors.Join(unavailable, errNotLoggedIn))); len(got) != 3 {
		t.Errorf("nested causes %v", got)
	}
	wrapped := deviceUpdateError(errors.New("refused"))
	if got := causes(wrapped); len(got) != 1 || describe(got[0]) != "Error: could not update the current device: refused" {
		t.Errorf("wrapped cause %v", got)
	}
}

// What the service answers in place of a cause leads to a remedy that can
// work.
func TestServiceFailuresNameARemedy(t *testing.T) {
	stopped := describe(&ipc.Error{Code: "broker_unavailable"})
	if !strings.Contains(stopped, "sudo systemctl enable --now fuzevpnd") || !strings.Contains(stopped, "sudo systemctl stop fuzevpnd, then sudo fuzevpnd --recover-network") {
		t.Errorf("service stopped: %q", stopped)
	}
	// connect has already checked that OpenVPN is installed.
	failed := describe(&ipc.Error{Code: "openvpn_adapter_failed", Message: "OpenVPN could not start."})
	if strings.Contains(failed, "nstall OpenVPN") || !strings.Contains(failed, "journalctl -u fuzevpnd") {
		t.Errorf("OpenVPN: %q", failed)
	}
	if missing := describe(errOpenVPNMissing); !strings.Contains(missing, "install OpenVPN 2.5 or later") {
		t.Errorf("OpenVPN missing: %q", missing)
	}
}

func TestHelpDescribesAutomaticReconnection(t *testing.T) {
	for _, line := range strings.Split(usage, "\n") {
		if strings.Contains(line, "auto-reconnect") {
			if !strings.HasSuffix(line, "Bring a lost connection back automatically") {
				t.Errorf("got %q", line)
			}
			return
		}
	}
	t.Error("no line for auto-reconnect")
}

func TestLogoutReportsFinalStateAfterStoppingBothProtocols(t *testing.T) {
	active := map[string]any{"protocol": "wireguard", "connected": true}
	for _, tc := range []struct {
		name        string
		state       map[string]any
		unavailable bool
		failedStops int
		wantExit    int
	}{
		{"second stop completed release", map[string]any{"tunnel": nil, "protection": nil}, false, 1, 0},
		{"route cleanup failed", map[string]any{"tunnel": nil, "protection": nil, "releasePending": false}, false, 2, 1},
		{"empty status", map[string]any{}, false, 0, 1},
		{"null status", nil, false, 0, 1},
		{"missing tunnel", map[string]any{"protection": nil}, false, 0, 1},
		{"missing protection", map[string]any{"tunnel": nil}, false, 0, 1},
		{"active tunnel", map[string]any{"tunnel": active}, false, 0, 1},
		{"prepared", map[string]any{"protection": map[string]any{"protocol": "wireguard"}}, false, 0, 1},
		{"release pending", map[string]any{"releasePending": true}, false, 0, 1},
		{"service unavailable", nil, true, 0, 1},
		{"other account", map[string]any{"tunnel": active, "protection": map[string]any{"protocol": "wireguard", "ownedByAnotherUser": true}}, false, 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := startFakeDaemon(t)
			d.set("access_token", "classic-session")
			d.handle("store.delete", func(raw json.RawMessage) (any, *ipc.Error) {
				var item struct{ Key string }
				if err := json.Unmarshal(raw, &item); err != nil {
					t.Error(err)
				}
				d.mu.Lock()
				delete(d.store, item.Key)
				d.mu.Unlock()
				return nil, nil
			})
			for i, protocol := range []string{"wireguard", "openvpn"} {
				d.handle(protocol+".disconnect", func(json.RawMessage) (any, *ipc.Error) {
					if i < tc.failedStops {
						return nil, &ipc.Error{Code: "network_protection_failed"}
					}
					return nil, nil
				})
			}
			d.handle("system.forgetAccount", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
				if tc.unavailable {
					return nil, &ipc.Error{Code: "broker_busy"}
				}
				return tc.state, nil
			})
			rc := app.Run([]string{"logout"})
			if rc != tc.wantExit || !strings.Contains(out(app), "Signed out") || (tc.wantExit != 0) != strings.Contains(errOut(app), "fuzevpn disconnect") {
				t.Fatalf("exit %d, stdout %q, stderr %q", rc, out(app), errOut(app))
			}
			// The VPN of another account is not even asked to stop.
			stopped := tc.name != "other account"
			if d.get("access_token") != "" || !d.called("system.status") || d.called("openvpn.disconnect") != stopped || d.called("wireguard.disconnect") != stopped || !d.called("system.forgetAccount") {
				t.Fatal("incomplete sign out")
			}
		})
	}
}

func TestLogoutReportsFinalRoutingFailureEvenIfWireGuardStopped(t *testing.T) {
	d, app := startFakeDaemon(t)
	d.handle("system.status", statusWith(nil, nil))
	err := app.confirmSignOutDisconnect(t.Context(), nil, &ipc.Error{Code: "network_protection_failed"})
	if !hasServiceCode(err, "network_protection_failed") {
		t.Fatalf("lost final release error: %v", err)
	}
}

func TestStatusSeparatesUnconfirmedLocationFromSelection(t *testing.T) {
	d, app := startFakeDaemon(t)
	d.handle("system.status", statusWith(map[string]any{"protocol": "wireguard"}, map[string]any{"protocol": "wireguard", "connected": true}))
	for _, location := range []string{"failed-target", "gui-selection"} {
		d.set("selected_location", location)
		app.Out.(*strings.Builder).Reset()
		if err := app.status(context.Background()); err != nil {
			t.Fatal(err)
		}
		got := strings.Join(strings.Fields(out(app)), " ")
		if !strings.Contains(got, "Location: unknown") || !strings.Contains(got, "Next selection: "+location) {
			t.Errorf("output %s", got)
		}
	}
}

func TestDevicesReadFailureNeverRemovesCurrentDevice(t *testing.T) {
	api := startAPI(t, func(_ http.ResponseWriter, r *http.Request, _ map[string]string) { t.Errorf("unexpected %s", r.Method) })
	d, app := startFakeDaemon(t)
	d.handle("store.read", func(raw json.RawMessage) (any, *ipc.Error) {
		var item struct{ Key string }
		if err := json.Unmarshal(raw, &item); err != nil {
			t.Error(err)
		}
		switch item.Key {
		case "access_token":
			return "classic-session", nil
		case "current_device_id":
			return nil, &ipc.Error{Code: "broker_busy"}
		}
		return nil, nil
	})
	if rc := app.Run([]string{"devices", "remove", "this-device"}); rc != 1 || !strings.Contains(errOut(app), "service is busy") || len(api.seen()) != 0 {
		t.Errorf("exit %d, stderr %q, requests %v", rc, errOut(app), api.seen())
	}
}

func TestDevicesRecognizesConfirmedAmneziaWGHintAfterSignIn(t *testing.T) {
	for _, args := range [][]string{{"devices"}, {"devices", "remove", "dev-1"}} {
		d, app := connectingDaemon(t, &portalProbe{})
		d.set("amneziawg_device_id", "dev-1")
		fake := startAPI(t, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			if r.Method != http.MethodGet || r.URL.Path != "/v1/devices" {
				t.Errorf("unexpected request %s %s", r.Method, r.URL)
				http.NotFound(w, r)
				return
			}
			sharedDeviceList(w, dualStackLocation.ID, false)
		})
		rc := app.Run(args)
		if len(fake.seen()) != 1 || (len(args) == 1 && (rc != 0 || !strings.Contains(out(app), "(this computer)"))) ||
			(len(args) == 3 && (rc != 1 || !strings.Contains(errOut(app), "current device"))) {
			t.Errorf("%v exit %d, output %q, error %q, requests %v", args, rc, out(app), errOut(app), fake.seen())
		}
	}
}

func TestLANChangesOnlyLAN(t *testing.T) {
	for _, tc := range []struct {
		enabled bool
		mode    string
	}{{false, "exclude"}, {false, "include"}, {true, "include"}, {true, "exclude"}} {
		_, app := startFakeDaemon(t)
		want := prefs.Split{Version: 1, Enabled: tc.enabled, Mode: tc.mode, Exclude: []string{"10.1.0.0/16"}, Include: []string{"10.2.0.0/16"}}
		if saved, err := app.saveSplit(context.Background(), nil, want); err != nil || !saved {
			t.Fatalf("seed settings: saved=%v, error=%v", saved, err)
		}
		for _, enable := range []bool{true, false} {
			app.Out.(*strings.Builder).Reset()
			if rc := app.Run([]string{"set", "lan", yesNo(enable)}); rc != 0 {
				t.Fatalf("set lan: %s", errOut(app))
			}
			want.LAN = enable
			got, err := app.splitTunnel(context.Background())
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v (%v), want %+v", got, err, want)
			}
			if (!tc.enabled || tc.mode != "exclude") && !strings.Contains(out(app), "remains "+yesNo(tc.enabled)+" (mode "+tc.mode+")") {
				t.Errorf("missing effect of the preference: %s", out(app))
			}
		}
	}
}

func TestSettingsDistinguishesUnavailableAndDisabled(t *testing.T) {
	for _, tc := range []struct {
		state map[string]any
		want  string
		exit  int
	}{
		{map[string]any{"autoConnect": true}, "on", 0},
		{map[string]any{"autoConnect": false}, "off", 0},
		{map[string]any{}, "unknown", 1},
		{nil, "unknown", 1},
	} {
		d, app := startFakeDaemon(t)
		d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
			if tc.state == nil {
				return nil, &ipc.Error{Code: "broker_busy"}
			}
			return tc.state, nil
		})
		rc := app.Run([]string{"settings"})
		if rc != tc.exit || (tc.exit == 1) != (errOut(app) != "") || !strings.Contains(strings.Join(strings.Fields(out(app)), " "), "autoconnect "+tc.want) {
			t.Errorf("exit %d, stdout %q, stderr %q", rc, out(app), errOut(app))
		}
	}
}
