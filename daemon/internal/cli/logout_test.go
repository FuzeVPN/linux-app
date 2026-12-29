// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// A sign-out stops the VPN of its own account only, also as root and also
// when the owner of the other one is away. The rest of the sign-out goes on.
func TestLogoutStopsOnlyItsOwnVPN(t *testing.T) {
	const others = "The VPN of another account remains in place.\n"
	const left = "The VPN was left in place: restart the FuzeVPN service, then run fuzevpn disconnect if this VPN is yours.\n"
	mine := map[string]any{"protocol": "wireguard", "phase": "connected", "killSwitch": true}
	theirs := map[string]any{"protocol": "wireguard", "phase": "connected", "killSwitch": true, "ownedByAnotherUser": true, "ownerAway": true}
	tunnel := map[string]any{"protocol": "wireguard", "connected": true}
	for _, tc := range []struct {
		name               string
		root               bool
		older              bool
		protection, tunnel map[string]any
		status             string // the error of system.status, if any
		stop               string // the error of disconnectAll, if any
		// The arguments of each disconnectAll, and what is said.
		stops []string
		said  string
		fails bool
	}{
		{name: "own VPN", protection: mine, tunnel: tunnel, stops: []string{`{"ownOnly":true}`}},
		{name: "nothing", stops: []string{`{"ownOnly":true}`}},
		{name: "another account", protection: theirs, tunnel: tunnel, stop: "runtime_owned_by_another_user", stops: []string{`{"ownOnly":true}`}, said: others},
		// The status never tells root that the VPN belongs to someone else.
		{name: "root, another account", root: true, protection: mine, tunnel: tunnel, stop: "runtime_owned_by_another_user", stops: []string{`{"ownOnly":true}`}, said: others},
		{name: "failed stop", protection: mine, tunnel: tunnel, stop: "network_protection_failed", stops: []string{`{"ownOnly":true}`}, fails: true},
		{name: "older, own VPN", older: true, protection: mine, tunnel: tunnel, stops: []string{""}},
		{name: "older, nothing", older: true, stops: []string{""}},
		{name: "older, another account", older: true, protection: theirs, tunnel: tunnel, said: others},
		{name: "older, root, protection", older: true, root: true, protection: mine, said: left},
		{name: "older, root, tunnel", older: true, root: true, tunnel: tunnel, said: left},
		{name: "older, root, status unreadable", older: true, root: true, status: "broker_busy", said: left},
		{name: "older, root, nothing", older: true, root: true, stops: []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := startFakeDaemon(t)
			app.root = tc.root
			d.set("access_token", "classic-session")
			d.set("device_removed", "u1")
			var stops []string
			stopped := false
			d.handle("system.hello", func(json.RawMessage) (any, *ipc.Error) {
				if tc.older {
					return map[string]any{"version": "1.0.7"}, nil
				}
				return map[string]any{"version": "1.0.8", "features": []string{"disconnectOwnOnly"}}, nil
			})
			d.handle("wireguard.disconnectAll", func(raw json.RawMessage) (any, *ipc.Error) {
				d.mu.Lock()
				defer d.mu.Unlock()
				stops = append(stops, string(raw))
				if tc.stop != "" {
					return nil, &ipc.Error{Code: tc.stop}
				}
				stopped = true
				return nil, nil
			})
			d.handle("system.status", func(raw json.RawMessage) (any, *ipc.Error) {
				d.mu.Lock()
				defer d.mu.Unlock()
				if tc.status != "" {
					return nil, &ipc.Error{Code: tc.status}
				}
				if stopped {
					return statusWith(nil, nil)(raw)
				}
				return statusWith(tc.protection, tc.tunnel)(raw)
			})
			var deleted []string
			d.handle("store.delete", func(raw json.RawMessage) (any, *ipc.Error) {
				var arg struct{ Key string }
				_ = json.Unmarshal(raw, &arg)
				d.mu.Lock()
				defer d.mu.Unlock()
				deleted = append(deleted, arg.Key)
				return nil, nil
			})
			d.handle("system.forgetAccount", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			rc := app.Run([]string{"logout"})
			if (rc != 0) != tc.fails || !slices.Equal(stops, tc.stops) || d.called("wireguard.disconnect") || d.called("openvpn.disconnect") {
				t.Errorf("exit %d, stops %q, %q", rc, stops, errOut(app))
			}
			if !slices.Contains(deleted, "access_token") || slices.Contains(deleted, "device_removed") || !d.called("system.forgetAccount") {
				t.Errorf("incomplete sign-out: %v", deleted)
			}
			if !tc.fails {
				if said := out(app) + errOut(app); strings.Count(said, others) != strings.Count(tc.said, others) || strings.Count(said, left) != strings.Count(tc.said, left) ||
					!strings.HasSuffix(out(app), "Signed out.\n") {
					t.Errorf("said %q", said)
				}
			}
		})
	}
}
