// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// statusLine returns what the line name of the status holds, empty when it
// is missing.
func statusLine(output, name string) string {
	for _, line := range strings.Split(output, "\n") {
		if rest, ok := strings.CutPrefix(line, name+":"); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// A tunnel that carries no traffic is said as such, with its cause and the
// remedy that works for this account, and with what stays blocked.
func TestStatusTellsWhyTheTunnelCarriesNothing(t *testing.T) {
	const (
		silent    = "Not connected, the VPN server no longer answers"
		repairing = "Not connected, the service is repairing the VPN interface"
		detoured  = "Not connected, another VPN or program takes the traffic of this computer"
		replaced  = "Not connected, another connection was prepared and the current tunnel is blocked"
		blocked   = "The kill switch keeps blocking traffic outside the VPN. `fuzevpn disconnect` restores the normal connection."
		release   = " (fuzevpn disconnect releases it)"
	)
	type object = map[string]any
	broken := func(reason string) object {
		return object{"protocol": "wireguard", "connected": false, "reason": reason}
	}
	taken := object{"protocol": "wireguard", "connected": false, "reason": "interfaceLost", "detoured": true}
	own := object{"protocol": "wireguard", "phase": "tunnel", "killSwitch": true}
	other := object{"protocol": "wireguard", "phase": "tunnel", "killSwitch": true, "ownedByAnotherUser": true}
	away := object{"protocol": "wireguard", "phase": "tunnel", "killSwitch": true, "ownedByAnotherUser": true, "ownerAway": true}
	off := object{"protocol": "wireguard", "phase": "tunnel", "killSwitch": false, "dnsProtection": true}
	notApplied := object{"protocol": "wireguard", "phase": "tunnel", "killSwitch": false, "enforced": false}
	for _, tc := range []struct {
		name       string
		tunnel     object
		protection object
		preparing  any
		status     string
		remaining  string
	}{
		{"connected", object{"protocol": "wireguard", "connected": true}, own, false, "Connected", ""},
		{"connecting", broken("connecting"), own, false, "Connecting", blocked},
		{"earlier service", object{"protocol": "wireguard", "connected": false}, own, nil, "Connecting", blocked},
		{"unknown reason", broken("future"), own, false, "Connecting", blocked},
		{"server silent", broken("serverSilent"), own, false, silent + " (run fuzevpn connect to connect again)", blocked},
		{"server silent, prepared elsewhere", broken("serverSilent"), own, true, silent + " (run fuzevpn connect to connect again)", blocked},
		{"server silent, kill switch off", broken("serverSilent"), off, false, silent + " (run fuzevpn connect to connect again)", ""},
		{"server silent, not applied", broken("serverSilent"), notApplied, false, silent + " (run fuzevpn connect to connect again)", ""},
		{"server silent, another account", broken("serverSilent"), other, false, silent, ""},
		{"server silent, account away", broken("serverSilent"), away, false, silent + release, ""},
		{"interface lost", broken("interfaceLost"), own, false, repairing, blocked},
		{"interface lost, account away", broken("interfaceLost"), away, false, repairing, ""},
		{"traffic taken", taken, own, false, detoured + " (stop it: the tunnel then resumes by itself)", blocked},
		{"traffic taken, kill switch off", taken, off, false, detoured + " (stop it: the tunnel then resumes by itself)", ""},
		{"traffic taken, another account", taken, other, false, detoured, ""},
		{"traffic taken, account away", taken, away, false, detoured + release, ""},
		{"replaced", broken("replaced"), own, false, replaced + " (run fuzevpn connect, or fuzevpn disconnect)", blocked},
		{"replaced, another account", broken("replaced"), other, false, replaced, ""},
		{"replaced, account away", broken("replaced"), away, false, replaced + release, ""},
		{"replaced, no protection", broken("replaced"), nil, false, replaced + " (run fuzevpn connect, or fuzevpn disconnect)", ""},
		{"being replaced", broken("replaced"), own, true, "Connecting", blocked},
		{"first preparation", nil, own, true, "Connecting", ""},
		{"no tunnel", nil, own, false, "Disconnected, traffic blocked by the kill switch" + release, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := startFakeDaemon(t)
			d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
				reply := object{"tunnel": nil, "protection": nil, "autoConnect": false}
				if tc.tunnel != nil {
					reply["tunnel"] = tc.tunnel
				}
				if tc.protection != nil {
					reply["protection"] = tc.protection
				}
				if tc.preparing != nil {
					reply["preparing"] = tc.preparing
				}
				return reply, nil
			})
			if code := app.Run([]string{"status"}); code != 0 {
				t.Fatalf("exit %d, %s", code, errOut(app))
			}
			if got := statusLine(out(app), "Status"); got != tc.status {
				t.Errorf("status %q, want %q", got, tc.status)
			}
			if got := statusLine(out(app), "Protection"); got != tc.remaining {
				t.Errorf("protection %q, want %q", got, tc.remaining)
			}
			owned := tc.protection["ownedByAnotherUser"] == true
			if (statusLine(out(app), "Owner") != "") != owned {
				t.Errorf("owner:\n%s", out(app))
			}
		})
	}
}
