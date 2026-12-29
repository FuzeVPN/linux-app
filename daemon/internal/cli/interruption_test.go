// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/prefs"
)

// Bench I1, H5 and I3: the tunnel is lost while no window is open, and the
// kill switch keeps the computer offline. status used to say only
// "Disconnected, traffic blocked by the kill switch". It now tells whether
// the service is reconnecting by itself, or what to run when it is not.
func TestStatusTellsWhatHappensAfterALostConnection(t *testing.T) {
	blocked := map[string]any{"protocol": "wireguard", "phase": "prepared", "killSwitch": true, "dnsProtection": true, "enforced": true}
	connected := map[string]any{"protocol": "wireguard", "interface": "fuzevpn-wg", "connected": true}
	for _, tc := range []struct {
		name    string
		reply   map[string]any
		want    []string
		without []string
	}{
		{
			"reconnecting after a loss",
			map[string]any{"protection": blocked, "tunnel": nil, "autoConnect": false, "reconnecting": true, "connectionLost": true},
			[]string{"Connection:", "lost; the service is reconnecting by itself", "fuzevpn connect", "fuzevpn disconnect"},
			nil,
		},
		{
			"reconnecting at startup",
			map[string]any{"protection": blocked, "tunnel": nil, "autoConnect": true, "reconnecting": true, "connectionLost": false},
			[]string{"Connection:", "the service is reconnecting by itself"},
			[]string{"lost"},
		},
		{
			"lost and left to the user",
			map[string]any{"protection": blocked, "tunnel": nil, "autoConnect": false, "reconnecting": false, "connectionLost": true},
			[]string{"Connection:", "lost and not reconnected by the service", "run fuzevpn connect to reconnect", "fuzevpn disconnect to restore the normal connection"},
			[]string{"reconnecting by itself"},
		},
		{
			"lost, and another connection being prepared",
			map[string]any{"protection": blocked, "tunnel": nil, "autoConnect": false, "reconnecting": false, "connectionLost": true, "preparing": true},
			[]string{"Connecting"},
			[]string{"Connection:", "fuzevpn connect"},
		},
		{
			"lost, and the next tunnel starting",
			map[string]any{"protection": blocked, "tunnel": map[string]any{"protocol": "wireguard", "connected": false}, "autoConnect": false, "reconnecting": false, "connectionLost": true},
			[]string{"Connecting"},
			[]string{"Connection:", "fuzevpn connect"},
		},
		{
			"connected again",
			map[string]any{"protection": blocked, "tunnel": connected, "autoConnect": false, "reconnecting": false, "connectionLost": false},
			[]string{"Connected"},
			[]string{"Connection:"},
		},
		{
			"nothing lost",
			map[string]any{"protection": blocked, "tunnel": nil, "autoConnect": false, "reconnecting": false, "connectionLost": false},
			[]string{"traffic blocked by the kill switch"},
			[]string{"Connection:"},
		},
		{
			"an earlier service",
			map[string]any{"protection": blocked, "tunnel": nil, "autoConnect": false},
			[]string{"traffic blocked by the kill switch"},
			[]string{"Connection:"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := startFakeDaemon(t)
			d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) { return tc.reply, nil })
			if err := app.status(context.Background()); err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.want {
				if !strings.Contains(out(app), want) {
					t.Errorf("missing %q in\n%s", want, out(app))
				}
			}
			for _, without := range tc.without {
				if strings.Contains(out(app), without) {
					t.Errorf("unexpected %q in\n%s", without, out(app))
				}
			}
		})
	}
}

// The service reconnects a lost tunnel by itself only when the account
// wants it: every connection carries the automatic reconnection setting.
func TestConnectionCarriesTheAutomaticReconnectionSetting(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		sec := prefs.Security{KillSwitch: true, DNSProtection: true, WebRTCProtection: true, AutoReconnect: enabled}
		args := protectionArgs(sec, prefs.Split{Version: 1})
		if got, ok := args["autoReconnect"].(bool); !ok || got != enabled {
			t.Errorf("autoReconnect = %v (%v), want %v", args["autoReconnect"], ok, enabled)
		}
		// What the service receives with the connection itself.
		connect := openVPNConnectArgs(api.OpenVPNActivation{Address: "10.9.0.2/32"}, false, args)
		if got, ok := connect["autoReconnect"].(bool); !ok || got != enabled {
			t.Errorf("OpenVPN connection: autoReconnect = %v (%v), want %v", connect["autoReconnect"], ok, enabled)
		}
	}
}
