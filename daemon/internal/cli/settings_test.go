// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"encoding/json"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/prefs"
)

func TestSecuritySettingChecksOnlyAffectedProtections(t *testing.T) {
	for _, tc := range []struct {
		name, encoded, effect string
		status                bool
	}{
		{"kill-switch", "v3|0|1|1|1", afterDisconnect, true},
		{"auto-reconnect", "v3|1|1|1|0", nextConnection, false},
	} {
		d, app := startFakeDaemon(t)
		d.handle("system.status", statusWith(map[string]any{"killSwitch": true}, nil))
		if rc := app.Run([]string{"set", tc.name, "off"}); rc != 0 {
			t.Fatal(errOut(app))
		}
		if got := d.get(prefs.SecurityKey); got != tc.encoded || !d.called("store.compareAndSet") || d.called("store.write") {
			t.Errorf("%s: saved %q", tc.name, got)
		}
		if d.called("system.status") != tc.status || out(app) != tc.name+" set to off. "+tc.effect+"\n" {
			t.Errorf("%s: status requested %t, output %q", tc.name, d.called("system.status"), out(app))
		}
	}
}

func TestProtocolPreferenceDefaultsOnlyWhenAbsent(t *testing.T) {
	d, app := startFakeDaemon(t)
	if got, err := app.protocolPreference(t.Context()); got != "auto" || err != nil {
		t.Fatalf("absent preference: %q, %v", got, err)
	}
	for _, raw := range []string{"", "WireGuard", " wireguard ", "future"} {
		d.set("vpn_protocol", raw)
		if got, err := app.protocolPreference(t.Context()); got != "" || err == nil {
			t.Errorf("read %q as %q, error %v", raw, got, err)
		}
		if rc := app.Run([]string{"set", "protocol", raw}); rc != 2 || d.called("store.write") {
			t.Errorf("set %q: exit %d, wrote %t", raw, rc, d.called("store.write"))
		}
	}
}

func TestSplitChangeComparesEffectiveRangesBeforeInPlaceEdit(t *testing.T) {
	d, app := startFakeDaemon(t)
	d.set(prefs.SplitKey, `{"v":1,"enabled":true,"mode":"exclude","exclude":["10.1.0.0/16"],"include":[],"lan":false}`)
	_, changed, err := app.updateSplit(t.Context(), func(split *prefs.Split) error {
		split.Exclude[0] = "10.2.0.0/16"
		return nil
	})
	if err != nil || !changed {
		t.Errorf("changed %t, error %v", changed, err)
	}
}

// Every change made between the reading and the writing of another one is
// kept, whichever command or window made it.
func TestConcurrentSecurityEdits(t *testing.T) {
	settings := []string{"killswitch", "dns-protection", "webrtc-protection", "auto-reconnect"}
	for i, name := range settings {
		for j, other := range settings {
			if i == j {
				continue
			}
			t.Run(name+" during "+other, func(t *testing.T) {
				d, first := startFakeDaemon(t)
				second, _, _ := testApp(first.daemon)
				var writes atomic.Int32
				d.handle("store.compareAndSet", func(raw json.RawMessage) (any, *ipc.Error) {
					if writes.Add(1) == 1 {
						if rc := second.Run([]string{"set", other, "off"}); rc != 0 {
							t.Errorf("concurrent change failed: %s", errOut(second))
						}
					}
					return d.compareAndSet(raw)
				})
				if rc := first.Run([]string{"set", name, "off"}); rc != 0 {
					t.Fatal(errOut(first))
				}
				want := []string{"v3", "1", "1", "1", "1"}
				want[i+1], want[j+1] = "0", "0"
				if got := d.get(prefs.SecurityKey); got != strings.Join(want, "|") || d.called("store.write") {
					t.Fatalf("stored %q, unconditional write %v", got, d.called("store.write"))
				}
			})
		}
	}
}

// A change is refused, with nothing replaced, when the service cannot make
// it conditional, when the store does not answer, or when other clients
// never stop writing.
func TestSecurityChangeNeverOverwritesBlindly(t *testing.T) {
	const stored = "v3|0|1|0|1"
	for _, tc := range []struct {
		name, method, want string
		answer             func() (any, *ipc.Error)
		attempts           int32
	}{
		{"older service", "store.compareAndSet", "update and restart the FuzeVPN service before changing this setting", func() (any, *ipc.Error) { return nil, &ipc.Error{Code: "invalid_argument"} }, 1},
		{"oldest service", "store.compareAndSet", "update and restart the FuzeVPN service before changing this setting", func() (any, *ipc.Error) { return nil, &ipc.Error{Code: "not_implemented"} }, 1},
		{"busy record", "store.compareAndSet", "security settings changed concurrently. Check fuzevpn settings and try again", func() (any, *ipc.Error) { return false, nil }, 4},
		{"store unavailable", "store.read", "storage_failure", func() (any, *ipc.Error) { return nil, &ipc.Error{Code: "storage_failure"} }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := startFakeDaemon(t)
			d.set(prefs.SecurityKey, stored)
			var attempts atomic.Int32
			d.handle(tc.method, func(json.RawMessage) (any, *ipc.Error) { attempts.Add(1); return tc.answer() })
			rc := app.Run([]string{"set", "killswitch", "on"})
			if rc != 1 || !strings.Contains(errOut(app), tc.want) || out(app) != "" || attempts.Load() != tc.attempts ||
				d.get(prefs.SecurityKey) != stored || d.called("store.write") {
				t.Fatalf("exit %d, %q, %d attempts, stored %q", rc, errOut(app), attempts.Load(), d.get(prefs.SecurityKey))
			}
		})
	}
}

// An unreadable record leaves every protection on and says so. The first
// change repairs it, and no reading does.
func TestUnreadableSecuritySettings(t *testing.T) {
	const notice = "The saved security settings are unreadable. All protections stay on until you change one of them.\n"
	for _, bad := range []string{"", "v4|1|1|1|1", "v3|0|0|0|x"} {
		d, app := startFakeDaemon(t)
		d.handle("system.status", statusWith(nil, nil))
		d.set(prefs.SecurityKey, bad)
		if rc := app.Run([]string{"settings"}); rc != 0 || errOut(app) != notice || strings.Contains(strings.Split(out(app), "protocol")[0], "off") {
			t.Errorf("%q: exit %d, %q, %q", bad, rc, out(app), errOut(app))
		}
		if d.get(prefs.SecurityKey) != bad {
			t.Errorf("%q replaced by a reading", bad)
		}
		if rc := app.Run([]string{"set", "dns-protection", "off"}); rc != 0 || d.get(prefs.SecurityKey) != "v3|1|0|1|1" {
			t.Errorf("%q: exit %d, stored %q", bad, rc, d.get(prefs.SecurityKey))
		}
	}
	for _, protocol := range []string{"wireguard", "openvpn"} {
		b := newAccountBench(t)
		b.d.set(prefs.SecurityKey, "damaged")
		var prepared map[string]any
		b.d.handle(protocol+".prepareConnection", func(raw json.RawMessage) (any, *ipc.Error) { return nil, decodeArgs(t, raw, &prepared) })
		code, _, said := b.run("connect", "paris", "--protocol", protocol)
		if code != 0 || said != notice || prepared["killSwitch"] != true || prepared["dnsProtection"] != true || prepared["webRtcProtection"] != true {
			t.Errorf("%s: exit %d, %q, options %v", protocol, code, said, prepared)
		}
	}
}

func decodeArgs(t *testing.T, raw json.RawMessage, into any) *ipc.Error {
	t.Helper()
	if err := json.Unmarshal(raw, into); err != nil {
		t.Error(err)
	}
	return nil
}

// A protection in force is never lowered before a stop: the command says when
// a change will apply.
func TestSettingSaysWhenItApplies(t *testing.T) {
	const next, later = "It applies to the next connection.", "It applies after fuzevpn disconnect."
	const off = "Split tunneling is off; enable it with: fuzevpn set split-tunnel on"
	force := func(extra map[string]any) map[string]any {
		protection := map[string]any{"protocol": "wireguard", "phase": "connected", "killSwitch": true, "dnsProtection": false, "webRtcProtection": true, "splitTunnel": "off", "enforced": true}
		for key, value := range extra {
			protection[key] = value
		}
		return protection
	}
	for _, tc := range []struct {
		command    string
		protection map[string]any
		want       string
	}{
		{"set killswitch off", nil, next},
		{"set killswitch off", force(nil), later},
		{"set kill-switch off", force(nil), later},
		{"set killswitch on", force(map[string]any{"killSwitch": false}), next},
		{"set dns-protection off", force(nil), next},
		{"set webrtc-protection off", force(nil), later},
		{"set auto-reconnect off", force(nil), next},
		// The flags read false while the table is not in place.
		{"set dns-protection off", force(map[string]any{"enforced": false}), later},
		{"set killswitch off", force(map[string]any{"ownedByAnotherUser": true}), next},
		{"set split-tunnel on", force(nil), later},
		{"set split-tunnel on", nil, next},
		{"set split-tunnel off", force(map[string]any{"splitTunnel": "exclude"}), next},
		{"set split-mode exclude", force(nil), next},
		{"split add 10.2.0.0/16", force(nil), off},
		{"split remove 10.1.0.0/16", nil, off},
		{"set split-tunnel on; split add 10.2.0.0/16", force(nil), later},
		{"set split-tunnel on; split add 10.2.0.0/16", nil, next},
		{"set split-tunnel on; split remove 10.1.0.0/16", force(nil), next},
		{"set split-tunnel on; split remove 10.1.0.0/16", nil, next},
	} {
		d, app := startFakeDaemon(t)
		d.handle("system.status", statusWith(tc.protection, nil))
		d.set(prefs.SplitKey, `{"v":1,"enabled":false,"mode":"exclude","exclude":["10.1.0.0/16"],"include":[],"lan":false}`)
		commands := strings.Split(tc.command, "; ")
		for _, command := range commands {
			app.Out.(*strings.Builder).Reset()
			if rc := app.Run(strings.Fields(command)); rc != 0 {
				t.Fatalf("%s: %s", command, errOut(app))
			}
		}
		if got := out(app); !strings.HasSuffix(got, tc.want+"\n") || strings.Contains(got, later) != (tc.want == later) || strings.Contains(got, next) != (tc.want == next) {
			t.Errorf("%s, %v: %q", tc.command, tc.protection, got)
		}
	}
	// The change is made and reported even without a status.
	d, app := startFakeDaemon(t)
	d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) { return nil, &ipc.Error{Code: "broker_busy"} })
	if rc := app.Run([]string{"set", "killswitch", "off"}); rc != 0 || out(app) != "killswitch set to off. "+next+"\n" {
		t.Errorf("exit %d, %q", rc, out(app))
	}
}

// The options of a connection are the saved ones. An older service would
// lower the protection in force to them, so the command adds what it holds;
// the current one does it by itself and says what it kept.
func TestConnectionNeverLowersTheProtectionInForce(t *testing.T) {
	const split = `{"v":1,"enabled":true,"mode":"exclude","exclude":["10.1.0.0/16"],"include":[],"lan":false}`
	saved := map[string]any{"killSwitch": false, "dnsProtection": false, "webRtcProtection": false, "autoReconnect": false, "splitTunnelMode": "exclude"}
	kept := []string{"Kill switch stays on until you run fuzevpn disconnect.", "The previous split tunneling stays in force until you run fuzevpn disconnect."}
	for _, tc := range []struct {
		name       string
		preparing  any // nil: an older service
		protection map[string]any
		want       map[string]any
	}{
		{"older, nothing in force", nil, nil, saved},
		{"older, kill switch", nil, map[string]any{"killSwitch": true, "splitTunnel": "exclude"}, map[string]any{"killSwitch": true}},
		{"older, DNS and WebRTC", nil, map[string]any{"dnsProtection": true, "webRtcProtection": true, "splitTunnel": "off"}, map[string]any{"dnsProtection": true, "webRtcProtection": true, "splitTunnelMode": nil}},
		{"older, not enforced", nil, map[string]any{"enforced": false, "splitTunnel": "include"}, map[string]any{"killSwitch": true, "dnsProtection": true, "webRtcProtection": true}},
		{"current", false, map[string]any{"killSwitch": true, "splitTunnel": "off"}, saved},
	} {
		for _, protocol := range []string{"wireguard", "openvpn"} {
			t.Run(tc.name+"/"+protocol, func(t *testing.T) {
				b := newAccountBench(t)
				b.d.set(prefs.SecurityKey, "v3|0|0|0|0")
				b.d.set(prefs.SplitKey, split)
				b.d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
					status := map[string]any{"tunnel": nil, "protection": nil, "autoConnect": false}
					if tc.protection != nil {
						status["protection"] = tc.protection
					}
					if tc.preparing != nil {
						status["preparing"] = tc.preparing
					}
					return status, nil
				})
				var prepared, connected map[string]any
				b.d.handle(protocol+".prepareConnection", func(raw json.RawMessage) (any, *ipc.Error) {
					answer := map[string]any{"stopGeneration": ""}
					if tc.preparing != nil {
						answer["kept"] = []string{"killSwitch", "splitTunnel", "future"}
					}
					return answer, decodeArgs(t, raw, &prepared)
				})
				method := "wireguard.connect"
				if protocol == "openvpn" {
					method = "openvpn.importAndConnect"
				}
				b.d.handle(method, func(raw json.RawMessage) (any, *ipc.Error) { return nil, decodeArgs(t, raw, &connected) })
				code, output, said := b.run("connect", "paris", "--protocol", protocol)
				if code != 0 {
					t.Fatal(said)
				}
				for option, value := range saved {
					if changed, ok := tc.want[option]; ok {
						value = changed
					}
					if !reflect.DeepEqual(prepared[option], value) || !reflect.DeepEqual(connected[option], value) {
						t.Errorf("%s: prepared %v, connected %v, want %v", option, prepared[option], connected[option], value)
					}
				}
				want := "Connected to Paris.\n"
				if tc.preparing != nil {
					want += strings.Join(kept, "\n") + "\n"
				}
				if !strings.HasSuffix(output, want) {
					t.Errorf("said %q", output)
				}
			})
		}
	}
}

// The service names, in the details of the error, the setting or the network
// that makes a configuration impossible.
func TestRefusedConfigurationNamesItsCause(t *testing.T) {
	for _, code := range []string{"invalid_configuration", "openvpn_profile_rejected"} {
		for reason, want := range map[string]string{
			"excluded_range":   "The VPN address is inside a range you excluded. Remove it with fuzevpn split remove RANGE, run fuzevpn disconnect, then connect again.",
			"network_conflict": "The local network of this computer uses the address of the VPN. Use another network, then connect again.",
			"other":            "text of the service (" + code + ")",
		} {
			if got := describe(&ipc.Error{Code: code, Message: "text of the service", Details: map[string]any{"reason": reason}}); got != want {
				t.Errorf("%s, %s: %q", code, reason, got)
			}
		}
		if got := describe(&ipc.Error{Code: code, Message: "text of the service"}); got != "text of the service ("+code+")" {
			t.Errorf("%s: %q", code, got)
		}
	}
}

// The setting stays on while the next start would connect nothing: status
// says what is missing.
func TestStatusTellsWhetherTheStartWouldConnect(t *testing.T) {
	const missing = "on, after a new WireGuard connection (fuzevpn connect --protocol wireguard)"
	for _, tc := range []struct {
		enabled bool
		ready   any
		want    string
	}{{true, true, "on"}, {true, false, missing}, {true, nil, "on"}, {false, nil, "off for this account"}} {
		d, app := startFakeDaemon(t)
		d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
			return map[string]any{"tunnel": nil, "protection": nil, "autoConnect": tc.enabled, "autoConnectReady": tc.ready}, nil
		})
		if rc := app.Run([]string{"status"}); rc != 0 || !strings.HasSuffix(strings.Join(strings.Fields(out(app)), " "), "Connect at startup: "+tc.want) {
			t.Errorf("%v, ready %v: %q", tc.enabled, tc.ready, out(app))
		}
		app.Out.(*strings.Builder).Reset()
		if rc := app.Run([]string{"settings"}); rc != 0 || !strings.Contains(strings.Join(strings.Fields(out(app)), " "), "autoconnect "+yesNo(tc.enabled)+" split-tunnel") {
			t.Errorf("settings: %q", out(app))
		}
	}
}

// Under sudo, the settings are those of root. The command says so, and what
// becomes of the connection at startup of the other accounts.
func TestRootIsToldWhoseSettingsTheseAre(t *testing.T) {
	const note = "These are the settings of the root account. Every other account keeps its own.\n"
	for _, tc := range []struct{ command, root, user string }{
		{"settings", "", ""},
		{"set killswitch on", "", ""},
		{"set lan on", "", ""},
		{"set protocol openvpn", "", ""},
		{"split add 10.1.0.0/16", "", ""},
		{"split reset --confirm", "", ""},
		{"set autoconnect on", "Connect at computer startup: on for the root account, and no longer for any other account. Setting saved.\n", "Connect at computer startup: on. Setting saved.\n"},
		{"set autoconnect off", "Connect at computer startup: off, whichever account had turned it on. Setting saved.\n", "Connect at computer startup: off. Setting saved.\n"},
		{"status", "Connect at startup:  off for the root account\n", "Connect at startup:  off for this account\n"},
	} {
		for _, root := range []bool{true, false} {
			d, app := startFakeDaemon(t)
			app.root = root
			d.handle("system.status", statusWith(nil, nil))
			d.handle("system.setAutoConnect", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
			if rc := app.Run(strings.Fields(tc.command)); rc != 0 {
				t.Fatalf("%s: %s", tc.command, errOut(app))
			}
			want, said := tc.user, ""
			if root {
				want = tc.root
				if want == "" {
					said = note
				}
			}
			if !strings.HasSuffix(out(app), want) || errOut(app) != said {
				t.Errorf("%s, root %v: %q, %q", tc.command, root, out(app), errOut(app))
			}
		}
	}
}

// The connection at startup of another account is not a VPN to release.
func TestAutoconnectOfAnotherAccount(t *testing.T) {
	d, app := startFakeDaemon(t)
	d.handle("system.status", statusWith(map[string]any{"protocol": "wireguard", "ownedByAnotherUser": true, "ownerAway": true}, nil))
	d.handle("system.setAutoConnect", func(json.RawMessage) (any, *ipc.Error) {
		return nil, &ipc.Error{Code: "autoconnect_owned_by_another_user"}
	})
	const want = "The connection at startup is set by another account of this computer. That account can turn it off, or an administrator can: sudo fuzevpn set autoconnect off\n"
	if rc := app.Run([]string{"set", "autoconnect", "off"}); rc != 1 || errOut(app) != want {
		t.Errorf("exit %d, %q", rc, errOut(app))
	}
}
