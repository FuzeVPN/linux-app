// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/prefs"
)

// tunnelBench is a service that already holds a tunnel, and an API that no
// request reaches while lost is set: until that tunnel is taken down, or
// whatever happens. events lists what the service was asked to change and
// the requests, in the order they came.
type tunnelBench struct {
	t   *testing.T
	d   *fakeDaemon
	app *App

	mu         sync.Mutex
	tunnel     map[string]any
	protection map[string]any
	preparing  any
	// reconnecting: the service makes its own attempts, which the first
	// preparation ends.
	reconnecting bool
	reading      func(b *tunnelBench)                 // before each status
	arriving     func(b *tunnelBench, request string) // before each request
	generation   int
	lost         bool
	always       bool // lost whatever the tunnel
	prepared     func(b *tunnelBench)
	killSwitch   any // sent with the last preparation
	events       []string
}

func newTunnelBench(t *testing.T, protocol, reason string) *tunnelBench {
	t.Helper()
	d, app := connectingDaemon(t, &portalProbe{})
	// Its own clock and no wait between two renewals.
	app, _, _ = testApp(app.daemon)
	b := &tunnelBench{t: t, d: d, app: app, preparing: false,
		tunnel:     map[string]any{"protocol": protocol, "connected": false},
		protection: map[string]any{"protocol": protocol, "phase": "tunnel", "killSwitch": true, "ownedByAnotherUser": false},
	}
	if reason != "" {
		b.tunnel["reason"] = reason
	}
	d.handle("system.status", func(json.RawMessage) (any, *ipc.Error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.reading != nil {
			b.reading(b)
		}
		status := map[string]any{"tunnel": b.tunnel, "protection": b.protection, "autoConnect": false,
			"stopGeneration": fmt.Sprint(b.generation), "reconnecting": b.reconnecting}
		if b.preparing != nil {
			status["preparing"] = b.preparing
		}
		return status, nil
	})
	d.handle("openvpn.getOrCreateCsr", func(json.RawMessage) (any, *ipc.Error) { return "csr", nil })
	current := func(raw json.RawMessage) bool {
		var args struct{ StopGeneration string }
		_ = json.Unmarshal(raw, &args)
		return args.StopGeneration == fmt.Sprint(b.generation)
	}
	for _, channel := range []string{"wireguard", "openvpn"} {
		d.handle(channel+".prepareConnection", func(raw json.RawMessage) (any, *ipc.Error) {
			var args struct {
				TrackStop, NewAttempt bool
				KillSwitch            any
			}
			_ = json.Unmarshal(raw, &args)
			b.mu.Lock()
			defer b.mu.Unlock()
			b.events = append(b.events, channel+".prepareConnection")
			if !current(raw) || !args.TrackStop || !args.NewAttempt {
				return nil, &ipc.Error{Code: "operation_cancelled"}
			}
			b.generation++
			b.killSwitch = args.KillSwitch
			if b.reconnecting {
				b.tunnel, b.reconnecting = nil, false
			}
			if b.prepared != nil {
				b.prepared(b)
			}
			return map[string]any{"stopGeneration": fmt.Sprint(b.generation), "armed": false, "kept": []string{}}, nil
		})
		d.handle(channel+".suspendForMigration", func(raw json.RawMessage) (any, *ipc.Error) {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.events = append(b.events, channel+".suspendForMigration")
			if !current(raw) || b.tunnel == nil || b.tunnel["protocol"] != channel {
				return nil, &ipc.Error{Code: "operation_cancelled"}
			}
			b.tunnel = nil
			return nil, nil
		})
		connect := channel + ".connect"
		if channel == "openvpn" {
			connect = "openvpn.importAndConnect"
		}
		d.handle(connect, func(raw json.RawMessage) (any, *ipc.Error) {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.events = append(b.events, connect)
			if !current(raw) {
				return nil, &ipc.Error{Code: "operation_cancelled"}
			}
			b.tunnel = map[string]any{"protocol": channel, "connected": true}
			return nil, nil
		})
	}
	for _, method := range []string{"wireguard.disconnectAll", "wireguard.disconnect", "openvpn.disconnect"} {
		d.handle(method, func(json.RawMessage) (any, *ipc.Error) {
			t.Errorf("%s was sent", method)
			return nil, nil
		})
	}
	startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		request := r.Method + " " + r.URL.Path
		b.mu.Lock()
		if b.arriving != nil {
			b.arriving(b, request)
		}
		lost := b.lost && (b.always || b.tunnel != nil)
		if lost {
			b.events = append(b.events, "lost "+request)
		} else {
			b.events = append(b.events, request)
		}
		b.mu.Unlock()
		if lost {
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				conn.Close()
			}
			return
		}
		switch request {
		case "POST /v1/auth/session/refresh":
			writeTokens(w, accessNew, refreshNew)
		case "GET /v1/me":
			_ = json.NewEncoder(w).Encode(api.Profile{UserID: "u1"})
		case "GET /v1/locations":
			_ = json.NewEncoder(w).Encode(map[string]any{"locations": []api.Location{dualStackLocation}})
		case "POST /v1/devices":
			_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1", Address: "10.8.0.2/32"})
		case "POST /v1/devices/dev-1/profiles/openvpn":
			activation := issued("cert", longValidity).body.(api.OpenVPNActivation)
			if _, dual := body["ip_families"]; dual {
				activation.IPFamilies, activation.Addresses = dualStack, append(activation.Addresses, "fd00::2/128")
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(activation)
		default:
			t.Errorf("unexpected request %s", request)
			http.NotFound(w, r)
		}
	})
	return b
}

// seen returns the events once equal neighbours are one: the client repeats
// a request that got no answer.
func (b *tunnelBench) seen() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Compact(slices.Clone(b.events))
}

// A request sent into a tunnel whose server no longer answers only times
// out. The command takes that tunnel down first and keeps its protection,
// whatever the protocols, the kill switch and the first request. A replaced
// tunnel is only taken down once a request got no answer.
func TestConnectLeavesATunnelThatCarriesNothing(t *testing.T) {
	for _, reason := range []string{"serverSilent", "replaced"} {
		for _, from := range []string{"wireguard", "openvpn"} {
			for _, to := range []string{"wireguard", "openvpn"} {
				for _, killSwitch := range []bool{true, false} {
					for _, due := range []bool{false, true} {
						if reason == "replaced" && !killSwitch {
							continue
						}
						name := fmt.Sprintf("%s/%s to %s/kill switch %v/renewal %v", reason, from, to, killSwitch, due)
						t.Run(name, func(t *testing.T) {
							b := newTunnelBench(t, from, reason)
							b.lost = true
							b.protection["killSwitch"] = killSwitch
							if reason == "replaced" {
								b.protection["phase"] = "prepared"
							}
							b.d.set(prefs.SecurityKey, prefs.Security{KillSwitch: killSwitch, DNSProtection: true, WebRTCProtection: true, AutoReconnect: true}.Encode())
							first := "GET /v1/me"
							if due {
								b.d.set("renewable_session", renewableRecord(t, accessOld, testNow.Add(time.Minute), refreshOld, nil))
								first = "POST /v1/auth/session/refresh"
							}
							if code := b.app.Run([]string{"connect", "paris", "--protocol", to}); code != 0 {
								t.Fatalf("exit %d, %s, %q", code, b.app.Err, b.seen())
							}
							want := []string{from + ".prepareConnection", from + ".suspendForMigration", first}
							if reason == "replaced" {
								want = append([]string{"lost " + first}, want...)
							}
							seen := b.seen()
							if len(seen) < len(want) || !slices.Equal(seen[:len(want)], want) {
								t.Fatalf("got %q, want %q first", seen, want)
							}
							rest := strings.Join(seen[len(want):], ", ")
							if strings.Contains(rest, "lost") || strings.Contains(rest, "suspend") || !strings.Contains(rest, to+".prepareConnection") {
								t.Errorf("then %q", rest)
							}
							if b.killSwitch != killSwitch || b.tunnel["protocol"] != to {
								t.Errorf("kill switch sent %v, tunnel %v", b.killSwitch, b.tunnel)
							}
						})
					}
				}
			}
		}
	}
}

// An attempt of the service swallows the requests in the same way, until its
// server answers. The connection the user asks for ends it first.
func TestConnectTakesOverFromAnAttemptOfTheService(t *testing.T) {
	for _, from := range []string{"wireguard", "openvpn"} {
		for _, to := range []string{"wireguard", "openvpn"} {
			for _, due := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s to %s/renewal %v", from, to, due), func(t *testing.T) {
					b := newTunnelBench(t, from, "connecting")
					b.reconnecting, b.lost = true, true
					first := "GET /v1/me"
					if due {
						b.d.set("renewable_session", renewableRecord(t, accessOld, testNow.Add(time.Minute), refreshOld, nil))
						first = "POST /v1/auth/session/refresh"
					}
					if code := b.app.Run([]string{"connect", "paris", "--protocol", to}); code != 0 {
						t.Fatalf("exit %d, %s, %q", code, b.app.Err, b.seen())
					}
					want := []string{from + ".prepareConnection", first}
					seen := b.seen()
					if len(seen) < len(want) || !slices.Equal(seen[:len(want)], want) {
						t.Fatalf("got %q, want %q first", seen, want)
					}
					if rest := strings.Join(seen, ", "); strings.Contains(rest, "lost") || strings.Contains(rest, "suspend") || b.tunnel["protocol"] != to {
						t.Errorf("tunnel %v, asked %q", b.tunnel, seen)
					}
				})
			}
		}
	}
}

// Between two attempts, the requests go out and the service goes on until the
// API has answered: a refusal leaves its attempts as they are. One that begins
// meanwhile takes the route of a request: that one is sent again, once the
// attempt is ended or over.
func TestConnectMeetsAnAttemptOfTheService(t *testing.T) {
	const refresh, me, locations = "POST /v1/auth/session/refresh", "GET /v1/me", "GET /v1/locations"
	for _, request := range []string{refresh, me, locations} {
		for _, over := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/over %v", request, over), func(t *testing.T) {
				b := newTunnelBench(t, "wireguard", "")
				b.tunnel, b.reconnecting, b.lost = nil, true, true
				if request == refresh {
					b.d.set("renewable_session", renewableRecord(t, accessOld, testNow.Add(time.Minute), refreshOld, nil))
				}
				attempt := map[string]any{"protocol": "wireguard", "connected": false, "reason": "connecting"}
				swallowed := 0
				b.arriving = func(b *tunnelBench, arrived string) {
					if arrived == request && swallowed < 3 && b.reconnecting {
						swallowed++
						b.tunnel = attempt
					}
				}
				b.reading = func(b *tunnelBench) {
					if over && swallowed == 3 && b.reconnecting {
						b.tunnel = nil
					}
				}
				if code := b.app.Run([]string{"connect", "paris"}); code != 0 {
					t.Fatalf("exit %d, %s, %q", code, b.app.Err, b.seen())
				}
				want := []string{"lost " + request, "wireguard.prepareConnection", request}
				if over {
					want = []string{"lost " + request, request}
				}
				seen := b.seen()
				at := slices.Index(seen, want[0])
				if at < 0 || at+len(want) > len(seen) || !slices.Equal(seen[at:at+len(want)], want) {
					t.Fatalf("asked %q, want %q in it", seen, want)
				}
				if slices.Contains(seen[:at], "wireguard.prepareConnection") || slices.Contains(seen, "wireguard.suspendForMigration") {
					t.Errorf("asked %q", seen)
				}
			})
		}
	}
	t.Run("refused location", func(t *testing.T) {
		b := newTunnelBench(t, "wireguard", "")
		b.tunnel, b.reconnecting = nil, true
		if code := b.app.Run([]string{"connect", "atlantis"}); code != 1 || !b.reconnecting {
			t.Errorf("exit %d, the service goes on: %v, asked %q", code, b.reconnecting, b.seen())
		}
	})
	t.Run("no answer", func(t *testing.T) {
		b := newTunnelBench(t, "wireguard", "")
		b.tunnel, b.reconnecting, b.lost, b.always = nil, true, true, true
		if code := b.app.Run([]string{"connect", "paris"}); code != 1 || !b.reconnecting {
			t.Errorf("exit %d, the service goes on: %v, asked %q", code, b.reconnecting, b.seen())
		}
	})
}

// A tunnel that is not connected is not taken down for that alone: another
// client may be connecting it, the service repairing it, another command may
// be preparing it, and an earlier service does not say.
func TestConnectKeepsATunnelThatMayComeBack(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func(b *tunnelBench)
	}{
		{"no reason given", "", func(b *tunnelBench) { b.preparing = nil }},
		{"connecting", "connecting", nil},
		{"connecting for a running command", "connecting", func(b *tunnelBench) { b.reconnecting, b.preparing = true, true }},
		{"interface lost", "interfaceLost", nil},
		{"replaced by a running command", "replaced", func(b *tunnelBench) { b.preparing = true }},
		{"connected", "", func(b *tunnelBench) { b.tunnel["connected"] = true }},
	} {
		for _, lost := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/lost %v", tc.name, lost), func(t *testing.T) {
				b := newTunnelBench(t, "openvpn", tc.reason)
				b.lost = lost
				if tc.change != nil {
					tc.change(b)
				}
				code := b.app.Run([]string{"connect", "paris", "--protocol", "wireguard"})
				seen := b.seen()
				if (code != 0) != lost || slices.Contains(seen, "openvpn.suspendForMigration") || slices.Contains(seen, "openvpn.prepareConnection") {
					t.Fatalf("exit %d, %s, %q", code, b.app.Err, seen)
				}
				if lost && len(seen) != 1 {
					t.Errorf("after a request without an answer: %q", seen)
				}
			})
		}
	}
}

// Between the two readings the server may answer again, or another command
// may have changed the tunnel: it is left as it is.
func TestConnectKeepsATunnelThatChangedMeanwhile(t *testing.T) {
	for name, tunnel := range map[string]map[string]any{
		"answers again": {"protocol": "wireguard", "connected": true},
		"other reason":  {"protocol": "wireguard", "connected": false, "reason": "interfaceLost"},
		"gone":          nil,
	} {
		t.Run(name, func(t *testing.T) {
			b := newTunnelBench(t, "wireguard", "serverSilent")
			b.prepared = func(b *tunnelBench) { b.tunnel = tunnel }
			if code := b.app.Run([]string{"connect", "paris"}); code != 0 {
				t.Fatalf("exit %d, %s", code, b.app.Err)
			}
			if seen := b.seen(); slices.Contains(seen, "wireguard.suspendForMigration") {
				t.Errorf("got %q", seen)
			}
		})
	}
}

// The tunnel is taken down once, then the failure is the answer.
func TestConnectLeavesAReplacedTunnelOnce(t *testing.T) {
	const refresh, me = "lost POST /v1/auth/session/refresh", "lost GET /v1/me"
	for _, due := range []bool{false, true} {
		b := newTunnelBench(t, "wireguard", "replaced")
		b.lost, b.always = true, true
		want := []string{me, "wireguard.prepareConnection", "wireguard.suspendForMigration", me}
		if due {
			b.d.set("renewable_session", renewableRecord(t, accessOld, testNow.Add(time.Minute), refreshOld, nil))
			want = []string{refresh, "wireguard.prepareConnection", "wireguard.suspendForMigration", refresh, me}
		}
		if code := b.app.Run([]string{"connect", "paris"}); code != 1 {
			t.Fatalf("renewal %v: exit %d", due, code)
		}
		if seen := b.seen(); !slices.Equal(seen, want) {
			t.Errorf("renewal %v: got %q, want %q", due, seen, want)
		}
		if said := fmt.Sprint(b.app.Err); strings.Count(said, "The kill switch keeps blocking") != 1 || !strings.Contains(said, "The FuzeVPN API cannot be reached: ") {
			t.Errorf("renewal %v: said %q", due, said)
		}
	}
}

// Offline, no request goes out beside the tunnel either: it stays, and its
// server answers again once the network is back. Any other state of the
// network, or none, leaves the choice to the command.
func TestConnectOfflineKeepsTheTunnel(t *testing.T) {
	for _, tc := range []struct {
		reason, protocol, state string
		kept                    bool
		want                    []string
	}{
		{"serverSilent", "wireguard", "offline", true, nil},
		{"serverSilent", "openvpn", "offline", true, nil},
		{"replaced", "wireguard", "offline", true, []string{"lost GET /v1/me"}},
		{"replaced", "openvpn", "offline", true, []string{"lost GET /v1/me"}},
		{"connecting", "wireguard", "offline", true, nil},
		{"connecting", "wireguard", "noAnswer", false, []string{"wireguard.prepareConnection", "lost GET /v1/me"}},
		{"serverSilent", "wireguard", "online", false, []string{"wireguard.prepareConnection", "wireguard.suspendForMigration", "lost GET /v1/me"}},
		{"serverSilent", "openvpn", "noAnswer", false, []string{"openvpn.prepareConnection", "openvpn.suspendForMigration", "lost GET /v1/me"}},
		{"serverSilent", "wireguard", "", false, []string{"wireguard.prepareConnection", "wireguard.suspendForMigration", "lost GET /v1/me"}},
	} {
		t.Run(tc.reason+"/"+tc.protocol+"/"+tc.state, func(t *testing.T) {
			b := newTunnelBench(t, tc.protocol, tc.reason)
			b.lost, b.always, b.reconnecting = true, true, tc.reason == "connecting"
			(&connectivityAnswer{state: tc.state}).install(b.d)
			if code := b.app.Run([]string{"connect", "paris"}); code != 1 {
				t.Fatalf("exit %d", code)
			}
			if seen := b.seen(); (b.tunnel != nil) != tc.kept || !slices.Equal(seen, tc.want) {
				t.Errorf("tunnel %v, asked %q, want %q", b.tunnel, seen, tc.want)
			}
			offline := strings.HasSuffix(fmt.Sprint(b.app.Err), "This computer is not connected to the Internet.\n")
			if offline != tc.kept {
				t.Errorf("said %q", b.app.Err)
			}
		})
	}
}

// The service only takes its time when it probes the network, which is then
// not offline: the command does not wait for the result.
func TestConnectDoesNotWaitForTheNetworkProbe(t *testing.T) {
	b := newTunnelBench(t, "wireguard", "serverSilent")
	b.lost = true
	probed := make(chan struct{})
	b.d.handle("system.connectivity", func(json.RawMessage) (any, *ipc.Error) {
		<-probed
		return map[string]string{"state": "noAnswer"}, nil
	})
	t.Cleanup(func() { close(probed) })
	start := time.Now()
	if code := b.app.Run([]string{"connect", "paris"}); code != 0 {
		t.Fatalf("exit %d, %s, %q", code, b.app.Err, b.seen())
	}
	if waited := time.Since(start); waited > 20*time.Second {
		t.Errorf("connected after %v", waited)
	}
}

func missingOpenVPN(b *tunnelBench) {
	b.d.handle("openvpn.isAvailable", func(json.RawMessage) (any, *ipc.Error) { return false, nil })
}

// A tunnel that another connection replaced goes the same way: the OpenVPN
// this computer lacks is found before it is taken down.
func TestMissingOpenVPNKeepsAReplacedTunnel(t *testing.T) {
	b := newTunnelBench(t, "wireguard", "replaced")
	b.lost = true
	missingOpenVPN(b)
	if code := b.app.Run([]string{"connect", "paris", "--protocol", "openvpn"}); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if seen := b.seen(); b.tunnel == nil || !slices.Equal(seen, []string{"lost GET /v1/me"}) {
		t.Errorf("tunnel %v, asked %q", b.tunnel, seen)
	}
	if said := fmt.Sprint(b.app.Err); !strings.Contains(said, "OpenVPN is not installed") {
		t.Errorf("said %q", said)
	}
}

// What this computer refuses by itself changes nothing: the tunnel stays, or
// the attempt of the service goes on, and nothing is asked of the API.
func TestLocalRefusalKeepsASilentTunnel(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		args       []string
		change     func(b *tunnelBench)
	}{
		{"protocol of the app", "Stealth mode is available", []string{"paris"}, func(b *tunnelBench) { b.d.set("vpn_protocol", "stealth") }},
		{"no location", "choose a location", nil, nil},
		{"unreadable split tunnel", "unreadable split-tunnel settings", []string{"paris"}, func(b *tunnelBench) { b.d.set(prefs.SplitKey, "{") }},
		{"no session", "Not signed in", []string{"paris"}, func(b *tunnelBench) { b.d.set("access_token", "") }},
		{"OpenVPN missing", "OpenVPN is not installed", []string{"paris", "--protocol", "openvpn"}, missingOpenVPN},
		{"OpenVPN missing, saved protocol", "OpenVPN is not installed", []string{"paris"}, func(b *tunnelBench) {
			b.d.set("vpn_protocol", "openvpn")
			missingOpenVPN(b)
		}},
	} {
		for _, reason := range []string{"serverSilent", "connecting"} {
			t.Run(tc.name+"/"+reason, func(t *testing.T) {
				b := newTunnelBench(t, "wireguard", reason)
				b.reconnecting = reason == "connecting"
				if tc.change != nil {
					tc.change(b)
				}
				if code := b.app.Run(append([]string{"connect"}, tc.args...)); code != 1 {
					t.Fatalf("exit %d", code)
				}
				if seen := b.seen(); len(seen) != 0 || b.tunnel == nil {
					t.Errorf("tunnel %v, asked %q", b.tunnel, seen)
				}
				lines := strings.Split(strings.TrimSpace(fmt.Sprint(b.app.Err)), "\n")
				if len(lines) != 2 || !strings.HasPrefix(lines[0], "The kill switch keeps blocking") || !strings.Contains(lines[1], tc.want) {
					t.Errorf("said %q", lines)
				}
			})
		}
	}
}

// The VPN of another account stops the command before anything else: no
// request, no write.
func TestConnectUnderTheVPNOfAnotherAccount(t *testing.T) {
	for _, away := range []bool{false, true} {
		for _, tunnel := range []string{"silent", "connected", "none"} {
			t.Run(fmt.Sprintf("%s, away %v", tunnel, away), func(t *testing.T) {
				b := newTunnelBench(t, "wireguard", "serverSilent")
				switch tunnel {
				case "connected":
					b.tunnel["connected"] = true
				case "none":
					b.tunnel = nil
				}
				b.protection["ownedByAnotherUser"], b.protection["ownerAway"] = true, away
				b.d.set("selected_location", "gravelines-03")
				want := describe(&ipc.Error{Code: "runtime_owned_by_another_user"})
				if away {
					want = ownerAwayMessage
				}
				code := b.app.Run([]string{"connect", "paris"})
				if said := fmt.Sprint(b.app.Err); code != 1 || said != want+"\n" {
					t.Errorf("exit %d, %q", code, said)
				}
				if seen := b.seen(); len(seen) != 0 || b.d.called("store.write") || b.d.get("selected_location") != "gravelines-03" {
					t.Errorf("asked %q", seen)
				}
			})
		}
	}
}

// The firewall and the routes may change with every call that touches the
// tunnel, its protection or its keys, even one that fails: no request after
// it uses a connection opened before it.
func TestRequestsLeaveTheConnectionsOfTheFormerNetwork(t *testing.T) {
	const devices, openVPN = "/v1/devices", "/v1/devices/dev-1/profiles/openvpn"
	const release, migrate = "DELETE /v1/devices/dev-1/profiles/amneziawg", "POST /v1/devices/dev-1/location-migrations"
	for _, tc := range []struct {
		name, protocol, city string
		profiles             []string
		refuse               map[string]string // the first request to a path
		// The requests expected right after a call of the service.
		follow []string
	}{
		{"location lock", "wireguard", "gravelines-03", []string{"wireguard", "openvpn"}, map[string]string{"POST " + devices: "device_location_locked"},
			[]string{"POST " + devices, "POST " + devices}},
		{"revoked key", "wireguard", dualStackLocation.ID, []string{"wireguard"}, map[string]string{"POST " + devices: "device_identity_revoked"},
			[]string{"POST " + devices, "POST " + devices}},
		{"shared device", "wireguard", dualStackLocation.ID, []string{"amneziawg"}, map[string]string{"POST /v1/devices/dev-1/profiles/wireguard": "device_identity_revoked"},
			[]string{"POST /v1/devices/dev-1/profiles/wireguard", "POST /v1/devices/dev-1/profiles/wireguard"}},
		{"AmneziaWG given back", "wireguard", "gravelines-03", []string{"amneziawg", "wireguard"}, nil,
			[]string{migrate, "POST /v1/devices/dev-1/profiles/wireguard"}},
		{"refused certificate", "openvpn", dualStackLocation.ID, []string{"wireguard"}, nil,
			[]string{"POST " + devices, "POST " + openVPN, "POST " + openVPN + "/renew"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, app := connectingDaemon(t, &portalProbe{})
			d.set("current_device_id", "dev-1")
			var mu sync.Mutex
			opened, stale := map[string]bool{}, map[string]bool{}
			changed := false
			var followed []string
			imports := 0
			for _, method := range []string{
				"wireguard.prepareConnection", "wireguard.prepareIdentityForAccount", "wireguard.getOrCreatePublicKey", "wireguard.recreateIdentityForAccount",
				"wireguard.resetAmneziaWGIdentity", "wireguard.connect", "openvpn.prepareConnection", "openvpn.getOrCreateCsr", "openvpn.renewCsr", "openvpn.deleteProfile", "openvpn.importAndConnect",
			} {
				d.handle(method, func(json.RawMessage) (any, *ipc.Error) {
					mu.Lock()
					defer mu.Unlock()
					changed = true
					for address := range opened {
						stale[address] = true
					}
					switch method {
					case "wireguard.getOrCreatePublicKey", "openvpn.getOrCreateCsr", "openvpn.renewCsr":
						return "key", nil
					case "openvpn.importAndConnect":
						if imports++; imports == 1 {
							return nil, &ipc.Error{Code: "openvpn_client_certificate_rejected"}
						}
					}
					return nil, nil
				})
			}
			connectionAPI(t, func(w http.ResponseWriter, r *http.Request) {
				request := r.Method + " " + r.URL.Path
				mu.Lock()
				if stale[r.RemoteAddr] {
					t.Errorf("%s came through a connection opened before the network changed", request)
				}
				opened[r.RemoteAddr] = true
				if changed {
					followed = append(followed, request)
				}
				changed = false
				refused := tc.refuse[request]
				delete(tc.refuse, request)
				mu.Unlock()
				if refused != "" {
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": refused})
					return
				}
				switch request {
				case "GET " + devices:
					profiles := []api.DeviceProfile{}
					for _, protocol := range tc.profiles {
						profiles = append(profiles, api.DeviceProfile{Protocol: protocol, Status: "active"})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"limit": 5, "devices": []any{map[string]any{"device_id": "dev-1", "kind": "vpn",
						"location": map[string]string{"id": tc.city}, "profiles": profiles}}})
				case "POST " + devices, "POST /v1/devices/dev-1/profiles/wireguard":
					_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1", Address: "10.8.0.2/32"})
				case "POST " + openVPN, "POST " + openVPN + "/renew":
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(issued("cert", longValidity).body)
				case "DELETE " + openVPN, release:
					w.WriteHeader(http.StatusNoContent)
				case migrate:
					_ = json.NewEncoder(w).Encode(map[string]string{"migration_id": "move", "device_id": "dev-1",
						"source_location_id": tc.city, "target_location_id": dualStackLocation.ID, "status": "ready"})
				default:
					t.Errorf("unexpected request %s", request)
					http.NotFound(w, r)
				}
			})
			if err := app.connect(t.Context(), []string{"paris", "--protocol", tc.protocol}); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, request := range tc.follow {
				i := slices.Index(followed, request)
				if i < 0 {
					t.Fatalf("%s does not follow a call of the service: %q", request, followed)
				}
				followed = followed[i+1:]
			}
		})
	}
}

// A call that fails may have changed the network before it failed.
func TestFailedCallLeavesTheConnectionsToo(t *testing.T) {
	d, app := startFakeDaemon(t)
	d.handle("wireguard.connect", func(json.RawMessage) (any, *ipc.Error) { return nil, &ipc.Error{Code: "tunnel_handshake_timeout"} })
	var addresses []string
	startAPI(t, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		addresses = append(addresses, r.RemoteAddr)
		_ = json.NewEncoder(w).Encode(api.Profile{UserID: "u1"})
	})
	app.enrollment.client = api.New("token", "test", nil)
	app.enrollment.client.BaseURL = apiBaseURL
	for range 2 {
		if _, err := app.enrollment.client.Me(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if err := app.tunnelCall(t.Context(), "wireguard", "connect", nil, nil); err == nil {
		t.Fatal("the call succeeded")
	}
	if _, err := app.enrollment.client.Me(t.Context()); err != nil {
		t.Fatal(err)
	}
	if addresses[0] != addresses[1] || addresses[1] == addresses[2] {
		t.Errorf("requests came from %q", addresses)
	}
}
