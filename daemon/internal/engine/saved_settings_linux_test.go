// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/prefs"
	"github.com/FuzeVPN/linux-app/daemon/internal/stealth"
)

// Tests of the options a connection applies: those the account saved, for the
// connection at startup, and never less than what is in force, for a client.

const (
	savedTestExclude = `{"v":1,"enabled":true,"mode":"exclude","exclude":["203.0.113.0/24"],"include":[],"lan":true}`
	savedTestInclude = `{"v":1,"enabled":true,"mode":"include","exclude":[],"include":["198.51.100.0/24"],"lan":false}`
	savedTestOff     = `{"v":1,"enabled":false,"mode":"exclude","exclude":["203.0.113.0/24"],"include":[],"lan":false}`
)

// savedTestStore writes the settings of uid that are not empty.
func savedTestStore(t *testing.T, e *Engine, uid uint32, security, split string) {
	t.Helper()
	for key, value := range map[string]string{prefs.SecurityKey: security, prefs.SplitKey: split} {
		if value == "" {
			continue
		}
		if err := e.store.Write(uid, key, value); err != nil {
			t.Fatal(err)
		}
	}
}

// savedTestSame compares options whatever the notation of "no split tunnel".
func savedTestSame(a, b Options) bool {
	return a.KillSwitch == b.KillSwitch && a.DNSProtection == b.DNSProtection && a.WebRTCProtection == b.WebRTCProtection && a.sameSplit(b)
}

// The connection at startup applies the settings saved since the last
// connection, in both directions; a record that is absent or unreadable
// leaves, for its part, those of that connection. A protection that is
// already in place keeps its own options, not the automatic reconnection.
func TestConnectionAtStartupAppliesTheSavedSettings(t *testing.T) {
	last := Options{DNSProtection: true, SplitMode: firewall.SplitInclude, SplitRanges: []string{"192.0.2.0/24"}}
	exclude := Options{SplitMode: firewall.SplitExclude, SplitRanges: []string{"203.0.113.0/24"}, SplitLAN: true}
	include := Options{SplitMode: firewall.SplitInclude, SplitRanges: []string{"198.51.100.0/24"}}
	with := func(split Options, killSwitch, dns, webRTC bool) Options {
		split.KillSwitch, split.DNSProtection, split.WebRTCProtection = killSwitch, dns, webRTC
		return split
	}
	for _, c := range []struct {
		name            string
		last            Options
		security, split string
		inForce         *Options
		want            Options
		reconnect       bool
	}{
		{"nothing saved", last, "", "", nil, last, false},
		{"kill switch switched on", last, "v3|1|1|0|0", "", nil, with(last, true, true, false), false},
		{"everything switched off", bootTestOptions, "v3|0|0|0|1", "", nil, Options{}, true},
		{"earlier version of the record", last, "v2|1|0|1|1|1", "", nil, with(last, true, false, true), true},
		{"exclusion saved", last, "", savedTestExclude, nil, with(exclude, false, true, false), false},
		{"inclusion saved", with(exclude, true, true, true), "", savedTestInclude, nil, with(include, true, true, true), false},
		{"split tunnel switched off", last, "", savedTestOff, nil, Options{DNSProtection: true}, false},
		{"both", last, "v3|1|1|1|1", savedTestExclude, nil, with(exclude, true, true, true), true},
		{"security settings unreadable", last, "v3|1|1|1|2", savedTestExclude, nil, with(exclude, false, true, false), false},
		{"split tunnel unreadable", last, "v3|1|1|1|1", `{"v":1}`, nil, with(last, true, true, true), true},
		{"protection in place", last, "v3|0|0|0|1", savedTestExclude, &bootTestOptions, bootTestOptions, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			results := bootTestDelays(t, time.Hour, time.Hour)
			attempts := startupTestAttempts(t, nil)
			e, _ := startupTestEngine(t)
			uid, off := bootTestAlice.UID, false
			args := bootTestArgs(t)
			args.AutoReconnect = &off
			startupTestRecords(t, e, uid, args, c.last)
			savedTestStore(t, e, uid, c.security, c.split)
			// The settings of another account are not looked at.
			savedTestStore(t, e, bootTestBob.UID, "v3|1|0|1|0", savedTestInclude)
			bootTestEnable(t, e, uid, "alice", bootSourceFiles, false)
			if c.inForce != nil {
				if err := e.persistProtection(&protection{Owner: uid, Protocol: OpenVPN, Options: *c.inForce}); err != nil {
					t.Fatal(err)
				}
			}
			next := startupTestNext(t, e)
			startupTestRestore(t, next)
			if attempt := startupTestNextAttempt(t, attempts); recoveryWanted(attempt.args.AutoReconnect) != c.reconnect {
				t.Fatalf("automatic reconnection = %v, want %v", !c.reconnect, c.reconnect)
			}
			if err := bootTestNextAttempt(t, results); err.Code != errNetworkUnavailable.Code {
				t.Fatalf("attempt: %+v, want %s", err, errNetworkUnavailable.Code)
			}
			next.state.RLock()
			defer next.state.RUnlock()
			if next.prot == nil || !savedTestSame(next.prot.Options, c.want) {
				t.Fatalf("protection of the attempt = %+v, want the options %+v", next.prot, c.want)
			}
		})
	}
}

// A run that waits for its account reads the settings with the record, each
// time: while the vault cannot verify the account they are not absent, and
// what is saved in the end counts.
func TestSavedSettingsOfAnAccountThatResolvesLater(t *testing.T) {
	d := startupTestDirectory(t)
	e, _ := startupTestEngine(t)
	d.install(t, e)
	const uid = startupTestCarol
	startupTestRecords(t, e, uid, bootTestArgs(t), Options{})
	savedTestStore(t, e, uid, "v3|1|1|1|0", savedTestExclude)
	refresh := func(run *bootRun) {
		t.Helper()
		if !e.refreshBootConnection(context.Background(), run) {
			t.Fatal("the connection at startup was abandoned")
		}
	}
	// The account stops resolving after each of the lookups in turn.
	d.vault.mu.Lock()
	before := d.vault.lookups
	d.vault.mu.Unlock()
	run := &bootRun{kind: bootAutoConnect, uid: uid, unverified: true}
	refresh(run)
	d.vault.mu.Lock()
	lookups := d.vault.lookups - before
	d.vault.mu.Unlock()
	for n := range lookups - 1 {
		waiting := &bootRun{kind: bootAutoConnect, uid: uid, unverified: true}
		d.vault.mu.Lock()
		d.vault.after, d.vault.during = n, func() { d.vault.set(false) }
		d.vault.mu.Unlock()
		refresh(waiting)
		if !waiting.unverified && !savedTestSame(waiting.opts, run.opts) {
			t.Fatalf("account lost after lookup %d: options %+v, want to go on waiting", n+1, waiting.opts)
		}
		d.vault.set(true)
	}
	if !run.opts.KillSwitch || run.opts.splitMode() != firewall.SplitExclude || recoveryWanted(run.args.AutoReconnect) {
		t.Fatalf("options of the run %+v, want those saved", run.opts)
	}
	savedTestStore(t, e, uid, "v3|0|1|1|1", savedTestOff)
	run.unverified = true
	refresh(run)
	if run.opts.KillSwitch || !run.opts.DNSProtection || run.opts.splitMode() != firewall.SplitOff || !recoveryWanted(run.args.AutoReconnect) {
		t.Fatalf("options of the run %+v, want those saved since", run.opts)
	}
}

// What a client sends never lowers the protection in place, whatever the
// protocol of either: only a release does. The answer names what was kept.
func TestPreparationKeepsWhatIsInForce(t *testing.T) {
	split := func(mode firewall.SplitMode, lan bool, ranges ...string) Options {
		return Options{SplitMode: mode, SplitRanges: ranges, SplitLAN: lan}
	}
	flags := func(o Options, killSwitch, dns, webRTC bool) Options {
		o.KillSwitch, o.DNSProtection, o.WebRTCProtection = killSwitch, dns, webRTC
		return o
	}
	exclude := split(firewall.SplitExclude, true, "203.0.113.0/24", "198.51.100.0/24")
	for _, c := range []struct {
		name                string
		inForce, sent, want Options
		kept                []string
	}{
		{"the same", bootTestOptions, bootTestOptions, bootTestOptions, nil},
		{"everything off", bootTestOptions, Options{}, bootTestOptions, []string{"killSwitch", "dnsProtection", "webRtcProtection"}},
		{"one more, one less", Options{DNSProtection: true}, Options{KillSwitch: true}, Options{KillSwitch: true, DNSProtection: true}, []string{"dnsProtection"}},
		{"all added", Options{}, bootTestOptions, bootTestOptions, nil},
		{"exclusion added", bootTestOptions, flags(exclude, true, true, true), bootTestOptions, []string{"splitTunnel"}},
		{"exclusion removed", flags(exclude, true, false, false), Options{KillSwitch: true}, Options{KillSwitch: true}, nil},
		{"same exclusion in another order", exclude, split(firewall.SplitExclude, true, "198.51.100.0/24", "203.0.113.0/24"), exclude, nil},
		{"local network no longer excluded", exclude, split(firewall.SplitExclude, false, "203.0.113.0/24", "198.51.100.0/24"), exclude, []string{"splitTunnel"}},
		{"narrower exclusion", exclude, split(firewall.SplitExclude, true, "203.0.113.0/24"), exclude, []string{"splitTunnel"}},
		{"exclusion turned into an inclusion", exclude, split(firewall.SplitInclude, false, "192.0.2.0/24"), exclude, []string{"splitTunnel"}},
	} {
		for _, protocol := range []Protocol{WireGuard, OpenVPN} {
			for _, caller := range []ipc.Caller{bootTestAlice, {UID: 0}} {
				t.Run(c.name+"/"+string(protocol)+"/"+map[bool]string{true: "root", false: "owner"}[caller.IsRoot()], func(t *testing.T) {
					e, _ := startupTestEngine(t)
					startupTestClients(t, e)
					e.state.Lock()
					e.prot = &protection{Owner: bootTestAlice.UID, Protocol: WireGuard, Options: c.inForce, Phase: firewall.PhasePrepared}
					e.state.Unlock()
					raw := savedTestArgs(t, c.sent, map[string]any{"trackStop": true})
					answer, err := e.prepareConnection(context.Background(), caller, protocol, raw)
					if err != nil {
						t.Fatal(err)
					}
					kept, ok := answer.(map[string]any)["kept"].([]string)
					if !ok || kept == nil || !slices.Equal(kept, c.kept) {
						t.Fatalf("kept = %#v, want %v", answer.(map[string]any)["kept"], c.kept)
					}
					saved, readErr := e.savedProtection()
					if e.prot.Owner != bootTestAlice.UID || !reflect.DeepEqual(e.prot.Options, c.want) && !savedTestSame(e.prot.Options, c.want) {
						t.Fatalf("protection = %+v, want the options %+v", e.prot, c.want)
					}
					if readErr != nil || c.want.KillSwitch && !savedTestSame(saved.Options, c.want) {
						t.Fatalf("protection.json = %+v, %v, want the options %+v", saved, readErr, c.want)
					}
				})
			}
		}
	}
	// With nothing in force, what is sent applies.
	e, _ := startupTestEngine(t)
	startupTestClients(t, e)
	sent := flags(exclude, false, false, true)
	answer, err := e.prepareConnection(context.Background(), bootTestAlice, WireGuard, savedTestArgs(t, sent, map[string]any{"trackStop": true}))
	if err != nil {
		t.Fatal(err)
	}
	if kept, ok := answer.(map[string]any)["kept"].([]string); !ok || kept == nil || len(kept) != 0 || !savedTestSame(e.prot.Options, sent) {
		t.Fatalf("first preparation: kept %#v, options %+v, want what was sent", answer, e.prot.Options)
	}
}

// savedTestArgs are the arguments of a client that sends opts and more.
func savedTestArgs(t *testing.T, opts Options, more map[string]any) json.RawMessage {
	t.Helper()
	args := map[string]any{"killSwitch": opts.KillSwitch, "dnsProtection": opts.DNSProtection, "webRtcProtection": opts.WebRTCProtection}
	if opts.splitMode() != firewall.SplitOff {
		args["splitTunnelMode"], args["splitTunnelRoutes"], args["splitTunnelLan"] = string(opts.SplitMode), opts.SplitRanges, opts.SplitLAN
	}
	for name, value := range more {
		args[name] = value
	}
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The same for the connections and the reconnections of a client: no table is
// applied without the kill switch, and what is in place when the attempt
// fails is what was there before it.
func TestClientConnectionKeepsWhatIsInForce(t *testing.T) {
	inForce := bootTestOptions
	inForce.SplitMode, inForce.SplitRanges = firewall.SplitExclude, []string{"203.0.113.0/24"}
	lower := Options{SplitMode: firewall.SplitExclude, SplitRanges: []string{"198.51.100.0/24"}, SplitLAN: true}
	for _, armed := range []Protocol{WireGuard, OpenVPN} {
		for _, method := range []string{"wireguard.connect", "wireguard.reconnect", "openvpn.importAndConnect", "openvpn.reconnect"} {
			t.Run(string(armed)+"/"+method, func(t *testing.T) {
				startupTestOpenVPN(t, func() (openVPNProcess, error) { return newSilentOpenVPN(), nil })
				e, table := startupTestEngine(t)
				stubConnectivity(t, "offline", new(int))
				alice, _, _ := startupTestClients(t, e)
				// Each identity is of an account of its own.
				var cache *wgReconnectCache
				var activation ovpnActivationArgs
				if strings.HasPrefix(method, "wireguard") {
					cache = startupTestRecords(t, e, alice.UID, bootTestArgs(t), lower)
				} else {
					activation = startupTestActivation(t, e)
				}
				e.state.Lock()
				e.prot = &protection{Owner: alice.UID, Protocol: armed, Options: inForce, Phase: firewall.PhasePrepared}
				e.wgReconnect, e.ovpnReconnect = cache, &ovpnReconnectCache{uid: alice.UID, args: activation, opts: lower}
				e.state.Unlock()
				var err *ipc.Error
				switch method {
				case "wireguard.connect":
					err = e.connectWireGuard(context.Background(), alice, cache.args, lower)
				case "wireguard.reconnect":
					_, err = startupTestRequest(e, alice, "wireguard", "reconnect", nil)
				case "openvpn.importAndConnect":
					err = e.connectOpenVPN(context.Background(), alice, activation, lower)
				case "openvpn.reconnect":
					_, err = startupTestRequest(e, alice, "openvpn", "reconnect", nil)
				}
				if err == nil || table.applied() == 0 {
					t.Fatalf("%s: %+v with %d tables applied, want an attempt that fails", method, err, table.applied())
				}
				table.assertBlocking(t)
				if !savedTestSame(e.prot.Options, inForce) {
					t.Fatalf("protection after %s = %+v (%+v), want the options %+v", method, e.prot, err, inForce)
				}
			})
		}
	}
}

// Once connected, everything follows the options that were kept: the routes,
// and what the service would replay later.
func TestRootConnectedTunnelKeepsWhatIsInForce(t *testing.T) {
	disconnectTestRequireRoot(t)
	inForce := bootTestOptions
	inForce.SplitMode, inForce.SplitRanges = firewall.SplitExclude, []string{"203.0.113.0/24"}
	lower := Options{SplitMode: firewall.SplitInclude, SplitRanges: []string{"198.51.100.0/24"}}
	arm := func(t *testing.T, e *Engine, protocol Protocol) {
		t.Helper()
		if _, err := e.prepareConnection(context.Background(), disconnectTestUser, protocol, savedTestArgs(t, inForce, nil)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(t *testing.T, e *Engine, replayed Options) {
		t.Helper()
		e.state.RLock()
		defer e.state.RUnlock()
		if !savedTestSame(e.prot.Options, inForce) || !savedTestSame(replayed, inForce) || e.route == nil || e.route.Split != firewall.SplitExclude {
			t.Fatalf("protection %+v, options kept to connect again %+v, routes %+v, want those of %+v", e.prot.Options, replayed, e.route, inForce)
		}
	}
	t.Run("wireguard", func(t *testing.T) {
		stealthRootNamespace(t)
		e := disconnectTestEngine(t)
		wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
		server := stealthRootPeerUp(t, e)
		stealthRootRelays(t, server, func(stealth.Attempt) bool { return false })
		arm(t, e, OpenVPN)
		var request map[string]any
		if err := json.Unmarshal(savedTestArgs(t, lower, stealthTestRequest(t, stealthRootArgs(t, server))), &request); err != nil {
			t.Fatal(err)
		}
		request["killSwitch"], request["dnsProtection"], request["webRtcProtection"] = false, false, false
		if _, err := stealthTestCall(t, e, "connectStealth", request); err != nil {
			t.Fatalf("connectStealth: %+v", err)
		}
		check(t, e, e.wgReconnect.opts)
		check(t, e, renewalTestRecord(t, e, disconnectTestUser.UID).Options)
		disconnectTestStop(t, e, WireGuard)
	})
	t.Run("openvpn", func(t *testing.T) {
		e := disconnectTestEngine(t)
		_, args, _ := openVPNStateTest(t, e, openVPNStateTestAddress)
		arm(t, e, WireGuard)
		if err := e.connectOpenVPN(context.Background(), disconnectTestUser, args, lower); err != nil {
			t.Fatalf("OpenVPN connection: %+v", err)
		}
		check(t, e, e.ovpnReconnect.opts)
	})
}
