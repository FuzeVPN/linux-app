// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// Tests of wireguard.updateStealthEntries, with which the window gives the
// service the entries it renewed, and of what the service does with entries
// that expired.

// renewalTestNow is when the tests start; the entries they renew expire an
// hour later, the renewed ones a day later.
var renewalTestNow = time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)

// renewalTestRequest is the request of the window for the entries of args.
func renewalTestRequest(t *testing.T, account string, args wgConnectArgs, change func(map[string]any)) json.RawMessage {
	t.Helper()
	request := map[string]any{
		"accountId": account, "deviceId": args.DeviceID, "serverPublicKey": args.ServerPublicKey, "endpoint": args.Endpoint, "stealth": args.Stealth,
	}
	if change != nil {
		change(request)
	}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// renewalTestEntries are other entries of the connection of args, valid until
// until.
func renewalTestEntries(t *testing.T, args wgConnectArgs, until time.Time) wgConnectArgs {
	t.Helper()
	args.Stealth = startupTestStealth(t, until).Stealth
	args.Stealth.Entries[0].EntryID = "ent_renewed"
	return args
}

func renewalTestRecord(t *testing.T, e *Engine, uid uint32) lastWireGuard {
	t.Helper()
	var last lastWireGuard
	if err := e.vault.ReadJSON(uid, lastWireGuardRecord, &last); err != nil {
		t.Fatal(err)
	}
	return last
}

func renewalTestEntry(args wgConnectArgs) string {
	if args.Stealth == nil {
		return ""
	}
	return args.Stealth.Entries[0].EntryID
}

// The renewed entries take the place of the older ones wherever the service
// keeps them to connect by itself, and nothing else changes: neither the time
// of the last connection, nor what tells a reconnection that it still
// replays the same one.
func TestUpdateStealthEntries(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	startupTestNow(t, renewalTestNow)
	e, table := startupTestEngine(t)
	alice, _, _ := startupTestClients(t, e)
	args := startupTestStealth(t, renewalTestNow.Add(time.Hour))
	cache := startupTestRecords(t, e, alice.UID, args, bootTestOptions)
	before := renewalTestRecord(t, e, alice.UID)
	startupTestTunnel(t, e, cache)
	connections, attempts, generation := e.connections, e.attempts.Load(), e.stopGeneration(0)
	run := bootTestFakeRun(e, bootRecover, alice.UID)
	run.account, run.publicKey, run.args = cache.account, cache.publicKey, args
	_, seq := tunnelStateTestEvents(e, 0)

	call := func(raw json.RawMessage) (any, *ipc.Error) {
		return e.Handle(context.Background(), alice, ipc.Request{Version: 1, Channel: "wireguard", Method: "updateStealthEntries", Args: raw})
	}
	if result, err := call(renewalTestRequest(t, "acct-1", renewalTestEntries(t, args, renewalTestNow.Add(24*time.Hour)), nil)); err != nil || result != true {
		t.Fatalf("renewal = %v, %+v, want true", result, err)
	}
	e.state.RLock()
	latest := e.wgReconnect
	e.state.RUnlock()
	if renewalTestEntry(latest.args) != "ent_renewed" || latest.connection != cache.connection || latest.uid != cache.uid || latest.publicKey != cache.publicKey {
		t.Fatalf("reconnection cache = %+v, want the same connection with the renewed entries", latest)
	}
	if renewalTestEntry(cache.args) != "ent_a" {
		t.Fatal("the renewal changed the configuration an attempt may be reading")
	}
	if !e.stillReconnects(cache.connection, connections) {
		t.Fatal("a reconnection that waits for its turn would be refused")
	}
	if renewalTestEntry(run.target().args) != "ent_renewed" || run.ctx.Err() != nil || run.stopped.Load() {
		t.Fatal("the run in progress was stopped, or did not get the renewed entries")
	}
	after := renewalTestRecord(t, e, alice.UID)
	if renewalTestEntry(after.Args) != "ent_renewed" || !after.SavedAt.Equal(before.SavedAt) || after.Args.Endpoint != args.Endpoint || after.Options.KillSwitch != true {
		t.Fatalf("wireguard-last.json = %+v, want only its entries renewed", after)
	}
	if names, _ := tunnelStateTestEvents(e, seq); len(names) != 0 || e.connections != connections || e.attempts.Load() != attempts || e.stopGeneration(0) != generation || table.applied() != 0 {
		t.Fatalf("the renewal changed something else (events %v)", names)
	}

	// The same entries again renew nothing.
	if result, err := call(renewalTestRequest(t, "acct-1", renewalTestEntries(t, args, renewalTestNow.Add(24*time.Hour)), nil)); err != nil || result != false {
		t.Fatalf("same deadline again = %v, %+v, want false", result, err)
	}
}

// Entries of another connection, of another account, or that expire earlier
// change nothing, and neither do malformed or expired ones.
func TestUpdateStealthEntriesOfAnotherConnection(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	startupTestNow(t, renewalTestNow)
	e, _ := startupTestEngine(t)
	alice, bob, _ := startupTestClients(t, e)
	args := startupTestStealth(t, renewalTestNow.Add(2*time.Hour))
	cache := startupTestRecords(t, e, alice.UID, args, bootTestOptions)
	startupTestTunnel(t, e, cache)
	later := renewalTestEntries(t, args, renewalTestNow.Add(24*time.Hour))
	sooner := renewalTestEntries(t, args, renewalTestNow.Add(time.Hour))
	expired := renewalTestEntries(t, args, renewalTestNow)
	set := func(key string, value any) func(map[string]any) {
		return func(request map[string]any) { request[key] = value }
	}
	for _, c := range []struct {
		name    string
		caller  ipc.Caller
		account string
		args    wgConnectArgs
		change  func(map[string]any)
		refused bool
	}{
		{"another user", bob, "acct-1", later, nil, false},
		{"another FuzeVPN account", alice, "acct-2", later, nil, false},
		{"another device", alice, "acct-1", later, set("deviceId", "dev-2"), false},
		{"another server", alice, "acct-1", later, set("serverPublicKey", wgTestArgs(t).ServerPublicKey), false},
		{"another endpoint", alice, "acct-1", later, set("endpoint", "203.0.113.7:51820"), false},
		{"earlier deadline", alice, "acct-1", sooner, nil, false},
		{"expired", alice, "acct-1", expired, nil, true},
		{"no entries", alice, "acct-1", later, set("stealth", nil), true},
		{"no account", alice, "", later, nil, true},
		{"no device", alice, "acct-1", later, set("deviceId", ""), true},
		{"no server", alice, "acct-1", later, set("serverPublicKey", nil), true},
		{"no endpoint", alice, "acct-1", later, set("endpoint", ""), true},
		{"malformed deadline", alice, "acct-1", later, set("stealth", map[string]any{"entries": later.Stealth.Entries, "validUntil": "tomorrow"}), true},
	} {
		result, err := e.Handle(context.Background(), c.caller, ipc.Request{Version: 1, Channel: "wireguard", Method: "updateStealthEntries",
			Args: renewalTestRequest(t, c.account, c.args, c.change)})
		if c.refused && err != errInvalidConfig || !c.refused && (err != nil || result != false) {
			t.Errorf("%s: %v, %+v", c.name, result, err)
		}
		e.state.RLock()
		same := e.wgReconnect == cache
		e.state.RUnlock()
		if !same || renewalTestEntry(renewalTestRecord(t, e, alice.UID).Args) != "ent_a" {
			t.Fatalf("%s: the entries of the connection were replaced", c.name)
		}
	}

	// A connection that does not go through the entries gets none.
	direct := startupTestRecords(t, e, alice.UID, bootTestArgs(t), bootTestOptions)
	e.state.Lock()
	e.wgReconnect = direct
	e.state.Unlock()
	later.ServerPublicKey, later.Endpoint = direct.args.ServerPublicKey, direct.args.Endpoint
	if result, err := e.updateStealthEntries(context.Background(), alice, renewalTestRequest(t, "acct-1", later, nil)); err != nil || result != false {
		t.Fatalf("direct connection: %v, %+v, want false", result, err)
	}
	if renewalTestRecord(t, e, alice.UID).Args.Stealth != nil {
		t.Fatal("a direct connection became a Stealth one")
	}
}

// The entries belong to the account that sends them: a session in the
// background may renew them, whoever holds the protection. A record that
// cannot be read is an error, not "nothing to renew".
func TestUpdateStealthEntriesIsOwnData(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	startupTestNow(t, renewalTestNow)
	e, _ := startupTestEngine(t)
	_, _, d := startupTestClients(t, e)
	d.accounts[1000] = account{name: "alice", uid: 1000, gid: 1000}
	d.polkit = func(_ context.Context, _ ipc.Caller, action string) (bool, error) {
		return action == PolkitOwnAction, nil
	}
	alice := testCaller(1000, newFakePeer())
	args := startupTestStealth(t, renewalTestNow.Add(time.Hour))
	startupTestRecords(t, e, alice.UID, args, bootTestOptions)
	e.state.Lock()
	e.prot = preparedProtection(bootTestBob.UID)
	e.state.Unlock()
	request := ipc.Request{Version: 1, Channel: "wireguard", Method: "updateStealthEntries",
		Args: renewalTestRequest(t, "acct-1", renewalTestEntries(t, args, renewalTestNow.Add(24*time.Hour)), nil)}
	if result, err := e.Handle(context.Background(), alice, request); err != nil || result != true {
		t.Fatalf("renewal from an inactive session = %v, %+v, want true", result, err)
	}

	d2 := startupDirectory{vault: &switchableAccount{}}
	d2.install(t, e)
	if result, err := e.Handle(context.Background(), alice, request); err != errStorage {
		t.Fatalf("record that cannot be read = %v, %+v, want %s", result, err, errStorage.Code)
	}
}

// The window renews the entries while the service waits to try again: the
// next attempt uses the new ones, also once the older ones have expired. The
// time of the computer is the one it has at each attempt.
func TestRunUsesTheRenewedEntries(t *testing.T) {
	for _, trigger := range []string{"lost tunnel", "service restart"} {
		t.Run(trigger, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			setNow := startupTestNow(t, renewalTestNow)
			stubClock(t, renewalTestNow, false, true)
			results := bootTestDelays(t, time.Hour, time.Hour)
			attempts := startupTestAttempts(t, nil)
			e, _ := startupTestEngine(t)
			alice, _, _ := startupTestClients(t, e)
			args := startupTestStealth(t, renewalTestNow.Add(time.Hour))
			cache := startupTestRecords(t, e, alice.UID, args, bootTestOptions)
			e.state.Lock()
			e.prot = preparedProtection(alice.UID)
			e.state.Unlock()
			if trigger == "lost tunnel" {
				recoveryTestLoseWireGuard(t, e, cache)
			} else {
				startupTestResume(t, e, cache, "alice", bootSourceFiles)
				e.startBootConnection(context.Background(), nil)
			}
			if entry := renewalTestEntry(startupTestNextAttempt(t, attempts).args); entry != "ent_a" {
				t.Fatalf("first attempt with %q", entry)
			}
			bootTestNextAttempt(t, results)
			if result, err := startupTestRequest(e, alice, "wireguard", "updateStealthEntries",
				renewalTestRequest(t, "acct-1", renewalTestEntries(t, args, renewalTestNow.Add(24*time.Hour)), nil)); err != nil || result != true {
				t.Fatalf("renewal = %v, %+v, want true", result, err)
			}
			setNow(renewalTestNow.Add(2 * time.Hour))
			if err := startupTestWake(t, e, results); err.Code != errNetworkUnavailable.Code {
				t.Fatalf("attempt after the renewal: %+v, want %s", err, errNetworkUnavailable.Code)
			}
			if entry := renewalTestEntry(startupTestNextAttempt(t, attempts).args); entry != "ent_renewed" {
				t.Fatalf("attempt after the renewal with %q, want the renewed entries", entry)
			}
			recoveryTestAssertBlocking(t, e)
			if trigger == "service restart" {
				if intent, ok := bootTestReadResume(t, e); !ok || renewalTestEntry(intent.Args) != "ent_renewed" {
					t.Fatal("the record of the resumption keeps the older entries")
				}
			}
		})
	}
}

// A resumption that ended stays the current run while the connection at startup
// that follows it is looked up. Its record, which a crash would replay with the
// options of then, does not come back with a renewal.
func TestRenewalDoesNotRecordAnEndedResumption(t *testing.T) {
	startupTestNow(t, renewalTestNow)
	e, _ := startupTestEngine(t)
	args := startupTestStealth(t, renewalTestNow.Add(time.Hour))
	cache := startupTestRecords(t, e, bootTestAlice.UID, args, bootTestOptions)
	run := &bootRun{kind: bootResume, uid: cache.uid, name: "alice", source: bootSourceFiles,
		account: cache.account, publicKey: cache.publicKey, args: cache.args, opts: cache.opts}
	run.ctx, run.cancel = context.WithCancel(t.Context())
	defer run.cancel()
	e.bootMu.Lock()
	e.boot = run
	e.bootMu.Unlock()
	defer e.clearBoot(run)
	renew := func(hours time.Duration) {
		t.Helper()
		renewal := renewalTestRequest(t, "acct-1", renewalTestEntries(t, args, renewalTestNow.Add(hours*time.Hour)), nil)
		if result, err := e.updateStealthEntries(context.Background(), bootTestAlice, renewal); err != nil || result != true {
			t.Fatalf("renewal = %v, %+v, want true", result, err)
		}
	}
	renew(24)
	if _, ok := bootTestReadResume(t, e); !ok {
		t.Fatal("a renewal does not record the resumption in progress: the test proves nothing")
	}
	e.dropResumeRecord(run)
	renew(48)
	if _, ok := bootTestReadResume(t, e); ok {
		t.Error("the record of the ended resumption is back")
	}
	e.Shutdown()
	if _, ok := bootTestReadResume(t, e); ok {
		t.Error("the end of the service recorded the ended resumption")
	}
}

// An attempt that finds its entries expired while the window renews them is
// followed at once by another one, not by the end of the run.
func TestRenewalDuringAnAttempt(t *testing.T) {
	startupTestNow(t, renewalTestNow)
	stubClock(t, renewalTestNow, false, true)
	bootTestDelays(t, time.Hour, time.Hour)
	args := startupTestStealth(t, renewalTestNow.Add(time.Hour))
	renewal := renewalTestRequest(t, "acct-1", renewalTestEntries(t, args, renewalTestNow.Add(24*time.Hour)), nil)
	renewed := false
	attempts := startupTestAttempts(t, func(e *Engine, _ context.Context) *ipc.Error {
		if renewed {
			return nil
		}
		renewed = true
		if result, err := e.updateStealthEntries(context.Background(), bootTestAlice, renewal); err != nil || result != true {
			t.Errorf("renewal = %v, %+v, want true", result, err)
		}
		return errStealthExpired
	})
	e, _ := startupTestEngine(t)
	cache := startupTestRecords(t, e, bootTestAlice.UID, args, bootTestOptions)
	e.state.Lock()
	e.prot = preparedProtection(cache.uid)
	e.state.Unlock()
	recoveryTestLoseWireGuard(t, e, cache)
	startupTestNextAttempt(t, attempts)
	if entry := renewalTestEntry(startupTestNextAttempt(t, attempts).args); entry != "ent_renewed" {
		t.Fatalf("second attempt with %q, want the renewed entries", entry)
	}
	bootTestWaitStopped(t, e)
}

// The connection at startup made after the first deadline uses the entries
// the window renewed, whether the tunnel was up when it renewed them or not.
func TestConnectionAtStartupUsesTheRenewedEntries(t *testing.T) {
	for _, connected := range []bool{true, false} {
		t.Run(map[bool]string{true: "renewed under the tunnel", false: "renewed without a tunnel"}[connected], func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			setNow := startupTestNow(t, renewalTestNow)
			stubClock(t, renewalTestNow, false, true)
			results := bootTestDelays(t, time.Hour, time.Hour)
			attempts := startupTestAttempts(t, nil)
			e, _ := startupTestEngine(t)
			alice, _, _ := startupTestClients(t, e)
			args := startupTestStealth(t, renewalTestNow.Add(time.Hour))
			cache := startupTestRecords(t, e, alice.UID, args, Options{})
			bootTestEnable(t, e, alice.UID, "alice", bootSourceFiles, false)
			if connected {
				startupTestTunnel(t, e, cache)
			}
			if result, err := startupTestRequest(e, alice, "wireguard", "updateStealthEntries",
				renewalTestRequest(t, "acct-1", renewalTestEntries(t, args, renewalTestNow.Add(24*time.Hour)), nil)); err != nil || result != true {
				t.Fatalf("renewal = %v, %+v, want true", result, err)
			}

			// The computer starts again after the first deadline.
			next := startupTestNext(t, e)
			if err := os.WriteFile(bootIDFile, []byte("boot-b\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			setNow(renewalTestNow.Add(2 * time.Hour))
			startupTestRestore(t, next)
			if entry := renewalTestEntry(startupTestNextAttempt(t, attempts).args); entry != "ent_renewed" {
				t.Fatalf("connection at startup with %q, want the renewed entries", entry)
			}
			if err := bootTestNextAttempt(t, results); err.Code != errNetworkUnavailable.Code {
				t.Fatalf("connection at startup: %+v, want %s", err, errNetworkUnavailable.Code)
			}
		})
	}
}

// A replay that read its configuration before it had the engine lock records
// the entries renewed while it waited, not its own, once it is connected.
func TestReplayKeepsTheEntriesRenewedMeanwhile(t *testing.T) {
	startupTestNow(t, renewalTestNow)
	e, _ := startupTestEngine(t)
	args := startupTestStealth(t, renewalTestNow.Add(time.Hour))
	startupTestRecords(t, e, bootTestAlice.UID, args, bootTestOptions)
	if entry := renewalTestEntry(e.savedEntries(bootTestAlice.UID, "acct-1", args)); entry != "ent_a" {
		t.Fatalf("entries recorded without a renewal: %q", entry)
	}
	if result, err := e.updateStealthEntries(context.Background(), bootTestAlice,
		renewalTestRequest(t, "acct-1", renewalTestEntries(t, args, renewalTestNow.Add(24*time.Hour)), nil)); err != nil || result != true {
		t.Fatalf("renewal = %v, %+v, want true", result, err)
	}
	if entry := renewalTestEntry(e.savedEntries(bootTestAlice.UID, "acct-1", args)); entry != "ent_renewed" {
		t.Fatalf("entries recorded after a renewal: %q", entry)
	}
	other := args
	other.Endpoint = "203.0.113.7:51820"
	if entry := renewalTestEntry(e.savedEntries(bootTestAlice.UID, "acct-1", other)); entry != "ent_a" {
		t.Fatal("the entries of another connection were taken")
	}
}

// Entries that expired and that nobody renewed end the run for good, which
// the clients are told. A kill switch that was in place before stays; the
// protection that the connection at startup armed itself does not.
func TestExpiredEntriesEndTheRun(t *testing.T) {
	for _, c := range []struct {
		trigger  string
		restored bool
	}{{"lost tunnel", true}, {"service restart", true}, {"computer restart", true}, {"computer restart", false}} {
		name := c.trigger
		if !c.restored {
			name += ", nothing in place before"
		}
		t.Run(name, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			setNow := startupTestNow(t, renewalTestNow)
			stubClock(t, renewalTestNow, false, true)
			results := bootTestDelays(t, time.Hour, time.Hour)
			e, table := startupTestEngine(t)
			cache := startupTestRecords(t, e, bootTestAlice.UID, startupTestStealth(t, renewalTestNow.Add(time.Hour)), bootTestOptions)
			if c.restored {
				e.state.Lock()
				e.prot = preparedProtection(cache.uid)
				e.state.Unlock()
			}
			switch c.trigger {
			case "lost tunnel":
				recoveryTestLoseWireGuard(t, e, cache)
			case "service restart":
				startupTestResume(t, e, cache, "alice", bootSourceFiles)
				e.startBootConnection(context.Background(), nil)
			case "computer restart":
				bootTestEnable(t, e, cache.uid, "alice", bootSourceFiles, false)
				e.startBootConnection(context.Background(), nil)
			}
			bootTestNextAttempt(t, results)
			startupTestAssertArmed(t, e)
			_, seq := tunnelStateTestEvents(e, 0)
			setNow(renewalTestNow.Add(2 * time.Hour))
			if err := startupTestWakeUntil(t, e, results, errNetworkUnavailable.Code); err.Code != errStealthExpired.Code {
				t.Fatalf("attempt after the deadline: %+v, want %s", err, errStealthExpired.Code)
			}
			bootTestWaitStopped(t, e)
			waitFor(t, func() bool {
				names, _ := tunnelStateTestEvents(e, seq)
				return len(names) > 0 && names[len(names)-1] == "statusChanged"
			})
			if startupTestReconnecting(t, e, bootTestAlice) {
				t.Fatal("the service still says it is reconnecting")
			}
			if c.restored {
				recoveryTestAssertBlocking(t, e)
				table.assertBlocking(t)
			} else if e.protected() {
				t.Fatal("the protection of the abandoned connection is still in place")
			}
			if _, ok := bootTestReadResume(t, e); ok {
				t.Fatal("the next start of the service would resume the connection")
			}
			if c.trigger == "computer restart" && !e.autoConnectEnabledFor(cache.uid) {
				t.Fatal("the connection at startup was switched off")
			}
		})
	}
}

// The clock of a computer that has just started may be ahead of the deadline
// until a time daemon corrects it: the attempts go on, and connect with the
// right time.
func TestExpiredEntriesUnderAnUnsynchronizedClock(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	setNow := startupTestNow(t, renewalTestNow.Add(2*time.Hour))
	stubClock(t, renewalTestNow, true, false)
	results := bootTestDelays(t, time.Millisecond, time.Millisecond)
	connected := startupTestAttempts(t, func(*Engine, context.Context) *ipc.Error { return nil })
	e, table := startupTestEngine(t)
	cache := startupTestRecords(t, e, bootTestAlice.UID, startupTestStealth(t, renewalTestNow.Add(time.Hour)), bootTestOptions)
	bootTestEnable(t, e, cache.uid, "alice", bootSourceFiles, false)
	e.startBootConnection(context.Background(), nil)
	for attempt := 1; attempt <= 3; attempt++ {
		if err := bootTestNextAttempt(t, results); err.Code != errStealthExpired.Code {
			t.Fatalf("attempt %d: %+v, want %s", attempt, err, errStealthExpired.Code)
		}
	}
	if !startupTestReconnecting(t, e, bootTestAlice) || table.applied() != 0 || len(connected) != 0 {
		t.Fatal("the connection at startup ended, or armed the protection for entries it cannot use yet")
	}
	setNow(renewalTestNow)
	startupTestNextAttempt(t, connected)
	bootTestWaitStopped(t, e)
}

// The clock is corrected, and synchronized, between the attempt that found the
// entries expired and the decision that follows: they are valid after all, and
// another attempt starts at once.
func TestClockCorrectedDuringAnAttempt(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	setNow := startupTestNow(t, renewalTestNow.Add(2*time.Hour))
	stubClock(t, renewalTestNow, false, true)
	bootTestDelays(t, time.Hour, time.Hour)
	bootAttempted = func(err *ipc.Error) {
		if err != nil && err.Code != errStealthExpired.Code {
			t.Errorf("attempt: %+v, want %s", err, errStealthExpired.Code)
		}
		setNow(renewalTestNow)
	}
	connected := startupTestAttempts(t, func(*Engine, context.Context) *ipc.Error { return nil })
	e, _ := startupTestEngine(t)
	cache := startupTestRecords(t, e, bootTestAlice.UID, startupTestStealth(t, renewalTestNow.Add(time.Hour)), bootTestOptions)
	bootTestEnable(t, e, cache.uid, "alice", bootSourceFiles, false)
	e.startBootConnection(context.Background(), nil)
	startupTestNextAttempt(t, connected)
	bootTestWaitStopped(t, e)
}

// The window renews the entries while the service looks the account of the
// connection up, which a directory service may take seconds to answer: the
// attempt uses the renewed ones, and the older ones are never put back.
func TestRenewalWhileTheAccountIsLookedUp(t *testing.T) {
	for _, c := range []struct {
		trigger string
		// lookup is the number of lookups of the vault that go by before the
		// one during which the entries are renewed.
		lookup int
	}{{"computer restart", 1}, {"computer restart", 2}, {"service restart", 0}, {"crash", 1}, {"crash", 2}} {
		t.Run(c.trigger+"/"+string(rune('0'+c.lookup)), func(t *testing.T) {
			startupTestNow(t, renewalTestNow)
			stubClock(t, renewalTestNow, false, true)
			bootTestDelays(t, 5*time.Millisecond, 5*time.Millisecond)
			attempts := startupTestAttempts(t, func(*Engine, context.Context) *ipc.Error { return nil })
			d := startupTestDirectory(t)
			e, _ := startupTestEngine(t)
			d.install(t, e)
			carol := ipc.Caller{UID: startupTestCarol, GID: startupTestCarol}
			args := startupTestStealth(t, renewalTestNow.Add(time.Hour))
			cache := startupTestRecords(t, e, carol.UID, args, bootTestOptions)
			switch c.trigger {
			case "computer restart":
				bootTestEnable(t, e, carol.UID, "carol", bootSourceNSS, false)
			case "service restart":
				startupTestResume(t, e, cache, "carol", bootSourceNSS)
			case "crash":
				startupTestTunnel(t, e, cache)
			}
			d.vault.set(false)
			e = startupTestNext(t, e)
			d.install(t, e)
			startupTestRestore(t, e)
			d.waitTurns(t, 2)
			d.answer(t, "carol")
			d.vault.waitTurns(t, 2)

			renewal := renewalTestRequest(t, "acct-1", renewalTestEntries(t, args, renewalTestNow.Add(24*time.Hour)), nil)
			d.vault.mu.Lock()
			d.vault.visible, d.vault.after = true, c.lookup
			d.vault.during = func() {
				if result, err := e.updateStealthEntries(context.Background(), carol, renewal); err != nil || result != true {
					t.Errorf("renewal = %v, %+v, want true", result, err)
				}
			}
			d.vault.mu.Unlock()
			if entry := renewalTestEntry(startupTestNextAttempt(t, attempts).args); entry != "ent_renewed" {
				t.Fatalf("attempt with %q, want the renewed entries", entry)
			}
			bootTestWaitStopped(t, e)
		})
	}
}
