// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/stealth"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// Tests of the city and of the device that the kept connections were made
// for (placement.go).

// placementTestArgs is a connection of the device dev-1 made in city.
func placementTestArgs(t *testing.T, city locationID) wgConnectArgs {
	t.Helper()
	args := bootTestArgs(t)
	args.DeviceID, args.LocationID = "dev-1", city
	return args
}

// placementTestMove is wireguard.deviceMoved as a client sends it.
func placementTestMove(t *testing.T, e *Engine, caller ipc.Caller, city string) {
	t.Helper()
	if result, err := startupTestRequest(e, caller, "wireguard", "deviceMoved", map[string]any{"locationId": city}); err != nil || result != nil {
		t.Fatalf("deviceMoved(%s) = %v, %+v; want null", city, result, err)
	}
}

func placementTestDevice(t *testing.T, e *Engine, uid uint32, device string) {
	t.Helper()
	var err error
	if device == "" {
		err = e.store.Delete(uid, "current_device_id")
	} else {
		err = e.store.Write(uid, "current_device_id", device)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// A location identifier that is not one is refused before the request changes
// anything, and an absent one is unknown.
func TestLocationIdentifierIsValidatedFirst(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, _ := startupTestEngine(t)
	alice, _, _ := startupTestClients(t, e)
	run := bootTestFakeRun(e, bootAutoConnect, alice.UID)
	bad := []string{`""`, `" paris"`, `"par is"`, `"par\tis"`, `"parís"`, `"paris\u007f"`, `7`, `{}`, `["paris"]`, `"` + strings.Repeat("a", 129) + `"`}
	for _, value := range bad {
		for _, method := range []string{"connect", "connectStealth", "connectAmneziaWG", "importAndConnect", "deviceMoved"} {
			channel := "wireguard"
			if method == "importAndConnect" {
				channel = "openvpn"
			}
			req := ipc.Request{Version: 1, Channel: channel, Method: method, Args: json.RawMessage(`{"locationId":` + value + `}`)}
			if _, err := e.Handle(context.Background(), alice, req); err != errInvalidConfig {
				t.Errorf("%s with the location %s: %+v", method, value, err)
			}
		}
	}
	for _, raw := range []string{``, `{}`, `{"locationId":null}`} {
		req := ipc.Request{Version: 1, Channel: "wireguard", Method: "deviceMoved", Args: json.RawMessage(raw)}
		if _, err := e.Handle(context.Background(), alice, req); err != errInvalidConfig {
			t.Errorf("deviceMoved %s: %+v", raw, err)
		}
	}
	if run.ctx.Err() != nil || len(e.knownCities) != 0 {
		t.Fatalf("a refused request had an effect: run %v, cities %v", run.ctx.Err(), e.knownCities)
	}
	for raw, want := range map[string]locationID{
		`{}`: "", `{"locationId":null}`: "", `{"locationId":"!"}`: "!", `{"locationId":"` + strings.Repeat("~", 128) + `"}`: locationID(strings.Repeat("~", 128)),
	} {
		var args wgConnectArgs
		if !decode(json.RawMessage(raw), &args) || args.LocationID != want {
			t.Errorf("%s: location %q", raw, args.LocationID)
		}
	}
}

// The connection at startup never tries, nor arms anything for, a city the
// device left or a device this computer no longer is. The status says so
// beforehand, and the setting cannot be enabled. Everything works again once
// the device is back: nothing was erased.
func TestConnectionAtStartupFollowsTheDevice(t *testing.T) {
	for _, c := range []struct {
		name   string
		city   locationID
		change func(t *testing.T, e *Engine, caller ipc.Caller)
		ready  bool
	}{
		{"nothing changed", "city-a", func(*testing.T, *Engine, ipc.Caller) {}, true},
		{"another city", "city-a", func(t *testing.T, e *Engine, caller ipc.Caller) { placementTestMove(t, e, caller, "city-b") }, false},
		{"the same city", "city-a", func(t *testing.T, e *Engine, caller ipc.Caller) { placementTestMove(t, e, caller, "city-a") }, true},
		{"back from another city", "city-a", func(t *testing.T, e *Engine, caller ipc.Caller) {
			placementTestMove(t, e, caller, "city-b")
			placementTestMove(t, e, caller, "city-a")
		}, true},
		{"city of the connection unknown", "", func(t *testing.T, e *Engine, caller ipc.Caller) { placementTestMove(t, e, caller, "city-b") }, true},
		{"another device", "city-a", func(t *testing.T, e *Engine, caller ipc.Caller) { placementTestDevice(t, e, caller.UID, "dev-2") }, false},
		{"no device", "city-a", func(t *testing.T, e *Engine, caller ipc.Caller) { placementTestDevice(t, e, caller.UID, "") }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			bootTestDelays(t, time.Hour, time.Hour)
			attempts := startupTestAttempts(t, func(*Engine, context.Context) *ipc.Error { return errHandshake })
			e, _ := startupTestEngine(t)
			alice, _, _ := startupTestClients(t, e)
			startupTestRecords(t, e, alice.UID, placementTestArgs(t, c.city), bootTestOptions)
			if _, err := startupTestRequest(e, alice, "system", "setAutoConnect", map[string]any{"enabled": true}); err != nil {
				t.Fatalf("setAutoConnect before the change: %+v", err)
			}
			c.change(t, e, alice)

			_, err := startupTestRequest(e, alice, "system", "setAutoConnect", map[string]any{"enabled": true})
			if c.ready != (err == nil) || (err != nil && err.Code != "autoconnect_unavailable") {
				t.Fatalf("setAutoConnect = %+v, want it accepted: %v", err, c.ready)
			}
			next := startupTestNext(t, e)
			for run, engine := range map[string]*Engine{"this run of the service": e, "the next one": next} {
				status := engine.status(context.Background(), alice)
				if status["autoConnect"] != true || status["autoConnectReady"] != c.ready {
					t.Fatalf("status in %s: autoConnect %v, ready %v, want %v", run, status["autoConnect"], status["autoConnectReady"], c.ready)
				}
			}
			startupTestRestore(t, next)
			if c.ready {
				startupTestNextAttempt(t, attempts)
				return
			}
			saved, err2 := next.savedProtection()
			if bootTestCurrentRun(next) != nil || len(attempts) != 0 || next.protected() || saved != nil || err2 != nil {
				t.Fatalf("run %+v, %d attempts, protection %+v", bootTestCurrentRun(next), len(attempts), next.prot)
			}
		})
	}
}

// What the service brings back by itself ends when the device leaves the city
// or the computer meanwhile. Only the protection that its attempts armed goes
// with it: a kill switch that was there before stays.
func TestRunEndsWhenTheDeviceMoves(t *testing.T) {
	for _, change := range []string{"city", "device"} {
		for _, c := range []string{"connection at startup", "connection at startup, restored kill switch", "resumption", "recovery", "OpenVPN recovery"} {
			if c == "OpenVPN recovery" && change == "device" {
				continue // the certificate names the device
			}
			t.Run(c+", another "+change, func(t *testing.T) {
				bootTestAccounts(t, bootTestPasswd, bootTestGroup)
				results := bootTestDelays(t, time.Hour, time.Hour)
				startupTestAttempts(t, nil)
				startupTestOpenVPN(t, func() (openVPNProcess, error) { return newSilentOpenVPN(), nil })
				e, _ := startupTestEngine(t)
				alice, _, _ := startupTestClients(t, e)
				options, protocol := bootTestOptions, WireGuard
				if c == "OpenVPN recovery" {
					protocol = OpenVPN
				} else {
					startupTestRecords(t, e, alice.UID, placementTestArgs(t, "city-a"), options)
				}
				if c != "connection at startup" {
					if err := e.persistProtection(&protection{Owner: alice.UID, Protocol: protocol, Options: options}); err != nil {
						t.Fatal(err)
					}
				}
				switch c {
				case "resumption":
					last := renewalTestRecord(t, e, alice.UID)
					id, err := e.wgIDs.Load(alice.UID)
					if err != nil {
						t.Fatal(err)
					}
					public, err := id.PublicKey()
					if err != nil {
						t.Fatal(err)
					}
					startupTestResume(t, e, &wgReconnectCache{uid: alice.UID, account: last.AccountID, publicKey: public, args: last.Args, opts: options}, "alice", bootSourceFiles)
					startupTestRestore(t, e)
				case "recovery", "OpenVPN recovery":
					saved, err := e.savedProtection()
					if err != nil {
						t.Fatal(err)
					}
					e.restoreProtection(saved)
					if protocol == OpenVPN {
						args := startupTestActivation(t, e)
						args.LocationID = "city-a"
						startupTestLoseOpenVPN(t, e, &ovpnReconnectCache{uid: alice.UID, args: args, opts: options})
						break
					}
					last := renewalTestRecord(t, e, alice.UID)
					recoveryTestLoseWireGuard(t, e, &wgReconnectCache{uid: alice.UID, account: last.AccountID, args: last.Args, opts: options})
				default:
					bootTestEnable(t, e, alice.UID, "alice", bootSourceFiles, true)
					startupTestRestore(t, e)
				}
				if err := bootTestNextAttempt(t, results); err == nil || err.Code == errMisplaced.Code {
					t.Fatalf("first attempt: %+v", err)
				}
				startupTestAssertArmed(t, e)

				if change == "city" {
					placementTestMove(t, e, alice, "city-b")
				} else {
					placementTestDevice(t, e, alice.UID, "dev-2")
				}
				if err := startupTestWake(t, e, results); err == nil || err.Code != errMisplaced.Code {
					t.Fatalf("attempt after the change: %+v", err)
				}
				bootTestWaitStopped(t, e)
				if startupTestReconnecting(t, e, alice) {
					t.Fatal("the status still says that the service is reconnecting")
				}
				if _, ok := bootTestReadResume(t, e); ok {
					t.Fatal("the next start of the service would resume the connection")
				}
				if c == "connection at startup" {
					if saved, err := e.savedProtection(); e.protected() || saved != nil || err != nil {
						t.Fatalf("protection %+v, record %+v: the network stays blocked", e.prot, saved)
					}
				} else {
					startupTestAssertArmed(t, e)
				}
			})
		}
	}
}

// A reconnection asked by a client replays nothing for a city the device
// left, even when it leaves while the request waits, and forgets nothing.
func TestReconnectFollowsTheDevice(t *testing.T) {
	for _, from := range []string{"cache", "record", "OpenVPN cache"} {
		t.Run(from, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			startupTestOpenVPN(t, func() (openVPNProcess, error) { return newSilentOpenVPN(), nil })
			e, _ := startupTestEngine(t)
			alice, _, _ := startupTestClients(t, e)
			channel, protocol := "wireguard", WireGuard
			if from == "OpenVPN cache" {
				channel, protocol = "openvpn", OpenVPN
				args := startupTestActivation(t, e)
				args.LocationID = "city-a"
				e.ovpnReconnect = &ovpnReconnectCache{uid: alice.UID, args: args, opts: bootTestOptions}
			} else {
				cache := startupTestRecords(t, e, alice.UID, placementTestArgs(t, "city-a"), bootTestOptions)
				if from == "cache" {
					e.wgReconnect = cache
				}
			}
			e.restoreProtection(&protection{Owner: alice.UID, Protocol: protocol, Options: bootTestOptions, ResumeWireGuard: from == "record"})
			wg, ovpn := e.wgReconnect, e.ovpnReconnect
			reconnect := func() (any, *ipc.Error) {
				return startupTestRequest(e, alice, channel, "reconnect", map[string]any{})
			}
			tried := func(when string) {
				t.Helper()
				if answer, err := reconnect(); err == nil {
					t.Fatalf("%s: answer %v without an attempt", when, answer)
				}
			}
			refused := func(when string, answer any, err *ipc.Error) {
				t.Helper()
				if err != nil || answer != false {
					t.Fatalf("%s: %v, %+v, want false", when, answer, err)
				}
				if e.wgReconnect != wg || e.ovpnReconnect != ovpn {
					t.Fatalf("%s: configuration forgotten", when)
				}
			}
			tried("in its city")
			placementTestMove(t, e, alice, "city-b")
			answer, err := reconnect()
			refused("in another city", answer, err)
			placementTestMove(t, e, alice, "city-a")
			tried("back in its city")
			if from != "OpenVPN cache" {
				placementTestDevice(t, e, alice.UID, "dev-2")
				answer, err = reconnect()
				refused("as another device", answer, err)
				placementTestDevice(t, e, alice.UID, "dev-1")
			}

			type result struct {
				answer any
				err    *ipc.Error
			}
			done := make(chan result, 1)
			e.mu.Lock()
			go func() {
				answer, err := reconnect()
				done <- result{answer, err}
			}()
			waitFor(t, func() bool {
				e.opMu.Lock()
				defer e.opMu.Unlock()
				return len(e.opQueue) == 1
			})
			e.deviceAtLocked(alice.UID, "city-b")
			e.mu.Unlock()
			got := <-done
			refused("moved while the request waits", got.answer, got.err)
		})
	}
}

// deviceMoved touches only what belongs to its caller, whoever holds the VPN,
// and applies even if the client left: the request it announces may already
// be on its way. Only an attempt that was stopped or replaced is refused.
func TestDeviceMoved(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, _ := startupTestEngine(t)
	alice, bob, _ := startupTestClients(t, e)
	startupTestRecords(t, e, alice.UID, placementTestArgs(t, "city-a"), bootTestOptions)
	before := renewalTestRecord(t, e, alice.UID)
	prot := &protection{Owner: bob.UID, Protocol: WireGuard, Options: bootTestOptions}
	e.restoreProtection(prot)
	request := func(ctx context.Context, args string) *ipc.Error {
		t.Helper()
		_, err := e.Handle(ctx, alice, ipc.Request{Version: 1, Channel: "wireguard", Method: "deviceMoved", Args: json.RawMessage(args)})
		return err
	}
	moved := func(want locationID) {
		t.Helper()
		last := renewalTestRecord(t, e, alice.UID)
		if e.knownCities[alice.UID] != want || last.MovedTo != want {
			t.Fatalf("known city %q, record %q, want %q", e.knownCities[alice.UID], last.MovedTo, want)
		}
		last.MovedTo = before.MovedTo
		if got, want := asJSON(t, last), asJSON(t, before); got != want {
			t.Fatalf("the last configuration changed:\n%s\n%s", got, want)
		}
	}
	run, published, generation := bootTestFakeRun(e, bootAutoConnect, alice.UID), eventsTestPublished(e), e.stopGeneration(alice.UID)
	left, leave := context.WithCancel(context.Background())
	leave()
	if err := request(left, `{"locationId":"city-b","stopGeneration":"`+generation+`"}`); err != nil {
		t.Fatalf("client that left: %+v", err)
	}
	moved("city-b")
	if e.prot != prot || run.ctx.Err() != nil || eventsTestPublished(e) != published || e.stopGeneration(alice.UID) != generation {
		t.Fatalf("protection %+v, run %v, %d events", e.prot, run.ctx.Err(), eventsTestPublished(e)-published)
	}
	if city := e.knownCities[bob.UID]; city != "" {
		t.Fatalf("known city of the other account: %q", city)
	}
	if !e.ownScope(alice, ipc.Request{Channel: "wireguard", Method: "deviceMoved"}) {
		t.Fatal("refused from an inactive session")
	}

	if err := request(context.Background(), `{"locationId":"city-c","stopGeneration":"old:0:0"}`); err != errCancelled {
		t.Fatalf("obsolete attempt: %+v", err)
	}
	moved("city-b")
	done := make(chan *ipc.Error, 1)
	entered := make(chan struct{})
	e.mu.Lock()
	ctx, err := e.guardContinuation(context.Background(), alice, json.RawMessage(`{"stopGeneration":"`+generation+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		close(entered)
		done <- e.deviceMoved(ctx, alice, json.RawMessage(`{"locationId":"city-c"}`))
	}()
	<-entered
	e.stops.Add(1)
	e.mu.Unlock()
	if err := <-done; err != errCancelled {
		t.Fatalf("stopped while it waits: %+v", err)
	}
	moved("city-b")

	// The sign-out of the account forgets the city with the rest.
	if err := e.forgetAccount(alice); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.knownCities[alice.UID]; ok {
		t.Fatal("city kept after the sign-out")
	}
}

func asJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A last configuration that cannot be marked is deleted. Nothing can be done
// while the account cannot be verified: the client is told, and this run of
// the service still knows the city.
func TestMoveThatCannotBeRecorded(t *testing.T) {
	d := startupTestDirectory(t)
	e, _ := startupTestEngine(t)
	d.install(t, e)
	carol := testCaller(startupTestCarol, newFakePeer())
	move := json.RawMessage(`{"locationId":"city-b"}`)
	startupTestRecords(t, e, carol.UID, placementTestArgs(t, "city-a"), bootTestOptions)
	d.vault.set(false)
	if err := e.deviceMoved(context.Background(), carol, move); err != errStorage {
		t.Fatalf("account that cannot be verified: %+v", err)
	}
	d.vault.set(true)
	if fault, _ := e.placementFault(e.records(), carol.UID, placement{city: "city-a"}); fault != errCityLeft {
		t.Fatalf("fault = %v", fault)
	}
	path := filepath.Join(e.cfg.StateDir, "70001", lastWireGuardRecord)
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.deviceMoved(context.Background(), carol, move); err != nil {
		t.Fatalf("damaged record: %+v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("damaged record kept: %v", err)
	}
	// Without a record, there is nothing to mark.
	if err := e.deviceMoved(context.Background(), carol, move); err != nil {
		t.Fatalf("no record: %+v", err)
	}
}

// Whatever rewrites the last configuration keeps the known city, also in a
// run of the service that no client has told it yet.
func TestRewrittenRecordKeepsTheKnownCity(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	startupTestNow(t, renewalTestNow)
	e, _ := startupTestEngine(t)
	alice, _, _ := startupTestClients(t, e)
	args := startupTestStealth(t, renewalTestNow.Add(time.Hour))
	args.LocationID = "city-a"
	startupTestRecords(t, e, alice.UID, args, bootTestOptions)
	placementTestMove(t, e, alice, "city-b")
	e = startupTestNext(t, e)
	e.mu.Lock()
	err := e.saveLastWireGuard(alice.UID, args, bootTestOptions)
	e.mu.Unlock()
	if last := renewalTestRecord(t, e, alice.UID); err != nil || last.MovedTo != "city-b" || last.Args.LocationID != "city-a" {
		t.Fatalf("saved again (%v): city %q, moved to %q", err, last.Args.LocationID, last.MovedTo)
	}
	later := renewalTestEntries(t, args, renewalTestNow.Add(24*time.Hour))
	if renewed, err := e.updateStealthEntries(context.Background(), alice, renewalTestRequest(t, "acct-1", later, nil)); err != nil || renewed != true {
		t.Fatalf("renewal: %v, %+v", renewed, err)
	}
	if last := renewalTestRecord(t, e, alice.UID); renewalTestEntry(last.Args) != "ent_renewed" || last.MovedTo != "city-b" || last.Args.LocationID != "city-a" {
		t.Fatalf("renewed: city %q, moved to %q", last.Args.LocationID, last.MovedTo)
	}
}

// What cannot be read decides nothing: a recovery goes on from what the
// service knows, whatever comes from a record waits with nothing armed, and
// the status supposes nothing wrong.
func TestUnreadableRecordsDecideNothing(t *testing.T) {
	d := startupTestDirectory(t)
	e, _ := startupTestEngine(t)
	d.install(t, e)
	args := placementTestArgs(t, "city-a")
	startupTestRecords(t, e, startupTestCarol, args, bootTestOptions)
	run := func(kind bootKind) *bootRun {
		run := &bootRun{kind: kind, uid: startupTestCarol, args: args}
		run.ctx, run.cancel = context.WithCancel(context.Background())
		t.Cleanup(run.cancel)
		return run
	}
	bootTestEnable(t, e, startupTestCarol, "carol", bootSourceNSS, false)
	ready := func() any {
		return e.status(context.Background(), testCaller(startupTestCarol, newFakePeer()))["autoConnectReady"]
	}
	check := func(when string, want map[bootKind]*ipc.Error) {
		t.Helper()
		for kind, want := range want {
			if err := e.bootStillWanted(run(kind)); err != want {
				t.Errorf("%s, %s: %+v, want %+v", when, kind, err, want)
			}
		}
	}
	check("readable", map[bootKind]*ipc.Error{bootAutoConnect: nil, bootResume: nil, bootRecover: nil})
	d.vault.set(false)
	check("account not verified", map[bootKind]*ipc.Error{bootAutoConnect: errStorage, bootResume: errStorage, bootRecover: nil})
	if ready() != true {
		t.Error("the status says that the connection at startup would do nothing")
	}
	e.mu.Lock()
	e.deviceAtLocked(startupTestCarol, "city-b")
	e.mu.Unlock()
	check("city known in memory", map[bootKind]*ipc.Error{bootAutoConnect: errMisplaced, bootResume: errMisplaced, bootRecover: errMisplaced})
	d.vault.set(true)
	e.mu.Lock()
	e.deviceAtLocked(startupTestCarol, "city-a")
	e.mu.Unlock()

	// Only the store cannot be read: the record is not used yet.
	store := e.store
	unverified, err := vault.New(t.TempDir(), vault.WithAccountLookup((&switchableAccount{}).lookup))
	if err != nil {
		t.Fatal(err)
	}
	e.store = vault.NewStore(unverified)
	waiting := run(bootAutoConnect)
	waiting.unverified = true
	if !e.refreshBootConnection(context.Background(), waiting) || !waiting.unverified {
		t.Fatal("the run does not wait for the store")
	}
	d.answer(t, "carol")
	carol := testCaller(startupTestCarol, newFakePeer())
	if err := e.setAutoConnect(context.Background(), carol, true); err != errAutoConnectAccount {
		t.Fatalf("setAutoConnect: %+v", err)
	}
	e.store = store
	if err := e.setAutoConnect(context.Background(), carol, true); err != nil {
		t.Fatalf("setAutoConnect once the store can be read: %+v", err)
	}
	if !e.refreshBootConnection(context.Background(), waiting) || waiting.unverified || waiting.args.LocationID != "city-a" {
		t.Fatal("the run still waits")
	}
}

// The status tells, for the account that enabled it only, whether the
// connection at startup has something to connect with. It changes nothing.
func TestStatusTellsWhetherTheConnectionAtStartupIsReady(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(t *testing.T, e *Engine, dir string)
		want   any
	}{
		{"usable", func(*testing.T, *Engine, string) {}, true},
		{"disabled", func(t *testing.T, e *Engine, _ string) {
			if err := e.saveSettings(settings{}); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"enabled by another account", func(t *testing.T, e *Engine, _ string) { bootTestEnable(t, e, 1001, "bob", bootSourceFiles, true) }, nil},
		{"settings unreadable", func(t *testing.T, e *Engine, _ string) {
			if err := os.WriteFile(e.settingsPath(), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"no record", func(t *testing.T, e *Engine, dir string) {
			if err := os.Remove(filepath.Join(dir, lastWireGuardRecord)); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"damaged record", func(t *testing.T, e *Engine, dir string) {
			if err := os.WriteFile(filepath.Join(dir, lastWireGuardRecord), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"another identity", func(t *testing.T, e *Engine, _ string) {
			if _, err := e.wgIDs.Create(1000, "acct-2"); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"no identity", func(t *testing.T, e *Engine, _ string) {
			if err := e.wgIDs.Delete(1000); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"damaged store", func(t *testing.T, e *Engine, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "store.json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"entries expired", func(*testing.T, *Engine, string) {
			stealthNow = func() time.Time { return renewalTestNow.Add(2 * time.Hour) }
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			startupTestNow(t, renewalTestNow)
			e, _ := startupTestEngine(t)
			alice, _, _ := startupTestClients(t, e)
			startupTestRecords(t, e, alice.UID, startupTestStealth(t, renewalTestNow.Add(time.Hour)), bootTestOptions)
			bootTestEnable(t, e, alice.UID, "alice", bootSourceFiles, true)
			dir := filepath.Join(e.cfg.StateDir, "users", "1000")
			c.change(t, e, dir)
			list := func() (names []string) {
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				for _, entry := range entries {
					names = append(names, entry.Name())
				}
				return names
			}
			before := list()
			status := e.status(context.Background(), alice)
			if got, ok := status["autoConnectReady"]; !ok || got != c.want {
				t.Fatalf("autoConnectReady = %v (present %v), want %v", got, ok, c.want)
			}
			if after := list(); !slices.Equal(after, before) {
				t.Fatalf("the status changed the records: %v, then %v", before, after)
			}
		})
	}
}

// A connection that a client asked for and that succeeds says where the device
// is, whatever the protocol; one of the service, a reconnection, one that
// names no city or one that fails says nothing.
func TestSuccessfulConnectionSaysWhereTheDeviceIs(t *testing.T) {
	disconnectTestRequireRoot(t)
	e := disconnectTestEngine(t)
	recoveryTestSettle(t, e)
	_, args, _ := openVPNStateTest(t, e, openVPNStateTestAddress)
	uid := disconnectTestUser.UID
	if _, err := e.wgIDs.Create(uid, "account-1"); err != nil {
		t.Fatal(err)
	}
	wireGuard := bootTestArgs(t)
	wireGuard.LocationID = "city-a"
	if err := e.vault.WriteJSON(uid, lastWireGuardRecord, lastWireGuard{AccountID: "account-1", Args: wireGuard, Options: bootTestOptions, SavedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	known := func(when string, want locationID) {
		t.Helper()
		if last := renewalTestRecord(t, e, uid); e.knownCities[uid] != want || last.MovedTo != want || last.Args.LocationID != "city-a" {
			t.Fatalf("%s: known city %q, record %q of a connection in %q, want %q", when, e.knownCities[uid], last.MovedTo, last.Args.LocationID, want)
		}
	}
	connect := func(ctx context.Context, city locationID) *ipc.Error {
		args.LocationID = city
		return e.connectOpenVPN(ctx, disconnectTestUser, args, bootTestOptions)
	}
	if err := connect(context.Background(), "city-b"); err != nil {
		t.Fatalf("connection: %+v", err)
	}
	known("connection of a client", "city-b")
	if err := connect(withArmedOptions(context.Background()), "city-c"); err != nil {
		t.Fatalf("connection of the service: %+v", err)
	}
	known("connection of the service", "city-b")
	if err := connect(context.Background(), ""); err != nil {
		t.Fatalf("connection without a city: %+v", err)
	}
	known("connection without a city", "city-b")
	savedStart := ovpnStart
	ovpnStart = func(context.Context, string, string, string) (openVPNProcess, error) {
		return nil, errors.New("no start")
	}
	if err := connect(context.Background(), "city-d"); err == nil {
		t.Fatal("the connection succeeded")
	}
	ovpnStart = savedStart
	known("connection that failed", "city-b")
}

// The same with WireGuard, whose configuration keeps its city.
func TestRootWireGuardConnectionKeepsItsCity(t *testing.T) {
	disconnectTestRequireRoot(t)
	stealthRootNamespace(t)
	e := disconnectTestEngine(t)
	uid := disconnectTestUser.UID
	wgRootTestIdentity(t, e, uid, "account-a")
	server := stealthRootPeerUp(t, e)
	stealthRootRelays(t, server, func(stealth.Attempt) bool { return false })
	args := stealthRootArgs(t, server)
	args.DeviceID, args.LocationID = "dev-1", "city-a"
	if err := e.store.Write(uid, "current_device_id", "dev-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := stealthTestCall(t, e, "connectStealth", stealthTestRequest(t, args)); err != nil {
		t.Fatalf("connectStealth: %+v", err)
	}
	check := func(when string, known locationID) {
		t.Helper()
		last := renewalTestRecord(t, e, uid)
		if e.knownCities[uid] != known || last.MovedTo != known || last.Args.LocationID != "city-a" || e.wgReconnect.args.LocationID != "city-a" {
			t.Fatalf("%s: known city %q, record %q, cities of the record %q and of the cache %q", when, e.knownCities[uid], last.MovedTo, last.Args.LocationID, e.wgReconnect.args.LocationID)
		}
	}
	check("connected", "city-a")
	if _, err := stealthTestCall(t, e, "deviceMoved", map[string]any{"locationId": "city-b"}); err != nil {
		t.Fatalf("deviceMoved: %+v", err)
	}
	if answer, err := stealthTestCall(t, e, "reconnect", map[string]any{}); err != nil || answer != false {
		t.Fatalf("reconnect = %v, %+v, want false", answer, err)
	}
	if !e.wireGuardConnected() {
		t.Fatal("the tunnel in place was stopped")
	}
	// The service would not start this one: its success tells nothing of a
	// move that followed.
	if err := e.connectWireGuard(withArmedOptions(context.Background()), disconnectTestUser, args, bootTestOptions); err != nil {
		t.Fatalf("connection of the service: %+v", err)
	}
	check("connection of the service", "city-b")
	disconnectTestStop(t, e, WireGuard)
}
