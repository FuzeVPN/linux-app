// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// ownStop is what a client sends when it signs out.
var ownStop = map[string]any{"ownOnly": true}

// stopTestMarker returns the marker written on the disk, nil without one.
func stopTestMarker(t *testing.T, e *Engine) *stopMarker {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.cfg.StateDir, stopRecord))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var m stopMarker
	if err != nil || json.Unmarshal(data, &m) != nil {
		t.Fatalf("marker unreadable: %v, %s", err, data)
	}
	return &m
}

// stopTestStopped is the "stopped" member of the status of caller.
func stopTestStopped(t *testing.T, e *Engine, caller ipc.Caller) bool {
	t.Helper()
	stopped, ok := e.status(context.Background(), caller)["stopped"].(bool)
	if !ok {
		t.Fatal("system.status does not say whether the caller was disconnected")
	}
	return stopped
}

// Signing out never touches the VPN of another account, whoever signs out,
// root included, and wherever the owner is. It is refused at once, even while
// a connection of the owner holds the engine, and changes nothing.
func TestOwnStopLeavesTheVPNOfAnotherAccount(t *testing.T) {
	for _, held := range []string{"protection", "tunnel", "connection in progress"} {
		for _, away := range []bool{false, true} {
			name := held + ", owner there"
			if away {
				name = held + ", owner away"
			}
			t.Run(name, func(t *testing.T) {
				bootTestAccounts(t, bootTestPasswd, bootTestGroup)
				e, table := startupTestEngine(t)
				alice, bob, d := startupTestClients(t, e)
				if away {
					d.states[alice.UID] = "offline"
				}
				run := bootTestFakeRun(e, bootRecover, alice.UID)
				var operation context.Context
				release := func() {}
				switch held {
				case "protection":
					e.prot = preparedProtection(alice.UID)
				case "tunnel":
					e.wgTunnel, e.wgOwner = &wg.Tunnel{}, alice.UID
				default:
					var err *ipc.Error
					if operation, release, err = e.beginOperation(context.Background(), alice); err != nil {
						t.Fatal(err)
					}
					release = sync.OnceFunc(release)
					defer release()
				}
				before, published := e.stopGeneration(alice.UID), eventsTestPublished(e)
				for _, caller := range []ipc.Caller{bob, bootTestRoot} {
					done := make(chan *ipc.Error, 1)
					go func() {
						_, err := startupTestRequest(e, caller, "wireguard", "disconnectAll", ownStop)
						done <- err
					}()
					select {
					case err := <-done:
						if err != errOwnedByAnotherUser {
							t.Errorf("uid %d: %v, want the refusal", caller.UID, err)
						}
					case <-time.After(5 * time.Second):
						t.Fatalf("uid %d waits for the engine of another account", caller.UID)
					}
				}
				if operation != nil && operation.Err() != nil {
					t.Error("the connection of the other account was cancelled")
				}
				release()
				if run.ctx.Err() != nil || *table.removals != 0 || eventsTestPublished(e) != published || e.stopGeneration(alice.UID) != before || stopTestMarker(t, e) != nil {
					t.Error("a refused stop changed something")
				}
				if held == "protection" && e.prot == nil || held == "tunnel" && e.wgTunnel == nil {
					t.Error("the VPN of the other account is gone")
				}
				e.wgTunnel = nil
			})
		}
	}
}

// An own stop is checked again once it holds the engine: a connection of
// another account may have finished meanwhile.
func TestOwnStopChecksTheOwnerAgainUnderTheLock(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, _ := startupTestEngine(t)
	alice, bob, _ := startupTestClients(t, e)
	run := bootTestFakeRun(e, bootAutoConnect, bob.UID)
	e.mu.Lock()
	done := make(chan *ipc.Error, 1)
	go func() {
		_, err := startupTestRequest(e, bob, "wireguard", "disconnectAll", ownStop)
		done <- err
	}()
	select {
	case <-run.ctx.Done(): // cancelled before the wait for the engine
	case <-time.After(5 * time.Second):
		t.Error("the stop did not reach the run of its author at once")
	}
	e.state.Lock()
	e.prot = preparedProtection(alice.UID)
	e.state.Unlock()
	e.mu.Unlock()
	if err := <-done; err != errOwnedByAnotherUser {
		t.Fatalf("%v, want the refusal", err)
	}
	startupTestAssertArmed(t, e)
	if stopTestMarker(t, e) != nil {
		t.Fatal("a refused stop left a marker")
	}
}

// A protection without a known owner belongs to nobody. An account that is
// only allowed to act on what it holds (its session is not the active one)
// does not release it with an own stop, checked at once and again under the
// lock; an account allowed to control the VPN does.
func TestOwnStopFromAnInactiveSessionLeavesAnOrphanProtection(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, table := startupTestEngine(t)
	alice, bob, d := startupTestClients(t, e)
	homed := testCaller(60001, newFakePeer()) // not a member of the group
	active := false
	d.polkit = func(_ context.Context, _ ipc.Caller, action string) (bool, error) {
		return action == PolkitOwnAction || active, nil
	}
	run := bootTestFakeRun(e, bootAutoConnect, homed.UID)
	stop := func(caller ipc.Caller) *ipc.Error {
		_, err := startupTestRequest(e, caller, "wireguard", "disconnectAll", ownStop)
		return err
	}
	kept := func(moment string, published int64) {
		t.Helper()
		if e.prot == nil || *table.removals != 0 || eventsTestPublished(e) != published || stopTestMarker(t, e) != nil {
			t.Fatalf("%s: a refused stop changed something (protection %+v)", moment, e.prot)
		}
	}

	e.prot = preparedProtection(ownerAnyone)
	published := eventsTestPublished(e)
	if err := stop(homed); err != errOwnedByAnotherUser || run.ctx.Err() != nil {
		t.Fatalf("%v, want the refusal, and the run goes on (%v)", err, run.ctx.Err())
	}
	kept("at once", published)

	// Restored while the stop waits for the engine.
	e.prot = nil
	e.mu.Lock()
	done := make(chan *ipc.Error, 1)
	go func() { done <- stop(homed) }()
	select {
	case <-run.ctx.Done(): // cancelled before the wait for the engine
	case <-time.After(5 * time.Second):
		t.Error("the stop did not reach the run of its author")
	}
	e.state.Lock()
	e.prot = preparedProtection(ownerAnyone)
	e.state.Unlock()
	published = eventsTestPublished(e)
	e.mu.Unlock()
	if err := <-done; err != errOwnedByAnotherUser {
		t.Fatalf("%v, want the refusal", err)
	}
	kept("under the lock", published)

	// Its own protection, from the same session.
	e.prot = preparedProtection(homed.UID)
	if err := stop(homed); err != nil || e.prot != nil {
		t.Fatalf("own protection: %v, %+v", err, e.prot)
	}
	// Allowed to control the VPN: by the active session, the group or as root.
	active = true
	command := newFakePeer() // another process: the refusals above are kept a while
	command.start++
	for _, caller := range []ipc.Caller{testCaller(homed.UID, command), alice, bob, bootTestRoot} {
		e.prot = preparedProtection(ownerAnyone)
		if err := stop(caller); err != nil || e.prot != nil {
			t.Fatalf("uid %d: %v, %+v", caller.UID, err, e.prot)
		}
	}
}

// With nothing of another account in place, the stop of one account ends its
// own runs and commands only, and only that account hears of it. The same goes
// for a disconnect that finds nothing to stop.
func TestStopOfOneAccountLeavesTheRunsOfTheOthers(t *testing.T) {
	for name, args := range map[string]any{"own stop": ownStop, "disconnect with nothing to stop": nil} {
		t.Run(name, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			e, table := startupTestEngine(t)
			alice, bob, _ := startupTestClients(t, e)
			run := bootTestFakeRun(e, bootAutoConnect, alice.UID)
			aliceBefore, bobBefore := e.stopGeneration(alice.UID), e.stopGeneration(bob.UID)
			after := e.events.seq
			if _, err := startupTestRequest(e, bob, "wireguard", "disconnectAll", args); err != nil {
				t.Fatalf("%+v", err)
			}
			if run.ctx.Err() != nil || e.stopGeneration(alice.UID) != aliceBefore {
				t.Fatal("the stop of another account reached the run or the commands of alice")
			}
			if e.stopGeneration(bob.UID) == bobBefore {
				t.Fatal("the earlier commands of the author of the stop still hold")
			}
			if *table.removals != 1 {
				t.Fatalf("a leftover table was removed %d times, want once", *table.removals)
			}
			if m := stopTestMarker(t, e); m == nil || m.All || len(m.UIDs) != 1 || m.UIDs[0] != bob.UID {
				t.Fatalf("marker = %+v, want that of bob alone", m)
			}
			if !stopTestStopped(t, e, bob) || stopTestStopped(t, e, alice) {
				t.Fatal("the status does not tell who was disconnected")
			}
			if got := preferenceTestWait(t, e, bob, after, 5*time.Second); got.Event != "tunnelDisconnected" {
				t.Fatalf("event for the author: %+v", got)
			}
			if got := preferenceTestWait(t, e, alice, after, 50*time.Millisecond); got.Event != "none" || got.Seq != after {
				t.Fatalf("event for another account: %+v", got)
			}

			if _, err := startupTestRequest(e, alice, "wireguard", "disconnectAll", args); err != nil {
				t.Fatalf("%+v", err)
			}
			if run.ctx.Err() == nil || !stopTestStopped(t, e, alice) {
				t.Fatal("the stop did not reach the run of its author")
			}
			if m := stopTestMarker(t, e); m == nil || m.All || len(m.UIDs) != 2 {
				t.Fatalf("marker = %+v, want both accounts", m)
			}
		})
	}
}

// The own stop of the owner releases everything, with an operation of its own
// in progress, tells every account, and ends the command of another account
// that prepared this protection for it.
func TestOwnStopReleasesTheVPNOfItsAuthor(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, _ := startupTestEngine(t)
	alice, bob, _ := startupTestClients(t, e)
	e.prot = preparedProtection(alice.UID)
	if _, err := startupTestRequest(e, bootTestRoot, "wireguard", "prepareConnection", map[string]any{"killSwitch": true}); err != nil {
		t.Fatalf("%+v", err)
	}
	if e.prot.Owner != alice.UID {
		t.Fatalf("owner = %d, want alice", e.prot.Owner)
	}
	rootBefore, bobBefore, after := e.stopGeneration(0), e.stopGeneration(bob.UID), e.events.seq
	operation, release, err := e.beginOperation(context.Background(), alice)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan *ipc.Error, 1)
	go func() {
		_, err := startupTestRequest(e, alice, "wireguard", "disconnectAll", ownStop)
		done <- err
	}()
	select {
	case <-operation.Done():
	case <-time.After(5 * time.Second):
		t.Error("the operation in progress was not cancelled")
	}
	release()
	if err := <-done; err != nil || e.prot != nil {
		t.Fatalf("own stop: %v, protection %+v", err, e.prot)
	}
	if e.stopGeneration(0) == rootBefore {
		t.Fatal("the command that prepared the released protection still holds")
	}
	if e.stopGeneration(bob.UID) != bobBefore {
		t.Fatal("the stop reached the commands of an account it does not concern")
	}
	if got := preferenceTestWait(t, e, bob, after, 5*time.Second); got.Event != "tunnelDisconnected" {
		t.Fatalf("event for the other accounts: %+v", got)
	}
}

// ownOnly is read before anything else: a malformed one, or one sent by a step
// of a connection, changes nothing.
func TestOwnOnlyIsValidatedFirst(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, table := startupTestEngine(t)
	alice, _, _ := startupTestClients(t, e)
	e.prot = preparedProtection(alice.UID)
	run := bootTestFakeRun(e, bootRecover, alice.UID)
	stranger := ipc.Caller{UID: 4999}
	for _, caller := range []ipc.Caller{alice, bootTestRoot, stranger} {
		for _, args := range []string{
			`{"ownOnly":null}`, `{"ownOnly":"true"}`, `{"ownOnly":1}`, `{"ownOnly":[]}`,
			`{"ownOnly":true,"stopGeneration":"` + e.stopGeneration(caller.UID) + `"}`, `{"ownOnly":true,"stopGeneration":1}`,
		} {
			_, err := e.Handle(context.Background(), caller, ipc.Request{Version: 1, Channel: "wireguard", Method: "disconnectAll", Args: json.RawMessage(args)})
			if err != errInvalidConfig {
				t.Errorf("uid %d, %s: %v, want invalid_configuration", caller.UID, args, err)
			}
		}
	}
	if e.prot == nil || run.ctx.Err() != nil || *table.removals != 0 || eventsTestPublished(e) != 0 || stopTestMarker(t, e) != nil {
		t.Fatal("a refused argument changed something")
	}

	// The own stop needs no more right than the data of the account itself,
	// the general one does.
	own := ipc.Request{Channel: "wireguard", Method: "disconnectAll", Args: json.RawMessage(`{"ownOnly":true}`)}
	general := ipc.Request{Channel: "wireguard", Method: "disconnectAll", Args: json.RawMessage(`{"ownOnly":false}`)}
	if bob := (ipc.Caller{UID: 1001}); !e.ownScope(bob, own) || e.ownScope(bob, general) {
		t.Fatal("wrong rights asked for a stop")
	}
	// "disconnect" has no such argument.
	if _, err := startupTestRequest(e, alice, "wireguard", "disconnect", ownStop); err != nil || e.prot != nil {
		t.Fatalf("disconnect of its protocol: %v", err)
	}
	if m := stopTestMarker(t, e); m == nil || !m.All {
		t.Fatalf("marker = %+v, want a general stop", m)
	}
}

// An explicit stop holds until the computer restarts, however often the
// service does: the connection at startup does not come back on its own.
func TestDisconnectHoldsUntilTheComputerRestarts(t *testing.T) {
	prepared := func(e *Engine, caller ipc.Caller) string {
		result, err := startupTestRequest(e, caller, "wireguard", "prepareConnection", map[string]any{"trackStop": true})
		if err != nil {
			t.Fatalf("%+v", err)
		}
		return result.(map[string]any)["stopGeneration"].(string)
	}
	stop := func(caller func(alice, bob ipc.Caller) ipc.Caller, args any) func(*testing.T, *Engine, ipc.Caller, ipc.Caller) {
		return func(t *testing.T, e *Engine, alice, bob ipc.Caller) {
			prepared(e, alice)
			_, _ = startupTestRequest(e, caller(alice, bob), "wireguard", "disconnectAll", args)
		}
	}
	first := func(alice, _ ipc.Caller) ipc.Caller { return alice }
	second := func(_, bob ipc.Caller) ipc.Caller { return bob }
	for _, c := range []struct {
		name string
		do   func(t *testing.T, e *Engine, alice, bob ipc.Caller)
		// holds: the stop keeps the connection at startup from coming back
		// during this boot.
		holds bool
	}{
		{"nothing", func(*testing.T, *Engine, ipc.Caller, ipc.Caller) {}, false},
		{"disconnect", stop(first, nil), true},
		{"sign-out", stop(first, ownStop), true},
		{"disconnect by root", stop(func(_, _ ipc.Caller) ipc.Caller { return bootTestRoot }, nil), true},
		{"refused sign-out of another account", stop(second, ownStop), false},
		{"refused disconnect of another account", stop(second, nil), false},
		{"sign-out of another account, nothing up", func(t *testing.T, e *Engine, _, bob ipc.Caller) {
			if _, err := startupTestRequest(e, bob, "wireguard", "disconnectAll", ownStop); err != nil {
				t.Fatalf("%+v", err)
			}
		}, false},
		{"step of a connection", func(t *testing.T, e *Engine, alice, _ ipc.Caller) {
			generation := prepared(e, alice)
			if _, err := startupTestRequest(e, alice, "wireguard", "disconnectAll", map[string]any{"stopGeneration": generation}); err != nil || e.prot != nil {
				t.Fatalf("%+v", err)
			}
		}, false},
		{"disconnect, then a connection", func(t *testing.T, e *Engine, alice, bob ipc.Caller) {
			stop(first, nil)(t, e, alice, bob)
			e.mu.Lock()
			e.clientConnectedLocked()
			e.mu.Unlock()
		}, false},
		{"disconnect, then the setting enabled again", func(t *testing.T, e *Engine, alice, bob ipc.Caller) {
			stop(first, nil)(t, e, alice, bob)
			if _, err := startupTestRequest(e, alice, "system", "setAutoConnect", map[string]any{"enabled": true}); err != nil {
				t.Fatalf("%+v", err)
			}
		}, false},
		{"administrator recovery", func(t *testing.T, e *Engine, _, _ ipc.Caller) {
			if err := RecordStop(e.cfg); err != nil {
				t.Fatal(err)
			}
		}, true},
	} {
		for _, reboot := range []bool{false, true} {
			name := c.name + ", service restarted"
			if reboot {
				name = c.name + ", computer restarted"
			}
			t.Run(name, func(t *testing.T) {
				bootTestAccounts(t, bootTestPasswd, bootTestGroup)
				bootTestDelays(t, time.Hour, time.Hour)
				attempts := startupTestAttempts(t, func(*Engine, context.Context) *ipc.Error { return errHandshake })
				e, _ := startupTestEngine(t)
				alice, bob, _ := startupTestClients(t, e)
				startupTestRecords(t, e, alice.UID, bootTestArgs(t), bootTestOptions)
				bootTestEnable(t, e, alice.UID, "alice", bootSourceFiles, true)
				c.do(t, e, alice, bob)
				// What was left of the preparations is not the subject here.
				if err := e.persistProtection(nil); err != nil {
					t.Fatal(err)
				}
				if reboot {
					if err := os.WriteFile(bootIDFile, []byte("another-boot\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				next := startupTestNext(t, e)
				startupTestRestore(t, next)
				if c.holds && !reboot {
					if bootTestCurrentRun(next) != nil || len(attempts) != 0 {
						t.Fatal("the connection at startup came back after an explicit stop")
					}
					if !next.autoConnectEnabledFor(alice.UID) {
						t.Fatal("the stop turned the setting off")
					}
				} else {
					startupTestNextAttempt(t, attempts)
				}
				if got := stopTestStopped(t, next, alice); got != (c.holds && !reboot) {
					t.Fatalf("stopped = %v", got)
				}
			})
		}
	}
}

// The marker only concerns the connection at startup. A tunnel the service
// itself interrupted afterwards is resumed.
func TestStopMarkerDoesNotPreventAResumption(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	bootTestDelays(t, time.Hour, time.Hour)
	attempts := startupTestAttempts(t, func(*Engine, context.Context) *ipc.Error { return errHandshake })
	e, _ := startupTestEngine(t)
	cache := startupTestRecords(t, e, bootTestAlice.UID, bootTestArgs(t), bootTestOptions)
	if err := RecordStop(e.cfg); err != nil {
		t.Fatal(err)
	}
	startupTestResume(t, e, cache, "alice", bootSourceFiles)
	next := startupTestNext(t, e)
	startupTestRestore(t, next)
	startupTestNextAttempt(t, attempts)
}

// A disconnect works without its marker, and a marker that cannot be read
// stops nothing.
func TestStopMarkerFailures(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, _ := startupTestEngine(t)
	alice, _, _ := startupTestClients(t, e)
	path := filepath.Join(e.cfg.StateDir, stopRecord)
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m := readStopMarker(e.cfg.StateDir); m != nil {
		t.Fatalf("damaged marker read as %+v", m)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	// A directory in its place: the write fails, also as root.
	if err := os.MkdirAll(filepath.Join(path, "in-the-way"), 0o700); err != nil {
		t.Fatal(err)
	}
	e.prot = preparedProtection(alice.UID)
	if _, err := startupTestRequest(e, alice, "wireguard", "disconnectAll", nil); err != nil || e.prot != nil {
		t.Fatalf("disconnect: %v, protection %+v", err, e.prot)
	}
	if !stopTestStopped(t, e, alice) {
		t.Fatal("the running service forgot the stop it could not record")
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}

	// Without the identifier of the boot, a marker could hold for ever.
	e.stopped.Store(nil)
	if err := os.Remove(bootIDFile); err != nil {
		t.Fatal(err)
	}
	if _, err := startupTestRequest(e, alice, "wireguard", "disconnectAll", nil); err != nil {
		t.Fatal(err)
	}
	if stopTestMarker(t, e) != nil || RecordStop(e.cfg) == nil {
		t.Fatal("marker written for an unknown boot")
	}
	if err := RecordStop(Config{StateDir: filepath.Join(t.TempDir(), "none")}); err != nil {
		t.Fatalf("without a state directory: %v", err)
	}
}

// Turning the connection at startup off interrupts the attempt in progress,
// which holds the engine, instead of waiting for it.
func TestDisablingAutoConnectInterruptsTheAttempt(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	bootTestDelays(t, time.Hour, time.Hour)
	started := make(chan struct{}, 8)
	startupTestAttempts(t, func(e *Engine, ctx context.Context) *ipc.Error {
		ctx, done, err := e.beginOperation(ctx, bootTestAlice)
		if err != nil {
			return err
		}
		defer done()
		started <- struct{}{}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
		return errHandshake
	})
	e, _ := startupTestEngine(t)
	alice, bob, _ := startupTestClients(t, e)
	startupTestRecords(t, e, alice.UID, bootTestArgs(t), bootTestOptions)
	bootTestEnable(t, e, alice.UID, "alice", bootSourceFiles, true)
	startupTestRestore(t, e)
	<-started
	run := bootTestCurrentRun(e)

	disable := func(caller ipc.Caller) <-chan *ipc.Error {
		done := make(chan *ipc.Error, 1)
		go func() {
			_, err := startupTestRequest(e, caller, "system", "setAutoConnect", map[string]any{"enabled": false})
			done <- err
		}()
		return done
	}
	other := disable(bob)
	select {
	case <-run.ctx.Done():
		t.Fatal("another account interrupted the attempt")
	case <-time.After(100 * time.Millisecond):
	}
	mine := disable(alice)
	select {
	case err := <-mine:
		if err != nil {
			t.Fatalf("%+v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the attempt was not interrupted")
	}
	if e.autoConnectEnabledFor(alice.UID) {
		t.Fatal("still enabled")
	}
	// Bob came first or after: the setting was never his.
	if err := <-other; err != nil && err.Code != "autoconnect_owned_by_another_user" {
		t.Fatalf("another account: %+v", err)
	}
	bootTestWaitStopped(t, e)

	bootTestEnable(t, e, alice.UID, "alice", bootSourceFiles, true)
	if _, err := startupTestRequest(e, bob, "system", "setAutoConnect", map[string]any{"enabled": false}); err == nil || err.Code != "autoconnect_owned_by_another_user" {
		t.Fatalf("setting of another account: %+v", err)
	}

	// A client that left while it waited changes nothing any more.
	ctx, cancel := context.WithCancel(context.Background())
	e.mu.Lock()
	done := make(chan *ipc.Error, 1)
	go func() { done <- e.setAutoConnect(ctx, alice, false) }()
	cancel()
	e.mu.Unlock()
	if err := <-done; err != errCancelled || !e.autoConnectEnabledFor(alice.UID) {
		t.Fatalf("abandoned request: %v", err)
	}
}

// Turning the connection at startup off lifts the protection that its attempts
// armed: nothing else would, and the network would stay blocked. A kill switch
// that was there before them stays, and so does one a client took over.
func TestDisablingAutoConnectReleasesWhatItArmed(t *testing.T) {
	for _, c := range []string{"armed by the attempts", "restored kill switch", "prepared by a client since"} {
		t.Run(c, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			results := bootTestDelays(t, time.Hour, time.Hour)
			attempts := startupTestAttempts(t, nil)
			e, table := startupTestEngine(t)
			alice, _, _ := startupTestClients(t, e)
			startupTestRecords(t, e, alice.UID, bootTestArgs(t), bootTestOptions)
			bootTestEnable(t, e, alice.UID, "alice", bootSourceFiles, true)
			if c == "restored kill switch" {
				if err := e.persistProtection(&protection{Owner: alice.UID, Protocol: WireGuard, Options: bootTestOptions}); err != nil {
					t.Fatal(err)
				}
			}
			startupTestRestore(t, e)
			startupTestNextAttempt(t, attempts)
			bootTestNextAttempt(t, results)
			startupTestAssertArmed(t, e)
			run := bootTestCurrentRun(e)
			if c == "prepared by a client since" {
				e.mu.Lock()
				err := e.prepareLocked(context.Background(), alice, WireGuard, bootTestOptions)
				e.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
			}
			after := e.events.seq
			if _, err := startupTestRequest(e, alice, "system", "setAutoConnect", map[string]any{"enabled": false}); err != nil {
				t.Fatalf("%+v", err)
			}
			if run.ctx.Err() == nil || e.autoConnectEnabledFor(alice.UID) {
				t.Fatal("the connection at startup goes on")
			}
			if c != "armed by the attempts" {
				startupTestAssertArmed(t, e)
				return
			}
			if saved, err := e.savedProtection(); e.prot != nil || *table.removals == 0 || saved != nil || err != nil {
				t.Fatalf("protection %+v, record %+v, %v: the network stays blocked", e.prot, saved, err)
			}
			if got := preferenceTestWait(t, e, bootTestBob, after, 5*time.Second); got.Event != "statusChanged" {
				t.Fatalf("event = %+v", got)
			}
		})
	}
}

// Root that takes the connection at startup for itself ends the run of the
// other account, and what that run armed with it.
func TestTakingAutoConnectOverReleasesWhatTheOtherRunArmed(t *testing.T) {
	for _, restored := range []bool{false, true} {
		bootTestAccounts(t, bootTestPasswd, bootTestGroup)
		results := bootTestDelays(t, time.Hour, time.Hour)
		attempts := startupTestAttempts(t, nil)
		e, table := startupTestEngine(t)
		alice, _, _ := startupTestClients(t, e)
		startupTestRecords(t, e, alice.UID, bootTestArgs(t), bootTestOptions)
		startupTestRecords(t, e, bootTestRoot.UID, bootTestArgs(t), bootTestOptions)
		bootTestEnable(t, e, alice.UID, "alice", bootSourceFiles, true)
		if restored {
			if err := e.persistProtection(&protection{Owner: alice.UID, Protocol: WireGuard, Options: bootTestOptions}); err != nil {
				t.Fatal(err)
			}
		}
		startupTestRestore(t, e)
		startupTestNextAttempt(t, attempts)
		bootTestNextAttempt(t, results)
		startupTestAssertArmed(t, e)
		run, after := bootTestCurrentRun(e), e.events.seq
		if _, err := startupTestRequest(e, bootTestRoot, "system", "setAutoConnect", map[string]any{"enabled": true}); err != nil {
			t.Fatalf("restored %v: %+v", restored, err)
		}
		if run.ctx.Err() == nil || !e.autoConnectEnabledFor(bootTestRoot.UID) {
			t.Fatalf("restored %v: the connection at startup of the other account goes on", restored)
		}
		if restored {
			startupTestAssertArmed(t, e)
			continue
		}
		if saved, err := e.savedProtection(); e.prot != nil || *table.removals == 0 || saved != nil || err != nil {
			t.Fatalf("protection %+v, record %+v, %v: the network stays blocked", e.prot, saved, err)
		}
		if got := preferenceTestWait(t, e, bootTestBob, after, 5*time.Second); got.Event != "statusChanged" {
			t.Fatalf("event = %+v", got)
		}
	}
}

// Removing a device erases the identities and the profile of its account.
// Root that removes its own reaches neither the connection in progress nor
// the run of another account.
func TestRootRemovingItsDeviceLeavesTheVPNOfOthers(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	for _, c := range []struct{ channel, method string }{{"wireguard", "resetIdentity"}, {"wireguard", "resetAmneziaWGIdentity"}, {"openvpn", "deleteProfile"}} {
		for _, owner := range []uint32{bootTestAlice.UID, bootTestRoot.UID} {
			e, _ := startupTestEngine(t)
			run := bootTestFakeRun(e, bootAutoConnect, owner)
			cancelled := false
			e.opCancel, e.opOwner = func() { cancelled = true }, owner
			waiting := &queuedOperation{uid: owner}
			e.opQueue = map[*queuedOperation]struct{}{waiting: {}}
			if _, err := startupTestRequest(e, bootTestRoot, c.channel, c.method, nil); err != nil {
				t.Fatalf("%s: %+v", c.method, err)
			}
			own := owner == bootTestRoot.UID
			if stopped := run.ctx.Err() != nil; stopped != own || cancelled != own || waiting.cancelled != own {
				t.Errorf("%s of root: run of uid %d stopped %v, its connection cancelled %v, the one waiting %v, want %v",
					c.method, owner, stopped, cancelled, waiting.cancelled, own)
			}
			e.opCancel, e.opQueue = nil, nil
		}
	}
}

// A preparation abandoned while it looks the API up blocks nothing.
func TestPreparationAbandonedDuringTheLookupArmsNothing(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		e, table := startupTestEngine(t)
		ctx, cancel := context.WithCancel(context.Background())
		want := errCancelled
		stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
			if shutdown {
				e.beginShutdown()
				want = errShuttingDown
			}
			cancel()
			return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
		})
		_, err := e.Handle(ctx, bootTestRoot, ipc.Request{Version: 1, Channel: "wireguard", Method: "prepareConnection", Args: json.RawMessage(`{"killSwitch":true}`)})
		if err != want {
			t.Fatalf("shutdown=%v: %v, want %v", shutdown, err, want)
		}
		if saved, err := e.savedProtection(); saved != nil || err != nil || e.prot != nil || table.applied() != 0 || e.apiAddrs != nil {
			t.Fatalf("shutdown=%v: protection %+v, record %+v, %d tables", shutdown, e.prot, saved, table.applied())
		}
	}
}

// The record of a released protection that cannot be removed would arm the
// kill switch again at the next start: the client is told, and the service
// tries again.
func TestRecordOfAReleasedProtectionIsRetried(t *testing.T) {
	e, _ := startupTestEngine(t)
	e.prot = preparedProtection(bootTestAlice.UID)
	// A directory in its place cannot be removed while something is in it,
	// not even by root.
	inside := filepath.Join(e.protectionPath(), "in-the-way")
	if err := os.MkdirAll(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	after := e.events.seq
	err := e.disconnect(context.Background(), bootTestAlice, WireGuard)
	if err == nil || err.Code != "storage_failure" || !strings.Contains(err.Message, "disconnected") {
		t.Fatalf("disconnect: %+v, want the record reported", err)
	}
	if e.prot != nil || e.releasePending() {
		t.Fatal("the network is said to be blocked")
	}
	if got := preferenceTestWait(t, e, bootTestBob, after, 5*time.Second); got.Event != "tunnelDisconnected" {
		t.Fatalf("event = %+v", got)
	}
	var w watchdogState
	e.watchdogPass(context.Background(), &w)
	if _, err := os.Lstat(e.protectionPath()); err != nil {
		t.Fatal("the obstacle is gone too early")
	}
	if err := os.Remove(inside); err != nil {
		t.Fatal(err)
	}
	e.watchdogPass(context.Background(), &w)
	if _, err := os.Lstat(e.protectionPath()); !errors.Is(err, os.ErrNotExist) || e.recordLeftover {
		t.Fatalf("record still there: %v", err)
	}
}

// A connection that the service brings back by itself does not end the attempt
// a client began meanwhile, a disconnect or the connection of a client does.
func TestServiceConnectionKeepsTheGeneration(t *testing.T) {
	disconnectTestRequireRoot(t)
	e := disconnectTestEngine(t)
	recoveryTestSettle(t, e)
	_, args, _ := openVPNStateTest(t, e, openVPNStateTestAddress)
	alice := disconnectTestUser
	connect := func(ctx context.Context) {
		t.Helper()
		if err := e.connectOpenVPN(ctx, alice, args, bootTestOptions); err != nil {
			t.Fatalf("connection: %+v", err)
		}
	}
	generation := e.stopGeneration(alice.UID)
	connect(withArmedOptions(context.Background()))
	if e.stopGeneration(alice.UID) != generation {
		t.Fatal("a connection of the service ended the attempt of a client")
	}
	prepare := func(generation string) *ipc.Error {
		_, err := e.prepareConnection(context.Background(), alice, OpenVPN, json.RawMessage(`{"trackStop":true,"newAttempt":true,"stopGeneration":"`+generation+`"}`))
		return err
	}
	ctx, err := e.guardContinuation(context.Background(), alice, json.RawMessage(`{"stopGeneration":"`+generation+`"}`))
	if err != nil || e.checkContinuation(ctx) != nil {
		t.Fatalf("the attempt is refused: %v", err)
	}
	if err := prepare(generation); err != nil {
		t.Fatalf("preparation: %+v", err)
	}
	generation = e.stopGeneration(alice.UID)
	connect(context.Background())
	if e.stopGeneration(alice.UID) == generation {
		t.Fatal("the connection of a client did not end the earlier attempts")
	}
}

// A connection cancelled while it runs says so, instead of blaming the server
// or the interface, whatever it was waiting for.
func TestCancelledConnectionSaysSo(t *testing.T) {
	waiting := make(chan struct{}, 1)
	until := func(ctx context.Context) {
		waiting <- struct{}{}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
	for _, c := range []struct {
		name     string
		protocol Protocol
		during   func(t *testing.T)
	}{
		{"name of the server", WireGuard, func(t *testing.T) {
			stubResolver(t, func(ctx context.Context, host string, _ uint32) ([]netip.Addr, error) {
				if host != "fuzevpn-boot-test.invalid" { // the API, before
					return nil, errors.New("no answer")
				}
				until(ctx)
				return nil, ctx.Err()
			})
		}},
		{"start of OpenVPN", OpenVPN, func(*testing.T) {
			ovpnStart = func(ctx context.Context, _, _, _ string) (openVPNProcess, error) {
				until(ctx)
				return nil, ctx.Err()
			}
		}},
		{"answer of the OpenVPN server", OpenVPN, func(*testing.T) {
			ovpnStart = func(context.Context, string, string, string) (openVPNProcess, error) {
				return waitingOpenVPN{newSilentOpenVPN(), until}, nil
			}
		}},
	} {
		for _, shutdown := range []bool{false, true} {
			name := c.name
			if shutdown {
				name += ", service stopping"
			}
			t.Run(name, func(t *testing.T) {
				bootTestAccounts(t, bootTestPasswd, bootTestGroup)
				startupTestOpenVPN(t, func() (openVPNProcess, error) { return newSilentOpenVPN(), nil })
				e, _ := startupTestEngine(t)
				alice, _, _ := startupTestClients(t, e)
				var activation ovpnActivationArgs
				if c.protocol == OpenVPN {
					activation = startupTestActivation(t, e)
				} else {
					startupTestRecords(t, e, alice.UID, bootTestArgs(t), bootTestOptions)
				}
				c.during(t)
				done := make(chan *ipc.Error, 1)
				go func() {
					if c.protocol == OpenVPN {
						done <- e.connectOpenVPN(context.Background(), alice, activation, bootTestOptions)
					} else {
						done <- e.connectWireGuard(context.Background(), alice, bootTestArgs(t), bootTestOptions)
					}
				}()
				select {
				case <-waiting:
				case err := <-done:
					t.Fatalf("ended before the wait: %+v", err)
				}
				if shutdown {
					e.beginShutdown()
					if err := <-done; err != errShuttingDown {
						t.Fatalf("connection: %+v, want service_stopping", err)
					}
					return
				}
				other := alice
				other.PID++
				if _, err := startupTestRequest(e, other, "wireguard", "disconnectAll", nil); err != nil {
					t.Fatalf("disconnect: %+v", err)
				}
				if err := <-done; err == nil || err.Code != "operation_cancelled" || err == errCancelled {
					t.Fatalf("connection: %+v, want operation_cancelled, while it was in progress", err)
				}
				if e.prot != nil || e.ovpnProc != nil || e.wgTunnel != nil {
					t.Fatal("something is left of the connection")
				}
			})
		}
	}
}

// waitingOpenVPN is an OpenVPN client whose connection goes on in until.
type waitingOpenVPN struct {
	openVPNProcess
	until func(context.Context)
}

func (w waitingOpenVPN) WaitConnected(ctx context.Context, _ time.Duration) (ovpn.Status, error) {
	w.until(ctx)
	return ovpn.Status{}, ctx.Err()
}

// The handshake wait, with a real tunnel.
func TestRootCancelledHandshakeSaysSo(t *testing.T) {
	disconnectTestRequireRoot(t)
	e := disconnectTestEngine(t)
	recoveryTestSettle(t, e)
	args := bootTestArgs(t)
	args.Endpoint = "192.0.2.1:51820" // answers nothing
	if _, err := e.wgIDs.Create(disconnectTestUser.UID, "acct-1"); err != nil {
		t.Fatal(err)
	}
	done := make(chan *ipc.Error, 1)
	go func() { done <- e.connectWireGuard(context.Background(), disconnectTestUser, args, bootTestOptions) }()
	for {
		e.state.RLock()
		up := e.wgTunnel != nil
		phase := firewall.Phase("")
		if e.prot != nil {
			phase = e.prot.Phase
		}
		e.state.RUnlock()
		if up && phase == firewall.PhaseTunnel {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("ended before the handshake wait: %+v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	if err := e.disconnect(context.Background(), disconnectTestUser, WireGuard); err != nil {
		t.Fatalf("disconnect: %+v", err)
	}
	if err := <-done; err == nil || err.Code != "operation_cancelled" {
		t.Fatalf("connection: %+v, want operation_cancelled", err)
	}
	disconnectTestAssertReleased(t, e)
}

// A client reads in the hello what it may rely on: an earlier service ignores
// ownOnly, and would stop the VPN of everyone.
func TestHelloAnnouncesOwnStops(t *testing.T) {
	features, _ := apiTestEngine(t).hello()["features"].([]string)
	if len(features) != 1 || features[0] != "disconnectOwnOnly" {
		t.Fatalf("features = %v", features)
	}
}

// The mark a client leaves when the device of the account was removed: kept by
// the service, read by the clients alone, and by the sign-out of the account.
func TestRemovedDeviceMark(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	call := func(method, args string) (any, *ipc.Error) {
		return e.handleStore(t.Context(), bootTestAlice, ipc.Request{Channel: "store", Method: method, Args: json.RawMessage(args)})
	}
	if _, err := call("write", `{"key":"device_removed","value":"user-1"}`); err != nil {
		t.Fatalf("%+v", err)
	}
	if _, err := call("compareAndSet", `{"key":"device_removed","expected":"user-1","value":"user-2"}`); err == nil || err.Code != "invalid_argument" {
		t.Fatalf("conditional write: %+v", err)
	}
	if err := e.forgetAccount(bootTestAlice); err != nil {
		t.Fatalf("%+v", err)
	}
	if value, err := call("read", `{"key":"device_removed"}`); err != nil || value != "user-1" {
		t.Fatalf("after the sign-out: %v, %+v", value, err)
	}
	if eventsTestPublished(e) != 0 {
		t.Fatal("the mark was announced")
	}
}
