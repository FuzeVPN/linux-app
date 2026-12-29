// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// recoveryTestConnect replaces the WireGuard attempt of the service with one
// that records its arguments and answers result. It must be called before
// the engine is created, and recoveryTestSettle after: the engine then stops
// its background work before the attempt is restored.
func recoveryTestConnect(t *testing.T, result func() *ipc.Error) <-chan wgConnectArgs {
	t.Helper()
	attempts := make(chan wgConnectArgs, 64)
	saved := bootConnect
	bootConnect = func(_ *Engine, _ context.Context, _ ipc.Caller, args wgConnectArgs, _ Options) *ipc.Error {
		select {
		case attempts <- args:
		default:
		}
		if result == nil {
			return nil
		}
		return result()
	}
	t.Cleanup(func() { bootConnect = saved })
	return attempts
}

func recoveryTestSettle(t *testing.T, e *Engine) {
	t.Helper()
	t.Cleanup(func() {
		e.beginShutdown()
		if !e.waitBackground(10 * time.Second) {
			t.Error("background goroutines still running")
		}
	})
}

func recoveryTestAttempt(t *testing.T, attempts <-chan wgConnectArgs) wgConnectArgs {
	t.Helper()
	select {
	case args := <-attempts:
		return args
	case <-time.After(10 * time.Second):
		t.Fatal("the service did not reconnect the lost tunnel")
	}
	return wgConnectArgs{}
}

// Bench I1: another program removes the WireGuard interface while no window
// is open. The watchdog used to log "tunnel routing not verified or
// repaired" and wait, and the kill switch kept the computer offline until a
// new connection from the command line. The service now removes what is
// left of the tunnel, keeps the kill switch and replays the connection.
func TestWatchdogReconnectsAWireGuardTunnelWhoseInterfaceWasRemoved(t *testing.T) {
	attempts := recoveryTestConnect(t, nil)
	e := disconnectTestEngine(t)
	recoveryTestSettle(t, e)
	disconnectTestStartWireGuard(t, e)
	args := bootTestArgs(t)
	e.mu.Lock()
	e.wireGuardConnectedLocked(&wgReconnectCache{uid: disconnectTestUser.UID, args: args, opts: bootTestOptions})
	e.mu.Unlock()

	if err := netconf.DeleteLink(wg.InterfaceName); err != nil {
		t.Fatalf("interface removal: %v", err)
	}
	w := watchdogState{tick: 1}
	e.watchdogPass(context.Background(), &w)

	if got := recoveryTestAttempt(t, attempts); got.Endpoint != args.Endpoint || got.ServerPublicKey != args.ServerPublicKey {
		t.Fatalf("reconnected with %+v, want the configuration that was connected", got)
	}
	e.state.RLock()
	tunnel, route := e.wgTunnel, e.route
	e.state.RUnlock()
	if tunnel != nil || route != nil {
		t.Fatalf("the lost tunnel is still recorded: tunnel=%v route=%v", tunnel != nil, route != nil)
	}
	if disconnectTestRoutingPresent(t, e) {
		t.Fatal("routing of the lost tunnel left in place")
	}
	// The kill switch never goes away meanwhile.
	disconnectTestAssertProtected(t, e, WireGuard)
}

// recoveryTestEngine is an engine holding the WireGuard protection of caller,
// kill switch armed, without touching the firewall. The stubs of the attempts
// (recoveryTestConnect, bootTestDelays) must be installed before.
func recoveryTestEngine(t *testing.T, caller ipc.Caller) *Engine {
	t.Helper()
	reconnectTestGuard(t)
	e := stopTestEngine(t)
	bootProtectionTestOffline(t)
	recoveryTestSettle(t, e)
	if _, err := e.prepareConnection(context.Background(), caller, WireGuard, nil); err != nil {
		t.Fatal(err)
	}
	return e
}

// recoveryTestLoseWireGuard gives the engine a connected WireGuard tunnel of
// cache whose interface another program removed, then runs the watchdog.
func recoveryTestLoseWireGuard(t *testing.T, e *Engine, cache *wgReconnectCache) {
	t.Helper()
	savedGone, savedSample := tunnelLinkGone, sampleHandshake
	tunnelLinkGone = func(string) bool { return true }
	sampleHandshake = func(*wg.Tunnel) {}
	t.Cleanup(func() { tunnelLinkGone, sampleHandshake = savedGone, savedSample })
	e.mu.Lock()
	e.state.Lock()
	e.wgTunnel, e.wgOwner = &wg.Tunnel{}, cache.uid
	e.prot.Phase = firewall.PhaseTunnel
	e.state.Unlock()
	e.wireGuardConnectedLocked(cache)
	e.mu.Unlock()
	w := watchdogState{tick: 1}
	e.watchdogPass(context.Background(), &w)
}

func recoveryTestStatus(t *testing.T, e *Engine, caller ipc.Caller) (reconnecting, lost bool) {
	t.Helper()
	status := e.status(context.Background(), caller)
	reconnecting, _ = status["reconnecting"].(bool)
	lost, _ = status["connectionLost"].(bool)
	return reconnecting, lost
}

func recoveryTestAssertBlocking(t *testing.T, e *Engine) {
	t.Helper()
	e.state.RLock()
	defer e.state.RUnlock()
	if e.prot == nil || !e.prot.Options.KillSwitch || e.prot.Phase != firewall.PhasePrepared {
		t.Fatalf("protection = %+v, want the kill switch kept in its prepared phase", e.prot)
	}
}

// The attempts go on until one succeeds, with the configuration that was
// connected, and the kill switch stays whatever they answer. Meanwhile the
// status tells what happens: nothing else does when no window is open.
func TestRecoveryReplaysTheLostTunnelUntilItConnects(t *testing.T) {
	bootTestDelays(t, time.Millisecond, time.Millisecond)
	hold := make(chan struct{})
	results := make(chan *ipc.Error, 3)
	results <- errHandshake
	results <- &ipc.Error{Code: "network_unavailable"}
	results <- nil
	attempts := recoveryTestConnect(t, func() *ipc.Error {
		<-hold
		return <-results
	})
	caller := ipc.Caller{UID: uint32(os.Getuid()), PID: 41}
	e := recoveryTestEngine(t, caller)
	if reconnecting, lost := recoveryTestStatus(t, e, caller); reconnecting || lost {
		t.Fatalf("before the loss: reconnecting=%v connectionLost=%v", reconnecting, lost)
	}
	args := bootTestArgs(t)
	recoveryTestLoseWireGuard(t, e, &wgReconnectCache{uid: caller.UID, args: args, opts: bootTestOptions})

	if got := recoveryTestAttempt(t, attempts); got.Endpoint != args.Endpoint || got.ServerPublicKey != args.ServerPublicKey {
		t.Fatalf("first attempt with %+v, want the configuration that was connected", got)
	}
	if reconnecting, lost := recoveryTestStatus(t, e, caller); !reconnecting || !lost {
		t.Fatalf("during the recovery: reconnecting=%v connectionLost=%v, want both", reconnecting, lost)
	}
	// Another account learns nothing of it.
	if reconnecting, lost := recoveryTestStatus(t, e, ipc.Caller{UID: caller.UID + 1, PID: 42}); reconnecting || lost {
		t.Fatalf("another account sees reconnecting=%v connectionLost=%v", reconnecting, lost)
	}
	recoveryTestAssertBlocking(t, e)
	close(hold)
	recoveryTestAttempt(t, attempts)
	recoveryTestAttempt(t, attempts)
	bootTestWaitStopped(t, e)
	select {
	case extra := <-attempts:
		t.Fatalf("attempt after the one that connected: %+v", extra)
	default:
	}
	recoveryTestAssertBlocking(t, e)
}

// The account that turned the automatic reconnection off keeps the last
// word: the service does not connect by itself, and says the connection was
// lost.
func TestRecoveryFollowsTheAutomaticReconnectionSetting(t *testing.T) {
	attempts := recoveryTestConnect(t, nil)
	caller := ipc.Caller{UID: uint32(os.Getuid()), PID: 41}
	e := recoveryTestEngine(t, caller)
	args := bootTestArgs(t)
	off := false
	args.AutoReconnect = &off
	recoveryTestLoseWireGuard(t, e, &wgReconnectCache{uid: caller.UID, args: args, opts: bootTestOptions})
	if bootTestCurrentRun(e) != nil {
		t.Fatal("recovery started although automatic reconnection is off")
	}
	select {
	case <-attempts:
		t.Fatal("the service reconnected although automatic reconnection is off")
	default:
	}
	if reconnecting, lost := recoveryTestStatus(t, e, caller); reconnecting || !lost {
		t.Fatalf("reconnecting=%v connectionLost=%v, want only the loss", reconnecting, lost)
	}
	recoveryTestAssertBlocking(t, e)
}

// A client that acts takes over at once, and a recovery whose configuration
// was forgotten or replaced meanwhile changes nothing.
func TestRecoveryGivesWayToAClient(t *testing.T) {
	saved := bootConnect
	started := make(chan struct{}, 1)
	bootConnect = func(_ *Engine, ctx context.Context, _ ipc.Caller, _ wgConnectArgs, _ Options) *ipc.Error {
		started <- struct{}{}
		<-ctx.Done()
		return errCancelled
	}
	t.Cleanup(func() { bootConnect = saved })
	caller := ipc.Caller{UID: uint32(os.Getuid()), PID: 41}
	e := recoveryTestEngine(t, caller)
	cache := &wgReconnectCache{uid: caller.UID, args: bootTestArgs(t), opts: bootTestOptions}
	recoveryTestLoseWireGuard(t, e, cache)
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the service did not reconnect the lost tunnel")
	}
	run := bootTestCurrentRun(e)
	if run == nil || run.kind != bootRecover {
		t.Fatalf("run = %+v, want a recovery", run)
	}
	if err := e.bootStillWanted(run); err != nil {
		t.Fatalf("recovery refused while its configuration is current: %+v", err)
	}
	e.state.Lock()
	e.wgReconnect = nil
	e.state.Unlock()
	if err := e.bootStillWanted(run); err == nil || err.Code != errBootSuperseded.Code {
		t.Fatalf("recovery of a forgotten configuration: %+v, want %s", err, errBootSuperseded.Code)
	}
	e.state.Lock()
	e.wgReconnect = cache
	e.connections++
	e.state.Unlock()
	if err := e.bootStillWanted(run); err == nil || err.Code != errBootSuperseded.Code {
		t.Fatalf("recovery after another connection: %+v, want %s", err, errBootSuperseded.Code)
	}
	e.supersedeBoot(caller, "connect")
	bootTestWaitStopped(t, e)
	if !run.stopped.Load() {
		t.Fatal("the client action did not stop the recovery")
	}
	if reconnecting, _ := recoveryTestStatus(t, e, caller); reconnecting {
		t.Fatal("still reported as reconnecting after a client took over")
	}
	recoveryTestAssertBlocking(t, e)
}

// A recovery that can never succeed is abandoned, and never takes the kill
// switch with it: only a disconnect lifts it.
func TestAbandonedRecoveryKeepsTheKillSwitch(t *testing.T) {
	for _, failure := range []*ipc.Error{errInvalidConfig, errKeyUnavailable, errStealthExpired} {
		t.Run(failure.Code, func(t *testing.T) {
			stubClock(t, time.Now(), false, true)
			attempts := recoveryTestConnect(t, func() *ipc.Error { return failure })
			caller := ipc.Caller{UID: uint32(os.Getuid()), PID: 41}
			e := recoveryTestEngine(t, caller)
			recoveryTestLoseWireGuard(t, e, &wgReconnectCache{uid: caller.UID, args: bootTestArgs(t), opts: bootTestOptions})
			recoveryTestAttempt(t, attempts)
			bootTestWaitStopped(t, e)
			recoveryTestAssertBlocking(t, e)
			if reconnecting, lost := recoveryTestStatus(t, e, caller); reconnecting || !lost {
				t.Fatalf("reconnecting=%v connectionLost=%v, want only the loss", reconnecting, lost)
			}
		})
	}
}

// Bench H5: the OpenVPN client is killed. The service replays the
// activation it kept for the reconnections, unless the setting is off.
func TestRecoveryReplaysALostOpenVPNConnection(t *testing.T) {
	for _, wanted := range []bool{true, false} {
		t.Run(map[bool]string{true: "on", false: "off"}[wanted], func(t *testing.T) {
			replayed := make(chan *ovpnReconnectCache, 4)
			saved := recoverOpenVPN
			recoverOpenVPN = func(_ *Engine, _ context.Context, _ ipc.Caller, cache *ovpnReconnectCache) *ipc.Error {
				replayed <- cache
				return nil
			}
			t.Cleanup(func() { recoverOpenVPN = saved })
			caller := ipc.Caller{UID: uint32(os.Getuid()), PID: 41}
			reconnectTestGuard(t)
			e := stopTestEngine(t)
			bootProtectionTestOffline(t)
			recoveryTestSettle(t, e)
			if _, err := e.prepareConnection(context.Background(), caller, OpenVPN, nil); err != nil {
				t.Fatal(err)
			}
			cache := &ovpnReconnectCache{uid: caller.UID, args: ovpnActivationArgs{Endpoint: "192.0.2.1:1194", AutoReconnect: &wanted}, opts: bootTestOptions}
			e.mu.Lock()
			e.openVPNConnectedLocked(cache, false)
			// What the watchdog does once it finds the process gone.
			e.tunnelLostLocked(context.Background(), OpenVPN)
			e.mu.Unlock()
			if !wanted {
				if bootTestCurrentRun(e) != nil {
					t.Fatal("recovery started although automatic reconnection is off")
				}
				if reconnecting, lost := recoveryTestStatus(t, e, caller); reconnecting || !lost {
					t.Fatalf("reconnecting=%v connectionLost=%v, want only the loss", reconnecting, lost)
				}
				return
			}
			select {
			case got := <-replayed:
				if got != cache {
					t.Fatal("another activation than the one that was connected was replayed")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the service did not reconnect the lost OpenVPN tunnel")
			}
			bootTestWaitStopped(t, e)
		})
	}
}

// A recovery and a resumption bring back a connection the clients already
// know: they are told to read the state again, not that another program
// connected. The connection at the start of the computer is a new one.
func TestRecoveryAnnouncesAStateChange(t *testing.T) {
	e := apiTestEngine(t)
	caller := ipc.Caller{UID: 1000}
	seq := int64(0)
	next := func() string {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ev := e.events.wait(ctx, &seq, e.events.epoch)
		seq = ev.Seq
		return ev.Name
	}
	e.announceConnected(context.Background(), caller)
	if name := next(); name != "tunnelConnected" {
		t.Fatalf("a connection announced %q", name)
	}
	for kind, want := range map[bootKind]string{bootRecover: "statusChanged", bootResume: "statusChanged", bootAutoConnect: "tunnelConnected"} {
		e.announceConnected(context.WithValue(context.Background(), armingRunKey{}, &bootRun{kind: kind}), caller)
		if name := next(); name != want {
			t.Fatalf("%s announced %q, want %s", kind, name, want)
		}
	}
}

// A stop of the service during a WireGuard recovery records it, so the next
// start goes on; an OpenVPN one cannot be resumed and is not recorded.
func TestShutdownRecordsAWireGuardRecoveryInProgress(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	for _, protocol := range []Protocol{WireGuard, OpenVPN} {
		t.Run(string(protocol), func(t *testing.T) {
			e := bootTestEngine(t)
			run := bootTestFakeRun(e, bootRecover, bootTestAlice.UID)
			args := bootTestArgs(t)
			if protocol == WireGuard {
				run.account, run.publicKey, run.args, run.opts = "acct-1", "key-1", args, bootTestOptions
			}
			e.mu.Lock()
			e.saveResumeLocked(context.Background(), e.beginShutdown())
			e.mu.Unlock()
			e.clearBoot(run)
			intent, ok := bootTestReadResume(t, e)
			if ok != (protocol == WireGuard) {
				t.Fatalf("resume recorded = %v", ok)
			}
			if ok && (intent.UID != bootTestAlice.UID || intent.Args.Endpoint != args.Endpoint || intent.PublicKey != "key-1" || intent.Name != "alice") {
				t.Fatalf("resume record = %+v", intent)
			}
		})
	}
}

// Bench I3: the service is killed while a WireGuard connection is up. It
// writes no resume record, and its next start used to restore the kill
// switch and wait for a window. It now resumes the connection itself, during
// the same boot only, and never after a Shutdown.
func TestServiceResumesTheConnectionItLeftWithoutStopping(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	bootID := func(id string) {
		t.Helper()
		if err := os.WriteFile(bootIDFile, []byte(id+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	setup := func(t *testing.T, opts Options) *Engine {
		t.Helper()
		bootID("boot-a")
		e := bootTestEngine(t)
		bootTestRecords(t, e, bootTestAlice.UID)
		// What a WireGuard connection leaves once it succeeded.
		e.mu.Lock()
		e.state.Lock()
		e.prot = &protection{Owner: bootTestAlice.UID, Protocol: WireGuard, Options: opts, Phase: firewall.PhaseTunnel}
		e.state.Unlock()
		err := e.setWireGuardResumeLocked(true)
		e.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	// restart is the next run of the service on the same state.
	restart := func(t *testing.T, e *Engine) *Engine {
		t.Helper()
		next, err := New(e.cfg)
		if err != nil {
			t.Fatal(err)
		}
		recoveryTestSettle(t, next)
		return next
	}

	t.Run("killed", func(t *testing.T) {
		attempts := recoveryTestConnect(t, nil)
		e := restart(t, setup(t, bootTestOptions))
		interrupted := e.interruptedProtection()
		if interrupted == nil || interrupted.Owner != bootTestAlice.UID {
			t.Fatalf("interrupted connection = %+v, want the one of alice", interrupted)
		}
		saved, err := e.savedProtection()
		if err != nil || saved == nil {
			t.Fatalf("kill switch not restored: %v", err)
		}
		e.restoreProtection(saved)
		e.startBootConnection(context.Background(), interrupted)
		if got := recoveryTestAttempt(t, attempts); got.Endpoint != bootTestArgs(t).Endpoint {
			t.Fatalf("resumed with %+v, want the last configuration", got)
		}
		bootTestWaitStopped(t, e)
		recoveryTestAssertBlocking(t, e)
	})
	t.Run("killed without a kill switch", func(t *testing.T) {
		attempts := recoveryTestConnect(t, nil)
		e := restart(t, setup(t, Options{DNSProtection: true}))
		interrupted := e.interruptedProtection()
		if interrupted == nil || interrupted.Owner != bootTestAlice.UID {
			t.Fatalf("interrupted connection = %+v, want the one of alice", interrupted)
		}
		if saved, _ := e.savedProtection(); saved != nil {
			t.Fatal("a protection without a kill switch was restored")
		}
		e.startBootConnection(context.Background(), interrupted)
		recoveryTestAttempt(t, attempts)
		bootTestWaitStopped(t, e)
	})
	t.Run("stopped", func(t *testing.T) {
		e := setup(t, bootTestOptions)
		e.mu.Lock()
		e.endResumeBootLocked()
		e.mu.Unlock()
		if restart(t, e).interruptedProtection() != nil {
			t.Fatal("a service that was stopped resumes as if it had been killed")
		}
		// The permission a window uses to resume stays.
		saved, err := e.savedProtection()
		if err != nil || saved == nil || !saved.ResumeWireGuard {
			t.Fatalf("resumption by a client lost with the stop: %+v, %v", saved, err)
		}
	})
	t.Run("rebooted", func(t *testing.T) {
		e := restart(t, setup(t, bootTestOptions))
		bootID("boot-b")
		if e.interruptedProtection() != nil {
			t.Fatal("a connection of a previous boot is resumed")
		}
	})
	t.Run("disconnected", func(t *testing.T) {
		e := setup(t, bootTestOptions)
		e.mu.Lock()
		err := e.setWireGuardResumeLocked(false)
		e.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if restart(t, e).interruptedProtection() != nil {
			t.Fatal("a connection the user left is resumed")
		}
	})
	t.Run("automatic reconnection off", func(t *testing.T) {
		attempts := recoveryTestConnect(t, nil)
		e := setup(t, bootTestOptions)
		off := false
		args := bootTestArgs(t)
		args.AutoReconnect = &off
		last := lastWireGuard{AccountID: "acct-1", Args: args, Options: bootTestOptions, SavedAt: time.Now().UTC()}
		if err := e.vault.WriteJSON(bootTestAlice.UID, lastWireGuardRecord, last); err != nil {
			t.Fatal(err)
		}
		e = restart(t, e)
		interrupted := e.interruptedProtection()
		if interrupted == nil {
			t.Fatal("interrupted connection not found")
		}
		if e.resumeInterrupted(context.Background(), interrupted) {
			t.Fatal("resumed although automatic reconnection is off")
		}
		select {
		case <-attempts:
			t.Fatal("the service reconnected although automatic reconnection is off")
		default:
		}
	})
	t.Run("kill switch of another account", func(t *testing.T) {
		e := restart(t, setup(t, bootTestOptions))
		e.restoreProtection(&protection{Owner: bootTestBob.UID, Protocol: WireGuard, Options: bootTestOptions, Phase: firewall.PhasePrepared})
		if e.resumeInterrupted(context.Background(), &protection{Owner: bootTestAlice.UID, Protocol: WireGuard, Options: bootTestOptions}) {
			t.Fatal("resumed under the kill switch of another account")
		}
	})
}
