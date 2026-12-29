// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// The watchdog tries a failing protection again every few seconds: the journal
// tells each cause once, then the end of the failure.
func TestFailingProtectionIsLoggedOncePerCause(t *testing.T) {
	e := apiTestEngine(t)
	var log shutdownTestLog
	savedLog, savedApply := slog.Default(), applyTable
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	var failure error
	applyTable = func(context.Context, firewall.Policy) error { return failure }
	t.Cleanup(func() {
		slog.SetDefault(savedLog)
		applyTable = savedApply
	})
	stubTableRemoval(t, true, new(error))
	stubTablePresent(t, false, nil)
	e.prot = preparedProtection(1000)
	w := watchdogState{}
	// Five minutes of passes, the minute re-apply included.
	watch := func() {
		for w.tick = 0; w.tick < 60; w.tick++ {
			e.maintainFirewall(context.Background(), w.tick%12 == 0, &w)
		}
	}
	expect := func(step string, failures, missing, recoveries int) {
		t.Helper()
		for text, want := range map[string]int{
			"protection not applied":                 failures,
			"protection table missing; reinstalling": missing,
			"protection applied again":               recoveries,
		} {
			if got := strings.Count(log.String(), text); got != want {
				t.Errorf("%s: %q logged %d times, want %d", step, text, got, want)
			}
		}
	}

	failure = errors.New("nft: Operation not permitted")
	watch()
	expect("first cause", 1, 1, 0)
	failure = errors.New("nft: timed out")
	watch()
	expect("second cause", 2, 1, 0)
	failure = nil
	e.maintainFirewall(context.Background(), false, &w)
	stubTablePresent(t, true, nil)
	watch()
	expect("applied again", 2, 1, 1)

	// Something removes the table again: another event.
	stubTablePresent(t, false, nil)
	e.maintainFirewall(context.Background(), false, &w)
	expect("removed by another program", 2, 2, 1)

	// A release ends the failure, and the next protection reports its own.
	failure = errors.New("nft: timed out")
	e.maintainFirewall(context.Background(), true, &w)
	e.prot = nil
	if err := e.applyFirewall(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.prot = preparedProtection(1000)
	e.maintainFirewall(context.Background(), true, &w)
	expect("next protection", 4, 3, 1)
}

// Where nftables cannot be used at all, a release with nothing installed
// succeeds: nothing holds the network. With a table that may be installed, the
// release stays incomplete.
func TestReleaseWithoutUsableNftables(t *testing.T) {
	if os.Geteuid() == 0 {
		disconnectTestRequireRoot(t)
	}
	refused := errors.New("nft: Operation not supported")
	for name, c := range map[string]struct {
		available bool
		prepare   func(*testing.T, *Engine)
		want      string
		// pending: the watchdog retries the removal, and the statuses say so.
		pending bool
	}{
		"nothing installed": {true, func(*testing.T, *Engine) {}, "", false},
		"nft not installed": {false, func(*testing.T, *Engine) {}, "", false},
		"nothing recorded at the start": {true, func(_ *testing.T, e *Engine) {
			e.Restore(context.Background())
		}, "", false},
		"table of this run":                        {true, func(_ *testing.T, e *Engine) { e.fwPresent.Store(true) }, "network_protection_failed", true},
		"table of this run, nft removed meanwhile": {false, func(_ *testing.T, e *Engine) { e.fwPresent.Store(true) }, "network_protection_failed", false},
		// The previous run, or the early protection of the boot, may have
		// installed the table.
		"protection recorded at the start": {true, func(t *testing.T, e *Engine) {
			if err := e.persistProtection(preparedProtection(0)); err != nil {
				t.Fatal(err)
			}
			e.Restore(context.Background())
		}, "network_protection_failed", true},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := startupTestEngine(t)
			result := refused
			removals := stubTableRemoval(t, c.available, &result)
			stubTablePresent(t, false, refused)
			savedApply := applyTable
			applyTable = func(context.Context, firewall.Policy) error { return refused }
			defer func() { applyTable = savedApply }()
			c.prepare(t, e)
			_, ipcErr := startupTestRequest(e, ipc.Caller{}, "wireguard", "disconnectAll", nil)
			got := ""
			if ipcErr != nil {
				got = ipcErr.Code
			}
			if got != c.want || e.prot != nil {
				t.Fatalf("disconnectAll = %q with protection %+v, want %q and none", got, e.prot, c.want)
			}
			releasePendingTestCheck(t, e, "after the disconnect", c.pending)

			// nft answers again: the next pass frees the network.
			result = nil
			want := *removals
			if c.pending {
				want++
			}
			w := watchdogState{tick: 1}
			for range 2 {
				e.maintainFirewall(context.Background(), false, &w)
			}
			if *removals != want {
				t.Fatalf("%d removals once nft works, want %d", *removals, want)
			}
			releasePendingTestCheck(t, e, "once nft works", false)
		})
	}
}

// logHook runs hook before each message goes to the log.
type logHook struct {
	slog.Handler
	hook func(message string)
}

func (h logHook) Handle(ctx context.Context, r slog.Record) error {
	h.hook(r.Message)
	return h.Handler.Handle(ctx, r)
}

// A client never gets a kill switch that protection.json does not hold: the
// next start of the computer would leave the network open.
func TestKillSwitchThatCannotBeRecordedIsRefused(t *testing.T) {
	blocking := Options{KillSwitch: true, DNSProtection: true}
	prepare := func(e *Engine, caller ipc.Caller, opts Options) string {
		_, ipcErr := startupTestRequest(e, caller, "wireguard", "prepareConnection", opts)
		if ipcErr == nil {
			return ""
		}
		return ipcErr.Code
	}

	// The failed write may last seconds. A pass of the watchdog that comes
	// before the refusal never installs what is about to be refused.
	watchDuringTheWrite := func(t *testing.T, e *Engine) *int {
		stubTablePresent(t, false, nil)
		passes := new(int)
		saved := slog.Default()
		slog.SetDefault(slog.New(logHook{slog.NewTextHandler(io.Discard, nil), func(message string) {
			if message == "protection intent not persisted" {
				*passes++
				e.maintainFirewall(context.Background(), true, &watchdogState{})
			}
		}}))
		t.Cleanup(func() { slog.SetDefault(saved) })
		return passes
	}

	t.Run("nothing recorded", func(t *testing.T) {
		e, table := startupTestEngine(t)
		alice, _, _ := startupTestClients(t, e)
		passes := watchDuringTheWrite(t, e)
		e.cfg.StateDir = filepath.Join(e.cfg.StateDir, "gone")
		if got := prepare(e, alice, blocking); got != "storage_failure" {
			t.Fatalf("prepareConnection = %q, want storage_failure", got)
		}
		if e.prot != nil || table.applied() != 0 || e.apiAddrs != nil || e.prepared.Load() != nil {
			t.Fatalf("a refused kill switch left %+v, %d tables", e.prot, table.applied())
		}
		// Without a kill switch, nothing has to hold after a restart.
		if got := prepare(e, alice, Options{DNSProtection: true}); got != "" || e.prot == nil {
			t.Fatalf("without a kill switch: %q, protection %+v", got, e.prot)
		}
		// The protection in place stays when the kill switch is refused.
		if got := prepare(e, alice, blocking); got != "storage_failure" || e.prot == nil || e.prot.Options.KillSwitch {
			t.Fatalf("kill switch over a protection: %q, protection %+v", got, e.prot)
		}
		if *passes != 3 || slices.ContainsFunc(table.policies, func(p firewall.Policy) bool { return p.KillSwitch }) {
			t.Fatalf("%d passes during the writes, tables %+v, want 3 and none with the refused kill switch", *passes, table.policies)
		}
		// The attempts of the service protect what they can.
		ctx := context.WithValue(context.Background(), armingRunKey{}, &bootRun{kind: bootAutoConnect, uid: 1000})
		e.mu.Lock()
		ipcErr := e.prepareLocked(ctx, alice, WireGuard, blocking)
		e.mu.Unlock()
		if ipcErr != nil || !e.prot.Options.KillSwitch {
			t.Fatalf("attempt of the service: %+v, protection %+v", ipcErr, e.prot)
		}
	})

	// The record of the previous protocol would still resume its connection.
	t.Run("change of protocol", func(t *testing.T) {
		e, table := startupTestEngine(t)
		alice, _, _ := startupTestClients(t, e)
		previous := &protection{Owner: alice.UID, Protocol: WireGuard, Options: Options{DNSProtection: true}, Phase: firewall.PhasePrepared, ResumeWireGuard: true}
		e.prot = previous
		passes := watchDuringTheWrite(t, e)
		e.cfg.StateDir = filepath.Join(e.cfg.StateDir, "gone")
		_, ipcErr := startupTestRequest(e, alice, "openvpn", "prepareConnection", Options{DNSProtection: true})
		if ipcErr != errStorage || e.prot != previous {
			t.Fatalf("prepareConnection = %+v, protection %+v", ipcErr, e.prot)
		}
		// Only WireGuard marks all its transport.
		if *passes != 1 || !table.last(t).EndpointsMarked {
			t.Fatalf("%d passes during the write, table %+v, want 1 and that of WireGuard", *passes, table.last(t))
		}
	})

	t.Run("already recorded", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes in a read-only directory")
		}
		e, _ := startupTestEngine(t)
		alice, bob, _ := startupTestClients(t, e)
		if err := e.persistProtection(&protection{Owner: alice.UID, Protocol: WireGuard, Options: blocking}); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(e.cfg.StateDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(e.cfg.StateDir, 0o700) })
		if got := prepare(e, alice, blocking); got != "" || e.prot == nil || !e.prot.Options.KillSwitch {
			t.Fatalf("the kill switch the record holds: %q, protection %+v", got, e.prot)
		}
		more := blocking
		more.WebRTCProtection = true
		if got := prepare(e, alice, more); got != "storage_failure" || e.prot.Options.WebRTCProtection {
			t.Fatalf("options the record does not hold: %q, protection %+v", got, e.prot)
		}
		// The record would block the network in the name of alice.
		e.prot = nil
		if got := prepare(e, bob, blocking); got != "storage_failure" || e.prot != nil {
			t.Fatalf("record of another account: %q, protection %+v", got, e.prot)
		}
	})
}

// Root may prepare its connection while the tunnel of another account runs.
// The protection of that tunnel keeps the options of its owner until root ends
// it, and root's own options are in force before it stops.
func TestRootPreparationLeavesTheProtectionOfTheTunnelInPlace(t *testing.T) {
	theirs := Options{DNSProtection: true, SplitMode: firewall.SplitExclude, SplitRanges: []string{"203.0.113.0/24"}}
	mine := Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true, SplitMode: firewall.SplitOff}
	root := ipc.Caller{}
	args := bootTestArgs(t)
	for name, end := range map[string]func(*testing.T, *Engine) *ipc.Error{
		"suspension": func(_ *testing.T, e *Engine) *ipc.Error {
			_, ipcErr := startupTestRequest(e, root, "openvpn", "suspendForMigration", nil)
			return ipcErr
		},
		"WireGuard connection": func(t *testing.T, e *Engine) *ipc.Error {
			startupTestRecords(t, e, 0, args, mine)
			// It ends the tunnel, then finds no network.
			if ipcErr := e.connectWireGuard(context.Background(), root, args, mine); ipcErr == nil {
				t.Fatal("connected without a network")
			}
			return nil
		},
		"OpenVPN connection": func(t *testing.T, e *Engine) *ipc.Error {
			activation := startupTestActivation(t, e)
			id, err := e.ovpnIDs.Load(disconnectTestUser.UID)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.ovpnIDs.Save(root.UID, id); err != nil {
				t.Fatal(err)
			}
			if ipcErr := e.connectOpenVPN(context.Background(), root, activation, mine); ipcErr == nil {
				t.Fatal("connected without OpenVPN")
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			if os.Geteuid() == 0 {
				disconnectTestRequireRoot(t)
			}
			startupTestOpenVPN(t, func() (openVPNProcess, error) { return nil, errors.New("not started in this test") })
			e, table, _ := switchTestOpenVPN(t)
			process := e.ovpnProc
			e.prot.Options = theirs
			if err := e.persistProtection(e.prot); err != nil {
				t.Fatal(err)
			}
			result, ipcErr := startupTestRequest(e, root, "openvpn", "prepareConnection",
				map[string]any{"killSwitch": true, "dnsProtection": true, "webRtcProtection": true, "splitTunnelMode": "off", "trackStop": true})
			if ipcErr != nil {
				t.Fatal(ipcErr)
			}
			if result.(map[string]any)["armed"] != false {
				t.Fatalf("answer %v", result)
			}
			if !e.prot.Options.equal(theirs) || e.prot.Owner != 1000 || e.prot.Phase != firewall.PhaseTunnel {
				t.Fatalf("protection %+v, want that of the tunnel", e.prot)
			}
			if policy := table.last(t); policy.KillSwitch || policy.WebRTCProtection || policy.Split != firewall.SplitExclude {
				t.Fatalf("table %+v, want that of the tunnel", policy)
			}
			// No kill switch of its owner: the record brings nothing back.
			if saved, err := e.savedProtection(); err != nil || saved != nil {
				t.Fatalf("record %+v %v", saved, err)
			}

			inForce := false
			savedApply := applyTable
			applyTable = func(ctx context.Context, policy firewall.Policy) error {
				if e.ovpnProc == process && policy.KillSwitch && policy.WebRTCProtection && policy.Split == firewall.SplitOff {
					inForce = true
				}
				if e.ovpnProc != process && !policy.KillSwitch {
					t.Errorf("the tunnel stopped without the kill switch of root: %+v", policy)
				}
				return savedApply(ctx, policy)
			}
			defer func() { applyTable = savedApply }()
			if ipcErr := end(t, e); ipcErr != nil {
				t.Fatal(ipcErr)
			}
			if !inForce {
				t.Fatal("the options of root were not in force before the tunnel stopped")
			}
			if e.ovpnProc != nil || !e.prot.Options.equal(mine) {
				t.Fatalf("protection %+v after the tunnel, want the options of root", e.prot)
			}
		})
	}
}
