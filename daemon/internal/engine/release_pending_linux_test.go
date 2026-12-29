// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// stubTableRemoval replaces the removal of the table and the check that nft
// can run, until the end of the test. It returns the number of removals.
func stubTableRemoval(t *testing.T, available bool, result *error) *int {
	t.Helper()
	removals := new(int)
	savedRemove, savedAvailable := removeTable, nftAvailable
	removeTable = func(context.Context) error {
		*removals++
		return *result
	}
	nftAvailable = func() bool { return available }
	t.Cleanup(func() { removeTable, nftAvailable = savedRemove, savedAvailable })
	return removals
}

// stubTablePresent replaces the check that the table is installed (nft list
// tables) until the end of the test.
func stubTablePresent(t *testing.T, present bool, err error) {
	t.Helper()
	saved := tablePresent
	tablePresent = func(context.Context) (bool, error) { return present, err }
	t.Cleanup(func() { tablePresent = saved })
}

// releasePendingTestCheck compares releasePending in the replies of both
// networkProtectionStatus and of system.status with want.
func releasePendingTestCheck(t *testing.T, e *Engine, step string, want bool) {
	t.Helper()
	ctx := context.Background()
	caller := ipc.Caller{UID: 1000, GID: 1000}
	for _, protocol := range []Protocol{WireGuard, OpenVPN} {
		if got := e.statusFor(ctx, caller, protocol)["releasePending"]; got != want {
			t.Errorf("%s: %s networkProtectionStatus releasePending = %v, want %v", step, protocol, got, want)
		}
	}
	if got := e.status(ctx, caller)["releasePending"]; got != want {
		t.Errorf("%s: system.status releasePending = %v, want %v", step, got, want)
	}
}

// Contract C9: while no protection is armed and the removal of its table
// keeps failing, the network stays blocked and every status says so, until
// the watchdog removes the table.
func TestReleasePendingWhileTheRemovalFails(t *testing.T) {
	e := apiTestEngine(t)
	ctx := context.Background()
	result := errors.New("nft: timed out")
	removals := stubTableRemoval(t, true, &result)
	// The table of the released protection is still installed.
	stubTablePresent(t, true, nil)
	releasePendingTestCheck(t, e, "nothing ever armed", false)

	// What releaseLocked does once e.prot is nil: the apply removes the
	// table, and nft fails.
	if err := e.applyFirewall(ctx); err == nil {
		t.Fatal("removal reported as done")
	}
	releasePendingTestCheck(t, e, "removal failed", true)

	// A protection armed meanwhile is reported instead.
	e.state.Lock()
	e.prot = preparedProtection(1000)
	e.state.Unlock()
	releasePendingTestCheck(t, e, "protection armed", false)
	e.state.Lock()
	e.prot = nil
	e.state.Unlock()
	releasePendingTestCheck(t, e, "released again", true)

	// The watchdog retries the removal while it fails.
	w := watchdogState{tick: 1}
	e.maintainFirewall(ctx, false, &w)
	if !w.leftoverTable {
		t.Fatal("failed retry not recorded by the watchdog")
	}
	releasePendingTestCheck(t, e, "retry failed", true)

	// Its success clears the flag.
	result = nil
	e.maintainFirewall(ctx, false, &w)
	if w.leftoverTable || e.fwDirty.Load() || e.fwPresent.Load() {
		t.Fatalf("after the removal: leftoverTable=%v fwDirty=%v fwPresent=%v", w.leftoverTable, e.fwDirty.Load(), e.fwPresent.Load())
	}
	releasePendingTestCheck(t, e, "removed", false)
	if *removals != 3 {
		t.Fatalf("%d removals, want 3", *removals)
	}

	// Nothing left to retry.
	e.maintainFirewall(ctx, false, &w)
	if *removals != 3 {
		t.Fatalf("removal retried after it succeeded (%d)", *removals)
	}
}

// Without nft nothing was installed: a failed removal blocks nothing, is no
// error, and the watchdog does not retry it.
func TestReleasePendingFalseWithoutNft(t *testing.T) {
	e := apiTestEngine(t)
	ctx := context.Background()
	result := errors.New("nft not found: install the nftables package")
	removals := stubTableRemoval(t, false, &result)
	stubTablePresent(t, false, result)
	if err := e.applyFirewall(ctx); err != nil {
		t.Fatalf("nothing was ever installed, but the removal reports %v", err)
	}
	releasePendingTestCheck(t, e, "no nft", false)
	w := watchdogState{tick: 1}
	e.maintainFirewall(ctx, false, &w)
	if *removals != 1 || w.leftoverTable {
		t.Fatalf("removals=%d leftoverTable=%v without nft", *removals, w.leftoverTable)
	}
}

// A failed removal blocks nothing when no table is installed: nft can be
// unusable (no nf_tables in the kernel, no CAP_NET_ADMIN) while nothing was
// ever armed, and Restore runs the removal at every start. Neither the
// statuses nor the watchdog may then report or retry a removal.
func TestNoReleasePendingWithoutATable(t *testing.T) {
	ctx := context.Background()
	refused := errors.New("nft: Operation not supported")

	t.Run("nft lists no table", func(t *testing.T) {
		e := apiTestEngine(t)
		result := refused
		removals := stubTableRemoval(t, true, &result)
		stubTablePresent(t, false, nil)
		if err := e.applyFirewall(ctx); err != nil {
			t.Fatalf("nothing left to remove, but the removal reports %v", err)
		}
		if e.fwDirty.Load() || e.fwPresent.Load() {
			t.Fatalf("fwDirty=%v fwPresent=%v with no table", e.fwDirty.Load(), e.fwPresent.Load())
		}
		releasePendingTestCheck(t, e, "no table", false)
		w := watchdogState{tick: 1}
		e.maintainFirewall(ctx, false, &w)
		if *removals != 1 || w.leftoverTable {
			t.Fatalf("removals=%d leftoverTable=%v: the watchdog retried a removal with no table", *removals, w.leftoverTable)
		}
	})

	t.Run("nft cannot answer, nothing installed", func(t *testing.T) {
		e := apiTestEngine(t)
		result := refused
		removals := stubTableRemoval(t, true, &result)
		stubTablePresent(t, false, refused)
		if err := e.applyFirewall(ctx); err != nil {
			t.Fatalf("nothing was ever installed, but the removal reports %v", err)
		}
		releasePendingTestCheck(t, e, "nothing installed by this run", false)
		w := watchdogState{tick: 1}
		e.maintainFirewall(ctx, false, &w)
		if *removals != 1 || w.leftoverTable {
			t.Fatalf("removals=%d leftoverTable=%v: the watchdog retried a removal with no table", *removals, w.leftoverTable)
		}
	})

	t.Run("nft cannot answer, table installed by this run", func(t *testing.T) {
		e := apiTestEngine(t)
		result := refused
		removals := stubTableRemoval(t, true, &result)
		stubTablePresent(t, false, refused)
		// An apply of this run succeeded, or Restore found the table.
		e.fwPresent.Store(true)
		if err := e.applyFirewall(ctx); err == nil {
			t.Fatal("removal reported as done")
		}
		releasePendingTestCheck(t, e, "table of this run", true)
		w := watchdogState{tick: 1}
		e.maintainFirewall(ctx, false, &w)
		if *removals != 2 || !w.leftoverTable {
			t.Fatalf("removals=%d leftoverTable=%v: the removal of an installed table must be retried", *removals, w.leftoverTable)
		}
		releasePendingTestCheck(t, e, "retry failed", true)
	})
}

// An arming that nftables refuses installs nothing (nft -f is one
// transaction). Putting the previous state back removes the table, which
// fails the same way, and that must not report a blocked network.
func TestFailedArmingReportsNoReleasePending(t *testing.T) {
	e := apiTestEngine(t)
	ctx := context.Background()
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return nil, errors.New("offline") })
	refused := errors.New("nft: Operation not supported")
	result := refused
	removals := stubTableRemoval(t, true, &result)
	stubTablePresent(t, false, refused)
	savedApply := applyTable
	applies := 0
	applyTable = func(context.Context, firewall.Policy) error {
		applies++
		return refused
	}
	t.Cleanup(func() { applyTable = savedApply })

	e.mu.Lock()
	ipcErr := e.prepareLocked(ctx, ipc.Caller{UID: 1000, GID: 1000}, WireGuard, Options{KillSwitch: true, DNSProtection: true})
	e.mu.Unlock()
	if ipcErr == nil || ipcErr.Code != "network_protection_failed" {
		t.Fatalf("prepare: %+v", ipcErr)
	}
	if applies != 1 || *removals != 1 {
		t.Fatalf("applies=%d removals=%d, want one of each", applies, *removals)
	}
	releasePendingTestCheck(t, e, "arming refused", false)
	w := watchdogState{tick: 1}
	e.maintainFirewall(ctx, false, &w)
	if *removals != 1 || w.leftoverTable {
		t.Fatalf("removals=%d leftoverTable=%v: the watchdog retried a removal after a refused arming", *removals, w.leftoverTable)
	}
}

// F035: a disconnect whose table removal fails has still stopped the
// tunnels and dropped the protection. It announces tunnelDisconnected, so
// that the interface takes it for the explicit stop it is, and not for an
// interruption to recover from by arming the protection again. Runs as a
// regular user, who cannot change the network, or as root in a network
// namespace of its own.
func TestIncompleteDisconnectAnnouncesTheStop(t *testing.T) {
	if os.Geteuid() == 0 {
		disconnectTestRequireRoot(t)
	}
	e := apiTestEngine(t)
	ctx := context.Background()
	failure := errors.New("nft: timed out")
	stubTableRemoval(t, true, &failure)
	// The table is still installed: only then is the release incomplete
	// (a failed removal of a table that is gone blocks nothing).
	stubTablePresent(t, true, nil)
	owner := ipc.Caller{UID: 1000, GID: 1000}
	for _, protocol := range []Protocol{WireGuard, OpenVPN} {
		e.state.Lock()
		e.prot = preparedProtection(owner.UID)
		e.prot.Protocol = protocol
		e.state.Unlock()
		e.events.mu.Lock()
		after := e.events.seq
		e.events.mu.Unlock()
		ipcErr := e.disconnect(ctx, owner, protocol)
		if ipcErr == nil || ipcErr.Code != "network_protection_failed" {
			t.Fatalf("%s: disconnect = %+v, want network_protection_failed", protocol, ipcErr)
		}
		wait, cancel := context.WithTimeout(ctx, 2*time.Second)
		ev := e.events.wait(wait, &after, e.events.epoch)
		cancel()
		if ev.Name != "tunnelDisconnected" {
			t.Fatalf("%s: event %q after the incomplete release, want tunnelDisconnected", protocol, ev.Name)
		}
		if e.prot != nil || !e.releasePending() {
			t.Fatalf("%s: protection %+v, releasePending %v", protocol, e.prot, e.releasePending())
		}
	}
}
