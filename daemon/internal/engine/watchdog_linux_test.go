// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// These tests use the root harness of disconnect_linux_test.go: they need
// root and a network namespace of their own, and are skipped otherwise.

// A connection holds e.mu for tens of seconds (OpenVPN start, WireGuard
// handshake). If another program flushes the ruleset meanwhile, the
// watchdog must put the table back at once, not after the connection.
func TestWatchdogReinstallsTheTableDuringAnOperation(t *testing.T) {
	e := disconnectTestEngine(t)
	disconnectTestPrepare(t, e, WireGuard)
	// Behind the engine's back, as the ruleset of nftables.service does.
	if err := firewall.Remove(context.Background()); err != nil {
		t.Fatalf("table removal: %v", err)
	}
	if disconnectTestTablePresent(t) {
		t.Fatal("table still present after the flush")
	}
	// An operation in progress.
	e.mu.Lock()
	defer e.mu.Unlock()
	w := watchdogState{tick: 1}
	e.watchdogPass(context.Background(), &w)
	if !disconnectTestTablePresent(t) {
		t.Fatal("table not reinstalled while an operation holds the engine lock")
	}
	if !e.fwPresent.Load() || e.fwDirty.Load() {
		t.Fatalf("fwPresent=%v fwDirty=%v after the reinstall", e.fwPresent.Load(), e.fwDirty.Load())
	}
}

// A failed apply is retried while an operation holds the engine lock.
func TestWatchdogRetriesAFailedApplyDuringAnOperation(t *testing.T) {
	e := disconnectTestEngine(t)
	disconnectTestPrepare(t, e, WireGuard)
	e.fwDirty.Store(true)
	e.mu.Lock()
	defer e.mu.Unlock()
	w := watchdogState{tick: 7}
	e.watchdogPass(context.Background(), &w)
	if e.fwDirty.Load() {
		t.Fatal("failed apply not retried while an operation holds the engine lock")
	}
}

// The minute re-apply (every 12th pass) does not depend on the engine lock
// either, and does not run on the other passes. A chain added to the table
// behind the engine's back shows whether the table was rendered again.
func TestWatchdogReappliesEveryMinuteDuringAnOperation(t *testing.T) {
	e := disconnectTestEngine(t)
	disconnectTestPrepare(t, e, WireGuard)
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Skip("nft not found")
	}
	const probe = "watchdog_probe"
	add := exec.Command(nft, "add", "chain", "inet", firewall.TableName, probe)
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("nft add chain: %v: %s", err, out)
	}
	probed := func() bool {
		t.Helper()
		out, err := exec.Command(nft, "list", "table", "inet", firewall.TableName).CombinedOutput()
		if err != nil {
			t.Fatalf("nft list table: %v: %s", err, out)
		}
		return strings.Contains(string(out), probe)
	}
	if !probed() {
		t.Fatal("probe chain not added")
	}
	// As after Restore: the minute pass then finds the local networks
	// unchanged and starts no refresh behind the lock held here.
	e.refreshBridges()
	e.refreshLocalNetworks()
	e.mu.Lock()
	defer e.mu.Unlock()
	w := watchdogState{tick: 11}
	e.watchdogPass(context.Background(), &w)
	if !probed() {
		t.Fatal("table rendered again on a pass that is not the minute re-apply")
	}
	w.tick = 12
	e.watchdogPass(context.Background(), &w)
	if probed() {
		t.Fatal("table not rendered again by the minute re-apply while an operation holds the engine lock")
	}
	if !disconnectTestTablePresent(t) || !e.fwPresent.Load() || e.fwDirty.Load() {
		t.Fatalf("after the re-apply: table present=%v fwPresent=%v fwDirty=%v", disconnectTestTablePresent(t), e.fwPresent.Load(), e.fwDirty.Load())
	}
}

// A disconnect whose table removal failed leaves the network blocked while
// every client reports no protection: the watchdog must remove the table.
func TestWatchdogRemovesTheTableOfAFailedRelease(t *testing.T) {
	e := disconnectTestEngine(t)
	disconnectTestPrepare(t, e, WireGuard)
	if !disconnectTestTablePresent(t) {
		t.Fatal("table not installed")
	}
	// What releaseLocked leaves when firewall.Remove fails.
	e.state.Lock()
	e.prot = nil
	e.state.Unlock()
	e.fwDirty.Store(true)
	e.fwLeftover.Store(true)
	if !e.releasePending() {
		t.Fatal("leftover table not reported (releasePending)")
	}
	w := watchdogState{tick: 1, leftoverTable: true}
	e.watchdogPass(context.Background(), &w)
	if disconnectTestTablePresent(t) {
		t.Fatal("table of the released protection still installed")
	}
	if e.fwDirty.Load() || e.fwPresent.Load() || w.leftoverTable {
		t.Fatalf("fwDirty=%v fwPresent=%v leftoverTable=%v after the removal", e.fwDirty.Load(), e.fwPresent.Load(), w.leftoverTable)
	}
	if e.releasePending() {
		t.Fatal("releasePending still reported after the removal")
	}
}

// With nothing armed and no failed removal, the watchdog installs nothing.
func TestWatchdogIdleWithoutProtection(t *testing.T) {
	e := disconnectTestEngine(t)
	w := watchdogState{tick: 12}
	e.watchdogPass(context.Background(), &w)
	if disconnectTestTablePresent(t) {
		t.Fatal("table installed with no protection")
	}
}

// F045: every pass dates the WireGuard handshake, also while an operation
// holds the engine lock. A renewal is then dated within one pass from the
// wall clock, however far a step of the clock moved it since, instead of
// only when a client or a status read happens to ask. Needs no privilege:
// nothing is armed, so the pass runs no nft.
func TestWatchdogSamplesTheHandshake(t *testing.T) {
	e := apiTestEngine(t)
	var sampled []*wg.Tunnel
	saved := sampleHandshake
	sampleHandshake = func(tunnel *wg.Tunnel) { sampled = append(sampled, tunnel) }
	t.Cleanup(func() { sampleHandshake = saved })
	// The tunnel below is a value without an interface: it is not one
	// whose interface another program removed.
	savedGone := tunnelLinkGone
	tunnelLinkGone = func(string) bool { return false }
	t.Cleanup(func() { tunnelLinkGone = savedGone })
	w := watchdogState{tick: 1}
	e.watchdogPass(context.Background(), &w)
	if len(sampled) != 0 {
		t.Fatal("handshake sampled without a tunnel")
	}
	tunnel := &wg.Tunnel{}
	e.state.Lock()
	e.wgTunnel = tunnel
	e.state.Unlock()
	e.watchdogPass(context.Background(), &w)
	// An operation in progress.
	e.mu.Lock()
	e.watchdogPass(context.Background(), &w)
	e.mu.Unlock()
	if len(sampled) != 2 || sampled[0] != tunnel || sampled[1] != tunnel {
		t.Fatalf("%d samples of the tunnel, want one per pass", len(sampled))
	}
}
