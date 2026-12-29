// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"os"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// An armed protection can survive a restart without the configuration of a
// server the user has left. Exercise the persisted records without running
// the host cleanup or starting any boot connection.
func TestWireGuardResumeFollowsTheProtectedConnection(t *testing.T) {
	reconnectTestGuard(t)
	ctx := context.Background()
	caller := ipc.Caller{UID: uint32(os.Getuid()), PID: 41}
	for _, scenario := range []string{"interrupted", "suspended", "failed replacement", "disconnected", "protocol changed", "superseded request", "write failed"} {
		t.Run(scenario, func(t *testing.T) {
			e := stopTestEngine(t)
			bootProtectionTestOffline(t)
			bootTestRecords(t, e, caller.UID)
			prepare := func(protocol Protocol) {
				t.Helper()
				if _, err := e.prepareConnection(ctx, caller, protocol, nil); err != nil {
					t.Fatal(err)
				}
			}
			restart := func(want string) {
				t.Helper()
				next, err := New(e.cfg)
				if err != nil {
					t.Fatal(err)
				}
				saved, err := next.savedProtection()
				if err != nil || saved == nil {
					t.Fatalf("missing protection after restart: %v", err)
				}
				next.restoreProtection(saved)
				e = next
				for _, refresh := range []bool{false, true} {
					if refresh {
						prepare(WireGuard)
					}
					last, eligible := e.lastWireGuardFor(caller)
					if eligible != (want != "") || last.Args.Endpoint != want {
						t.Fatalf("after refresh=%v got %q (eligible=%v), want %q", refresh, last.Args.Endpoint, eligible, want)
					}
				}
			}
			success := func(target string) {
				t.Helper()
				e.mu.Lock()
				defer e.mu.Unlock()
				args := bootTestArgs(t)
				args.Endpoint = target
				e.prot.Phase = firewall.PhaseTunnel
				e.wireGuardConnectedLocked(&wgReconnectCache{uid: caller.UID, args: args})
				if err := e.saveLastWireGuard(caller.UID, args, bootTestOptions); err != nil {
					t.Fatal(err)
				}
			}
			prepare(WireGuard)
			restart("") // a last configuration for boot alone is insufficient
			const first = "first.invalid:51820"
			success(first)
			restart(first)
			want := ""
			switch scenario {
			case "interrupted":
				want = first
			case "suspended":
				if err := e.suspend(ctx, caller, WireGuard); err != nil {
					t.Fatal(err)
				}
			case "failed replacement":
				// Rejected under the operation lock, before any network I/O:
				// the range that the protection in place excludes stays.
				e.prot.Options.SplitMode = firewall.SplitExclude
				e.prot.Options.SplitRanges = []string{"10.66.0.0/24"}
				if err := e.connectWireGuard(ctx, caller, bootTestArgs(t), e.prot.Options); err != errExcludedRange {
					t.Fatalf("new connection: %v", err)
				}
			case "disconnected":
				if err := e.disconnect(ctx, caller, WireGuard); err != nil && err.Code != "network_protection_failed" {
					t.Fatal(err)
				}
				prepare(WireGuard)
			case "protocol changed":
				prepare(OpenVPN)
				prepare(WireGuard)
			case "superseded request":
				stale := withOperationGuard(ctx, func() *ipc.Error { return errCancelled })
				if err := e.connectWireGuard(stale, caller, bootTestArgs(t), bootTestOptions); err != errCancelled {
					t.Fatalf("obsolete connection: %v", err)
				}
				want = first
			case "write failed":
				// Even root cannot write a file under a regular file.
				dir := e.cfg.StateDir
				e.cfg.StateDir = e.protectionPath()
				if err := e.suspend(ctx, caller, WireGuard); err != errStorage {
					t.Fatalf("suspension without revocation: %v", err)
				}
				if _, err := e.prepareConnection(ctx, caller, OpenVPN, nil); err != errStorage {
					t.Fatalf("protocol change without revocation: %v", err)
				}
				e.cfg.StateDir = dir
				if _, eligible := e.lastWireGuardFor(caller); !eligible {
					t.Fatal("the failed change altered the running service's intent")
				}
				want = first
			}
			restart(want)
			var boot lastWireGuard
			if err := e.vault.ReadJSON(caller.UID, lastWireGuardRecord, &boot); err != nil || boot.Args.Endpoint != first {
				t.Fatalf("boot configuration changed: %v", err)
			}
			const second = "second.invalid:51820"
			success(second)
			restart(second)
		})
	}
}
