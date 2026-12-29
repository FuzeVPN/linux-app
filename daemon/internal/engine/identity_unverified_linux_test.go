// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// bootTestDirectory makes the accounts missing from the passwd file possible
// accounts of a directory service, whatever the computer that runs the tests.
func bootTestDirectory(t *testing.T) {
	t.Helper()
	bootTestFakeGetent(t, bootTestAccounts(t, bootTestPasswd, bootTestGroup))
}

func TestBootConnectionRetriesAccountLookupForBothRecords(t *testing.T) {
	bootTestDirectory(t)
	calls, failAt := 0, 0
	v, err := vault.New(t.TempDir(), vault.WithAccountLookup(func(uid uint32) (vault.Account, error) {
		calls++
		if calls == failAt {
			return vault.Account{}, errors.New("temporary directory service failure")
		}
		return vault.Account{Name: "carol"}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	e := bootTestEngine(t)
	e.vault, e.wgIDs = v, identity.WireGuardStore{Vault: v}
	const uid = 70001
	bootTestRecords(t, e, uid)
	run := &bootRun{kind: bootAutoConnect, uid: uid, unverified: true, ctx: context.Background()}
	for _, lookup := range []int{1, 2} {
		calls, failAt = 0, lookup
		if !e.refreshBootConnection(context.Background(), run) || !run.unverified {
			t.Fatalf("temporary failure at lookup %d ended the wait", lookup)
		}
	}
	failAt = 0
	if !e.refreshBootConnection(context.Background(), run) || run.unverified || run.account != "acct-1" {
		t.Fatal("the boot connection did not recover when the directory returned")
	}
	if err := e.wgIDs.Delete(uid); err != nil {
		t.Fatal(err)
	}
	run.unverified = true
	if e.refreshBootConnection(context.Background(), run) {
		t.Fatal("the boot connection still waits for a missing identity")
	}
}

// switchableAccount resolves one directory-service account, or reports that
// no account has its uid, as getent does while SSSD is not answering.
type switchableAccount struct {
	mu      sync.Mutex
	visible bool
	lookups int
	// during, when set, runs in the middle of the next lookup that finds the
	// account, which its own lookups do not count for.
	during func()
	// after is how many such lookups go by before during.
	after int
}

func (a *switchableAccount) set(visible bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.visible = visible
}

// waitTurns waits until the account was looked up n more times. A boot
// connection that waits for its account asks for it once per turn, so that
// many turns of its wait went by, whatever the load of the machine.
func (a *switchableAccount) waitTurns(t *testing.T, n int) {
	t.Helper()
	count := func() int {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.lookups
	}
	start := count()
	deadline := time.Now().Add(10 * time.Second)
	for count() < start+n {
		if time.Now().After(deadline) {
			t.Fatalf("the account was asked for %d times, want %d: the boot connection does not wait for it", count()-start, n)
		}
		time.Sleep(time.Millisecond)
	}
}

func (a *switchableAccount) lookup(uid uint32) (vault.Account, error) {
	a.mu.Lock()
	a.lookups++
	visible, during := a.visible, a.during
	if visible && during != nil {
		if a.after > 0 {
			a.after--
			during = nil
		} else {
			a.during = nil
		}
	}
	a.mu.Unlock()
	if !visible {
		return vault.Account{}, vault.ErrNoAccount
	}
	if during != nil {
		during()
	}
	return vault.Account{Name: "carol"}, nil
}

// TestUnverifiedAccountKeepsWireGuardIdentity: while the vault cannot verify
// the caller's account, its identity is not taken for a damaged one, so it
// is neither replaced nor does its replacement stop the caller's tunnel.
func TestUnverifiedAccountKeepsWireGuardIdentity(t *testing.T) {
	account := &switchableAccount{visible: true}
	v, err := vault.New(t.TempDir(), vault.WithAccountLookup(account.lookup))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{vault: v, wgIDs: identity.WireGuardStore{Vault: v}, awgIDs: identity.WireGuardStore{Vault: v, Record: identity.AmneziaWGRecord}, ovpnIDs: identity.OpenVPNStore{Vault: v}}
	caller := ipc.Caller{UID: 70001, GID: 70001}
	ctx := context.Background()

	before, ipcErr := e.wireGuardIdentity(ctx, caller, "getOrCreatePublicKey", "account-1")
	if ipcErr != nil {
		t.Fatal(ipcErr)
	}
	cache := &wgReconnectCache{uid: caller.UID, account: "account-1"}
	e.wgReconnect = cache

	account.set(false)
	for _, method := range []string{"getOrCreatePublicKey", "prepareIdentityForAccount", "recreateIdentityForAccount"} {
		if _, ipcErr := e.wireGuardIdentity(ctx, caller, method, "account-1"); ipcErr != errStorage {
			t.Fatalf("%s: got %v, want %v", method, ipcErr, errStorage)
		}
	}
	if e.wgReconnect != cache {
		t.Fatal("the identity must not have been replaced")
	}

	account.set(true)
	after, ipcErr := e.wireGuardIdentity(ctx, caller, "getOrCreatePublicKey", "account-1")
	if ipcErr != nil || after != before {
		t.Fatalf("the identity must come back unchanged: %v %v %v", before, after, ipcErr)
	}
}

// The boot connection of an account the vault cannot verify yet waits for
// it: each turn reads the record again, and the run takes its configuration
// once the account resolves. A record that is gone ends the run.
func TestBootConnectionWaitsForAnUnverifiedAccount(t *testing.T) {
	bootTestDirectory(t)
	account := &switchableAccount{visible: true}
	v, err := vault.New(t.TempDir(), vault.WithAccountLookup(account.lookup))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{vault: v, wgIDs: identity.WireGuardStore{Vault: v}, awgIDs: identity.WireGuardStore{Vault: v, Record: identity.AmneziaWGRecord}, ovpnIDs: identity.OpenVPNStore{Vault: v}, store: vault.NewStore(v)}
	caller := ipc.Caller{UID: 70001, GID: 70001}
	if _, ipcErr := e.wireGuardIdentity(context.Background(), caller, "getOrCreatePublicKey", "account-1"); ipcErr != nil {
		t.Fatal(ipcErr)
	}
	args := bootTestArgs(t)
	if err := e.saveLastWireGuard(caller.UID, args, Options{KillSwitch: true}); err != nil {
		t.Fatal(err)
	}

	account.set(false)
	var last lastWireGuard
	if ready, ok := e.loadBootConnection(caller.UID, &last); ready || !ok {
		t.Fatalf("unverified account: ready=%v ok=%v, want false true", ready, ok)
	}
	run := &bootRun{kind: bootAutoConnect, uid: caller.UID, unverified: true, ctx: context.Background()}
	if !e.refreshBootConnection(context.Background(), run) || !run.unverified {
		t.Fatal("the run must keep waiting while the account is unverified")
	}

	account.set(true)
	if !e.refreshBootConnection(context.Background(), run) || run.unverified {
		t.Fatal("the run must take its configuration once the account resolves")
	}
	if run.account != "account-1" || run.args.Endpoint != args.Endpoint || !run.opts.KillSwitch {
		t.Fatalf("configuration not taken: %+v", run)
	}

	if err := v.Delete(caller.UID, lastWireGuardRecord); err != nil {
		t.Fatal(err)
	}
	if e.refreshBootConnection(context.Background(), &bootRun{kind: bootAutoConnect, uid: caller.UID, unverified: true}) {
		t.Fatal("a run without a record must end")
	}
}

// F023: while the vault cannot verify the account, a connection reports
// storage_failure, which the boot connection retries, and not
// key_unavailable, which ends it for good. A missing identity is still
// key_unavailable.
func TestConnectKeyOfAnUnverifiedAccount(t *testing.T) {
	account := &switchableAccount{visible: true}
	v, err := vault.New(t.TempDir(), vault.WithAccountLookup(account.lookup))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{vault: v, wgIDs: identity.WireGuardStore{Vault: v}, awgIDs: identity.WireGuardStore{Vault: v, Record: identity.AmneziaWGRecord}, ovpnIDs: identity.OpenVPNStore{Vault: v}}
	caller := ipc.Caller{UID: 70001, GID: 70001}
	public, ipcErr := e.wireGuardIdentity(context.Background(), caller, "getOrCreatePublicKey", "account-1")
	if ipcErr != nil {
		t.Fatal(ipcErr)
	}
	id, key, ipcErr := e.connectKey(e.wgIDs, caller.UID)
	if ipcErr != nil || id.AccountID != "account-1" || public != key.PublicKey().String() {
		t.Fatalf("verified account: identity of %q, key %s (want %v), %v", id.AccountID, key.PublicKey(), public, ipcErr)
	}

	account.set(false)
	if _, _, ipcErr := e.connectKey(e.wgIDs, caller.UID); ipcErr != errStorage {
		t.Fatalf("unverified account: %v, want %v", ipcErr, errStorage)
	}

	account.set(true)
	if err := e.wgIDs.Delete(caller.UID); err != nil {
		t.Fatal(err)
	}
	if _, _, ipcErr := e.connectKey(e.wgIDs, caller.UID); ipcErr != errKeyUnavailable {
		t.Fatalf("missing identity: %v, want %v", ipcErr, errKeyUnavailable)
	}
}

// F023: a boot connection whose identity could not be read while the
// account could not be verified waits for the account instead of giving up
// for good, then connects once it resolves.
func TestBootConnectionWaitsWhenItsIdentityCannotBeVerified(t *testing.T) {
	bootTestDirectory(t)
	attempts := bootTestDelays(t, 5*time.Millisecond, 5*time.Millisecond)
	account := &switchableAccount{visible: true}
	var calls atomic.Int32
	saved := bootConnect
	bootConnect = func(*Engine, context.Context, ipc.Caller, wgConnectArgs, Options) *ipc.Error {
		if calls.Add(1) == 1 {
			// The name service stops answering while the attempt reads the
			// identity.
			account.set(false)
			return errKeyUnavailable
		}
		return nil
	}
	// Restored after the engine's cleanup, which waits for the run.
	t.Cleanup(func() { bootConnect = saved })
	e := bootTestEngine(t)
	v, err := vault.New(t.TempDir(), vault.WithAccountLookup(account.lookup))
	if err != nil {
		t.Fatal(err)
	}
	e.vault, e.wgIDs, e.ovpnIDs = v, identity.WireGuardStore{Vault: v}, identity.OpenVPNStore{Vault: v}
	const uid = 70001
	bootTestRecords(t, e, uid)
	run := &bootRun{kind: bootAutoConnect, uid: uid, account: "acct-1", args: bootTestArgs(t), opts: bootTestOptions}
	e.launchBoot(context.Background(), run)

	select {
	case err := <-attempts:
		if err != errKeyUnavailable {
			t.Fatalf("first attempt: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first attempt never made")
	}
	// Several turns of the wait: the run asks for the account at each one
	// and makes no attempt.
	account.waitTurns(t, 5)
	if run.ctx.Err() != nil || run.settled.Load() {
		t.Fatal("the boot connection gave up while the account could not be verified")
	}
	select {
	case err := <-attempts:
		t.Fatalf("attempt (%v) made while the account could not be verified", err)
	default:
	}

	account.set(true)
	select {
	case err := <-attempts:
		if err != nil {
			t.Fatalf("attempt after the account resolved: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no attempt once the account resolved")
	}
	select {
	case <-run.ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("boot connection still running after it connected")
	}
	if !run.settled.Load() {
		t.Fatal("boot connection not settled after it connected")
	}
}

// TestBootConnectionEndsWhenItsAccountIsRemoved: a local account removed
// between two attempts ends the run, and the protection the attempts armed is
// released. The vault erases the records at its first look and answers "not
// verified" for good after that, whatever reads it first: the attempt, or
// another request.
func TestBootConnectionEndsWhenItsAccountIsRemoved(t *testing.T) {
	for _, kind := range []bootKind{bootAutoConnect, bootResume} {
		for _, code := range []*ipc.Error{errStorage, errKeyUnavailable} {
			t.Run(string(kind)+" "+code.Code, func(t *testing.T) {
				attempts := bootTestDelays(t, 5*time.Millisecond, 5*time.Millisecond)
				var removed error
				stubTableRemoval(t, true, &removed)
				dir := bootTestAccounts(t, bootTestPasswd, bootTestGroup)
				bootTestFakeGetent(t, dir)
				var calls atomic.Int32
				saved := bootConnect
				bootConnect = func(e *Engine, ctx context.Context, caller ipc.Caller, _ wgConnectArgs, _ Options) *ipc.Error {
					if calls.Add(1) == 1 {
						// The attempt arms the protection, the server does not
						// answer, then the administrator runs userdel.
						e.state.Lock()
						e.prot = preparedProtection(caller.UID)
						e.prot.armedBy = armingRun(ctx)
						e.state.Unlock()
						if err := os.WriteFile(bootPasswdFile, []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o600); err != nil {
							t.Error(err)
						}
						return errHandshake
					}
					_, _, err := e.connectKey(e.wgIDs, caller.UID)
					if err != errStorage {
						t.Errorf("identity of the removed account: %v, want %v", err, errStorage)
					}
					return code
				}
				// Restored after the engine's cleanup, which waits for the run.
				t.Cleanup(func() { bootConnect = saved })
				e := bootTestEngine(t)
				v, err := vault.New(t.TempDir(), vault.WithAccountLookup(func(uid uint32) (vault.Account, error) {
					passwd, err := os.ReadFile(bootPasswdFile)
					if err != nil || !strings.Contains(string(passwd), "alice:x:1000:") {
						return vault.Account{}, vault.ErrNoAccount
					}
					return vault.Account{Name: "alice", Local: true}, nil
				}))
				if err != nil {
					t.Fatal(err)
				}
				e.vault, e.wgIDs, e.ovpnIDs = v, identity.WireGuardStore{Vault: v}, identity.OpenVPNStore{Vault: v}
				bootTestRecords(t, e, 1000)
				run := &bootRun{kind: kind, uid: 1000, name: "alice", source: bootSourceFiles, account: "acct-1", args: bootTestArgs(t), opts: bootTestOptions}
				e.launchBoot(context.Background(), run)

				for i, want := range []*ipc.Error{errHandshake, code} {
					select {
					case err := <-attempts:
						if err != want {
							t.Fatalf("attempt %d: %v, want %v", i+1, err, want)
						}
					case <-time.After(10 * time.Second):
						t.Fatalf("attempt %d never made", i+1)
					}
				}
				select {
				case <-run.ctx.Done():
				case <-time.After(10 * time.Second):
					t.Fatal("boot connection still running for an account that no longer exists")
				}
				if !run.settled.Load() {
					t.Fatal("boot connection not settled after it was abandoned")
				}
				if n := calls.Load(); n != 2 {
					t.Fatalf("%d attempts, want 2", n)
				}
				e.state.RLock()
				armed := e.prot != nil
				e.state.RUnlock()
				if armed {
					t.Fatal("the protection of the removed account still blocks the computer")
				}
			})
		}
	}
}

// TestBootConnectionWaitingForARemovedAccountEnds: the account is removed
// while the run waits for it.
func TestBootConnectionWaitingForARemovedAccountEnds(t *testing.T) {
	bootTestDirectory(t)
	v, err := vault.New(t.TempDir(), vault.WithAccountLookup(func(uint32) (vault.Account, error) {
		return vault.Account{}, vault.ErrNoAccount
	}))
	if err != nil {
		t.Fatal(err)
	}
	e := bootTestEngine(t)
	e.vault, e.wgIDs = v, identity.WireGuardStore{Vault: v}
	for _, c := range []struct {
		source string
		waits  bool
	}{{bootSourceFiles, false}, {bootSourceNSS, true}} {
		for _, kind := range []bootKind{bootAutoConnect, bootResume} {
			// Without a context of its own yet, as when the service starts.
			run := &bootRun{kind: kind, uid: 1700, name: "dave", source: c.source, unverified: true}
			if ready, waits := e.resolveBoot(context.Background(), run); ready || waits != c.waits {
				t.Errorf("%s, account found in %q before: ready %v, waits %v, want %v", kind, c.source, ready, waits, c.waits)
			}
		}
	}
	// The recovery of a tunnel that a system account had connected goes on
	// whatever fails: no such account may own a connection at startup.
	for kind, gone := range map[bootKind]bool{bootRecover: false, bootResume: true} {
		if got := e.bootAccountGone(context.Background(), &bootRun{kind: kind, uid: 500}); got != gone {
			t.Errorf("%s of a system account: gone %v, want %v", kind, got, gone)
		}
	}
}

// F023: a boot connection that went back to waiting for its account after
// an attempt, and that ends once the account resolves because its record is
// no longer usable (the identity is gone), releases the protection its
// earlier attempts armed, as any abandoned boot connection does. A kill
// switch restored from the previous run stays.
func TestBootConnectionEndingInTheWaitReleasesItsProtection(t *testing.T) {
	bootTestDirectory(t)
	for _, restored := range []bool{false, true} {
		name := "armed by the attempts"
		if restored {
			name = "restored kill switch"
		}
		t.Run(name, func(t *testing.T) {
			attempts := bootTestDelays(t, 5*time.Millisecond, 5*time.Millisecond)
			var removed error
			stubTableRemoval(t, true, &removed)
			account := &switchableAccount{visible: true}
			var calls atomic.Int32
			saved := bootConnect
			bootConnect = func(e *Engine, ctx context.Context, caller ipc.Caller, _ wgConnectArgs, _ Options) *ipc.Error {
				switch calls.Add(1) {
				case 1:
					// The attempt arms the protection (prepareLocked), then
					// the handshake times out.
					e.state.Lock()
					if e.prot == nil {
						e.prot = preparedProtection(caller.UID)
						e.prot.armedBy = armingRun(ctx)
					}
					e.state.Unlock()
					return errHandshake
				case 2:
					// The identity is gone and the name service stops
					// answering while the attempt reads it.
					if err := e.wgIDs.Delete(caller.UID); err != nil {
						t.Error(err)
					}
					account.set(false)
					return errKeyUnavailable
				}
				return errHandshake
			}
			// Restored after the engine's cleanup, which waits for the run.
			t.Cleanup(func() { bootConnect = saved })
			e := bootTestEngine(t)
			v, err := vault.New(t.TempDir(), vault.WithAccountLookup(account.lookup))
			if err != nil {
				t.Fatal(err)
			}
			e.vault, e.wgIDs, e.ovpnIDs = v, identity.WireGuardStore{Vault: v}, identity.OpenVPNStore{Vault: v}
			const uid = 70001
			bootTestRecords(t, e, uid)
			if restored {
				e.state.Lock()
				e.prot = preparedProtection(uid)
				e.state.Unlock()
			}
			run := &bootRun{kind: bootAutoConnect, uid: uid, account: "acct-1", args: bootTestArgs(t), opts: bootTestOptions, restored: restored}
			e.launchBoot(context.Background(), run)

			for i := 1; i <= 2; i++ {
				select {
				case <-attempts:
				case <-time.After(10 * time.Second):
					t.Fatalf("attempt %d never made", i)
				}
			}
			// Several turns of the wait: the run asks for the account at
			// each one, with the protection in place.
			account.waitTurns(t, 5)
			if run.ctx.Err() != nil || run.settled.Load() {
				t.Fatal("the boot connection ended while the account could not be verified")
			}
			e.state.RLock()
			armed := e.prot != nil
			e.state.RUnlock()
			if !armed {
				t.Fatal("protection released while the boot connection waits for its account")
			}

			account.set(true)
			select {
			case <-run.ctx.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("boot connection still running once its record is unusable")
			}
			if !run.settled.Load() {
				t.Fatal("boot connection not settled after it was abandoned")
			}
			if n := calls.Load(); n != 2 {
				t.Fatalf("%d attempts, want 2", n)
			}
			e.state.RLock()
			armed = e.prot != nil
			e.state.RUnlock()
			if armed != restored {
				t.Fatalf("protection armed = %v after the boot connection was abandoned, want %v", armed, restored)
			}
		})
	}
}
