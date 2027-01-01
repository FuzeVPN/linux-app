// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// ageAccess makes everything the access control has cached d older.
func ageAccess(a *accessControl, d time.Duration) {
	a.mu.Lock()
	for key, decision := range a.cache {
		decision.expires = decision.expires.Add(-d)
		a.cache[key] = decision
	}
	a.group.looked = a.group.looked.Add(-d)
	a.group.expires = a.group.expires.Add(-d)
	a.mu.Unlock()
	a.accounts.mu.Lock()
	for uid, entry := range a.accounts.known {
		entry.fetched = entry.fetched.Add(-d)
		entry.expires = entry.expires.Add(-d)
		entry.rechecked = entry.rechecked.Add(-d)
		a.accounts.known[uid] = entry
	}
	for uid, expires := range a.accounts.missing {
		a.accounts.missing[uid] = expires.Add(-d)
	}
	a.accounts.mu.Unlock()
}

// waitNoWarming waits for the background lookups to end.
func waitNoWarming(t *testing.T, a *accessControl) {
	t.Helper()
	waitFor(t, func() bool {
		a.accounts.mu.Lock()
		defer a.accounts.mu.Unlock()
		return len(a.accounts.warming) == 0
	})
}

// testProcess is another process of uid: its decisions are cached apart.
func testProcess(uid uint32, n int) ipc.Caller {
	peer := newFakePeer()
	peer.start = uint64(5000 + n)
	caller := testCaller(uid, peer)
	caller.PID = int32(6000 + n)
	return caller
}

// F-04: the effective gid of the connection proves nothing. A setgid file
// made while the account was a member, or a shell kept since, carries the
// group for ever after `gpasswd -d`.
func TestEffectiveGIDAloneDoesNotAuthorize(t *testing.T) {
	a, _ := newTestAccess(t)
	caller := testCaller(1000, newFakePeer())
	caller.GID = testControlGID
	if err := a.authorize(context.Background(), caller, false); err != errPermissionDenied {
		t.Fatalf("an account outside the group, connected with its gid: %v, want permission_denied", err)
	}
}

// F-04: an account removed from the group is refused within allowedTTL,
// from the process that was accepted as from another one, although its NSS
// entry is cached for longer.
func TestLeavingTheGroupTakesEffectWithinAllowedTTL(t *testing.T) {
	leave := func(d *fakeDirectory) {
		d.mu.Lock()
		defer d.mu.Unlock()
		acct := d.accounts[1001]
		acct.groups = []uint32{27}
		d.accounts[1001] = acct
	}

	a, d := newTestAccess(t)
	bob := testCaller(1001, newFakePeer())
	if err := a.authorize(context.Background(), bob, false); err != nil {
		t.Fatalf("member refused: %v", err)
	}
	leave(d)
	ageAccess(a, allowedTTL)
	if err := a.authorize(context.Background(), bob, false); err != errPermissionDenied {
		t.Fatalf("the accepted process, a minute after `gpasswd -d`: %v, want permission_denied", err)
	}
	if err := a.authorize(context.Background(), testProcess(1001, 1), false); err != errPermissionDenied {
		t.Fatalf("another process, a minute after `gpasswd -d`: %v, want permission_denied", err)
	}

	// A process accepted on an answer of NSS that is already 50 s old is
	// accepted for the 10 s that answer is still good for.
	a, d = newTestAccess(t)
	if err := a.authorize(context.Background(), bob, false); err != nil {
		t.Fatalf("member refused: %v", err)
	}
	ageAccess(a, allowedTTL-10*time.Second)
	late := testProcess(1001, 2)
	if err := a.authorize(context.Background(), late, false); err != nil {
		t.Fatalf("member refused from another process: %v", err)
	}
	if n := d.lookupCount(1001); n != 1 {
		t.Fatalf("account looked up %d times, want once: the answer is less than allowedTTL old", n)
	}
	leave(d)
	ageAccess(a, 10*time.Second)
	if err := a.authorize(context.Background(), late, false); err != errPermissionDenied {
		t.Fatalf("a process accepted on a 50 s old answer, 10 s later: %v, want permission_denied", err)
	}
}

// F-15: refusals to many processes of one account cost one lookup of the
// account, and one of a group that does not exist, per deniedTTL.
func TestRefusalsLookTheAccountUpOncePerDeniedTTL(t *testing.T) {
	a, d := newTestAccess(t)
	var groupLookups atomic.Int32
	a.lookupGroup = func(context.Context, string) (uint32, error) {
		groupLookups.Add(1)
		return 0, errNoGroup
	}
	refused := func(uid uint32, n int) {
		t.Helper()
		if err := a.authorize(context.Background(), testProcess(uid, n), false); err != errPermissionDenied {
			t.Fatalf("authorize = %v, want permission_denied", err)
		}
	}
	refused(1000, 0)
	refused(60001, 0)
	for n := 1; n <= 10; n++ {
		refused(1000, n)
	}
	if n := d.lookupCount(1000); n != 1 {
		t.Fatalf("account looked up %d times for 11 refusals in a row, want once", n)
	}
	if n := groupLookups.Load(); n != 1 {
		t.Fatalf("group looked up %d times, want once", n)
	}
	if n := d.polkitCalls.Load(); n != 12 {
		t.Fatalf("polkit asked %d times, want once per process", n)
	}

	// deniedTTL later, the next refusal looks the account and the group up
	// again (a new member is accepted without signing in again), once.
	ageAccess(a, deniedTTL)
	for n := 11; n <= 20; n++ {
		refused(1000, n)
	}
	refused(60001, 1)
	if n := d.lookupCount(1000); n != 2 {
		t.Fatalf("account looked up %d times, want twice", n)
	}
	if n := d.lookupCount(60001); n != 2 {
		t.Fatalf("second account looked up %d times, want twice", n)
	}
	if n := groupLookups.Load(); n != 2 {
		t.Fatalf("group looked up %d times, want twice: once per deniedTTL, whatever the number of accounts", n)
	}

	// A lookup that fails is not tried again for each refusal either.
	ageAccess(a, deniedTTL)
	var failed atomic.Int32
	a.lookupAccount = func(context.Context, uint32) (account, error) {
		failed.Add(1)
		return account{}, errors.New("directory unreachable")
	}
	for n := 21; n <= 30; n++ {
		refused(1000, n)
	}
	if n := failed.Load(); n != 1 {
		t.Fatalf("a failing lookup was tried %d times for 10 refusals in a row, want once", n)
	}
}

// F-08: an account above UID_MAX keeps its connection quota when its cache
// entry is too old to authorize; it is looked up again in the background.
// Only NSS answering that it does not exist takes the quota away.
func TestResolvedAccountKeepsItsPoolAfterTheCacheExpires(t *testing.T) {
	a, d := newTestAccess(t)
	a.isLoginUID(testDomainUID)
	waitNoWarming(t, a)
	waitFor(t, func() bool { return a.isLoginUID(testDomainUID) })
	ageAccess(a, accountTTL)
	if !a.isLoginUID(testDomainUID) {
		t.Fatal("a resolved account lost its quota when its cache entry expired")
	}
	waitFor(t, func() bool { return d.lookupCount(testDomainUID) == 2 })

	// A directory that does not answer proves nothing.
	waitNoWarming(t, a)
	var failures atomic.Int32
	directory := a.lookupAccount
	a.lookupAccount = func(context.Context, uint32) (account, error) {
		failures.Add(1)
		return account{}, errors.New("directory unreachable")
	}
	ageAccess(a, accountTTL)
	for failures.Load() == 0 {
		if !a.isLoginUID(testDomainUID) {
			t.Fatal("a resolved account lost its quota while its directory does not answer")
		}
		time.Sleep(time.Millisecond)
	}
	waitNoWarming(t, a)
	if !a.isLoginUID(testDomainUID) {
		t.Fatal("a resolved account lost its quota after a failed lookup")
	}
	waitNoWarming(t, a)

	// The account is removed from the directory.
	a.lookupAccount = directory
	d.mu.Lock()
	delete(d.accounts, testDomainUID)
	d.mu.Unlock()
	a.isLoginUID(testDomainUID)
	waitFor(t, func() bool { return !a.isLoginUID(testDomainUID) })
}

// F-08: connections from uids without an account, whose lookups fill the
// slots of the unknown uids, do not hold back the lookup of an account
// already resolved.
func TestUnknownUIDsDoNotHoldBackKnownAccounts(t *testing.T) {
	a, d := newTestAccess(t)
	a.isLoginUID(testDomainUID)
	waitFor(t, func() bool { return a.isLoginUID(testDomainUID) })
	waitNoWarming(t, a)
	ageAccess(a, accountTTL)

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	directory := a.lookupAccount
	a.lookupAccount = func(ctx context.Context, uid uint32) (account, error) {
		if uid != testDomainUID {
			<-release
		}
		return directory(ctx, uid)
	}
	for uid := uint32(200000); uid < 200050; uid++ {
		if a.isLoginUID(uid) {
			t.Fatal("unresolved uid treated as a login account")
		}
	}
	if !a.isLoginUID(testDomainUID) {
		t.Fatal("a resolved account lost its quota")
	}
	waitFor(t, func() bool { return d.lookupCount(testDomainUID) == 2 })
}

// F-08: an uid of [UID_MIN, UID_MAX] that /etc/subuid hands out as a
// subordinate uid gets no quota of its own without an account.
func TestSubordinateRangeInsideTheLoginRange(t *testing.T) {
	a, d := newTestAccess(t)
	path := filepath.Join(t.TempDir(), "subuid")
	if err := os.WriteFile(path, []byte("# ranges\nalice:1500:100\nbroken\nbob:x:1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a.subuid = &subuidFile{path: path}
	d.mu.Lock()
	d.accounts[1550] = account{name: "carol", uid: 1550, gid: 1550}
	d.mu.Unlock()

	if !a.isLoginUID(1000) || !a.isLoginUID(1499) || !a.isLoginUID(1600) {
		t.Fatal("uid outside the subordinate range not treated as a login account")
	}
	for i := 0; i < 20; i++ {
		if a.isLoginUID(1500) || a.isLoginUID(1599) {
			t.Fatal("subordinate uid without an account treated as a login account")
		}
		time.Sleep(time.Millisecond)
	}
	// A real account whose uid lies in the range gets its quota once NSS
	// has resolved it, like one above UID_MAX.
	a.isLoginUID(1550)
	waitFor(t, func() bool { return a.isLoginUID(1550) })

	// The file is read again when it changes, and none means no range.
	if err := os.WriteFile(path, []byte("alice:100000:65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !a.isLoginUID(1500) {
		t.Fatal("range removed from subuid still applied")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !a.isLoginUID(1500) {
		t.Fatal("range applied without a subuid file")
	}

	ranges := parseSubuid([]byte("a:100000:65536\nb:4294967295:10\nc:5:0\nd:7:1\n"))
	want := [][2]uint32{{100000, 165535}, {4294967295, 4294967295}, {7, 7}}
	if len(ranges) != len(want) {
		t.Fatalf("parseSubuid = %v, want %v", ranges, want)
	}
	for i := range want {
		if ranges[i] != want[i] {
			t.Fatalf("parseSubuid = %v, want %v", ranges, want)
		}
	}
}

// F-14: an inactive session that holds the protection is allowed through
// com.fuzevpn.control-own to keep it up. That does not cover enabling the
// connection at startup, a setting of the computer that outlives the
// session; disabling its own stays possible, whatever the account holds.
func TestInactiveHolderCannotEnableTheBootConnection(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	bootTestRecords(t, e, 1000)
	a, d := newTestAccess(t)
	e.access = a
	d.polkit = func(_ context.Context, _ ipc.Caller, action string) (bool, error) {
		// An inactive local session: allow_inactive is yes for control-own.
		return action == PolkitOwnAction, nil
	}
	request := func(enabled bool) ipc.Request {
		args, _ := json.Marshal(map[string]bool{"enabled": enabled})
		return ipc.Request{Version: 1, Channel: "system", Method: "setAutoConnect", Args: args}
	}
	enabledFor := func() *uint32 { return e.loadSettings().AutoConnectUID }
	alice := testCaller(1000, newFakePeer())

	bootTestEnable(t, e, 1001, "bob", bootSourceFiles, true)
	if _, err := e.Handle(context.Background(), alice, request(false)); err != errAutoConnectOwned || !e.autoConnectEnabledFor(1001) {
		t.Fatalf("setting of another account: %v, want autoconnect_owned_by_another_user", err)
	}
	bootTestEnable(t, e, 1000, "alice", bootSourceFiles, true)
	if _, err := e.Handle(context.Background(), alice, request(false)); err != nil || enabledFor() != nil {
		t.Fatalf("inactive session that holds nothing refused to disable its own boot connection: %v", err)
	}
	if _, err := e.Handle(context.Background(), alice, request(true)); err != errPermissionDenied {
		t.Fatalf("inactive session that holds nothing: %v, want permission_denied", err)
	}
	e.state.Lock()
	e.prot = &protection{Owner: 1000, Protocol: WireGuard, Options: Options{KillSwitch: true}, Phase: firewall.PhasePrepared}
	e.state.Unlock()
	t.Cleanup(func() {
		e.state.Lock()
		e.prot = nil
		e.state.Unlock()
	})
	if _, err := e.Handle(context.Background(), alice, request(true)); err != errPermissionDenied {
		t.Fatalf("inactive session that holds the protection: %v, want permission_denied", err)
	}
	if uid := enabledFor(); uid != nil {
		t.Fatalf("connection at startup enabled for uid %d from an inactive session", *uid)
	}

	// Its own boot connection, enabled earlier from an active session.
	uid := uint32(1000)
	if err := e.saveSettings(settings{AutoConnectUID: &uid, AutoConnectName: "alice", AutoConnectSource: bootSourceFiles}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Handle(context.Background(), alice, request(false)); err != nil {
		t.Fatalf("inactive holder refused to disable its own boot connection: %v", err)
	}
	if enabledFor() != nil {
		t.Fatal("boot connection not disabled")
	}

	// From the active session, nothing changes.
	d.polkit = func(context.Context, ipc.Caller, string) (bool, error) { return true, nil }
	if _, err := e.Handle(context.Background(), testProcess(1000, 1), request(true)); err != nil {
		t.Fatalf("active session refused: %v", err)
	}
	if uid := enabledFor(); uid == nil || *uid != 1000 {
		t.Fatal("boot connection not enabled from the active session")
	}
}

// F-13: the management socket of OpenVPN is in the directory only root
// enters, not in the runtime directory every account may traverse.
func TestOpenVPNManagementSocketIsInThePrivateDirectory(t *testing.T) {
	dir, management := openVPNRunPaths("/run/fuzevpn")
	if dir == "/run/fuzevpn" || filepath.Dir(dir) != "/run/fuzevpn" {
		t.Fatalf("OpenVPN runs in %s, want a directory of its own under the runtime directory", dir)
	}
	if filepath.Dir(management) != dir {
		t.Fatalf("management socket %s is not in %s", management, dir)
	}
}
