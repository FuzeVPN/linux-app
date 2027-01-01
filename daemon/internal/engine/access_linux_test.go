// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
)

// These tests never ask the real NSS, polkit or logind: every lookup of the
// access control is replaced.

const (
	testControlGID = 990
	// A domain account of SSSD's id mapping, far above UID_MAX.
	testDomainUID = 1594801103
	// A subordinate uid of a user namespace: no account.
	testSubordinateUID = 165536
)

// fakePeer stands for the process behind a connection.
type fakePeer struct {
	start   uint64
	current atomic.Bool
}

func newFakePeer() *fakePeer {
	p := &fakePeer{start: 4242}
	p.current.Store(true)
	return p
}

func (p *fakePeer) StartTime() (uint64, bool) { return p.start, true }
func (p *fakePeer) Current(uint32) bool       { return p.current.Load() }

type fakeDirectory struct {
	mu       sync.Mutex
	accounts map[uint32]account
	lookups  map[uint32]int
	states   map[uint32]string // logind User.State; absent: NoSuchUser
	noLogind bool

	polkitCalls atomic.Int32
	// polkit answers, per action; nil: refused.
	polkit func(ctx context.Context, caller ipc.Caller, action string) (bool, error)
}

func newFakeDirectory() *fakeDirectory {
	return &fakeDirectory{
		accounts: map[uint32]account{
			1000:          {name: "alice", uid: 1000, gid: 1000},
			1001:          {name: "bob", uid: 1001, gid: 1001, groups: []uint32{27, testControlGID}},
			60001:         {name: "homed", uid: 60001, gid: 60001},
			testDomainUID: {name: "jdoe@ad.example", uid: testDomainUID, gid: testDomainUID, groups: []uint32{testControlGID}},
			// Resolved by nss-systemd, but a service account.
			61200: {name: "dynamic", uid: 61200, gid: 61200, groups: []uint32{testControlGID}},
		},
		lookups: map[uint32]int{},
		states:  map[uint32]string{},
	}
}

func (d *fakeDirectory) install(a *accessControl) {
	a.lookupAccount = func(ctx context.Context, uid uint32) (account, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.lookups[uid]++
		acct, ok := d.accounts[uid]
		if !ok {
			return account{}, errNoAccount
		}
		return acct, nil
	}
	a.lookupGroup = func(ctx context.Context, name string) (uint32, error) {
		if name != ControlGroup {
			return 0, errNoGroup
		}
		return testControlGID, nil
	}
	a.polkit = func(ctx context.Context, caller ipc.Caller, startTime uint64, action string) (bool, error) {
		d.polkitCalls.Add(1)
		if d.polkit == nil {
			return false, nil
		}
		return d.polkit(ctx, caller, action)
	}
	a.userState = func(ctx context.Context, uid uint32) (string, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.noLogind {
			return "", errors.New("logind is not running")
		}
		state, ok := d.states[uid]
		if !ok {
			return "", errNotLoggedIn
		}
		return state, nil
	}
}

func (d *fakeDirectory) lookupCount(uid uint32) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lookups[uid]
}

func newTestAccess(t *testing.T) (*accessControl, *fakeDirectory) {
	t.Helper()
	a := newAccessControlFor(1000, 60000, nobodyUID)
	d := newFakeDirectory()
	d.install(a)
	return a, d
}

func testCaller(uid uint32, peer *fakePeer) ipc.Caller {
	return ipc.Caller{UID: uid, GID: uid, PID: 4000 + int32(uid%1000), Process: peer}
}

func TestEligibleAccounts(t *testing.T) {
	a := newAccessControlFor(1000, 60000, 65533)
	for _, tc := range []struct {
		uid  uint32
		want bool
	}{
		{0, false}, // root never goes through the account rules
		{999, false},
		{1000, true},
		{60000, true},
		{60001, true}, // systemd-homed
		{61184, false},
		{65519, false},
		{65533, false}, // overflowuid
		{nobodyUID, false},
		{65536, true},
		{testDomainUID, true},
		// systemd's foreign range: foreign-owned files and processes.
		{foreignUIDMin - 1, true},
		{foreignUIDMin, false},
		{foreignUIDMax, false},
		{foreignUIDMax + 1, true},
		{ownerAnyone, false},
	} {
		if got := a.eligible(tc.uid); got != tc.want {
			t.Errorf("eligible(%d) = %v, want %v", tc.uid, got, tc.want)
		}
	}
}

// F007: an account above UID_MAX that exists and belongs to the fuzevpn
// group, or that polkit allows, is accepted.
func TestAuthorizeAccountsAboveUIDMax(t *testing.T) {
	a, d := newTestAccess(t)
	if err := a.authorize(context.Background(), testCaller(testDomainUID, newFakePeer()), false); err != nil {
		t.Fatalf("domain account in the fuzevpn group refused: %v", err)
	}
	if n := d.polkitCalls.Load(); n != 0 {
		t.Fatalf("polkit asked %d times for a group member", n)
	}

	d.polkit = func(ctx context.Context, caller ipc.Caller, action string) (bool, error) {
		return caller.UID == 60001 && action == PolkitAction, nil
	}
	if err := a.authorize(context.Background(), testCaller(60001, newFakePeer()), false); err != nil {
		t.Fatalf("systemd-homed account allowed by polkit refused: %v", err)
	}
}

// F007: uids without an account, system accounts and dynamic users stay
// refused, whatever polkit or the groups say.
func TestAuthorizeRefusesNonAccounts(t *testing.T) {
	a, d := newTestAccess(t)
	d.polkit = func(context.Context, ipc.Caller, string) (bool, error) { return true, nil }
	for _, uid := range []uint32{testSubordinateUID, 61200, nobodyUID, 999, 4321} {
		err := a.authorize(context.Background(), testCaller(uid, newFakePeer()), true)
		if err == nil || err.Code != "permission_denied" {
			t.Errorf("uid %d: authorize = %v, want permission_denied", uid, err)
		}
	}
	if n := d.polkitCalls.Load(); n != 0 {
		t.Fatalf("polkit asked %d times for callers that have no account", n)
	}
	if !strings.Contains(errPermissionDenied.Message, "active desktop session") {
		t.Fatalf("message still suggests only the group: %q", errPermissionDenied.Message)
	}
}

// F054, F049: the group comes from the account's NSS membership, not from
// the process behind the pid.
func TestAuthorizeGroupFromAccount(t *testing.T) {
	a, d := newTestAccess(t)
	caller := testCaller(1001, newFakePeer())
	caller.GID = 1001 // the connecting process does not carry the group
	if err := a.authorize(context.Background(), caller, false); err != nil {
		t.Fatalf("member of fuzevpn through NSS refused: %v", err)
	}
	if err := a.authorize(context.Background(), testCaller(1000, newFakePeer()), false); err == nil {
		t.Fatal("non-member without polkit accepted")
	}
	if d.polkitCalls.Load() != 1 {
		t.Fatalf("polkit asked %d times, want once (for the non-member)", d.polkitCalls.Load())
	}
}

// F049: a pid that no longer designates the process that connected is
// refused, before or during the decision, and such a decision is not cached.
func TestAuthorizeBindsTheConnectingProcess(t *testing.T) {
	a, d := newTestAccess(t)
	gone := newFakePeer()
	gone.current.Store(false)
	if err := a.authorize(context.Background(), testCaller(1000, gone), false); err == nil {
		t.Fatal("caller whose process is gone accepted")
	}
	if d.polkitCalls.Load() != 0 {
		t.Fatal("polkit asked about a process that is gone")
	}

	// The pid goes to another process while polkit decides.
	peer := newFakePeer()
	d.polkit = func(context.Context, ipc.Caller, string) (bool, error) {
		peer.current.Store(false)
		return true, nil
	}
	caller := testCaller(1000, peer)
	if err := a.authorize(context.Background(), caller, false); err == nil {
		t.Fatal("decision kept although the pid was reused during it")
	}
	peer.current.Store(true)
	d.polkit = func(context.Context, ipc.Caller, string) (bool, error) { return false, nil }
	if err := a.authorize(context.Background(), caller, false); err == nil {
		t.Fatal("the decision made for another process was cached")
	}

	// A cached grant does not outlive the process either.
	peer = newFakePeer()
	peer.start = 4343
	caller = testCaller(1000, peer)
	d.polkit = func(context.Context, ipc.Caller, string) (bool, error) { return true, nil }
	if err := a.authorize(context.Background(), caller, false); err != nil {
		t.Fatalf("authorize: %v", err)
	}
	peer.current.Store(false)
	if err := a.authorize(context.Background(), caller, false); err == nil {
		t.Fatal("cached grant used for a pid that designates another process")
	}

	if err := a.authorize(context.Background(), ipc.Caller{UID: 1000, PID: 1}, false); err == nil {
		t.Fatal("caller without a bound process accepted")
	}
}

// F052: polkit is asked with the request context and a bounded delay; a
// stuck polkitd refuses quickly, and the refusal is not cached.
func TestAuthorizePolkitTimeout(t *testing.T) {
	a, d := newTestAccess(t)
	d.polkit = func(ctx context.Context, _ ipc.Caller, _ string) (bool, error) {
		<-ctx.Done()
		return false, ctx.Err()
	}
	caller := testCaller(1000, newFakePeer())
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	if err := a.authorize(ctx, caller, false); err == nil {
		t.Fatal("authorized although polkit never answered")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("authorize waited %v for a stuck polkit", elapsed)
	}

	d.polkit = func(ctx context.Context, _ ipc.Caller, _ string) (bool, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("polkit asked without a deadline")
		}
		return true, nil
	}
	if err := a.authorize(context.Background(), caller, false); err != nil {
		t.Fatalf("refusal of the timed-out request was cached: %v", err)
	}
}

// F047: the owner in an inactive session keeps what belongs to it
// (PolkitOwnAction), and only that.
func TestAuthorizeOwnScope(t *testing.T) {
	a, d := newTestAccess(t)
	d.polkit = func(_ context.Context, _ ipc.Caller, action string) (bool, error) {
		// allow_inactive: no for control, yes for control-own.
		return action == PolkitOwnAction, nil
	}
	caller := testCaller(1000, newFakePeer())
	if err := a.authorize(context.Background(), caller, false); err == nil {
		t.Fatal("inactive session allowed to control what it does not own")
	}
	if err := a.authorize(context.Background(), caller, true); err != nil {
		t.Fatalf("inactive owner refused its own tunnel: %v", err)
	}
}

// An owner allowed only through PolkitOwnAction acts only on what it still
// holds once its request gets the engine lock: if another account released
// the protection while the request waited, the owner must not arm a new one
// (and so become an owner again after every release).
func TestOwnScopeEndsWithWhatTheCallerHolds(t *testing.T) {
	a, d := newTestAccess(t)
	d.polkit = func(_ context.Context, _ ipc.Caller, action string) (bool, error) {
		return action == PolkitOwnAction, nil
	}
	e := &Engine{access: a, prot: &protection{Owner: 1000, Protocol: WireGuard, Phase: firewall.PhasePrepared}}
	alice := testCaller(1000, newFakePeer())
	connect := ipc.Request{Channel: "wireguard", Method: "connect"}
	ownOnly, err := a.authorizeScope(context.Background(), alice, e.ownScope(alice, connect))
	if err != nil || !ownOnly {
		t.Fatalf("authorizeScope = %v, %v; want own scope only", ownOnly, err)
	}
	// What Handle passes down for such a request.
	ctx := context.WithValue(context.Background(), ownScopeOnlyKey{}, true)
	if err := e.lockFor(ctx, alice); err != nil {
		t.Fatalf("owner refused while it holds the protection: %v", err)
	}
	e.mu.Unlock()

	// Bob released it (alice away) while alice's request waited.
	e.prot = nil
	if err := e.lockFor(ctx, alice); err != errPermissionDenied {
		if err == nil {
			e.mu.Unlock()
		}
		t.Fatalf("lockFor = %v, want permission_denied once the protection is gone", err)
	}
	if err := e.lockForRelease(ctx, alice); err != errPermissionDenied {
		if err == nil {
			e.mu.Unlock()
		}
		t.Fatalf("lockForRelease = %v, want permission_denied", err)
	}
	// Still holding a tunnel is enough.
	e.ovpnProc, e.ovpnOwner = &ovpn.Process{}, 1000
	if err := e.lockFor(ctx, alice); err != nil {
		t.Fatalf("owner of the running tunnel refused: %v", err)
	}
	e.mu.Unlock()
	e.ovpnProc = nil

	// A fully authorized request is not affected.
	d.polkit = func(context.Context, ipc.Caller, string) (bool, error) { return true, nil }
	// Another process: the refusal of PolkitAction above is cached.
	peer := newFakePeer()
	peer.start = 4343
	fresh := testCaller(1000, peer)
	if ownOnly, err := a.authorizeScope(context.Background(), fresh, false); err != nil || ownOnly {
		t.Fatalf("authorizeScope = %v, %v; want full authorization", ownOnly, err)
	}
	if err := e.lockFor(context.Background(), alice); err != nil {
		t.Fatalf("lockFor without the own-scope mark: %v", err)
	}
	e.mu.Unlock()
}

func TestOwnScope(t *testing.T) {
	a, _ := newTestAccess(t)
	e := &Engine{access: a, prot: &protection{Owner: 1000, Protocol: WireGuard}}
	alice, bob := ipc.Caller{UID: 1000}, ipc.Caller{UID: 1001}
	connect := ipc.Request{Channel: "wireguard", Method: "prepareConnection"}
	if !e.ownScope(alice, connect) {
		t.Fatal("owner's own protection is not its own scope")
	}
	if e.ownScope(bob, connect) {
		t.Fatal("another account's protection counted as bob's own")
	}
	if !e.ownScope(bob, ipc.Request{Channel: "store", Method: "write"}) {
		t.Fatal("bob's store is not its own scope")
	}
	for args, own := range map[string]bool{`{"enabled":false}`: true, `{"enabled":true}`: false, `{"enabled":null}`: false, `{}`: false, ``: false} {
		if e.ownScope(bob, ipc.Request{Channel: "system", Method: "setAutoConnect", Args: json.RawMessage(args)}) != own {
			t.Errorf("setAutoConnect %s counted as bob's own: %v, want %v", args, !own, own)
		}
	}
}

// F007: subordinate uids never get a login quota; an account above UID_MAX
// gets one once NSS has resolved it, without the pool check ever blocking.
func TestIsLoginUID(t *testing.T) {
	a, d := newTestAccess(t)
	if !a.isLoginUID(1000) || d.lookupCount(1000) != 0 {
		t.Fatal("login.defs range not a login account, or looked up")
	}
	if a.isLoginUID(61200) || a.isLoginUID(nobodyUID) || a.isLoginUID(999) {
		t.Fatal("service account treated as a login account")
	}
	if a.isLoginUID(testDomainUID) {
		t.Fatal("unresolved uid treated as a login account")
	}
	waitFor(t, func() bool { return a.isLoginUID(testDomainUID) })
	for i := 0; i < 50; i++ {
		if a.isLoginUID(testSubordinateUID) {
			t.Fatal("subordinate uid treated as a login account")
		}
		waitNoWarming(t, a)
		time.Sleep(time.Millisecond)
	}
	if n := d.lookupCount(testSubordinateUID); n != 1 {
		t.Fatalf("subordinate uid looked up %d times, want once (then cached)", n)
	}
}

// The accounts machined synthesizes for container uids are subordinate
// uids: no login quota, even once resolved. A directory account in the same
// range (SSSD id mapping) keeps its own.
func TestIsLoginUIDRefusesContainerAccounts(t *testing.T) {
	a, d := newTestAccess(t)
	const container = containerUIDMin + 1000
	d.mu.Lock()
	d.accounts[container] = account{name: "vu-debian-1000", uid: container, gid: container}
	d.mu.Unlock()
	a.isLoginUID(container)
	a.isLoginUID(testDomainUID)
	waitFor(t, func() bool { return d.lookupCount(container) == 1 && a.isLoginUID(testDomainUID) })
	for i := 0; i < 50; i++ {
		if a.isLoginUID(container) {
			t.Fatal("a container uid resolved by machined treated as a login account")
		}
		time.Sleep(time.Millisecond)
	}
	if !containerAccount(account{name: "vu-x-1", uid: containerUIDMax}) || containerAccount(account{name: "vu-x-1", uid: 60000}) ||
		containerAccount(account{name: "jdoe@ad.example", uid: testDomainUID}) {
		t.Fatal("containerAccount")
	}
}

func TestIsLoginUIDBoundsBackgroundLookups(t *testing.T) {
	a, _ := newTestAccess(t)
	release := make(chan struct{})
	var running, peak atomic.Int32
	a.lookupAccount = func(ctx context.Context, uid uint32) (account, error) {
		n := running.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-release
		running.Add(-1)
		return account{}, errNoAccount
	}
	for uid := uint32(100000); uid < 100100; uid++ {
		a.isLoginUID(uid)
	}
	// The bound is applied when a lookup is reserved, before its goroutine
	// starts: it is read here, with every lookup still held.
	a.accounts.mu.Lock()
	reserved := len(a.accounts.warming)
	a.accounts.mu.Unlock()
	if reserved != maxWarming {
		t.Fatalf("%d background lookups reserved for 100 uids, want %d", reserved, maxWarming)
	}
	// And the lookups themselves: all the reserved ones run, no other.
	waitFor(t, func() bool { return running.Load() == maxWarming })
	close(release)
	waitNoWarming(t, a)
	if p := peak.Load(); p != maxWarming {
		t.Fatalf("%d lookups at once, want %d", p, maxWarming)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// F046: a protection whose owner has no active session, or no account any
// more, may be released by an authorized account; root's stays root's.
func TestOwnerAway(t *testing.T) {
	for _, tc := range []struct {
		name     string
		owner    uint32
		state    string // "" = NoSuchUser
		noLogind bool
		want     bool
	}{
		{"active local or remote session", 1000, "active", false, false},
		{"switched to another user", 1000, "online", false, true},
		{"signed out, lingering", 1000, "lingering", false, true},
		{"never signed in since boot", 1000, "", false, true},
		{"logind down, account exists", 1000, "", true, false},
		{"logind down, account deleted", 4321, "", true, true},
		{"root", 0, "", false, false},
		{"unreadable record", ownerAnyone, "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, d := newTestAccess(t)
			d.noLogind = tc.noLogind
			if tc.state != "" {
				d.states[tc.owner] = tc.state
			}
			if got := a.ownerAway(tc.owner); got != tc.want {
				t.Fatalf("ownerAway = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTakeoverWhenOwnerAway(t *testing.T) {
	a, d := newTestAccess(t)
	e := &Engine{access: a, prot: &protection{Owner: 1000, Protocol: WireGuard, Phase: firewall.PhasePrepared}}
	bob := ipc.Caller{UID: 1001}
	d.states[1000] = "active"
	if e.callerOwns(bob) || e.callerMayRelease(bob) || !ownedByAnother(bob, 1000) || e.ownerAwayFor(bob, 1000) {
		t.Fatal("bob may act on the protection of an owner who is present")
	}
	if err := e.lockForRelease(context.Background(), bob); err == nil {
		e.mu.Unlock()
		t.Fatal("lockForRelease accepted bob while the owner is present")
	}

	// The owner switches to another user; the cached answer expires.
	d.mu.Lock()
	d.states[1000] = "online"
	d.mu.Unlock()
	a.mu.Lock()
	a.presence = presenceEntry{}
	a.mu.Unlock()
	if !e.callerMayRelease(bob) {
		t.Fatal("bob cannot release the protection of an owner who is away")
	}
	if err := e.lockForRelease(context.Background(), bob); err != nil {
		t.Fatalf("lockForRelease refused bob while the owner is away: %v", err)
	}
	e.mu.Unlock()

	// Taking over is limited to releasing: prepare, connect and reconnect
	// (lockFor, beginOperation) still need the protection released first,
	// so that a client never takes another account's tunnel over by itself.
	if e.callerOwns(bob) {
		t.Fatal("callerOwns accepted bob for a protection he did not release")
	}
	if err := e.lockFor(context.Background(), bob); err == nil {
		e.mu.Unlock()
		t.Fatal("lockFor (prepare, connect) accepted bob without a release")
	}

	// The status stays truthful for clients that read ownedByAnotherUser as
	// "not yours"; ownerAway tells that bob may release it.
	if !ownedByAnother(bob, 1000) || !e.ownerAwayFor(bob, 1000) {
		t.Fatal("status flags wrong while the owner is away")
	}
	alice := ipc.Caller{UID: 1000}
	if ownedByAnother(alice, 1000) || e.ownerAwayFor(alice, 1000) {
		t.Fatal("status flags wrong for the owner")
	}
	if ownedByAnother(bob, ownerAnyone) || ownedByAnother(ipc.Caller{UID: 0}, 1000) {
		t.Fatal("unreadable record or root reported as another account's")
	}

	// A running operation of the absent owner is cancelled only by an
	// explicit release, not by bob resetting his own identity or deleting
	// his own profile.
	cancelled := false
	e.opCancel = func() { cancelled = true }
	e.opOwner = 1000
	e.cancelOwnOperations(bob.UID)
	if cancelled {
		t.Fatal("operation of the absent owner cancelled outside a release")
	}
	e.cancelOperation(bob)
	if !cancelled {
		t.Fatal("operation of the absent owner not cancelled by the release")
	}

	if !strings.Contains(errOwnedByAnotherUser.Message, "sudo fuzevpn disconnect") {
		t.Fatalf("message does not say how to release: %q", errOwnedByAnotherUser.Message)
	}
}

// F054: an account added to the fuzevpn group after a refusal is accepted at
// its next request, although its NSS entry is cached; so is one whose group
// was created after the first lookup.
func TestAuthorizeNewGroupMember(t *testing.T) {
	a, d := newTestAccess(t)
	caller := testCaller(1000, newFakePeer())
	if err := a.authorize(context.Background(), caller, false); err == nil {
		t.Fatal("non-member without polkit accepted")
	}
	if n := d.lookupCount(1000); n != 1 {
		t.Fatalf("account looked up %d times, want once", n)
	}

	// usermod -aG fuzevpn alice; the refusal cached for deniedTTL expires.
	d.mu.Lock()
	acct := d.accounts[1000]
	acct.groups = []uint32{testControlGID}
	d.accounts[1000] = acct
	d.mu.Unlock()
	ageAccess(a, deniedTTL)
	if err := a.authorize(context.Background(), caller, false); err != nil {
		t.Fatalf("new member refused on its cached groups: %v", err)
	}
	if n := d.lookupCount(1000); n != 2 {
		t.Fatalf("account looked up %d times, want twice", n)
	}

	// The group does not exist yet at the first request.
	a, _ = newTestAccess(t)
	var created atomic.Bool
	a.lookupGroup = func(ctx context.Context, name string) (uint32, error) {
		if !created.Load() {
			return 0, errNoGroup
		}
		return testControlGID, nil
	}
	bob := testCaller(1001, newFakePeer())
	if err := a.authorize(context.Background(), bob, false); err == nil {
		t.Fatal("accepted without the group")
	}
	created.Store(true)
	ageAccess(a, deniedTTL)
	if err := a.authorize(context.Background(), bob, false); err != nil {
		t.Fatalf("member refused once the group exists: %v", err)
	}
}

func TestPresenceIsCached(t *testing.T) {
	a, _ := newTestAccess(t)
	var calls atomic.Int32
	a.userState = func(context.Context, uint32) (string, error) {
		calls.Add(1)
		return "active", nil
	}
	for i := 0; i < 10; i++ {
		a.ownerAway(1000)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("logind asked %d times, want once", n)
	}
}

func TestNSSParsing(t *testing.T) {
	acct, ok := parsePasswdLine("jdoe@ad.example:*:1594801103:1594800513:John Doe:/home/jdoe:/bin/bash")
	if !ok || acct.name != "jdoe@ad.example" || acct.uid != 1594801103 || acct.gid != 1594800513 {
		t.Fatalf("parsePasswdLine = %+v, %v", acct, ok)
	}
	if _, ok := parsePasswdLine("broken:x:notanumber:1"); ok {
		t.Fatal("broken passwd line parsed")
	}
	groups := parseInitgroups("john smith            1594800513 990 27", "john smith")
	if len(groups) != 3 || groups[1] != 990 {
		t.Fatalf("parseInitgroups = %v", groups)
	}
	gid, members, ok := parseGroupLine("fuzevpn:x:990:alice,bob", ControlGroup)
	if !ok || gid != 990 || len(members) != 2 {
		t.Fatalf("parseGroupLine = %d %v %v", gid, members, ok)
	}
	if _, _, ok := parseGroupLine("fuzevpnx:x:991:", ControlGroup); ok {
		t.Fatal("another group matched")
	}
}

func TestAccountFromFiles(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
	group := "root:x:0:\nsudo:x:27:alice\nfuzevpn:x:990:bob,alice\nalice:x:1000:\n"
	acct, err := accountFromFiles(strings.NewReader(passwd), strings.NewReader(group), 1000)
	if err != nil || acct.name != "alice" || len(acct.groups) != 2 || acct.groups[1] != 990 {
		t.Fatalf("accountFromFiles = %+v, %v", acct, err)
	}
	if _, err := accountFromFiles(strings.NewReader(passwd), strings.NewReader(group), 165536); !errors.Is(err, errNoAccount) {
		t.Fatalf("subordinate uid: err = %v, want errNoAccount", err)
	}
}

// The real lookups, against accounts every system has. They read NSS only.
func TestNSSLookupsThroughGetent(t *testing.T) {
	if _, err := exec.LookPath("getent"); err != nil {
		t.Skip("getent is not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	acct, err := nssAccount(ctx, 0)
	if err != nil || acct.name != "root" || acct.uid != 0 {
		t.Fatalf("nssAccount(0) = %+v, %v", acct, err)
	}
	// Unallocated in every range (and not the overflow uid).
	if _, err := nssAccount(ctx, 4000000123); !errors.Is(err, errNoAccount) {
		t.Fatalf("nssAccount(unallocated) err = %v, want errNoAccount", err)
	}
	if gid, err := nssGroup(ctx, "root"); err != nil || gid != 0 {
		t.Fatalf("nssGroup(root) = %d, %v", gid, err)
	}
	if _, err := nssGroup(ctx, "fuzevpn-no-such-group-test"); !errors.Is(err, errNoGroup) {
		t.Fatalf("nssGroup(missing) err = %v, want errNoGroup", err)
	}
}
