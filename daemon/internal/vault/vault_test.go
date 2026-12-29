// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeAccounts is a mutable account database: tests remove and recreate
// accounts the way userdel and useradd do.
type fakeAccounts struct {
	mu       sync.Mutex
	accounts map[uint32]Account
	failing  map[uint32]bool
	lookups  int
}

func newFakeAccounts() *fakeAccounts {
	return &fakeAccounts{accounts: map[uint32]Account{}, failing: map[uint32]bool{}}
}

func (f *fakeAccounts) set(uid uint32, name string, local bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accounts[uid] = Account{Name: name, Local: local}
	delete(f.failing, uid)
}

func (f *fakeAccounts) remove(uid uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.accounts, uid)
	delete(f.failing, uid)
}

func (f *fakeAccounts) fail(uid uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failing[uid] = true
}

func (f *fakeAccounts) lookup(uid uint32) (Account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	if f.failing[uid] {
		return Account{}, errors.New("directory service unreachable")
	}
	account, ok := f.accounts[uid]
	if !ok {
		return Account{}, ErrNoAccount
	}
	return account, nil
}

func newTestVault(t *testing.T, root string, accounts *fakeAccounts) *Vault {
	t.Helper()
	v, err := New(root, WithAccountLookup(accounts.lookup))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func userPath(root string, uid uint32, name string) string {
	return filepath.Join(root, strconv.FormatUint(uint64(uid), 10), name)
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

func TestJudge(t *testing.T) {
	alice := &owner{Name: "alice", Local: true}
	carol := &owner{Name: "carol"}
	none := &owner{}
	pending := &owner{Pending: true}
	cases := []struct {
		name     string
		recorded *owner
		damaged  bool
		filled   bool
		current  owner
		want     verdict
	}{
		{"same local account", alice, false, true, owner{Name: "alice", Local: true}, keep},
		{"new directory", nil, false, false, owner{Name: "bob", Local: true}, record},
		{"legacy directory of an existing account", nil, false, true, owner{Name: "bob", Local: true}, record},
		{"new directory of a uid without account", nil, false, false, owner{}, record},
		{"legacy directory of a uid that does not resolve", nil, false, true, owner{}, pend},
		{"pending directory, still no account", pending, false, true, owner{}, unverified},
		{"pending directory, local account created", pending, false, true, owner{Name: "bob", Local: true}, erase},
		{"pending directory, directory service back", pending, false, true, owner{Name: "carol"}, record},
		{"uid reused by another account", alice, false, true, owner{Name: "bob", Local: true}, erase},
		{"local account removed", alice, false, true, owner{}, erase},
		{"directory-service account unreachable", carol, false, true, owner{}, unverified},
		{"directory-service uid reused", carol, false, true, owner{Name: "dave"}, erase},
		{"account moved to a directory service", alice, false, true, owner{Name: "alice"}, record},
		{"nameless record, local account created", none, false, true, owner{Name: "bob", Local: true}, erase},
		{"nameless record, still no account", none, false, true, owner{}, unverified},
		{"nameless record, directory service back", none, false, true, owner{Name: "carol"}, record},
		{"damaged owner record", nil, true, true, owner{Name: "alice", Local: true}, erase},
	}
	for _, c := range cases {
		if got := judge(c.recorded, c.damaged, c.filled, c.current); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// TestUIDReuseErasesPreviousAccountRecords is the userdel/useradd scenario:
// the new account with the same uid must find an empty directory, neither
// the session nor the keys of the removed one.
func TestUIDReuseErasesPreviousAccountRecords(t *testing.T) {
	root := t.TempDir()
	accounts := newFakeAccounts()
	accounts.set(1001, "alice", true)
	v := newTestVault(t, root, accounts)
	s := NewStore(v)
	if err := s.Write(1001, "access_token", "alice-session"); err != nil {
		t.Fatal(err)
	}
	if err := v.WriteJSON(1001, "wireguard.json", map[string]string{"private_key": "alice-key"}); err != nil {
		t.Fatal(err)
	}
	if value, ok, err := s.Read(1001, "access_token"); err != nil || !ok || value != "alice-session" {
		t.Fatalf("the account must read its own session: %q %v %v", value, ok, err)
	}

	// userdel alice; useradd bob, while the service keeps running.
	accounts.remove(1001)
	accounts.set(1001, "bob", true)

	if _, ok, err := s.Read(1001, "access_token"); err != nil || ok {
		t.Fatalf("bob must not see alice's session (ok=%v err=%v)", ok, err)
	}
	var key map[string]string
	if err := v.ReadJSON(1001, "wireguard.json", &key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob must not see alice's key: %v %v", key, err)
	}
	if exists(t, userPath(root, 1001, storeRecord)) || exists(t, userPath(root, 1001, "wireguard.json")) {
		t.Fatal("alice's records must be erased from the disk")
	}
	recorded, err := readOwner(filepath.Join(root, "1001"))
	if err != nil || recorded == nil || recorded.Name != "bob" {
		t.Fatalf("the directory must now record bob: %+v %v", recorded, err)
	}
	if err := s.Write(1001, "access_token", "bob-session"); err != nil {
		t.Fatal(err)
	}
	if value, ok, err := s.Read(1001, "access_token"); err != nil || !ok || value != "bob-session" {
		t.Fatalf("bob must use the directory normally: %q %v %v", value, ok, err)
	}
}

func TestStartupPurgesRemovedAccounts(t *testing.T) {
	root := t.TempDir()
	accounts := newFakeAccounts()
	accounts.set(1001, "alice", true) // local, will be removed
	accounts.set(1002, "carol", false)
	accounts.set(1003, "dave", true) // uid reused by mallory
	accounts.set(1006, "frank", false)
	accounts.set(1007, "grace", true)
	v := newTestVault(t, root, accounts)
	for _, uid := range []uint32{1001, 1002, 1003, 1006, 1007} {
		if err := v.WriteJSON(uid, storeRecord, map[string]string{"access_token": "t"}); err != nil {
			t.Fatal(err)
		}
	}
	// Directories created before owners were recorded.
	for _, uid := range []uint32{1004, 1005} {
		dir := filepath.Join(root, strconv.FormatUint(uint64(uid), 10))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, storeRecord), []byte(`{"access_token":"t"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := filepath.Join(root, "notes")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}

	// The empty directory of a uid without account, and records an earlier
	// version accepted while their account did not resolve (empty name).
	for _, uid := range []uint32{1008, 1009} {
		if err := os.MkdirAll(filepath.Join(root, strconv.FormatUint(uint64(uid), 10)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{ownerRecord: `{"name":""}`, storeRecord: `{"access_token":"t"}`} {
		if err := os.WriteFile(userPath(root, 1009, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// While the service was stopped: alice removed, carol's directory
	// service down, dave removed and his uid given to mallory, the uid of
	// the legacy directory 1004 does not resolve, eve owns 1005, frank's
	// lookup fails.
	accounts.remove(1001)
	accounts.remove(1002)
	accounts.remove(1003)
	accounts.set(1003, "mallory", true)
	accounts.set(1005, "eve", true)
	accounts.fail(1006)
	v = newTestVault(t, root, accounts)
	v.PurgeRemovedAccounts()

	gone := map[uint32]string{1001: "removed local account", 1003: "reused uid", 1008: "uid without account"}
	for uid, why := range gone {
		if exists(t, filepath.Join(root, strconv.FormatUint(uint64(uid), 10))) {
			t.Errorf("uid %d (%s) must be purged", uid, why)
		}
	}
	kept := map[uint32]string{
		1002: "unreachable directory-service account",
		1004: "legacy directory of a uid that does not resolve",
		1005: "legacy directory of an existing account",
		1006: "failed lookup",
		1007: "existing account",
		1009: "records of an account that did not resolve",
	}
	for uid, why := range kept {
		if !exists(t, userPath(root, uid, storeRecord)) {
			t.Errorf("uid %d (%s) must keep its records", uid, why)
		}
	}
	if recorded, err := readOwner(filepath.Join(root, "1005")); err != nil || recorded == nil || recorded.Name != "eve" || !recorded.Local {
		t.Errorf("the legacy directory must now record its account: %+v %v", recorded, err)
	}
	if recorded, err := readOwner(filepath.Join(root, "1004")); err != nil || recorded == nil || !recorded.Pending {
		t.Errorf("the legacy directory of a uid that does not resolve must be marked pending: %+v %v", recorded, err)
	}
	if !exists(t, other) {
		t.Error("entries that are not uid directories must be left alone")
	}
}

// TestNewResolvesNoAccount: the early-boot kill switch creates a vault
// before any name service runs; New must neither resolve nor erase anything.
func TestNewResolvesNoAccount(t *testing.T) {
	root := t.TempDir()
	accounts := newFakeAccounts()
	accounts.set(1001, "alice", true)
	v := newTestVault(t, root, accounts)
	if err := v.WriteJSON(1001, storeRecord, map[string]string{"access_token": "t"}); err != nil {
		t.Fatal(err)
	}
	accounts.remove(1001)
	accounts.lookups = 0
	newTestVault(t, root, accounts)
	if accounts.lookups != 0 {
		t.Fatalf("New resolved %d accounts", accounts.lookups)
	}
	if !exists(t, userPath(root, 1001, storeRecord)) {
		t.Fatal("New must not erase records")
	}
}

// TestLegacyDirectoryOfUnresolvedAccount: a directory created before owners
// were recorded, for an account that does not resolve (SSSD not started at
// boot), is kept and refused, then adopted by its directory-service account
// or erased for a new local account with the same uid.
func TestLegacyDirectoryOfUnresolvedAccount(t *testing.T) {
	root := t.TempDir()
	accounts := newFakeAccounts()
	legacy := func(uid uint32) {
		dir := filepath.Join(root, strconv.FormatUint(uint64(uid), 10))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, storeRecord), []byte(`{"access_token":"legacy"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	legacy(70001)
	legacy(70002)
	v := newTestVault(t, root, accounts)
	v.PurgeRemovedAccounts() // 70001 and 70002 marked pending
	legacy(70003)            // first seen by a request
	s := NewStore(v)
	for _, uid := range []uint32{70001, 70002, 70003} {
		if _, _, err := s.Read(uid, "access_token"); !errors.Is(err, ErrAccountUnverified) {
			t.Fatalf("uid %d: got %v", uid, err)
		}
		if !exists(t, userPath(root, uid, storeRecord)) {
			t.Fatalf("uid %d: the legacy records must stay on disk", uid)
		}
	}
	if recorded, err := readOwner(filepath.Join(root, "70003")); err != nil || recorded == nil || !recorded.Pending {
		t.Fatalf("a request must mark the legacy directory pending too, not record an empty owner: %+v %v", recorded, err)
	}

	accounts.set(70001, "carol", false) // SSSD answers again
	if value, ok, err := s.Read(70001, "access_token"); err != nil || !ok || value != "legacy" {
		t.Fatalf("the directory-service account must get its records back: %q %v %v", value, ok, err)
	}
	accounts.set(70002, "bob", true) // useradd gave the uid away
	if _, ok, err := s.Read(70002, "access_token"); err != nil || ok {
		t.Fatalf("a new local account must not see the legacy records (ok=%v err=%v)", ok, err)
	}
	if exists(t, userPath(root, 70002, storeRecord)) {
		t.Fatal("the legacy records must be erased for the new local account")
	}
}

// TestUnresolvedUIDGetsNoDirectory: the first access of an account while its
// directory service answers "no such account" is refused, not recorded under
// no name: what it stored would be erased once the account resolves again.
func TestUnresolvedUIDGetsNoDirectory(t *testing.T) {
	root := t.TempDir()
	accounts := newFakeAccounts()
	s := NewStore(newTestVault(t, root, accounts))
	const uid = 70001
	directory := filepath.Join(root, strconv.Itoa(uid))
	refused := func(when string) {
		t.Helper()
		if err := s.Write(uid, "access_token", "session"); !errors.Is(err, ErrAccountUnverified) {
			t.Fatalf("%s: write: %v", when, err)
		}
		if _, _, err := s.Read(uid, "access_token"); !errors.Is(err, ErrAccountUnverified) {
			t.Fatalf("%s: read: %v", when, err)
		}
	}
	refused("no directory")
	if exists(t, directory) {
		t.Fatal("a directory was left for a uid that does not resolve")
	}

	accounts.set(uid, "carol", false)
	if err := s.Write(uid, "access_token", "session"); err != nil {
		t.Fatal(err)
	}
	if value, ok, err := s.Read(uid, "access_token"); err != nil || !ok || value != "session" {
		t.Fatalf("got %q %v %v", value, ok, err)
	}

	// Records an earlier version accepted under no name come back too.
	if err := os.WriteFile(userPath(root, uid, ownerRecord), []byte(`{"name":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	accounts.remove(uid)
	refused("nameless record")
	accounts.set(uid, "carol", false)
	if value, ok, err := s.Read(uid, "access_token"); err != nil || !ok || value != "session" {
		t.Fatalf("records under no name: %q %v %v", value, ok, err)
	}

	// An owner record that cannot be read leaves nothing under no name either.
	if err := os.WriteFile(userPath(root, uid, ownerRecord), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	accounts.remove(uid)
	refused("damaged owner record")
	if exists(t, directory) {
		t.Fatal("a directory was left after the damaged one was erased")
	}
}

// TestAccountResolvedAfterStartupIsServed: at boot, getent answers "no such
// account" for the accounts of a directory service that does not run yet. The
// records are served soon after it does, not when a positive answer expires.
func TestAccountResolvedAfterStartupIsServed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the getent stub is a shell script")
	}
	dir, root := t.TempDir(), t.TempDir()
	passwd := filepath.Join(dir, "passwd")
	if err := os.WriteFile(passwd, []byte(passwdFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	// getent appends a line to calls, then answers for carol once ready exists.
	calls, ready := filepath.Join(dir, "calls"), filepath.Join(dir, "ready")
	getent := filepath.Join(dir, "getent")
	if err := os.WriteFile(getent, []byte("#!/bin/sh\necho >> '"+calls+"'\n"+
		"[ -e '"+ready+"' ] || exit 2\necho carol:x:70001:70001::/home/carol:/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	asked := func() int {
		data, _ := os.ReadFile(calls)
		return strings.Count(string(data), "\n")
	}
	accounts := newSystemAccounts()
	accounts.passwd, accounts.getent = passwd, getent
	if accounts.absentTTL > 2*time.Second {
		t.Fatalf("\"no such account\" is believed for %v", accounts.absentTTL)
	}
	// Waiting would only slow the test down: the entry is made older instead.
	age := func(by time.Duration) {
		accounts.mu.Lock()
		defer accounts.mu.Unlock()
		entry := accounts.cache[70001]
		entry.at = entry.at.Add(-by)
		accounts.cache[70001] = entry
	}
	v, err := New(root, WithAccountLookup(accounts.lookup))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "70001"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{ownerRecord: `{"name":"carol"}`, storeRecord: `{"access_token":"session"}`} {
		if err := os.WriteFile(userPath(root, 70001, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	v.PurgeRemovedAccounts()
	s := NewStore(v)
	if _, _, err := s.Read(70001, "access_token"); !errors.Is(err, ErrAccountUnverified) {
		t.Fatalf("got %v", err)
	}
	if n := asked(); n != 1 {
		t.Fatalf("getent ran %d times for two lookups in a row", n)
	}

	if err := os.WriteFile(ready, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	age(accounts.absentTTL)
	if value, ok, err := s.Read(70001, "access_token"); err != nil || !ok || value != "session" {
		t.Fatalf("the account resolves: %q %v %v", value, ok, err)
	}
	// A positive answer is kept for longer.
	age(accounts.absentTTL)
	if _, _, err := s.Read(70001, "access_token"); err != nil || asked() != 2 {
		t.Fatalf("%v, getent ran %d times, want 2", err, asked())
	}
}

// blockingAccounts holds the lookup of one uid until released, like a hung
// directory service. Each lookup of that uid is announced on entered once
// it is held.
type blockingAccounts struct {
	slow    uint32
	entered chan struct{}
	release chan struct{}
}

func (b *blockingAccounts) lookup(uid uint32) (Account, error) {
	if uid == b.slow {
		b.entered <- struct{}{}
		<-b.release
		return Account{}, errors.New("directory service timed out")
	}
	return Account{Name: "user" + strconv.FormatUint(uint64(uid), 10), Local: true}, nil
}

// TestSlowAccountDoesNotStallOtherStores: one account whose lookup hangs
// must not hold the store of the others.
func TestSlowAccountDoesNotStallOtherStores(t *testing.T) {
	accounts := &blockingAccounts{slow: 70001, entered: make(chan struct{}, 16), release: make(chan struct{})}
	v, err := New(t.TempDir(), WithAccountLookup(accounts.lookup))
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(v)
	slow := make(chan error, 1)
	go func() { slow <- s.Write(70001, "theme_mode", "dark") }()
	// The write of the slow account is inside its lookup, not about to
	// start it: the other account is served while it is held there.
	select {
	case <-accounts.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the slow lookup never began")
	}
	done := make(chan error, 1)
	go func() { done <- s.Write(1000, "theme_mode", "light") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the store of another account waited for the slow lookup")
	}
	select {
	case err := <-slow:
		t.Fatalf("the slow write ended (%v) before its lookup was released: nothing was held", err)
	default:
	}
	close(accounts.release)
	if err := <-slow; !errors.Is(err, ErrAccountUnverified) {
		t.Fatalf("got %v", err)
	}
}

// TestUnverifiedAccountIsRefusedNotErased: when the account of a directory
// service cannot be resolved, its records are neither served nor erased.
func TestUnverifiedAccountIsRefusedNotErased(t *testing.T) {
	root := t.TempDir()
	accounts := newFakeAccounts()
	accounts.set(70001, "carol", false)
	v := newTestVault(t, root, accounts)
	s := NewStore(v)
	if err := s.Write(70001, "access_token", "carol-session"); err != nil {
		t.Fatal(err)
	}

	accounts.remove(70001) // SSSD not answering
	if _, _, err := s.Read(70001, "access_token"); !errors.Is(err, ErrAccountUnverified) {
		t.Fatalf("got %v", err)
	}
	if err := s.Write(70001, "theme_mode", "dark"); !errors.Is(err, ErrAccountUnverified) {
		t.Fatalf("got %v", err)
	}
	accounts.fail(70001)
	if err := v.Delete(70001, storeRecord); !errors.Is(err, ErrAccountUnverified) {
		t.Fatalf("got %v", err)
	}
	if !exists(t, userPath(root, 70001, storeRecord)) {
		t.Fatal("the records must stay on disk")
	}

	accounts.set(70001, "carol", false)
	if value, ok, err := s.Read(70001, "access_token"); err != nil || !ok || value != "carol-session" {
		t.Fatalf("the session must come back with the account: %q %v %v", value, ok, err)
	}
}

func TestDamagedOwnerRecordErasesDirectory(t *testing.T) {
	root := t.TempDir()
	accounts := newFakeAccounts()
	accounts.set(1000, "alice", true)
	v := newTestVault(t, root, accounts)
	if err := v.WriteJSON(1000, storeRecord, map[string]string{"access_token": "t"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userPath(root, 1000, ownerRecord), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var values map[string]string
	if err := v.ReadJSON(1000, storeRecord, &values); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v %v", values, err)
	}
}

func TestOwnerRecordIsNotAClientRecord(t *testing.T) {
	accounts := newFakeAccounts()
	accounts.set(1000, "alice", true)
	v := newTestVault(t, t.TempDir(), accounts)
	for _, name := range []string{ownerRecord, ".tmp-1", "../store.json", ""} {
		if err := v.WriteJSON(1000, name, map[string]string{}); err == nil {
			t.Errorf("record name %q must be refused", name)
		}
	}
}

// TestInterruptedWriteLeftoversRemoved: the temporary file of a write killed
// before its rename may hold a copy of a secret; it must not survive the
// next start nor the deletion of records.
func TestInterruptedWriteLeftoversRemoved(t *testing.T) {
	root := t.TempDir()
	accounts := newFakeAccounts()
	accounts.set(1000, "alice", true)
	v := newTestVault(t, root, accounts)
	if err := v.WriteJSON(1000, "wireguard.json", map[string]string{"private_key": "k"}); err != nil {
		t.Fatal(err)
	}
	leftover := userPath(root, 1000, ".tmp-123456")
	if err := os.WriteFile(leftover, []byte(`{"private_key":"old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	accounts.fail(1000) // New must not depend on the name service
	newTestVault(t, root, accounts)
	accounts.set(1000, "alice", true)
	if exists(t, leftover) {
		t.Fatal("the service start must remove the leftover")
	}
	if !exists(t, userPath(root, 1000, "wireguard.json")) {
		t.Fatal("records must be kept")
	}

	if err := os.WriteFile(leftover, []byte(`{"private_key":"old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := v.Delete(1000, "wireguard.json"); err != nil {
		t.Fatal(err)
	}
	if exists(t, leftover) || exists(t, userPath(root, 1000, "wireguard.json")) {
		t.Fatal("Delete must remove the record and the leftover")
	}
	entries, err := os.ReadDir(filepath.Join(root, "1000"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), tempPrefix) {
			t.Fatalf("leftover %s", entry.Name())
		}
	}
}

const passwdFixture = `root:x:0:0:root:/root:/bin/bash
# comment
+nisuser:x:1500:1500:::
broken line
alice:x:1000:1000:Alice:/home/alice:/bin/bash
alias:x:1000:1000::/home/alias:/bin/sh
`

func TestFindPasswdUID(t *testing.T) {
	cases := map[uint32]string{0: "root", 1000: "alice"}
	for uid, want := range cases {
		if name, ok := findPasswdUID(strings.NewReader(passwdFixture), uid); !ok || name != want {
			t.Errorf("uid %d: got %q %v", uid, name, ok)
		}
	}
	for _, uid := range []uint32{1500, 1001, 10} {
		if name, ok := findPasswdUID(strings.NewReader(passwdFixture), uid); ok {
			t.Errorf("uid %d: unexpected %q", uid, name)
		}
	}
}

// fakeGetent behaves like glibc's getent passwd: exit 2 when the key does
// not exist. uid 6000 simulates a failing name service.
const fakeGetent = `#!/bin/sh
case "$2" in
5000) echo "carol:x:5000:5000:Carol:/home/carol:/bin/sh" ;;
6000) exit 1 ;;
7000) echo "liar:x:7001:7001::/:/bin/sh" ;;
*) exit 2 ;;
esac
`

func TestSystemAccountsLookup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the getent stub is a shell script")
	}
	dir := t.TempDir()
	passwd := filepath.Join(dir, "passwd")
	if err := os.WriteFile(passwd, []byte(passwdFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	getent := filepath.Join(dir, "getent")
	if err := os.WriteFile(getent, []byte(fakeGetent), 0o755); err != nil {
		t.Fatal(err)
	}
	s := newSystemAccounts()
	s.passwd = passwd
	s.getent = getent

	if account, err := s.lookup(1000); err != nil || account != (Account{Name: "alice", Local: true, Home: "/home/alice"}) {
		t.Fatalf("local account: %+v %v", account, err)
	}
	if account, err := s.lookup(5000); err != nil || account != (Account{Name: "carol"}) {
		t.Fatalf("directory-service account: %+v %v", account, err)
	}
	if _, err := s.lookup(5001); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("missing account: %v", err)
	}
	if _, err := s.lookup(7000); err == nil || errors.Is(err, ErrNoAccount) {
		t.Fatalf("an answer for another uid must be refused: %v", err)
	}
	s.failedUntil = time.Time{}
	if _, err := s.lookup(6000); err == nil || errors.Is(err, ErrNoAccount) {
		t.Fatalf("a failing name service must not mean a removed account: %v", err)
	}
	// The failure is repeated without starting getent again for a while,
	// for every account but those of /etc/passwd.
	if err := os.WriteFile(getent, []byte("#!/bin/sh\nexit 2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s.lookup(5002); err == nil || errors.Is(err, ErrNoAccount) {
		t.Fatalf("a failed name service must keep failing for a while: %v", err)
	}
	if account, err := s.lookup(1000); err != nil || account.Name != "alice" {
		t.Fatalf("local accounts must still resolve: %+v %v", account, err)
	}
	s.failedUntil = time.Now()
	if _, err := s.lookup(5002); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("the name service must be asked again after the hold: %v", err)
	}

	s = newSystemAccounts()
	s.passwd = passwd
	s.getent = filepath.Join(dir, "missing-getent")
	if _, err := s.lookup(5000); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("without getent, /etc/passwd is the only database: %v", err)
	}
}
