// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// fakeHomes stands for the home directories of the accounts.
type fakeHomes struct {
	mu    sync.Mutex
	marks map[string]homeMark
}

func (f *fakeHomes) set(path string, inode uint64, born time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.marks[path] = homeMark{Inode: inode, Born: born.UnixNano()}
}

func (f *fakeHomes) remove(path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.marks, path)
}

func (f *fakeHomes) mark(path string) (homeMark, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	mark, ok := f.marks[path]
	return mark, ok
}

// newHomeTestVault returns a vault where uid 1001 is alice, a local account
// whose home directory was created an hour ago.
func newHomeTestVault(t *testing.T) (*Vault, *fakeHomes, string) {
	t.Helper()
	root := t.TempDir()
	accounts := newFakeAccounts()
	accounts.accounts[1001] = Account{Name: "alice", Local: true, Home: "/home/alice"}
	homes := &fakeHomes{marks: map[string]homeMark{}}
	homes.set("/home/alice", 131, time.Now().Add(-time.Hour))
	v := newTestVault(t, root, accounts)
	v.home = homes.mark
	return v, homes, root
}

func writeAliceRecords(t *testing.T, v *Vault) {
	t.Helper()
	if err := NewStore(v).Write(1001, "access_token", "alice-session"); err != nil {
		t.Fatal(err)
	}
	if err := v.WriteJSON(1001, "wireguard.json", map[string]string{"private_key": "alice-key"}); err != nil {
		t.Fatal(err)
	}
}

func readsAliceRecords(t *testing.T, v *Vault) bool {
	t.Helper()
	value, ok, err := NewStore(v).Read(1001, "access_token")
	if err != nil {
		t.Fatal(err)
	}
	var key map[string]string
	err = v.ReadJSON(1001, "wireguard.json", &key)
	if err != nil && !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if ok != (err == nil) {
		t.Fatalf("session read: %v, key read: %v", ok, err)
	}
	return ok && value == "alice-session" && key["private_key"] == "alice-key"
}

// F-30: `userdel -r alice && useradd -m alice` gives the same name and the
// same uid to another person. The home directory is a new one: the session
// and the keys of the first alice are erased before the second reads them.
func TestRecreatedLocalAccountStartsEmpty(t *testing.T) {
	v, homes, root := newHomeTestVault(t)
	writeAliceRecords(t, v)
	if !readsAliceRecords(t, v) {
		t.Fatal("the account must read its own records")
	}

	// The file system even gave the new directory the inode of the old one.
	homes.set("/home/alice", 131, time.Now().Add(time.Second))
	if readsAliceRecords(t, v) {
		t.Fatal("the new alice reads the session and the key of the removed one")
	}
	if exists(t, userPath(root, 1001, storeRecord)) || exists(t, userPath(root, 1001, "wireguard.json")) {
		t.Fatal("the records of the removed account must be erased from the disk")
	}
	recorded, err := readOwner(filepath.Join(root, "1001"))
	if err != nil || recorded == nil || recorded.Home == nil || recorded.Home.Born != homes.marks["/home/alice"].Born {
		t.Fatalf("the directory must record the new home directory: %+v %v", recorded, err)
	}
	// The new account then uses the directory normally.
	writeAliceRecords(t, v)
	if !readsAliceRecords(t, v) {
		t.Fatal("the new account must keep its own records")
	}
}

// The service also finds a recreated account when it starts.
func TestStartupPurgesRecreatedAccount(t *testing.T) {
	v, homes, root := newHomeTestVault(t)
	writeAliceRecords(t, v)
	homes.set("/home/alice", 4242, time.Now().Add(time.Second))
	v.PurgeRemovedAccounts()
	if exists(t, userPath(root, 1001, "wireguard.json")) {
		t.Fatal("the records of the removed account survived the start of the service")
	}
}

// A home directory that only looks different, or cannot be read, proves
// nothing: a file system mounted over it at login (encrypted home, one
// dataset per user) is older than the record, and one that is not mounted
// yet is not there at all.
func TestHomeThatOnlyLooksDifferentKeepsTheRecords(t *testing.T) {
	v, homes, _ := newHomeTestVault(t)
	writeAliceRecords(t, v)

	homes.set("/home/alice", 2, time.Now().Add(-2*time.Hour))
	if !readsAliceRecords(t, v) {
		t.Fatal("records erased for a home directory older than their owner record")
	}
	homes.remove("/home/alice")
	if !readsAliceRecords(t, v) {
		t.Fatal("records erased while the home directory cannot be read")
	}
	homes.set("/home/alice", 131, time.Now().Add(-time.Hour))
	if !readsAliceRecords(t, v) {
		t.Fatal("records erased when the home directory came back")
	}
}

// A directory written by an earlier version, or while the home directory
// could not be read, records it at the next access, and tells a later
// account apart from then on.
func TestOwnerRecordWithoutHomeAdoptsIt(t *testing.T) {
	v, homes, root := newHomeTestVault(t)
	homes.remove("/home/alice")
	writeAliceRecords(t, v)
	if recorded, err := readOwner(filepath.Join(root, "1001")); err != nil || recorded == nil || recorded.Home != nil {
		t.Fatalf("owner record without a readable home directory: %+v %v", recorded, err)
	}

	homes.set("/home/alice", 131, time.Now().Add(-time.Hour))
	if !readsAliceRecords(t, v) {
		t.Fatal("records erased when the home directory was first recorded")
	}
	recorded, err := readOwner(filepath.Join(root, "1001"))
	if err != nil || recorded == nil || recorded.Home == nil || recorded.Home.Inode != 131 || recorded.Since == 0 {
		t.Fatalf("the home directory must be recorded at the next access: %+v %v", recorded, err)
	}

	homes.set("/home/alice", 977, time.Now().Add(time.Second))
	if readsAliceRecords(t, v) {
		t.Fatal("a later account reads the records of the first")
	}
}

func TestJudgeRecreatedAccount(t *testing.T) {
	since := time.Now().UnixNano()
	before, after := since-int64(time.Hour), since+int64(time.Second)
	recorded := &owner{Name: "alice", Local: true, Home: &homeMark{Inode: 131, Born: before}, Since: since}
	directory := &owner{Name: "carol", Home: &homeMark{Inode: 131, Born: before}, Since: since}
	local := func(mark *homeMark) owner { return owner{Name: "alice", Local: true, Home: mark} }
	cases := []struct {
		name     string
		recorded *owner
		current  owner
		want     verdict
	}{
		{"same home directory", recorded, local(&homeMark{Inode: 131, Born: before}), keep},
		{"home directory created since", recorded, local(&homeMark{Inode: 977, Born: after}), erase},
		{"home directory created since, same inode", recorded, local(&homeMark{Inode: 131, Born: after}), erase},
		{"another home directory, older than the record", recorded, local(&homeMark{Inode: 2, Born: before - 1}), keep},
		{"home directory unreadable", recorded, local(nil), keep},
		{"no home directory recorded", &owner{Name: "alice", Local: true}, local(&homeMark{Inode: 131, Born: after}), record},
		{"no home directory recorded nor readable", &owner{Name: "alice", Local: true}, local(nil), keep},
		{"account of a directory service", directory, owner{Name: "carol", Home: &homeMark{Inode: 977, Born: after}}, keep},
	}
	for _, c := range cases {
		if got := judge(c.recorded, false, true, c.current); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// A home directory on a file system that hangs costs one timeout: while its
// read is stuck, the others give up at once instead of piling up, and no
// record is erased.
func TestHomeProbeGivesUpOnAStuckFileSystem(t *testing.T) {
	saved := homeTimeout
	homeTimeout = 500 * time.Millisecond
	t.Cleanup(func() { homeTimeout = saved })

	release := make(chan struct{})
	var calls int
	probe := &homeProbe{stat: func(path string) (homeMark, bool) {
		calls++
		if path == "/stuck" {
			<-release
		}
		return homeMark{Inode: 7, Born: 7}, true
	}}
	if mark, ok := probe.mark("/home/alice"); !ok || mark.Inode != 7 {
		t.Fatalf("mark = %+v %v", mark, ok)
	}
	start := time.Now()
	if _, ok := probe.mark("/stuck"); ok {
		t.Fatal("a read that hangs gave a mark")
	}
	if waited := time.Since(start); waited < homeTimeout || waited > 2*time.Second {
		t.Fatalf("the stuck read was given up after %v, want about %v", waited, homeTimeout)
	}
	start = time.Now()
	if _, ok := probe.mark("/home/alice"); ok {
		t.Fatal("a mark was read behind a stuck read")
	}
	if waited := time.Since(start); waited >= homeTimeout {
		t.Fatalf("a read behind a stuck one waited %v, want none", waited)
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := probe.mark("/home/alice"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("marks are not read again once the stuck read returned")
		}
		time.Sleep(time.Millisecond)
	}
	if calls != 3 {
		t.Fatalf("stat called %d times, want 3", calls)
	}
}
