// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A status reads the records through Known: it never starts getent, and
// decides from the last answer it gave, however old.
func TestKnownRecordsNeverAskTheNameService(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the getent stub is a shell script")
	}
	dir := t.TempDir()
	passwd := filepath.Join(dir, "passwd")
	if err := os.WriteFile(passwd, []byte(passwdFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	asked := filepath.Join(dir, "asked")
	getent := filepath.Join(dir, "getent")
	if err := os.WriteFile(getent, []byte("#!/bin/sh\necho >>'"+asked+"'\necho \"carol:x:$2:$2::/home/carol:/bin/sh\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		data, err := os.ReadFile(asked)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return len(data)
	}
	s := newSystemAccounts()
	s.passwd, s.getent = passwd, getent
	root := filepath.Join(dir, "vault")
	open := func(accounts *systemAccounts) *Vault {
		v, err := New(root, func(v *Vault) { v.lookup, v.known = accounts.lookup, accounts.known })
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := open(s)
	for _, uid := range []uint32{1000, 5000} {
		if err := v.WriteJSON(uid, "test.json", "kept"); err != nil {
			t.Fatal(err)
		}
	}
	read := func(v *Vault, uid uint32) (value string, err error) {
		err = v.Known().ReadJSON(uid, "test.json", &value)
		return value, err
	}
	before := count()
	s.mu.Lock()
	old := s.cache[5000]
	old.at = time.Now().Add(-24 * time.Hour)
	s.cache[5000] = old
	s.mu.Unlock()
	for _, uid := range []uint32{1000, 5000} {
		if value, err := read(v, uid); err != nil || value != "kept" {
			t.Fatalf("uid %d: %q, %v", uid, value, err)
		}
	}
	// Another run of the service: the name service has not answered yet.
	next := newSystemAccounts()
	next.passwd, next.getent = passwd, getent
	v = open(next)
	if _, err := read(v, 5000); !errors.Is(err, ErrAccountUnverified) {
		t.Fatalf("account not known yet: %v", err)
	}
	if value, err := read(v, 1000); err != nil || value != "kept" {
		t.Fatalf("local account: %q, %v", value, err)
	}
	if count() != before {
		t.Fatal("getent was started")
	}
	if err := v.Known().ReadJSON(1000, "../5000/test.json", new(string)); err == nil {
		t.Fatal("read the record of another account")
	}
}

// Known never changes the directories, whatever it finds there, and Peek
// does not set a damaged store aside.
func TestKnownRecordsChangeNothing(t *testing.T) {
	root := t.TempDir()
	accounts := newFakeAccounts()
	accounts.set(1000, "alice", true)
	accounts.set(5000, "carol", false)
	v := newTestVault(t, root, accounts)
	s := NewStore(v)
	for _, uid := range []uint32{1000, 5000} {
		if err := s.Write(uid, "theme_mode", "dark"); err != nil {
			t.Fatal(err)
		}
	}
	list := func() string {
		var names []string
		err := filepath.WalkDir(root, func(path string, _ os.DirEntry, err error) error {
			names = append(names, path)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, "\n")
	}
	before := list()
	peek := func(uid uint32, want string, wantErr error) {
		t.Helper()
		value, ok, err := s.Peek(uid, "theme_mode")
		if value != want || ok != (want != "") || !errors.Is(err, wantErr) {
			t.Fatalf("Peek(%d) = %q, %v, %v; want %q, %v", uid, value, ok, err, want, wantErr)
		}
		if after := list(); after != before {
			t.Fatalf("the vault changed:\n%s\n%s", before, after)
		}
	}
	peek(1000, "dark", nil)
	peek(1001, "", nil)
	// The uid of alice went to another account; that of carol does not
	// resolve now.
	accounts.set(1000, "mallory", true)
	peek(1000, "", nil)
	accounts.remove(5000)
	peek(5000, "", ErrAccountUnverified)
	accounts.set(1000, "alice", true)
	if err := os.WriteFile(userPath(root, 1000, storeRecord), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	peek(1000, "", nil)
	if _, _, err := s.Peek(1000, "no_such_key"); !errors.Is(err, ErrKeyNotAllowed) {
		t.Fatalf("unknown key: %v", err)
	}

	// Peek does not wait for a change in progress either.
	defer s.lock(1000)()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = s.Peek(1000, "theme_mode")
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Peek waited for a change in progress")
	}
}
