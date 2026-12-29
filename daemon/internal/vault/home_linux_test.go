// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// waitPast returns once a directory created in root is born after since.
// Linux can stamp a new directory with the previous filesystem clock tick,
// even after a short sleep on a busy VM.
func waitPast(t *testing.T, root string, since int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		probe, err := os.MkdirTemp(root, "tick-")
		if err != nil {
			t.Fatal(err)
		}
		mark, ok := statHome(probe)
		if ok && mark.Born > since {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("filesystem timestamp did not advance beyond %d", since)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// statHome on real directories: a directory removed and created again under
// the same name has another mark, born later; a file, a missing path and a
// symbolic link to a directory are handled.
func TestStatHome(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	first, ok := statHome(home)
	if !ok {
		t.Skip("this file system records no creation time")
	}
	if again, ok := statHome(home); !ok || again != first {
		t.Fatalf("the mark of a directory changed: %+v then %+v", first, again)
	}
	if err := os.WriteFile(filepath.Join(home, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if again, ok := statHome(home); !ok || again != first {
		t.Fatalf("writing into a directory changed its mark: %+v then %+v", first, again)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	if linked, ok := statHome(link); !ok || linked != first {
		t.Fatalf("a link to the directory: %+v %v, want %+v", linked, ok, first)
	}
	if _, ok := statHome(filepath.Join(home, "file")); ok {
		t.Fatal("a file was marked as a home directory")
	}
	if _, ok := statHome(filepath.Join(root, "missing")); ok {
		t.Fatal("a missing directory was marked")
	}

	since := time.Now().UnixNano()
	waitPast(t, root, since)
	if err := os.RemoveAll(home); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	second, ok := statHome(home)
	if !ok || second == first || second.Born <= since || first.Born >= since {
		t.Fatalf("a directory created again: %+v (first %+v, removed after %d)", second, first, since)
	}
}

// A local account removed with its home directory, then created again with
// the same name and uid, read through the real account and home directory
// lookups: it gets neither the session nor the keys of the old one, on its
// first request as at the start of the service. The records come from a
// service that saw no home directory: the first access that sees it records
// it. tools/unit-sandbox-test.sh runs this test under the directives of
// fuzevpnd.service, with FUZEVPN_TEST_HOMES naming a directory of /home: it
// fails if the unit hides the home directories.
func TestRecreatedAccountOnDisk(t *testing.T) {
	homes := os.Getenv("FUZEVPN_TEST_HOMES")
	if homes == "" {
		homes = t.TempDir()
		if _, ok := statHome(homes); !ok {
			t.Skip("this file system records no creation time")
		}
	}
	for name, atStart := range map[string]bool{"first request": false, "start of the service": true} {
		t.Run(name, func(t *testing.T) {
			home, err := os.MkdirTemp(homes, "alice-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(home)
			accounts := newSystemAccounts()
			accounts.passwd = filepath.Join(t.TempDir(), "passwd")
			line := fmt.Sprintf("alice:x:1001:1001::%s:/bin/sh\n", home)
			if err := os.WriteFile(accounts.passwd, []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			start := func() *Vault {
				v, err := New(root, WithAccountLookup(accounts.lookup))
				if err != nil {
					t.Fatal(err)
				}
				return v
			}

			blind := start()
			blind.home = func(string) (homeMark, bool) { return homeMark{}, false }
			writeAliceRecords(t, blind)

			v := start()
			v.PurgeRemovedAccounts()
			recorded, err := readOwner(v.dir(1001))
			if err != nil || recorded == nil || recorded.Home == nil {
				t.Fatalf("the home directory %s is not recorded: %+v %v", home, recorded, err)
			}
			if !readsAliceRecords(t, v) {
				t.Fatal("the account must read its own records")
			}

			waitPast(t, homes, recorded.Since)
			if err := os.RemoveAll(home); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(home, 0o700); err != nil {
				t.Fatal(err)
			}
			if atStart {
				v = start()
				v.PurgeRemovedAccounts()
			} else if readsAliceRecords(t, v) {
				t.Fatal("the new account reads the session and the key of the removed one")
			}
			if exists(t, userPath(root, 1001, storeRecord)) || exists(t, userPath(root, 1001, "wireguard.json")) {
				t.Fatal("the records of the removed account must be erased from the disk")
			}
		})
	}
}
