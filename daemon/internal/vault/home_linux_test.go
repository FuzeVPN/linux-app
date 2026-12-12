// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
	// Linux can stamp a new directory with the previous filesystem clock
	// tick, even after a short sleep on a busy VM. Wait for a later tick
	// on this filesystem before creating the replacement under test.
	deadline := time.Now().Add(2 * time.Second)
	for {
		probe, err := os.MkdirTemp(root, "tick-")
		if err != nil {
			t.Fatal(err)
		}
		mark, ok := statHome(probe)
		if ok && mark.Born > since {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("filesystem timestamp did not advance beyond %d", since)
		}
		time.Sleep(10 * time.Millisecond)
	}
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
