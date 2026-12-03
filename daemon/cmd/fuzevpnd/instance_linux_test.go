// SPDX-License-Identifier: MPL-2.0

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLockInstanceExcludesASecondInstance(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	first, err := lockInstance(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Another open file description, as another process would have.
	if second, err := lockInstance(dir); !errors.Is(err, errAlreadyRunning) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("second lock: %v, want errAlreadyRunning", err)
	}
	if info, err := os.Stat(filepath.Join(dir, instanceLockName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("lock file: %v (%v)", info, err)
	}
	// The kernel drops the lock with the last descriptor, as when the
	// process ends.
	first.Close()
	third, err := lockInstance(dir)
	if err != nil {
		t.Fatalf("lock after the first instance ended: %v", err)
	}
	third.Close()
}

func TestLockInstanceRefusesASymbolicLink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, instanceLockName)); err != nil {
		t.Fatal(err)
	}
	if f, err := lockInstance(dir); err == nil {
		f.Close()
		t.Fatal("lock taken through a symbolic link")
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "keep" {
		t.Fatalf("link target changed: %q (%v)", data, err)
	}
}
