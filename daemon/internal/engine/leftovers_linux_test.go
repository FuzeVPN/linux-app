// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A write interrupted by a power loss leaves a temporary file beside the
// record it was to replace: resume.json holds the secrets of a connection, so
// its copy goes at the next start, as those of the accounts do.
func TestNewRemovesInterruptedWrites(t *testing.T) {
	cfg := DefaultConfig("test")
	cfg.StateDir = filepath.Join(t.TempDir(), "state")
	cfg.RunDir = filepath.Join(t.TempDir(), "run")
	account := filepath.Join(cfg.StateDir, "users", "1000")
	if err := os.MkdirAll(account, 0o700); err != nil {
		t.Fatal(err)
	}
	leftovers := []string{filepath.Join(cfg.StateDir, ".tmp-1234"), filepath.Join(account, ".tmp-5678")}
	kept := filepath.Join(cfg.StateDir, resumeRecord)
	for _, path := range append(leftovers, kept) {
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Only regular files are ours.
	directory := filepath.Join(cfg.StateDir, ".tmp-directory")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg); err != nil {
		t.Fatal(err)
	}
	for _, path := range leftovers {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left (%v)", path, err)
		}
	}
	for _, path := range []string{kept, directory} {
		if _, err := os.Lstat(path); err != nil {
			t.Error(err)
		}
	}
}
