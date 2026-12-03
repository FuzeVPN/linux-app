// SPDX-License-Identifier: MPL-2.0

//go:build unix

package vault

import (
	"os"
	"path/filepath"
	"testing"
)

// F107: the records of an account are readable by root only. The root of
// the vault is brought back to 0700 even when it exists with wider rights
// (an older version, an administrator), each account directory is 0700 and
// each record 0600.
func TestVaultModes(t *testing.T) {
	root := filepath.Join(t.TempDir(), "users")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	// Mkdir is subject to the umask: make sure the vault starts wider.
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := newTestStore(t, root, 1000).Write(1000, "access_token", "t"); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		path string
		want os.FileMode
	}{
		{root, 0o700},
		{filepath.Join(root, "1000"), 0o700},
		{userPath(root, 1000, storeRecord), 0o600},
		{userPath(root, 1000, ownerRecord), 0o600},
	} {
		info, err := os.Stat(check.path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != check.want {
			t.Errorf("%s has mode %v, want %v", check.path, got, check.want)
		}
	}
}
