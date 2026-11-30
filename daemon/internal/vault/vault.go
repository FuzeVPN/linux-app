// SPDX-License-Identifier: MPL-2.0

// Package vault keeps small per-account records in root-owned files.
//
// Each local Unix account has its own directory, readable by root only. A
// client can only reach the records of the account it runs under: the daemon
// derives the directory from the connection's peer credentials. This gives the
// Linux client the same boundary as the Windows protected store (another local
// account cannot read the session or the VPN identities).
package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("record not found")

// Vault is the root of the per-user directories.
type Vault struct {
	root string
	mu   sync.Mutex
}

// New returns a vault rooted at dir (normally /var/lib/fuzevpn/users).
func New(root string) (*Vault, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return nil, err
	}
	return &Vault{root: root}, nil
}

func (v *Vault) userDir(uid uint32) (string, error) {
	dir := filepath.Join(v.root, strconv.FormatUint(uint64(uid), 10))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// ReadJSON decodes the named record of uid into out.
func (v *Vault) ReadJSON(uid uint32, name string, out any) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	dir, err := v.userDir(uid)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("damaged record %s: %w", name, err)
	}
	return nil
}

// WriteJSON atomically replaces the named record of uid.
func (v *Vault) WriteJSON(uid uint32, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	dir, err := v.userDir(uid)
	if err != nil {
		return err
	}
	return WriteFileAtomic(filepath.Join(dir, name), data, 0o600)
}

// Delete removes the named record of uid. A missing record is not an error.
func (v *Vault) Delete(uid uint32, name string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	dir, err := v.userDir(uid)
	if err != nil {
		return err
	}
	err = os.Remove(filepath.Join(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// WriteFileAtomic writes data to a temporary file in the same directory,
// flushes it, then renames it over path.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() { _ = os.Remove(name) }
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(name, path); err != nil {
		cleanup()
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
