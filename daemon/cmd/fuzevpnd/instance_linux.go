// SPDX-License-Identifier: MPL-2.0

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// instanceLockName is the lock file every mode of fuzevpnd holds while it
// runs. It lives in the state directory, which systemd keeps between runs
// (the runtime directory is removed when the service stops, and a lock on a
// file that has been unlinked would no longer exclude anybody).
const instanceLockName = "fuzevpnd.lock"

// errAlreadyRunning is returned when another fuzevpnd holds the lock.
var errAlreadyRunning = errors.New("another fuzevpnd is running")

// errNoInstance is returned when the lock file does not exist and cannot be
// created, because the state directory is on a read-only file system: no
// fuzevpnd holds it.
var errNoInstance = errors.New("the state directory is read-only and no fuzevpnd has used it")

// instanceLock keeps the lock file open, and so the lock held, for the life
// of the process. A file nobody references may be closed by the garbage
// collector, which would release the lock.
var instanceLock *os.File

// lockInstance takes the exclusive instance lock in stateDir, without
// waiting. Two instances must never run together: each starts by removing
// the interfaces, routes and firewall table it finds, which belong to the
// other one, and the recovery mode undoes what a running service would put
// back within seconds. The kernel releases the lock when the process ends,
// however it ends.
//
// On a file system mounted read-only (a disk error, a root that was not
// remounted), the file is locked as it is, which excludes the same
// instances: the kill switch and its recovery must not depend on the disk.
func lockInstance(stateDir string) (*os.File, error) {
	path := filepath.Join(stateDir, instanceLockName)
	err := os.MkdirAll(stateDir, 0o755)
	var f *os.File
	if err == nil {
		f, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	}
	if errors.Is(err, unix.EROFS) {
		f, err = os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, os.ErrNotExist) {
			err = errNoInstance
		}
	}
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w (lock held on %s)", errAlreadyRunning, path)
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return f, nil
}
