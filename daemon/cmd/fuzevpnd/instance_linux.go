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
func lockInstance(stateDir string) (*os.File, error) {
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(stateDir, instanceLockName)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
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
