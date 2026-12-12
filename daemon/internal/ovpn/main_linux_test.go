// SPDX-License-Identifier: MPL-2.0

package ovpn

import (
	"os"
	"runtime"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// TestMain gives the tests a program that can confine OpenVPN when it is
// linked with cgo, as the race detector requires. Such a program cannot set
// no_new_privs on all its threads (syscall.AllThreadsSyscall6 answers
// ENOTSUP), so it would confine nothing and the tests of the confinement
// would never run under the detector. It executes itself again with the
// flag set on the thread that calls execve: the new program holds it on
// every thread, as the service does under NoNewPrivileges= of its unit. The
// service itself is built without cgo.
func TestMain(m *testing.M) {
	if cannotSetNoNewPrivileges() {
		runtime.LockOSThread()
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err == nil {
			if self, err := os.Executable(); err == nil {
				// Returns only when it failed: the tests then run as they
				// are and say what they could not do.
				_ = syscall.Exec(self, os.Args, os.Environ())
			}
		}
		runtime.UnlockOSThread()
	}
	os.Exit(m.Run())
}

// cannotSetNoNewPrivileges reports whether this program lacks no_new_privs
// and has no way to set it on all its threads.
func cannotSetNoNewPrivileges() bool {
	if set, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || set == 1 {
		return false
	}
	_, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0, 0)
	return errno == syscall.ENOTSUP
}
