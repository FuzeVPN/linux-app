// SPDX-License-Identifier: MPL-2.0

package main

import (
	"errors"
	"os"
	"path/filepath"
)

// rootKind says whether this process shares the root directory of the
// running system. The state of fuzevpnd (protection, connection to resume,
// instance lock) lives under that directory, while the interfaces, routes
// and firewall tables belong to the network namespace, which a chroot keeps
// sharing with the running system: started from another root directory (a
// package removed with dpkg --root or dnf --installroot, an image build, a
// rescue shell), fuzevpnd would apply the state of one system to the network
// of another, past the instance lock of the service that runs there.
type rootKind int

const (
	// systemRoot is the root directory of PID 1, or one that could not be
	// compared with it.
	systemRoot rootKind = iota
	// foreignRoot is another root directory than that of PID 1.
	foreignRoot
	// bareRoot has no /proc at all, which only happens in such a directory:
	// PID 1 mounts /proc before it starts anything.
	bareRoot
)

// rootOfProcess compares the root directory of this process with that of
// PID 1, as systemd does to detect a chroot.
func rootOfProcess() rootKind { return compareRoots("/", "/proc") }

func compareRoots(root, proc string) rootKind {
	own, err := os.Stat(root)
	if err != nil {
		return systemRoot
	}
	first, err := os.Stat(filepath.Join(proc, "1", "root"))
	if errors.Is(err, os.ErrNotExist) {
		// A /proc that hides the other processes (hidepid, ProtectProc)
		// still shows this one.
		if _, selfErr := os.Lstat(filepath.Join(proc, "self")); errors.Is(selfErr, os.ErrNotExist) {
			return bareRoot
		}
		return systemRoot
	}
	if err != nil {
		// Not allowed to read it (no CAP_SYS_PTRACE in a sandbox).
		return systemRoot
	}
	if os.SameFile(own, first) {
		return systemRoot
	}
	return foreignRoot
}

// appliesEarlyBoot reports whether --early-boot applies the kill switch from
// a root directory of kind where. Only a proven other root directory stops
// it: an armed kill switch is applied whenever the comparison is not
// possible.
func appliesEarlyBoot(where rootKind) bool { return where != foreignRoot }
