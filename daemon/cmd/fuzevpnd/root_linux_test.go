// SPDX-License-Identifier: MPL-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/engine"
)

// procWith builds a directory that stands for /proc: "self" exists when
// mounted is true, and "1/root" is a symbolic link to initRoot unless
// initRoot is empty.
func procWith(t *testing.T, mounted bool, initRoot string) string {
	t.Helper()
	proc := t.TempDir()
	if mounted {
		if err := os.Mkdir(filepath.Join(proc, "self"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if initRoot != "" {
		if err := os.Mkdir(filepath.Join(proc, "1"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(initRoot, filepath.Join(proc, "1", "root")); err != nil {
			t.Fatal(err)
		}
	}
	return proc
}

func TestCompareRoots(t *testing.T) {
	root := t.TempDir()
	other := t.TempDir()
	// A link that names itself cannot be followed: the comparison is not
	// possible, whoever runs the test.
	loop := filepath.Join(t.TempDir(), "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		proc string
		want rootKind
	}{
		{"the root directory of PID 1", procWith(t, true, root), systemRoot},
		{"another root directory than PID 1", procWith(t, true, other), foreignRoot},
		{"no /proc", procWith(t, false, ""), bareRoot},
		{"PID 1 hidden by /proc", procWith(t, true, ""), systemRoot},
		{"root directory of PID 1 unreadable", procWith(t, true, loop), systemRoot},
	}
	for _, c := range cases {
		if got := compareRoots(root, c.proc); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	if got := compareRoots(filepath.Join(root, "missing"), procWith(t, true, other)); got != systemRoot {
		t.Errorf("own root directory unreadable: %d, want systemRoot", got)
	}
}

// The process that runs the tests is not in a chroot: the real comparison
// must say so, or the recovery would never remove anything.
func TestRootOfProcessOnTheRunningSystem(t *testing.T) {
	own, err := os.Stat("/")
	if err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat("/proc/1/root")
	if err == nil && !os.SameFile(own, first) {
		t.Skip("the tests run in a chroot")
	}
	if got := rootOfProcess(); got != systemRoot {
		t.Fatalf("rootOfProcess() = %d, want systemRoot", got)
	}
}

// recoveryIn runs the recovery on a state directory that holds a protection
// and a connection to resume, and reports whether the network was reached
// and which records are left.
func recoveryIn(t *testing.T, where rootKind) (status int, reached bool, left []string, stopped bool) {
	t.Helper()
	cfg := engine.Config{StateDir: t.TempDir()}
	// The last one is what an interrupted write of resume.json leaves.
	records := []string{"protection.json", "resume.json", ".tmp-1234"}
	for _, name := range records {
		if err := os.WriteFile(filepath.Join(cfg.StateDir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	real := removeNetworkChanges
	t.Cleanup(func() { removeNetworkChanges = real })
	removeNetworkChanges = func(engine.Config) bool {
		reached = true
		return true
	}
	status = recoverNetwork(cfg, where)
	for _, name := range records {
		if _, err := os.Stat(filepath.Join(cfg.StateDir, name)); err == nil {
			left = append(left, name)
		}
	}
	data, err := os.ReadFile(filepath.Join(cfg.StateDir, "stopped.json"))
	stopped = err == nil && strings.Contains(string(data), `"all":true`)
	return status, reached, left, stopped
}

func TestRecoveryFromAnotherRootLeavesTheNetworkAlone(t *testing.T) {
	for _, where := range []rootKind{foreignRoot, bareRoot} {
		status, reached, left, stopped := recoveryIn(t, where)
		if reached {
			t.Errorf("root kind %d: the recovery reached the network of the running system", where)
		}
		if status != 0 || len(left) != 0 {
			t.Errorf("root kind %d: status %d, records left %v", where, status, left)
		}
		if stopped {
			t.Errorf("root kind %d: stop recorded for a service that does not run here", where)
		}
	}
}

func TestRecoveryOnTheRunningSystemRemovesTheNetworkChanges(t *testing.T) {
	status, reached, left, stopped := recoveryIn(t, systemRoot)
	if !reached {
		t.Error("the recovery did not reach the network")
	}
	if status != 0 || len(left) != 0 {
		t.Errorf("status %d, records left %v", status, left)
	}
	// The connection at startup would otherwise come back with the service.
	if !stopped {
		t.Error("the stop is not recorded")
	}
}

func TestEarlyBootStopsOnlyInAProvenOtherRoot(t *testing.T) {
	for where, want := range map[rootKind]bool{systemRoot: true, bareRoot: true, foreignRoot: false} {
		if got := appliesEarlyBoot(where); got != want {
			t.Errorf("root kind %d: applies = %v, want %v", where, got, want)
		}
	}
}
