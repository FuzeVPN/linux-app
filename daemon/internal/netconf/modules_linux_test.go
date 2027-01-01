// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// moduleTestSetup replaces modprobe by a script that records the module it
// is asked for, then runs body, and /sys/module by an empty directory. It
// returns that directory and a function reading the modules asked for.
func moduleTestSetup(t *testing.T, body string) (sys string, asked func() string) {
	t.Helper()
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$2\" >>" + calls + "\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(dir, "modprobe"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	sys = filepath.Join(dir, "sys")
	if err := os.Mkdir(sys, 0o700); err != nil {
		t.Fatal(err)
	}
	savedPath, savedSys, savedRun := modprobePath, sysModulePath, moduleRun
	savedTimeout, savedWait, savedRetry := moduleLoadTimeout, moduleWaitDelay, moduleRetryDelay
	modprobePath, sysModulePath = filepath.Join(dir, "modprobe"), sys
	moduleLoadTimeout, moduleWaitDelay, moduleRetryDelay = 5*time.Second, 100*time.Millisecond, time.Hour
	moduleTestForget()
	t.Cleanup(func() {
		modprobePath, sysModulePath, moduleRun = savedPath, savedSys, savedRun
		moduleLoadTimeout, moduleWaitDelay, moduleRetryDelay = savedTimeout, savedWait, savedRetry
		moduleTestForget()
	})
	return sys, func() string {
		data, _ := os.ReadFile(calls)
		return strings.Join(strings.Fields(string(data)), " ")
	}
}

// moduleTestForget ends the pause that follows a modprobe out of time.
func moduleTestForget() {
	moduleLoad.Lock()
	moduleLoad.retryAt = time.Time{}
	moduleLoad.Unlock()
}

func TestLoadModuleTriesTheNamesInOrder(t *testing.T) {
	_, asked := moduleTestSetup(t, `[ "$2" = second ] && exit 0; exit 1`)
	if got := LoadModule(context.Background(), "first", "second", "third"); got != "second" {
		t.Fatalf("loaded %q, want second", got)
	}
	if got := asked(); got != "first second" {
		t.Fatalf("modprobe asked for %q, want first second", got)
	}
	if got := LoadModule(context.Background(), "first", "third"); got != "" {
		t.Fatalf("loaded %q where no module loads", got)
	}
}

// F-21: OpenVPN asks for its DCO module at every connection. One the kernel
// already lists needs no modprobe.
func TestLoadModuleRunsNothingForALoadedModule(t *testing.T) {
	sys, asked := moduleTestSetup(t, "exit 0")
	if err := os.Mkdir(filepath.Join(sys, "ovpn_dco_v2"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := LoadModule(context.Background(), "ovpn", "ovpn-dco-v2", "ovpn-dco"); got != "ovpn-dco-v2" {
		t.Fatalf("loaded %q, want ovpn-dco-v2", got)
	}
	if got := asked(); got != "" {
		t.Fatalf("modprobe ran for %q while the module was loaded", got)
	}
}

// F-21: modprobe runs under the engine lock. One that does not return is
// killed after the time all the names have together, the other names are
// not tried, and no modprobe runs for a while: a connection does not pay
// that time again.
func TestLoadModuleGivesUpOnAModprobeThatHangs(t *testing.T) {
	_, asked := moduleTestSetup(t, "exec sleep 30")
	moduleLoadTimeout = time.Second
	start := time.Now()
	if got := LoadModule(context.Background(), "first", "second", "third"); got != "" {
		t.Fatalf("loaded %q from a modprobe that hangs", got)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("waited %v for modprobe, with %v for all the names", elapsed, moduleLoadTimeout)
	}
	if got := asked(); got != "first" {
		t.Fatalf("modprobe asked for %q, want first only", got)
	}
	start = time.Now()
	if got := LoadModule(context.Background(), "first"); got != "" || asked() != "first" || time.Since(start) >= moduleLoadTimeout {
		t.Fatalf("right after a modprobe out of time: loaded %q, asked %q, after %v", got, asked(), time.Since(start))
	}
	// Later, it is tried again.
	moduleTestForget()
	_ = LoadModule(context.Background(), "first")
	if got := asked(); got != "first first" {
		t.Fatalf("after the pause modprobe was asked for %q, want first first", got)
	}
}

// F-21: a request that was cancelled starts no modprobe.
func TestLoadModuleEndsWithItsContext(t *testing.T) {
	_, asked := moduleTestSetup(t, "exit 0")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := LoadModule(ctx, "first"); got != "" || asked() != "" {
		t.Fatalf("cancelled request: loaded %q, modprobe asked for %q", got, asked())
	}
}

// F-21: a modprobe stuck in the kernel does not die when it is killed, and
// waiting for it never returns. It is left behind, and no other modprobe is
// started while it is there.
func TestLoadModuleLeavesAModprobeThatCannotBeKilled(t *testing.T) {
	moduleTestSetup(t, "exit 0")
	moduleLoadTimeout = time.Second
	var runs atomic.Int32
	stuck := make(chan struct{})
	moduleRun = func(*exec.Cmd) error {
		runs.Add(1)
		<-stuck
		return context.DeadlineExceeded
	}
	start := time.Now()
	if got := LoadModule(context.Background(), "first", "second"); got != "" {
		t.Fatalf("loaded %q", got)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("waited %v for a modprobe that cannot be killed", elapsed)
	}
	moduleTestForget()
	if got := LoadModule(context.Background(), "first"); got != "" || runs.Load() != 1 {
		t.Fatalf("with a modprobe left behind: loaded %q, %d runs, want 1", got, runs.Load())
	}
	close(stuck)
	deadline := time.Now().Add(5 * time.Second)
	for {
		moduleLoad.Lock()
		left := moduleLoad.abandoned
		moduleLoad.Unlock()
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the modprobe that ended is still counted")
		}
		time.Sleep(5 * time.Millisecond)
	}
	moduleRun = func(*exec.Cmd) error {
		runs.Add(1)
		return nil
	}
	if got := LoadModule(context.Background(), "first"); got != "first" || runs.Load() != 2 {
		t.Fatalf("once it ended: loaded %q, %d runs, want first and 2", got, runs.Load())
	}
}
