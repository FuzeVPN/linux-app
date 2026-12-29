// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// runMainEnv makes the test binary behave as fuzevpnd.
	runMainEnv = "FUZEVPND_TEST_MAIN"
	// readOnlyHelperEnv makes TestKillSwitchOnAReadOnlyDisk run in the
	// process that has its own mounts and network.
	readOnlyHelperEnv = "FUZEVPND_TEST_READ_ONLY_HELPER"
)

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// An armed kill switch is applied at boot, and removed by the recovery, on a
// disk mounted read-only: the record is readable and nftables writes nothing
// there. A running service still excludes both.
func TestKillSwitchOnAReadOnlyDisk(t *testing.T) {
	if os.Getenv(readOnlyHelperEnv) == "" {
		if os.Geteuid() != 0 {
			t.Skip("needs root (its own mounts and network)")
		}
		if _, err := exec.LookPath("nft"); err != nil {
			t.Skip("nft is not installed")
		}
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		child := exec.Command(self, "-test.run=^TestKillSwitchOnAReadOnlyDisk$", "-test.v")
		child.Env = append(os.Environ(), readOnlyHelperEnv+"=1")
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS | syscall.CLONE_NEWNET}
		out, err := child.CombinedOutput()
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EINVAL) {
			t.Skipf("no private namespaces: %v", err)
		}
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if strings.Contains(string(out), "--- SKIP") {
			t.Skipf("%s", out)
		}
		return
	}

	const stateDir = "/var/lib/fuzevpn"
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Skipf("private mounts: %v", err)
	}
	for _, dir := range []string{"/var/lib", "/run"} {
		if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "mode=755"); err != nil {
			t.Skipf("tmpfs on %s: %v", dir, err)
		}
	}
	remount := func(flags uintptr) {
		t.Helper()
		if err := unix.Mount("", "/var/lib", "", unix.MS_REMOUNT|flags, ""); err != nil {
			t.Fatal(err)
		}
	}
	// run starts fuzevpnd with args and returns its exit code and messages.
	run := func(args ...string) (int, string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], args...)
		cmd.Env = append(os.Environ(), runMainEnv+"=1")
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil || (err != nil && cmd.ProcessState == nil) {
			t.Fatalf("fuzevpnd %v: %v\n%s", args, err, out)
		}
		return cmd.ProcessState.ExitCode(), string(out)
	}
	expect := func(when string, wantCode int, wantTable bool, args ...string) string {
		t.Helper()
		code, out := run(args...)
		table := exec.Command("nft", "list", "table", "inet", "fuzevpn").Run() == nil
		if code != wantCode || table != wantTable {
			t.Fatalf("%s: fuzevpnd %v exited with %d (table installed: %v), want %d (%v)\n%s", when, args, code, table, wantCode, wantTable, out)
		}
		return out
	}

	if err := os.MkdirAll(filepath.Join(stateDir, "users"), 0o700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(stateDir, "protection.json")
	armed := `{"owner":1000,"protocol":"wireguard","options":{"killSwitch":true,"dnsProtection":true,"webRtcProtection":true}}`
	if err := os.WriteFile(record, []byte(armed), 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := lockInstance(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	lock.Close()
	remount(unix.MS_RDONLY)

	expect("used state directory", 0, true, "--early-boot")
	if out := expect("used state directory", 1, false, "--recover-network"); !strings.Contains(out, "protection.json") {
		t.Fatalf("the record that stays is not reported: %s", out)
	}

	// The lock of a running service excludes them as on a writable disk.
	lock, err = lockInstance(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"--early-boot", "--recover-network"} {
		if out := expect("service running", 1, false, mode); !strings.Contains(out, "systemctl stop fuzevpnd") {
			t.Fatalf("%s beside a running service: %s", mode, out)
		}
	}
	lock.Close()

	// Without a lock file, no instance can hold it.
	remount(0)
	if err := os.Remove(filepath.Join(stateDir, instanceLockName)); err != nil {
		t.Fatal(err)
	}
	remount(unix.MS_RDONLY)
	expect("no lock file", 0, true, "--early-boot")
	expect("no lock file", 1, false, "--recover-network")
	expect("no lock file", 1, false)

	// Records that do not exist are not reported as left behind.
	for _, removed := range []string{record, stateDir} {
		remount(0)
		if err := os.RemoveAll(removed); err != nil {
			t.Fatal(err)
		}
		remount(unix.MS_RDONLY)
		if code, out := run("--recover-network"); code != 0 {
			t.Fatalf("without %s: exit %d, %s", removed, code, out)
		}
	}
}
