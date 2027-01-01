// SPDX-License-Identifier: MPL-2.0

package ovpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
)

// F-03: OpenVPN parses what the server of any authorized account sends. It
// runs under its own account with CAP_NET_ADMIN only, never as root, as soon
// as the account exists and the service can start and stop such a process.

// testAccount is an account that exists nowhere: a uid and gid no process of
// the computer runs under.
var testAccount = Account{UID: 61999, GID: 61998}

func TestLookupAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd")
	content := strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"# a comment",
		"",
		"fuzevpn-openvpn-old:x:500:500::/nonexistent:/usr/sbin/nologin",
		"fuzevpn-openvpn:x:61999:61998::/nonexistent:/usr/sbin/nologin",
		"fuzevpn-openvpn:x:1:1::/nonexistent:/usr/sbin/nologin",
		"zero:x:0:77::/:/bin/sh",
		"zerogroup:x:77:0::/:/bin/sh",
		"text:x:abc:5::/:/bin/sh",
		"negative:x:-5:5::/:/bin/sh",
		"large:x:4294967296:5::/:/bin/sh",
		"short:x:5",
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	account, err := lookupAccount(path, AccountName)
	if err != nil || *account != testAccount {
		t.Fatalf("account: %+v, %v; want %+v", account, err, testAccount)
	}
	for _, name := range []string{"root", "zero", "zerogroup", "text", "negative", "large", "short", "absent", "fuzevpn", ""} {
		if account, err := lookupAccount(path, name); err == nil {
			t.Errorf("account %q: %+v, want an error", name, account)
		}
	}
	if _, err := lookupAccount(filepath.Join(t.TempDir(), "absent"), AccountName); err == nil {
		t.Error("a missing passwd file gave an account")
	}
	// Every process of the uid is killed around each session: the uid of
	// another account is never taken, wherever that account is listed and
	// however its uid is written.
	for _, other := range []string{"games:x:61999:5::/:/bin/sh", "games:x:061999:5::/:/bin/sh"} {
		for _, lines := range [][]string{
			{other, "fuzevpn-openvpn:x:61999:61998::/nonexistent:/usr/sbin/nologin"},
			{"fuzevpn-openvpn:x:61999:61998::/nonexistent:/usr/sbin/nologin", other},
		} {
			if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if account, err := lookupAccount(path, AccountName); err == nil || !strings.Contains(err.Error(), "shares its uid") {
				t.Errorf("%v: %+v, %v; want a refusal", lines, account, err)
			}
		}
	}
}

// withConfinement gives the service a passwd file that holds the account of
// OpenVPN, and the capabilities held.
func withConfinement(t *testing.T, passwd string, held func() (uint64, error)) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(path, []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	previousFile, previousCapabilities, previous := accountPasswdFile, effectiveCapabilities, confinement
	accountPasswdFile, confinement = path, systemConfinement
	if held != nil {
		effectiveCapabilities = held
	}
	t.Cleanup(func() {
		accountPasswdFile, effectiveCapabilities, confinement = previousFile, previousCapabilities, previous
	})
}

// modeFile creates a file of the test with the given mode.
func modeFile(t *testing.T, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, nil, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReachable(t *testing.T) {
	own := Account{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}
	other := Account{UID: own.UID + 1, GID: own.GID + 1}
	sameGroup := Account{UID: own.UID + 1, GID: own.GID}
	for _, c := range []struct {
		mode    os.FileMode
		account Account
		want    uint32
		ok      bool
	}{
		{0o666, other, 6, true},
		{0o660, other, 6, false},
		{0o664, other, 6, false},
		{0o600, other, 6, false},
		{0o660, sameGroup, 6, true},
		{0o606, sameGroup, 6, false},
		{0o640, sameGroup, 6, false},
		{0o600, own, 6, true},
		{0o066, own, 6, false},
		{0o755, other, 5, true},
		{0o750, other, 5, false},
		{0o750, sameGroup, 5, true},
		{0o700, own, 5, true},
		{0o754, other, 5, false},
	} {
		if got := reachable(modeFile(t, c.mode), &c.account, c.want); got != c.ok {
			t.Errorf("mode %o, account %+v (file of %+v), bits %o: %v, want %v", c.mode, c.account, own, c.want, got, c.ok)
		}
	}
	// What cannot be examined decides nothing.
	if !reachable(filepath.Join(t.TempDir(), "absent"), &other, 6) {
		t.Error("a missing file is reported unreachable")
	}
}

// On a system where the account could not open /dev/net/tun or run OpenVPN,
// which root can, OpenVPN is not confined rather than broken.
func TestConfinementNeedsTheDeviceAndTheProgram(t *testing.T) {
	var all uint64
	for _, capability := range confinementCapabilities {
		all |= 1 << capability.bit
	}
	withConfinement(t, testPasswd, func() (uint64, error) { return all, nil })
	previousDevice, previousPaths := tunDevicePath, openvpnPaths
	t.Cleanup(func() { tunDevicePath, openvpnPaths = previousDevice, previousPaths })

	tunDevicePath, openvpnPaths = modeFile(t, 0o666), []string{modeFile(t, 0o755)}
	if account, reason := confinement(); account == nil {
		t.Fatalf("device and program for everyone: %q", reason)
	}
	tunDevicePath = modeFile(t, 0o600)
	if account, reason := confinement(); account != nil || !strings.Contains(reason, tunDevicePath) {
		t.Errorf("device for its owner only: %+v, %q", account, reason)
	}
	// A program the account may read but not run, then one it may not
	// even read.
	for _, mode := range []os.FileMode{0o754, 0o750} {
		tunDevicePath, openvpnPaths = modeFile(t, 0o666), []string{modeFile(t, mode)}
		if account, reason := confinement(); account != nil || !strings.Contains(reason, openvpnPaths[0]) {
			t.Errorf("program of mode %o: %+v, %q", mode, account, reason)
		}
	}
	// A device the account may read but not write.
	tunDevicePath, openvpnPaths = modeFile(t, 0o664), []string{modeFile(t, 0o755)}
	if account, reason := confinement(); account != nil || !strings.Contains(reason, tunDevicePath) {
		t.Errorf("read-only device: %+v, %q", account, reason)
	}
	// Without a device (DCO only, module not loaded yet) or without
	// OpenVPN, nothing is decided here.
	tunDevicePath, openvpnPaths = filepath.Join(t.TempDir(), "absent"), []string{filepath.Join(t.TempDir(), "absent")}
	if account, reason := confinement(); account == nil {
		t.Errorf("no device, no program: %q", reason)
	}
}

var testPasswd = fmt.Sprintf("root:x:0:0::/root:/bin/sh\n%s:x:%d:%d::/nonexistent:/usr/sbin/nologin\n", AccountName, testAccount.UID, testAccount.GID)

func TestConfinementNeedsTheAccountAndTheCapabilities(t *testing.T) {
	var all uint64
	for _, capability := range confinementCapabilities {
		all |= 1 << capability.bit
	}
	held := all
	withConfinement(t, testPasswd, func() (uint64, error) { return held, nil })
	previousDevice, previousPaths := tunDevicePath, openvpnPaths
	t.Cleanup(func() { tunDevicePath, openvpnPaths = previousDevice, previousPaths })
	tunDevicePath, openvpnPaths = modeFile(t, 0o666), []string{modeFile(t, 0o755)}
	if account, reason := confinement(); account == nil || *account != testAccount || reason != "" {
		t.Fatalf("with the account and the capabilities: %+v, %q", account, reason)
	}
	// Without the capability to signal it, a process of another account
	// could no longer be stopped; without the others it cannot start.
	want := map[string]bool{"CAP_SETUID": true, "CAP_SETGID": true, "CAP_KILL": true, "CAP_CHOWN": true, "CAP_FOWNER": true, "CAP_DAC_OVERRIDE": true, "CAP_NET_ADMIN": true}
	if len(confinementCapabilities) != len(want) {
		t.Fatalf("capabilities needed: %+v", confinementCapabilities)
	}
	for _, capability := range confinementCapabilities {
		if !want[capability.name] {
			t.Fatalf("unexpected capability %s", capability.name)
		}
		held = all &^ (1 << capability.bit)
		account, reason := confinement()
		if account != nil || !strings.Contains(reason, capability.name) {
			t.Errorf("without %s: %+v, %q", capability.name, account, reason)
		}
	}
	for name, bit := range map[string]uint{"CAP_SETUID": unix.CAP_SETUID, "CAP_SETGID": unix.CAP_SETGID, "CAP_KILL": unix.CAP_KILL, "CAP_CHOWN": unix.CAP_CHOWN, "CAP_FOWNER": unix.CAP_FOWNER, "CAP_DAC_OVERRIDE": unix.CAP_DAC_OVERRIDE, "CAP_NET_ADMIN": unix.CAP_NET_ADMIN} {
		held = all &^ (1 << bit)
		if account, reason := confinement(); account != nil || !strings.Contains(reason, name) {
			t.Errorf("without bit %d (%s): %+v, %q", bit, name, account, reason)
		}
	}
	held = all
	// OpenVPN is confined only once it can gain nothing from a setuid
	// program: no_new_privs is set, and inherited.
	previousPrivileges := noNewPrivileges
	t.Cleanup(func() { noNewPrivileges = previousPrivileges })
	noNewPrivileges = func() error { return syscall.EPERM }
	if account, reason := confinement(); account != nil || !strings.Contains(reason, "no_new_privs") {
		t.Errorf("without no_new_privs: %+v, %q", account, reason)
	}
	noNewPrivileges = previousPrivileges
	if account, reason := confinement(); account == nil {
		t.Fatalf("with no_new_privs: %q", reason)
	}
	if set, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || set != 1 {
		t.Errorf("no_new_privs of the service: %d, %v", set, err)
	}
	effectiveCapabilities = func() (uint64, error) { return 0, syscall.EPERM }
	if account, reason := confinement(); account != nil || reason == "" {
		t.Errorf("capabilities unknown: %+v, %q", account, reason)
	}
	effectiveCapabilities = func() (uint64, error) { return all, nil }
	if err := os.WriteFile(accountPasswdFile, []byte("root:x:0:0::/root:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if account, reason := confinement(); account != nil || !strings.Contains(reason, AccountName) {
		t.Errorf("without the account: %+v, %q", account, reason)
	}
}

func TestEffectiveCapabilitiesAreThoseOfTheProcess(t *testing.T) {
	held, err := readEffectiveCapabilities()
	if err != nil {
		t.Fatal(err)
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skip("no /proc")
	}
	m := regexp.MustCompile(`(?m)^CapEff:\s*([0-9a-f]+)$`).FindSubmatch(status)
	if m == nil || fmt.Sprintf("%016x", held) != string(m[1]) {
		t.Fatalf("effective capabilities %016x, /proc says %s", held, m)
	}
}

// The profile is written in a directory that a taken-over OpenVPN may write
// to: never through a link it left there, never over an existing file.
func TestProfileIsNeverWrittenThroughALink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "profile.conf")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := writeProfile(link, "secret", nil); err == nil {
		t.Error("the profile was written through a link")
	}
	if err := writeProfile(target, "secret", nil); err == nil {
		t.Error("the profile replaced an existing file")
	}
	if data, _ := os.ReadFile(target); string(data) != "untouched" {
		t.Fatalf("the file behind the link now holds %q", data)
	}
	dangling := filepath.Join(dir, "dangling.conf")
	if err := os.Symlink(filepath.Join(dir, "created"), dangling); err != nil {
		t.Fatal(err)
	}
	if err := writeProfile(dangling, "secret", nil); err == nil {
		t.Error("the profile was created through a dangling link")
	}
	if _, err := os.Lstat(filepath.Join(dir, "created")); err == nil {
		t.Fatal("a file was created behind the link")
	}
	path := filepath.Join(dir, "new.conf")
	if err := writeProfile(path, "secret", nil); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("profile: %v, %v", info, err)
	}
	if data, _ := os.ReadFile(path); string(data) != "secret" {
		t.Fatalf("profile content %q", data)
	}
}

func TestRunDirIsNeverALink(t *testing.T) {
	dir := t.TempDir()
	elsewhere := filepath.Join(dir, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	// Mkdir is subject to the umask (0077 under some test runners): the
	// check below needs the mode it set.
	if err := os.Chmod(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "openvpn")
	if err := os.Symlink(elsewhere, link); err != nil {
		t.Fatal(err)
	}
	if err := prepareRunDir(link, nil); err == nil {
		t.Error("a link was accepted as the run directory")
	}
	if info, _ := os.Stat(elsewhere); info == nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("the directory behind the link was changed: %v", info)
	}
}

// traversableDir returns a directory for the test that any account may
// traverse, in the same place as t.TempDir. That one is below a directory
// closed to the other accounts, which the test would have to open.
func traversableDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.Getenv("GOTMPDIR"), "fuzevpn-ovpn-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	if err := os.Chmod(dir, 0o711); err != nil {
		t.Fatal(err)
	}
	return dir
}

// fakeOpenVPN installs a program in place of OpenVPN that writes who it runs
// as in the file "report" of the directory of its profile, then fails as
// OpenVPN does on a profile it refuses. Any account may traverse its
// directory.
func fakeOpenVPN(t *testing.T) (runDir string) {
	t.Helper()
	dir := traversableDir(t)
	// It also counts the processes of its account, itself included but not
	// those already killed, and leaves a process behind, which keeps its
	// output open, when the file "leave" is next to it.
	script := `#!/bin/sh
dir=$(dirname "$2")
{
	echo "id=$(id -u):$(id -g) groups=$(id -G)"
	grep -E '^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapAmb|NoNewPrivs):' /proc/self/status
	echo "profile=$(cat "$2") owner=$(stat -c '%u:%g mode=%a' "$2")"
	processes=0
	for status in /proc/[0-9]*/status; do
		if ! grep -q "^State:[[:space:]]*Z" "$status" 2>/dev/null &&
			grep -q "^Uid:[[:space:]]*$(id -u)[[:space:]]" "$status" 2>/dev/null; then
			processes=$((processes + 1))
		fi
	done
	echo "processes=$processes"
} >"$dir/report" 2>&1
if [ -e "$(dirname "$0")/leave" ]; then
	sleep 300 &
	echo $! >"$(dirname "$0")/left"
fi
if [ -e "$(dirname "$0")/stay" ]; then
	exec sleep 20
fi
echo "Options error: test profile"
exit 1
`
	binary := filepath.Join(dir, "openvpn")
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(binary, 0o755); err != nil {
		t.Fatal(err)
	}
	previous := openvpnPaths
	openvpnPaths = []string{binary}
	t.Cleanup(func() { openvpnPaths = previous })
	// As /run/fuzevpn, which every account may traverse.
	if err := os.Mkdir(filepath.Join(dir, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "run", "openvpn")
}

// The folders above the temporary directory of a test can be those of the
// system, as /var/tmp when GOTMPDIR is in it: run as root, a test that changes
// their modes closes them to every other account.
func TestFakeOpenVPNKeepsTheModesOfTheFoldersAbove(t *testing.T) {
	above := filepath.Join(t.TempDir(), "above")
	if err := os.Mkdir(above, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOTMPDIR", above)
	before, err := os.Stat(above)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("program", func(t *testing.T) {
		if runDir := fakeOpenVPN(t); !strings.HasPrefix(runDir, above+"/") {
			t.Errorf("run directory %s, want it below %s", runDir, above)
		}
	})
	after, err := os.Stat(above)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode() != before.Mode() {
		t.Fatalf("folder above the test: %v, want %v", after.Mode(), before.Mode())
	}
}

// leaveBehind makes the program of fakeOpenVPN leave a process behind, and
// ends that process with the test.
func leaveBehind(t *testing.T, runDir string) {
	t.Helper()
	dir := filepath.Dir(filepath.Dir(runDir))
	// The program writes the number of the process next to itself.
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "leave"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		data, err := os.ReadFile(filepath.Join(dir, "left"))
		if err != nil {
			return
		}
		var pid int
		if _, err := fmt.Sscan(string(data), &pid); err == nil && pid > 1 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
}

// startFake starts the program of fakeOpenVPN and returns its report.
func startFake(t *testing.T, runDir string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	proc, err := Start(ctx, runDir, "test-profile", filepath.Join(runDir, "management.sock"))
	if err == nil {
		proc.Kill()
		t.Fatal("the program that stands for OpenVPN was taken for a running OpenVPN")
	}
	report, readErr := os.ReadFile(filepath.Join(runDir, "report"))
	if readErr != nil {
		t.Fatalf("no report (start: %v): %v", err, readErr)
	}
	if left, _ := filepath.Glob(filepath.Join(runDir, "profile-*")); len(left) != 0 {
		t.Errorf("profile left behind: %v", left)
	}
	return string(report)
}

func statusField(report, name string) string {
	m := regexp.MustCompile(`(?m)^` + name + `:[ \t]*(.*?)[ \t]*$`).FindStringSubmatch(report)
	if m == nil {
		return "<absent>"
	}
	return strings.Join(strings.Fields(m[1]), " ")
}

// ownNetworkNamespace reports whether the test has a network namespace of
// its own, where it may create and delete interfaces and rules: one that is
// not that of PID 1 or, where the namespace of PID 1 cannot be read (inside
// a sandbox without CAP_SYS_PTRACE), one that holds nothing but loopback
// interfaces.
func ownNetworkNamespace() bool {
	self, selfErr := os.Readlink("/proc/self/ns/net")
	if selfErr != nil {
		return false
	}
	host, hostErr := os.Readlink("/proc/1/ns/net")
	if hostErr == nil {
		return self != host
	}
	if !errors.Is(hostErr, os.ErrPermission) {
		return false
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, i := range interfaces {
		if i.Flags&net.FlagLoopback == 0 {
			return false
		}
	}
	return true
}

func TestOpenVPNStartsUnderItsAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the service starts OpenVPN under another account")
	}
	if !ownNetworkNamespace() {
		t.Skip("refusing to touch the host network: run in a network namespace of its own (unshare -n)")
	}
	runDir := fakeOpenVPN(t)
	withConfinement(t, testPasswd, nil)
	if account, reason := confinement(); account == nil {
		t.Skipf("this root cannot confine a process: %s", reason)
	}
	report := startFake(t, runDir)
	uid, gid := fmt.Sprint(testAccount.UID), fmt.Sprint(testAccount.GID)
	// Real, effective, saved and file system ids: nothing of root is left.
	four := func(id string) string { return strings.Join([]string{id, id, id, id}, " ") }
	for name, want := range map[string]string{
		"Uid":    four(uid),
		"Gid":    four(gid),
		"Groups": "",
		// CAP_NET_ADMIN (bit 12) and nothing else.
		"CapInh": "0000000000001000",
		"CapPrm": "0000000000001000",
		"CapEff": "0000000000001000",
		"CapAmb": "0000000000001000",
		// Nothing more to gain from a setuid program.
		"NoNewPrivs": "1",
	} {
		if got := statusField(report, name); got != want {
			t.Errorf("%s: %q, want %q\n%s", name, got, want, report)
		}
	}
	if !strings.Contains(report, "id="+uid+":"+gid+" groups="+gid+"\n") {
		t.Errorf("identity of the process:\n%s", report)
	}
	// The account reads its profile, which no one else can, and writes in
	// its directory (the report).
	if !strings.Contains(report, "profile=test-profile owner="+uid+":"+gid+" mode=600\n") {
		t.Errorf("profile seen by the process:\n%s", report)
	}
	info, err := os.Lstat(runDir)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm() != 0o700 || stat.Uid != testAccount.UID || stat.Gid != testAccount.GID {
		t.Errorf("run directory: mode %o, owner %d:%d", info.Mode().Perm(), stat.Uid, stat.Gid)
	}

	// The same directory goes back to the service when OpenVPN cannot be
	// confined, and OpenVPN then runs as before, under the account of the
	// service.
	if err := os.Remove(filepath.Join(runDir, "report")); err != nil {
		t.Fatal(err)
	}
	confinement = func() (*Account, string) { return nil, "test" }
	report = startFake(t, runDir)
	if got := statusField(report, "Uid"); got != four("0") {
		t.Errorf("without confinement, Uid: %q\n%s", got, report)
	}
	info, err = os.Lstat(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if stat := info.Sys().(*syscall.Stat_t); info.Mode().Perm() != 0o700 || stat.Uid != 0 {
		t.Errorf("run directory without confinement: mode %o, owner %d", info.Mode().Perm(), stat.Uid)
	}
}

// An OpenVPN that a server took over may leave a process that keeps its
// output open: its end is then never seen. Stop says so, and the interface
// is removed all the same.
func TestStopRemovesTheInterfaceWhenTheEndIsNotSeen(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, in a network namespace of its own (unshare -n)")
	}
	if !ownNetworkNamespace() {
		t.Skip("refusing to change the host network: run in a network namespace of its own (unshare -n)")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("ip is not installed")
	}
	if out, err := exec.Command("ip", "link", "add", InterfaceName, "type", "dummy").CombinedOutput(); err != nil {
		t.Fatalf("interface: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = netconf.DeleteLink(InterfaceName) })
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	previous := stopKillWait
	stopKillWait = 50 * time.Millisecond
	t.Cleanup(func() { stopKillWait = previous })
	// done is never closed: the end of the process is not seen.
	p := &Process{cmd: cmd, done: make(chan struct{}), stateChanged: make(chan struct{})}
	var failure *Failure
	if err := p.Stop(50 * time.Millisecond); !errors.As(err, &failure) || failure.Code != "openvpn_stop_timeout" {
		t.Fatalf("stop: %v, want openvpn_stop_timeout", err)
	}
	if _, err := net.InterfaceByName(InterfaceName); err == nil {
		t.Fatal("the interface is still there")
	}
}

// Without its account, or without the capabilities to confine it, OpenVPN
// still starts: under the account of the service, as before.
func TestOpenVPNKeepsTheServiceAccountWhenItCannotBeConfined(t *testing.T) {
	if os.Geteuid() == 0 && !ownNetworkNamespace() {
		t.Skip("refusing to touch the host network: run in a network namespace of its own (unshare -n)")
	}
	runDir := fakeOpenVPN(t)
	// No account in the passwd file.
	withConfinement(t, "root:x:0:0::/root:/bin/sh\n", nil)
	report := startFake(t, runDir)
	own := fmt.Sprint(os.Geteuid())
	if got := statusField(report, "Uid"); got != strings.Join([]string{own, own, own, own}, " ") {
		t.Errorf("Uid: %q, want those of the caller (%s)\n%s", got, own, report)
	}
	if !strings.Contains(report, "profile=test-profile owner="+own+":") || !strings.Contains(report, " mode=600\n") {
		t.Errorf("profile seen by the process:\n%s", report)
	}
}

func TestStatusRunsAs(t *testing.T) {
	status := "Name:\tsleep\nState:\tS (sleeping)\nPid:\t61999\nUid:\t1000\t1001\t1002\t1003\nGid:\t61999\t61999\t61999\t61999\n"
	for uid, want := range map[uint32]bool{1000: true, 1001: true, 1002: true, 1003: true, 100: false, 61999: false, 0: false} {
		if got := statusRunsAs(status, uid); got != want {
			t.Errorf("uid %d: %v, want %v", uid, got, want)
		}
	}
	if statusRunsAs("Name:\tx\n", 0) || statusRunsAs("", 0) {
		t.Error("a status without user ids matched")
	}
}

func TestRunsAs(t *testing.T) {
	own := uint32(os.Getuid())
	if !runsAs(os.Getpid(), own) {
		t.Error("the test does not run as its own uid")
	}
	if runsAs(os.Getpid(), own+1) {
		t.Error("the test runs as another uid")
	}
	// A process that has ended and waits for its parent runs nothing.
	cmd := exec.Command("true")
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("true: %v", err)
	}
	// Its output is closed once it has ended.
	_, _ = output.Read(make([]byte, 1))
	deadline := time.Now().Add(5 * time.Second)
	for runsAs(cmd.Process.Pid, own) {
		if time.Now().After(deadline) {
			t.Fatal("a process that has ended still counts as running")
		}
		time.Sleep(time.Millisecond)
	}
	_ = cmd.Wait()
	if runsAs(cmd.Process.Pid, own) {
		t.Error("a process that is gone counts as running")
	}
}

// The uid of the account may also be that of a program in a container: only the
// processes in the control group of the service, where it starts OpenVPN, are
// those of a session.
func TestOnlyTheProcessesOfTheServiceAreOfTheAccount(t *testing.T) {
	previous := procDir
	t.Cleanup(func() { procDir = previous })
	const unit = "/system.slice/fuzevpnd.service"
	others := map[string]string{
		"10": unit,
		"11": unit + "/below",
		"12": "/system.slice/docker-0123.scope",
		"13": unit + "-other",
		"14": "/",
		"15": "/../../docker/0123",
	}
	for _, c := range []struct {
		name    string
		service string // its cgroup file, "" without one
		line    string // that of the others, for a path
		want    []int
	}{
		{"unified", "0::" + unit + "\n", "0::%s\n", []int{10, 11}},
		{"version 1", "12:pids:/elsewhere\n1:name=systemd:" + unit + "\n0::/\n", "12:pids:/elsewhere\n1:name=systemd:%s\n0::/\n", []int{10, 11}},
		{"own control group namespace", "0::/\n", "0::%s\n", []int{10, 11, 12, 13, 14}},
		{"control group of the service unknown", "", "0::%s\n", []int{10, 11, 12, 13, 14, 15}},
	} {
		procDir = t.TempDir()
		write := func(pid, name, content string) {
			t.Helper()
			if err := os.MkdirAll(filepath.Join(procDir, pid), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(procDir, pid, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if c.service != "" {
			write("self", "cgroup", c.service)
		}
		for pid, path := range others {
			write(pid, "status", fmt.Sprintf("Name:\tx\nState:\tS\nUid:\t%[1]d\t%[1]d\t%[1]d\t%[1]d\n", testAccount.UID))
			write(pid, "cgroup", fmt.Sprintf(c.line, path))
		}
		// Another account of the service itself.
		write("20", "status", "Name:\tx\nState:\tS\nUid:\t0\t0\t0\t0\n")
		write("20", "cgroup", fmt.Sprintf(c.line, unit))
		got, err := accountProcesses(testAccount.UID)
		slices.Sort(got)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, %v, want %v", c.name, got, err, c.want)
		}
	}
}

// The same with real processes, where the test may create a control group.
func TestSweepSparesTheProcessesOfOtherControlGroups(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the processes run under another account")
	}
	own, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || !strings.HasPrefix(string(own), "0::") {
		t.Skipf("no unified control groups: %v, %q", err, own)
	}
	group := cgroupPath(string(own))
	if group == "/" {
		t.Skip("the test runs in the root control group, which holds all the others")
	}
	// Beside the group of the test.
	dir := filepath.Join("/sys/fs/cgroup", filepath.Dir(group), fmt.Sprintf("fuzevpn-test-%d", os.Getpid()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Skipf("no control group of its own: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	start := func() (*exec.Cmd, <-chan struct{}) {
		cmd := exec.Command("sleep", "300")
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: testAccount.UID, Gid: testAccount.GID}}
		if err := cmd.Start(); err != nil {
			t.Skipf("no process under another account: %v", err)
		}
		ended := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(ended)
		}()
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			<-ended
		})
		return cmd, ended
	}
	outside, outsideEnded := start()
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(fmt.Sprint(outside.Process.Pid)), 0o644); err != nil {
		t.Skipf("process not moved: %v", err)
	}
	_, insideEnded := start()
	if err := testAccount.sweep(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-insideEnded:
	case <-time.After(5 * time.Second):
		t.Error("a process of the service was not killed")
	}
	select {
	case <-outsideEnded:
		t.Error("a process of another control group was killed")
	default:
	}
}

// The management socket lives in a directory the account of OpenVPN can
// write to: the service only talks to the process it started.
func TestCheckPeer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pid, uid := os.Getpid(), uint32(os.Getuid())
	if err := checkPeer(conn, pid, uid); err != nil {
		t.Errorf("own socket: %v", err)
	}
	if err := checkPeer(conn, pid+1, uid); err == nil {
		t.Error("the socket of another process was accepted")
	}
	if err := checkPeer(conn, pid, uid+1); err == nil {
		t.Error("the socket of another account was accepted")
	}
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	if err := checkPeer(local, pid, uid); err == nil {
		t.Error("a connection that is not a Unix socket was accepted")
	}
}

// A management socket that another process than the OpenVPN just started
// has put in the run directory is never talked to.
func TestManagementSocketOfAnotherProcessIsRefused(t *testing.T) {
	if os.Geteuid() == 0 && !ownNetworkNamespace() {
		t.Skip("refusing to touch the host network: run in a network namespace of its own (unshare -n)")
	}
	runDir := fakeOpenVPN(t)
	withConfinement(t, "root:x:0:0::/root:/bin/sh\n", nil)
	// The program stays, as an OpenVPN that waits on its management
	// interface, and writes its report first.
	if err := os.WriteFile(filepath.Join(filepath.Dir(filepath.Dir(runDir)), "stay"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(runDir, "management.sock")
	listening := make(chan net.Listener, 1)
	go func() {
		// Once the program runs, the socket of an earlier session is gone.
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(filepath.Join(runDir, "report")); err == nil {
				listener, _ := net.Listen("unix", socket)
				listening <- listener
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		listening <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	proc, err := Start(ctx, runDir, "test-profile", socket)
	listener := <-listening
	if listener == nil {
		t.Fatal("no socket could be put in the run directory")
	}
	defer listener.Close()
	if err == nil {
		proc.Kill()
		t.Fatal("the service talks to a management socket that is not that of OpenVPN")
	}
	var failure *Failure
	if !errors.As(err, &failure) || failure.Code != "openvpn_core_stalled" {
		t.Errorf("failure: %v", err)
	}
}

// An OpenVPN that a server has taken over may leave a process behind, with
// the account and its CAP_NET_ADMIN. Nothing of the account outlives a
// session, and nothing of an earlier session sees the profile of the next.
func TestNothingOfTheAccountOutlivesOpenVPN(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the service starts OpenVPN under another account")
	}
	if !ownNetworkNamespace() {
		t.Skip("refusing to touch the host network: run in a network namespace of its own (unshare -n)")
	}
	runDir := fakeOpenVPN(t)
	withConfinement(t, testPasswd, nil)
	if account, reason := confinement(); account == nil {
		t.Skipf("this root cannot confine a process: %s", reason)
	}
	// What an earlier session left behind.
	earlier := exec.Command("sleep", "300")
	earlier.SysProcAttr = testAccount.attributes()
	if err := earlier.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		_ = earlier.Wait()
		close(ended)
	}()
	t.Cleanup(func() {
		_ = earlier.Process.Kill()
		<-ended
	})
	if pids, err := accountProcesses(testAccount.UID); err != nil || len(pids) != 1 || pids[0] != earlier.Process.Pid {
		t.Fatalf("processes of the account before the session: %v, %v", pids, err)
	}
	// And this OpenVPN leaves one behind in its turn, which keeps its
	// output open.
	leaveBehind(t, runDir)
	begin := time.Now()
	report := startFake(t, runDir)
	if !strings.Contains(report, "processes=1\n") {
		t.Errorf("OpenVPN did not start alone under its account:\n%s", report)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("the process of the earlier session was not killed")
	}
	if pids, err := accountProcesses(testAccount.UID); err != nil || len(pids) != 0 {
		t.Errorf("processes of the account after the session: %v, %v", pids, err)
	}
	if elapsed := time.Since(begin); elapsed > 5*time.Second {
		t.Errorf("the end of OpenVPN was seen after %v", elapsed)
	}
	// The service, which is root, was not touched, nor was any other
	// account: the test is still running.
}

// The end of OpenVPN is seen when it ends, also while a process it started
// and that cannot be killed (OpenVPN was not confined) keeps its output
// open.
func TestEndIsSeenWhileAProcessKeepsTheOutputOpen(t *testing.T) {
	if os.Geteuid() == 0 && !ownNetworkNamespace() {
		t.Skip("refusing to touch the host network: run in a network namespace of its own (unshare -n)")
	}
	runDir := fakeOpenVPN(t)
	withConfinement(t, "root:x:0:0::/root:/bin/sh\n", nil)
	leaveBehind(t, runDir)
	previous := outputGrace
	outputGrace = 50 * time.Millisecond
	t.Cleanup(func() { outputGrace = previous })
	begin := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	proc, err := Start(ctx, runDir, "test-profile", filepath.Join(runDir, "management.sock"))
	if err == nil {
		proc.Kill()
		t.Fatal("the program that stands for OpenVPN was taken for a running OpenVPN")
	}
	if elapsed := time.Since(begin); elapsed > 5*time.Second {
		t.Errorf("the end of OpenVPN was seen after %v", elapsed)
	}
	// The reason it gave before it ended is still the one reported.
	var failure *Failure
	if !errors.As(err, &failure) || failure.Code != "openvpn_client_config_failed" {
		t.Errorf("failure: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(filepath.Dir(runDir)), "left")); err != nil {
		t.Errorf("the program left no process behind: %v", err)
	}
}

// Where the account could not enter the directory above its own, OpenVPN is
// not confined rather than broken.
func TestOpenVPNIsNotConfinedInADirectoryItsAccountCannotEnter(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the service starts OpenVPN under another account")
	}
	if !ownNetworkNamespace() {
		t.Skip("refusing to touch the host network: run in a network namespace of its own (unshare -n)")
	}
	runDir := fakeOpenVPN(t)
	withConfinement(t, testPasswd, nil)
	if account, reason := confinement(); account == nil {
		t.Skipf("this root cannot confine a process: %s", reason)
	}
	if err := os.Chmod(filepath.Dir(runDir), 0o700); err != nil {
		t.Fatal(err)
	}
	report := startFake(t, runDir)
	if got := statusField(report, "Uid"); got != "0 0 0 0" {
		t.Errorf("Uid: %q, want root\n%s", got, report)
	}
}
