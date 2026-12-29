// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// Tests of the boot connection, the resume after a service restart,
// system.forgetAccount and the shutdown ordering. The account databases and
// the boot id are fixtures; the tests without "Root" in their name change no
// network state and run as any user. The others need root in a network
// namespace of their own, like the disconnect tests.

const bootTestPasswd = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
alice:x:1000:1000:Alice:/home/alice:/bin/bash
bob:x:1001:1001:Bob:/home/bob:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
`

const bootTestGroup = `root:x:0:
fuzevpn:x:990:alice
alice:x:1000:
bob:x:1001:
`

var (
	bootTestAlice = ipc.Caller{UID: 1000, GID: 1000}
	bootTestBob   = ipc.Caller{UID: 1001, GID: 1001}
	bootTestRoot  = ipc.Caller{UID: 0}
)

// bootTestAccounts installs account databases and a boot id for the test.
// Without getent, the files are the whole databases; nsswitch.conf names only
// the files.
func bootTestAccounts(t *testing.T, passwd, group string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{"passwd": passwd, "group": group, "login.defs": "UID_MIN 1000\nUID_MAX 60000\n", "boot_id": "boot-a\n", "nsswitch.conf": "passwd: files\ngroup: files\n"}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	saved := []string{bootPasswdFile, bootGroupFile, bootLoginDefsFile, bootGetent, bootIDFile, bootNSSwitchFile}
	bootPasswdFile = filepath.Join(dir, "passwd")
	bootGroupFile = filepath.Join(dir, "group")
	bootLoginDefsFile = filepath.Join(dir, "login.defs")
	bootIDFile = filepath.Join(dir, "boot_id")
	bootNSSwitchFile = filepath.Join(dir, "nsswitch.conf")
	bootGetent = "fuzevpn-test-no-getent"
	t.Cleanup(func() {
		bootPasswdFile, bootGroupFile, bootLoginDefsFile, bootGetent, bootIDFile, bootNSSwitchFile = saved[0], saved[1], saved[2], saved[3], saved[4], saved[5]
	})
	return dir
}

// bootTestFakeGetent answers like glibc's getent on a machine whose
// accounts also come from a directory (nsswitch.conf: files systemd sss):
// uid 60100 exists; uid 1800 makes getent itself fail; anything else gives
// exit code 2, getent's answer both for a missing account and for an
// unreachable directory (uid 1700 stands for the latter).
func bootTestFakeGetent(t *testing.T, dir string) {
	t.Helper()
	script := filepath.Join(dir, "getent")
	content := "#!/bin/sh\ncase \"$1 $2\" in\n" +
		"\"passwd 60100\") echo 'homed:x:60100:60100:Homed:/home/homed:/bin/bash' ;;\n" +
		"\"passwd 1800\") exit 1 ;;\n" +
		"*) exit 2 ;;\nesac\n"
	if err := os.WriteFile(script, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	bootTestNSSwitch(t, dir, "files systemd sss")
	bootGetent = script
}

// bootTestNSSwitch sets the sources of both account databases.
func bootTestNSSwitch(t *testing.T, dir, sources string) {
	t.Helper()
	content := "# test\npasswd: " + sources + "\ngroup: " + sources + "\n"
	if err := os.WriteFile(filepath.Join(dir, "nsswitch.conf"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// bootTestDelays sets the retry delays and records every attempt. It must
// be called before the engine is created, so the engine's cleanup (which
// waits for the boot connection) runs before these values are restored.
func bootTestDelays(t *testing.T, first, maxDelay time.Duration) <-chan *ipc.Error {
	t.Helper()
	attempts := make(chan *ipc.Error, 4096)
	savedFirst, savedMax, savedHook := bootRetryFirst, bootRetryMax, bootAttempted
	bootRetryFirst, bootRetryMax = first, maxDelay
	bootAttempted = func(err *ipc.Error) {
		select {
		case attempts <- err:
		default:
		}
	}
	t.Cleanup(func() { bootRetryFirst, bootRetryMax, bootAttempted = savedFirst, savedMax, savedHook })
	return attempts
}

// bootTestEngine is an engine on temporary directories that never touches
// the network: its cleanup only refuses further work and waits for the
// background goroutines.
func bootTestEngine(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	cfg := DefaultConfig("test")
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.RunDir = filepath.Join(dir, "run")
	cfg.APIHost = "fuzevpn-boot-test.invalid"
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		e.beginShutdown()
		if !e.waitBackground(10 * time.Second) {
			t.Error("background goroutines still running")
		}
	})
	return e
}

// bootTestArgs is a valid WireGuard configuration whose endpoint never
// resolves.
func bootTestArgs(t *testing.T) wgConnectArgs {
	t.Helper()
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return wgConnectArgs{
		Addresses:       []string{"10.66.0.2/32"},
		DNS:             []string{"10.66.0.1"},
		ServerPublicKey: peer.PublicKey().String(),
		Endpoint:        "fuzevpn-boot-test.invalid:51820",
		AllowedIPs:      []string{"0.0.0.0/0"},
	}
}

var bootTestOptions = Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true}

// bootTestRecords gives uid an identity bound to acct-1 and the last
// WireGuard configuration that connected. It returns the public key.
func bootTestRecords(t *testing.T, e *Engine, uid uint32) string {
	t.Helper()
	id, err := e.wgIDs.Create(uid, "acct-1")
	if err != nil {
		t.Fatal(err)
	}
	public, err := id.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	last := lastWireGuard{AccountID: "acct-1", Args: bootTestArgs(t), Options: bootTestOptions, SavedAt: time.Now().UTC()}
	if err := e.vault.WriteJSON(uid, lastWireGuardRecord, last); err != nil {
		t.Fatal(err)
	}
	return public
}

func bootTestEnable(t *testing.T, e *Engine, uid uint32, name, source string, group bool) {
	t.Helper()
	if err := e.saveSettings(settings{AutoConnectUID: &uid, AutoConnectName: name, AutoConnectSource: source, AutoConnectGroup: group}); err != nil {
		t.Fatal(err)
	}
}

// Shortcuts for tests whose settings are always expected to be readable.
func (e *Engine) loadSettings() settings {
	s, err := e.readSettings()
	if err != nil {
		panic(err)
	}
	return s
}

func (e *Engine) autoConnectEnabledFor(uid uint32) bool {
	return e.loadSettings().autoConnectEnabledFor(uid)
}

func bootTestFakeRun(e *Engine, kind bootKind, uid uint32) *bootRun {
	run := &bootRun{kind: kind, uid: uid}
	run.ctx, run.cancel = context.WithCancel(context.Background())
	e.bootMu.Lock()
	e.boot = run
	e.bootMu.Unlock()
	return run
}

func bootTestCurrentRun(e *Engine) *bootRun {
	e.bootMu.Lock()
	defer e.bootMu.Unlock()
	return e.boot
}

func TestBootAccountChecks(t *testing.T) {
	dir := bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	bootTestFakeGetent(t, dir)
	e := bootTestEngine(t)
	ctx := context.Background()
	cases := []struct {
		name       string
		uid        uint32
		wantName   string
		wantSource string
		needGroup  bool
		verdict    bootVerdict
		inGroup    bool
		source     string
	}{
		{"root", 0, "", "", false, bootAllowed, false, bootSourceFiles},
		{"member of the group", 1000, "alice", bootSourceFiles, true, bootAllowed, true, bootSourceFiles},
		{"desktop account", 1001, "bob", bootSourceFiles, false, bootAllowed, false, bootSourceFiles},
		{"name not recorded yet", 1001, "", "", false, bootAllowed, false, bootSourceFiles},
		{"uid given to another account", 1001, "alice", bootSourceFiles, false, bootRefused, false, ""},
		{"left the group", 1001, "bob", bootSourceFiles, true, bootRefused, false, ""},
		{"removed account of the passwd file", 1002, "carol", bootSourceFiles, false, bootRefused, false, ""},
		{"system account", 1, "daemon", bootSourceFiles, false, bootRefused, false, ""},
		{"overflow uid", 65534, "nobody", bootSourceFiles, false, bootRefused, false, ""},
		{"NSS account", 60100, "homed", bootSourceNSS, false, bootAllowed, false, bootSourceNSS},
		{"NSS uid now carrying another name", 60100, "someone", bootSourceNSS, false, bootRefused, false, ""},
		// getent's "not found" may be an unreachable directory.
		{"NSS account not found", 1700, "dave", bootSourceNSS, false, bootUndecided, false, ""},
		{"account of unknown origin not found", 1002, "carol", "", false, bootUndecided, false, ""},
		{"getent failure", 1800, "erin", bootSourceNSS, false, bootUndecided, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := e.checkBootAccount(ctx, c.uid, c.wantName, c.wantSource, c.needGroup)
			if got.verdict != c.verdict || (c.verdict == bootAllowed && (got.inGroup != c.inGroup || got.source != c.source)) {
				t.Fatalf("checkBootAccount(%d, %q, %q, %v) = %+v, want verdict %d inGroup %v source %q", c.uid, c.wantName, c.wantSource, c.needGroup, got, c.verdict, c.inGroup, c.source)
			}
		})
	}

	// The fuzevpn group that getent does not find leaves an account that
	// needs it undecided.
	if err := os.WriteFile(bootGroupFile, []byte("alice:x:1000:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := e.checkBootAccount(ctx, 1000, "alice", bootSourceFiles, true); got.verdict != bootUndecided {
		t.Fatalf("group not found through a directory: %+v, want undecided", got)
	}
	if got := e.checkBootAccount(ctx, 1000, "alice", bootSourceFiles, false); got.verdict != bootAllowed || got.inGroup {
		t.Fatalf("group not found, not needed: %+v, want allowed outside the group", got)
	}

	// When every source is local, getent's "not found" is decisive, except
	// for the uids of systemd-homed, which may not be started yet.
	bootTestNSSwitch(t, dir, "files [SUCCESS=merge] systemd")
	if got := e.checkBootAccount(ctx, 1700, "dave", bootSourceNSS, false); got.verdict != bootRefused {
		t.Fatalf("account absent with local sources only: %+v, want refused", got)
	}
	if got := e.checkBootAccount(ctx, 60200, "homer", bootSourceNSS, false); got.verdict != bootUndecided {
		t.Fatalf("systemd-homed uid not found: %+v, want undecided", got)
	}
	if got := e.checkBootAccount(ctx, 1000, "alice", bootSourceFiles, true); got.verdict != bootRefused {
		t.Fatalf("fuzevpn group absent with local sources only: %+v, want refused", got)
	}

	// Without getent, an account missing from the files does not exist; an
	// unreadable passwd file with no getent decides nothing.
	bootGetent = "fuzevpn-test-no-getent"
	if got := e.checkBootAccount(ctx, 60100, "", "", false); got.verdict != bootRefused {
		t.Fatalf("account absent from the files without getent: %+v, want refused", got)
	}
	bootPasswdFile = filepath.Join(dir, "missing")
	if got := e.checkBootAccount(ctx, 1000, "", "", false); got.verdict != bootUndecided {
		t.Fatalf("no account database: %+v, want undecided", got)
	}
}

func TestBootLocalSourcesOnly(t *testing.T) {
	dir := t.TempDir()
	saved := bootNSSwitchFile
	t.Cleanup(func() { bootNSSwitchFile = saved })
	local := []byte("alice:x:1000:1000::/home/alice:/bin/sh\n")
	nis := []byte("alice:x:1000:1000::/home/alice:/bin/sh\n+::::::\n")
	cases := []struct {
		conf     string
		database string
		key      string
		data     []byte
		want     bool
	}{
		{"passwd: files\n", "passwd", "1000", local, true},
		{"passwd: files systemd\n", "passwd", "1000", local, true},
		{"passwd: files systemd\n", "passwd", "60100", local, false},
		{"passwd: files systemd\n", "passwd", "600000", local, false},
		{"passwd: sss files systemd\n", "passwd", "1000", local, false},
		{"passwd: files ldap\ngroup: files\n", "group", "fuzevpn", local, true},
		{"passwd: compat\n", "passwd", "1000", local, true},
		{"passwd: compat\n", "passwd", "1000", nis, false},
		{"passwd: files [NOTFOUND=return] altfiles # comment\n", "passwd", "1000", local, true},
		{"hosts: files dns\n", "passwd", "1000", local, true},
	}
	for _, c := range cases {
		bootNSSwitchFile = filepath.Join(dir, "nsswitch.conf")
		if err := os.WriteFile(bootNSSwitchFile, []byte(c.conf), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := bootLocalSourcesOnly(c.database, c.key, c.data); got != c.want {
			t.Errorf("bootLocalSourcesOnly(%q, %s %s) = %v, want %v", c.conf, c.database, c.key, got, c.want)
		}
	}
	// glibc's default without nsswitch.conf is "files".
	bootNSSwitchFile = filepath.Join(dir, "missing")
	if !bootLocalSourcesOnly("passwd", "1000", local) {
		t.Error("missing nsswitch.conf not treated as files only")
	}
}

// F008/F025: the boot connection of an account that was removed, whose uid
// was given to another account, or that left the fuzevpn group it was
// allowed through, is disabled at startup instead of connecting for it.
func TestAutoConnectDisabledWhenTheAccountNoLongerQualifies(t *testing.T) {
	cases := []struct {
		name      string
		passwd    string
		group     string
		directory bool
		uid       uint32
		recorded  string
		byGroup   bool
	}{
		{"removed account", bootTestPasswd, bootTestGroup, false, 1002, "carol", false},
		{"removed local account on a machine with a directory", bootTestPasswd, bootTestGroup, true, 1002, "carol", false},
		{"uid reused by another account", bootTestPasswd, bootTestGroup, false, 1001, "alice", false},
		{"removed from the group", bootTestPasswd, "fuzevpn:x:990:\n", false, 1000, "alice", true},
		{"system account", bootTestPasswd, bootTestGroup, false, 1, "daemon", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := bootTestAccounts(t, c.passwd, c.group)
			if c.directory {
				bootTestFakeGetent(t, dir)
			}
			e := bootTestEngine(t)
			bootTestRecords(t, e, c.uid)
			bootTestEnable(t, e, c.uid, c.recorded, bootSourceFiles, c.byGroup)
			e.autoConnect(context.Background())
			if s := e.loadSettings(); s.AutoConnectUID != nil || s.AutoConnectName != "" {
				t.Fatalf("settings = %+v, want the boot connection disabled", s)
			}
			if run := bootTestCurrentRun(e); run != nil {
				t.Fatalf("boot connection started for uid %d", run.uid)
			}
		})
	}
}

// F008/F025 review: getent exits with 2 both for a missing account and for
// an unreachable directory. A directory account (or one of unknown origin)
// that getent does not find at boot keeps its setting and is not started;
// a getent failure changes nothing either.
func TestAutoConnectKeptWhenTheAccountCannotBeChecked(t *testing.T) {
	cases := []struct {
		name   string
		uid    uint32
		record string
		source string
	}{
		{"directory unreachable", 1700, "dave", bootSourceNSS},
		{"origin not recorded", 1700, "dave", ""},
		{"getent failure", 1800, "erin", bootSourceNSS},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			bootTestFakeGetent(t, dir)
			e := bootTestEngine(t)
			bootTestRecords(t, e, c.uid)
			bootTestEnable(t, e, c.uid, c.record, c.source, false)
			e.autoConnect(context.Background())
			if s := e.loadSettings(); s.AutoConnectUID == nil || *s.AutoConnectUID != c.uid || s.AutoConnectName != c.record {
				t.Fatalf("settings = %+v, want them kept", s)
			}
			// The run waits for the account, which the status reports, and arms
			// nothing meanwhile.
			run := bootTestCurrentRun(e)
			if run == nil || run.kind != bootAutoConnect || run.uid != c.uid {
				t.Fatalf("boot connection = %+v, want one waiting for uid %d", run, c.uid)
			}
			if !e.reconnecting(ipc.Caller{UID: c.uid}) || e.protected() {
				t.Fatalf("reconnecting = %v, protected = %v while the account is waited for", e.reconnecting(ipc.Caller{UID: c.uid}), e.protected())
			}
		})
	}
}

// A setting written by an earlier version has no name: it is bound to the
// account found at the next start.
func TestAutoConnectBindsOldSettingsToTheAccount(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	uid := uint32(1000)
	if err := e.saveSettings(settings{AutoConnectUID: &uid}); err != nil {
		t.Fatal(err)
	}
	// No last configuration: nothing is started.
	e.autoConnect(context.Background())
	s := e.loadSettings()
	if s.AutoConnectUID == nil || *s.AutoConnectUID != uid || s.AutoConnectName != "alice" || !s.AutoConnectGroup || s.AutoConnectSource != bootSourceFiles {
		t.Fatalf("settings = %+v, want uid 1000 bound to alice of the passwd file through the group", s)
	}
}

func TestSetAutoConnectRequiresABoolean(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	caller := bootTestAlice
	bootTestRecords(t, e, caller.UID)
	call := func(raw string) *ipc.Error {
		_, err := e.handleSystem(context.Background(), caller, ipc.Request{
			Channel: "system", Method: "setAutoConnect", Args: json.RawMessage(raw),
		})
		return err
	}
	if err := call(`{"enabled":true}`); err != nil || !e.autoConnectEnabledFor(caller.UID) {
		t.Fatalf("enable: %v, settings: %+v", err, e.loadSettings())
	}
	run := bootTestFakeRun(e, bootAutoConnect, caller.UID)
	for _, raw := range []string{"", "{}", "null", `{"enabled":null}`, `{"enable":true}`, `{"enabled":"false"}`} {
		if err := call(raw); err == nil || err.Code != "invalid_argument" {
			t.Errorf("%q: got %v, want invalid_argument", raw, err)
		}
		if !e.autoConnectEnabledFor(caller.UID) || run.ctx.Err() != nil {
			t.Fatalf("%q changed the setting or stopped the ongoing attempt", raw)
		}
	}
	if err := call(`{"enabled":false}`); err != nil || e.autoConnectEnabledFor(caller.UID) || run.ctx.Err() == nil {
		t.Fatalf("disable: %v, settings: %+v, attempt: %v", err, e.loadSettings(), run.ctx.Err())
	}
}

func TestSetAutoConnectChecksSavedStealthValidity(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	caller := bootTestAlice
	bootTestRecords(t, e, caller.UID)
	deadline := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	args := stealthTestArgs(t)
	args.Stealth.ValidUntil = deadline.Format(time.RFC3339)
	if err := e.saveLastWireGuard(caller.UID, args, bootTestOptions); err != nil {
		t.Fatal(err)
	}
	saved := stealthNow
	t.Cleanup(func() { stealthNow = saved })
	now := deadline.Add(-time.Nanosecond)
	stealthNow = func() time.Time { return now }
	ctx := context.Background()
	if err := e.setAutoConnect(ctx, caller, true); err != nil || !e.autoConnectEnabledFor(caller.UID) {
		t.Fatalf("valid configuration: %v, settings: %+v", err, e.loadSettings())
	}
	now = deadline
	if err := e.setAutoConnect(ctx, caller, false); err != nil {
		t.Fatalf("cannot disable after expiration: %v", err)
	}
	for _, offset := range []time.Duration{0, time.Nanosecond} {
		now = deadline.Add(offset)
		err := e.setAutoConnect(ctx, caller, true)
		if err == nil || err.Code != "autoconnect_stealth_unavailable" || e.autoConnectEnabledFor(caller.UID) {
			t.Errorf("expired by %v: %v, settings: %+v", offset, err, e.loadSettings())
		}
	}
}

func TestSetAutoConnectRequiresUsableIdentity(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	ctx := context.Background()
	caller := bootTestAlice
	bootTestRecords(t, e, caller.UID)
	if err := e.wgIDs.Delete(caller.UID); err != nil {
		t.Fatal(err)
	}
	checkRefused := func() {
		t.Helper()
		if err := e.setAutoConnect(ctx, caller, true); err == nil || err.Code != "autoconnect_unavailable" {
			t.Fatalf("enable without matching identity: %v", err)
		}
		if e.autoConnectEnabledFor(caller.UID) {
			t.Fatal("enabled a configuration the service cannot use")
		}
		if ready, ok := e.loadBootConnection(caller.UID, new(lastWireGuard)); ready || ok {
			t.Fatalf("unusable record: ready=%v, ok=%v", ready, ok)
		}
	}
	checkRefused()
	if _, err := e.wgIDs.Create(caller.UID, "other-account"); err != nil {
		t.Fatal(err)
	}
	checkRefused()
	bootTestRecords(t, e, caller.UID)
	incomplete := bootTestArgs(t)
	incomplete.Endpoint = ""
	if err := e.saveLastWireGuard(caller.UID, incomplete, bootTestOptions); err != nil {
		t.Fatal(err)
	}
	checkRefused()

	// A refused replacement must not erase the existing setting or stop
	// the running attempt.
	bootTestRecords(t, e, caller.UID)
	if err := e.setAutoConnect(ctx, caller, true); err != nil {
		t.Fatal(err)
	}
	run := bootTestFakeRun(e, bootAutoConnect, caller.UID)
	bootTestRecords(t, e, bootTestRoot.UID)
	if err := e.wgIDs.Delete(bootTestRoot.UID); err != nil {
		t.Fatal(err)
	}
	if err := e.setAutoConnect(ctx, bootTestRoot, true); err == nil || err.Code != "autoconnect_unavailable" {
		t.Fatalf("replace with unusable record: %v", err)
	}
	if !e.autoConnectEnabledFor(caller.UID) || run.ctx.Err() != nil {
		t.Fatal("refusal superseded the previous setting or attempt")
	}
}

func TestAutoConnectStatusDistinguishesReadFailureFromDisabled(t *testing.T) {
	ctx := context.Background()
	for _, invalid := range []string{"{", "null", `{"autoconnect_uid":1000,"autoconnect_group":"oops"}`, "directory"} {
		t.Run(invalid, func(t *testing.T) {
			e := bootTestEngine(t)
			check := func(want any) {
				t.Helper()
				result, err := e.handleSystem(ctx, bootTestAlice, ipc.Request{Channel: "system", Method: "status"})
				if err != nil {
					t.Fatal(err)
				}
				status := result.(map[string]any)
				if got, ok := status["autoConnect"]; !ok || got != want {
					t.Fatalf("status: %v, want autoConnect=%v", status, want)
				}
				if _, ok := status["tunnel"]; !ok {
					t.Fatal("status omitted the tunnel")
				}
			}
			check(false)
			bootTestEnable(t, e, bootTestAlice.UID, "alice", bootSourceFiles, true)
			check(true)
			if invalid == "directory" {
				if err := os.Remove(e.settingsPath()); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(e.settingsPath(), 0o700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(e.settingsPath(), []byte(invalid), 0o600); err != nil {
				t.Fatal(err)
			}
			check(nil)
			if err := e.setAutoConnect(ctx, bootTestAlice, false); err != errSettingsUnreadable {
				t.Fatalf("replacing unreadable settings: %v", err)
			}
			check(nil)
		})
	}
}

// Settings that cannot be read are kept: they connect nobody and do not keep an
// account from signing out. Root alone resets them, by turning the connection
// at startup off, and the unreadable file stays beside the new one.
func TestUnreadableSettingsAreResetByRoot(t *testing.T) {
	ctx := context.Background()
	for _, content := range []string{"{", "null", "directory"} {
		t.Run(content, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			e := bootTestEngine(t)
			bootTestRecords(t, e, bootTestAlice.UID)
			bootTestRecords(t, e, bootTestRoot.UID)
			if content == "directory" {
				if err := os.Mkdir(e.settingsPath(), 0o700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(e.settingsPath(), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			// What cannot be read at all may still name the account.
			if err := e.forgetAccount(bootTestAlice); (err != nil) != (content == "directory") {
				t.Fatalf("sign-out: %v", err)
			}
			for _, c := range []struct {
				caller  ipc.Caller
				enabled bool
			}{{bootTestAlice, false}, {bootTestAlice, true}, {bootTestRoot, true}} {
				err := e.setAutoConnect(ctx, c.caller, c.enabled)
				if err == nil || err.Code != errStorage.Code || !strings.Contains(err.Message, "sudo fuzevpn set autoconnect off") {
					t.Fatalf("uid %d, enabled %v: %v, want the way to reset the setting", c.caller.UID, c.enabled, err)
				}
			}
			if _, err := e.readSettings(); err == nil {
				t.Fatal("the unreadable settings were replaced")
			}

			if err := e.setAutoConnect(ctx, bootTestRoot, false); err != nil {
				t.Fatalf("reset by root: %v", err)
			}
			if s, err := e.readSettings(); err != nil || s != (settings{}) {
				t.Fatalf("settings after the reset: %+v, %v", s, err)
			}
			kept, err := filepath.Glob(e.settingsPath() + ".damaged-*")
			if err != nil || len(kept) != 1 {
				t.Fatalf("set aside: %v, %v", kept, err)
			}
			if data, _ := os.ReadFile(kept[0]); content != "directory" && string(data) != content {
				t.Fatalf("set aside with %q", data)
			}
			bootTestRecords(t, e, bootTestAlice.UID)
			if err := e.setAutoConnect(ctx, bootTestAlice, true); err != nil {
				t.Fatalf("enabling after the reset: %v", err)
			}
			if err := e.forgetAccount(bootTestAlice); err != nil || e.autoConnectEnabledFor(bootTestAlice.UID) {
				t.Fatalf("sign-out after the reset: %v", err)
			}
		})
	}
}

func TestSetAutoConnectRecordsTheAccount(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	bootTestRecords(t, e, bootTestAlice.UID)
	if err := e.setAutoConnect(context.Background(), bootTestAlice, true); err != nil {
		t.Fatalf("setAutoConnect: %+v", err)
	}
	s := e.loadSettings()
	if s.AutoConnectUID == nil || *s.AutoConnectUID != bootTestAlice.UID || s.AutoConnectName != "alice" || !s.AutoConnectGroup || s.AutoConnectSource != bootSourceFiles {
		t.Fatalf("settings = %+v", s)
	}

	run := bootTestFakeRun(e, bootAutoConnect, bootTestAlice.UID)
	if err := e.setAutoConnect(context.Background(), bootTestAlice, false); err != nil {
		t.Fatalf("disable: %+v", err)
	}
	if s := e.loadSettings(); s.AutoConnectUID != nil || s.AutoConnectName != "" || s.AutoConnectGroup {
		t.Fatalf("settings after disable = %+v", s)
	}
	if run.ctx.Err() == nil {
		t.Fatal("disabling did not stop the boot connection in progress")
	}

	// Enabling it again for the same account keeps that account's run.
	if err := e.setAutoConnect(context.Background(), bootTestAlice, true); err != nil {
		t.Fatalf("enable: %+v", err)
	}
	run = bootTestFakeRun(e, bootAutoConnect, bootTestAlice.UID)
	if err := e.setAutoConnect(context.Background(), bootTestAlice, true); err != nil {
		t.Fatalf("enable again: %+v", err)
	}
	if run.ctx.Err() != nil {
		t.Fatal("enabling again stopped the account's own boot connection")
	}
	// Root enabling it for itself replaces Alice's setting: her run, which
	// never reads the settings again, must not connect for her any more.
	bootTestRecords(t, e, bootTestRoot.UID)
	if err := e.setAutoConnect(context.Background(), bootTestRoot, true); err != nil {
		t.Fatalf("enable for root: %+v", err)
	}
	if s := e.loadSettings(); s.AutoConnectUID == nil || *s.AutoConnectUID != bootTestRoot.UID {
		t.Fatalf("settings after root enabled it = %+v", s)
	}
	if run.ctx.Err() == nil {
		t.Fatal("root replacing the boot connection left Alice's run going")
	}
	if err := e.setAutoConnect(context.Background(), bootTestRoot, false); err != nil {
		t.Fatalf("disable for root: %+v", err)
	}

	// An account the service cannot find cannot enable it.
	ghost := ipc.Caller{UID: 1002, GID: 1002}
	bootTestRecords(t, e, ghost.UID)
	if err := e.setAutoConnect(context.Background(), ghost, true); err == nil || err.Code != errAutoConnectAccount.Code {
		t.Fatalf("setAutoConnect for a missing account = %+v, want %s", err, errAutoConnectAccount.Code)
	}
}

// C1 / F021: system.forgetAccount disables the boot connection of the
// caller, deletes its last WireGuard configuration and its reconnection
// caches, and nothing of another account nor the protection.
func TestForgetAccount(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	bootTestRecords(t, e, bootTestAlice.UID)
	bootTestRecords(t, e, bootTestBob.UID)
	bootTestEnable(t, e, bootTestAlice.UID, "alice", bootSourceFiles, true)
	prot := &protection{Owner: bootTestAlice.UID, Protocol: WireGuard, Options: bootTestOptions, Phase: firewall.PhasePrepared}
	e.state.Lock()
	e.prot = prot
	e.wgReconnect = &wgReconnectCache{uid: bootTestAlice.UID}
	e.ovpnReconnect = &ovpnReconnectCache{uid: bootTestBob.UID}
	e.state.Unlock()
	run := bootTestFakeRun(e, bootAutoConnect, bootTestAlice.UID)

	forget := func(caller ipc.Caller) {
		t.Helper()
		result, err := e.handleSystem(context.Background(), caller, ipc.Request{Version: 1, Channel: "system", Method: "forgetAccount"})
		if err != nil || result != nil {
			t.Fatalf("forgetAccount(%d) = %v, %+v; want null", caller.UID, result, err)
		}
	}
	hasLast := func(uid uint32) bool {
		var last lastWireGuard
		err := e.vault.ReadJSON(uid, lastWireGuardRecord, &last)
		if err != nil && !errors.Is(err, vault.ErrNotFound) {
			t.Fatal(err)
		}
		return err == nil
	}

	// Bob signs out: Alice's boot connection, configuration and cache stay.
	forget(bootTestBob)
	if !e.autoConnectEnabledFor(bootTestAlice.UID) || !hasLast(bootTestAlice.UID) || hasLast(bootTestBob.UID) {
		t.Fatalf("after Bob: autoconnect(alice)=%v last(alice)=%v last(bob)=%v", e.autoConnectEnabledFor(bootTestAlice.UID), hasLast(bootTestAlice.UID), hasLast(bootTestBob.UID))
	}
	e.state.RLock()
	wgKept, ovpnGone := e.wgReconnect != nil, e.ovpnReconnect == nil
	e.state.RUnlock()
	if !wgKept || !ovpnGone {
		t.Fatalf("after Bob: Alice's WireGuard cache kept=%v, Bob's OpenVPN cache cleared=%v", wgKept, ovpnGone)
	}
	if run.ctx.Err() != nil {
		t.Fatal("Bob signing out stopped Alice's boot connection")
	}

	// Alice signs out.
	forget(bootTestAlice)
	if e.autoConnectEnabledFor(bootTestAlice.UID) || hasLast(bootTestAlice.UID) {
		t.Fatal("Alice's boot connection or last configuration survived her sign-out")
	}
	e.state.RLock()
	wgCache, current := e.wgReconnect, e.prot
	e.state.RUnlock()
	if wgCache != nil {
		t.Fatal("Alice's reconnection cache survived her sign-out")
	}
	if current != prot || current.Owner != bootTestAlice.UID || !current.Options.KillSwitch {
		t.Fatalf("protection changed: %+v", current)
	}
	if run.ctx.Err() == nil {
		t.Fatal("Alice's boot connection still running after her sign-out")
	}
}

// F067: only an action that takes over the VPN stops the boot connection.
func TestBootConnectionSupersededOnlyByActionsThatTakeOver(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	aliceState := "active"
	e.access.userState = func(context.Context, uint32) (string, error) { return aliceState, nil }
	setAliceState := func(state string) {
		aliceState = state
		e.access.mu.Lock()
		e.access.presence = presenceEntry{}
		e.access.mu.Unlock()
	}

	// A kill switch of Alice restored at startup; Alice is there.
	e.state.Lock()
	e.prot = &protection{Owner: bootTestAlice.UID, Protocol: WireGuard, Options: bootTestOptions, Phase: firewall.PhasePrepared}
	e.state.Unlock()
	run := bootTestFakeRun(e, bootAutoConnect, bootTestAlice.UID)
	for _, method := range []string{"disconnect", "suspendForMigration", "connect", "prepareConnection", "resetIdentity", "deleteProfile"} {
		e.supersedeBoot(bootTestBob, method)
		if run.ctx.Err() != nil {
			t.Fatalf("Bob's %s, refused by the ownership check, stopped Alice's boot connection", method)
		}
	}

	// Alice is away: Bob may release her protection (lockForRelease), and
	// that release must also end her boot connection, which would arm it
	// again on its next attempt. Taking the VPN over still needs a release
	// first.
	setAliceState("offline")
	for _, method := range []string{"connect", "prepareConnection", "resetIdentity"} {
		e.supersedeBoot(bootTestBob, method)
		if run.ctx.Err() != nil {
			t.Fatalf("Bob's %s, refused by the ownership check, stopped Alice's boot connection", method)
		}
	}
	for _, method := range []string{"disconnect", "suspendForMigration"} {
		run = bootTestFakeRun(e, bootAutoConnect, bootTestAlice.UID)
		e.supersedeBoot(bootTestBob, method)
		if run.ctx.Err() == nil {
			t.Fatalf("Bob's %s of the protection of Alice, away, left her boot connection running", method)
		}
	}
	setAliceState("active")

	run = bootTestFakeRun(e, bootAutoConnect, bootTestAlice.UID)
	e.supersedeBoot(bootTestAlice, "resetIdentity")
	if run.ctx.Err() == nil {
		t.Fatal("Alice's own action did not stop her boot connection")
	}
	run = bootTestFakeRun(e, bootAutoConnect, bootTestAlice.UID)
	e.supersedeBoot(bootTestRoot, "disconnect")
	if run.ctx.Err() == nil {
		t.Fatal("root's action did not stop the boot connection")
	}

	// Nothing armed: Bob may take the VPN, but his own identity is his own
	// business.
	e.state.Lock()
	e.prot = nil
	e.state.Unlock()
	run = bootTestFakeRun(e, bootAutoConnect, bootTestAlice.UID)
	e.supersedeBoot(bootTestBob, "resetIdentity")
	if run.ctx.Err() != nil {
		t.Fatal("Bob resetting his identity stopped Alice's boot connection")
	}
	e.supersedeBoot(bootTestBob, "connect")
	if run.ctx.Err() == nil {
		t.Fatal("Bob connecting did not stop Alice's boot connection")
	}

	// Through Handle, after the authorization.
	run = bootTestFakeRun(e, bootAutoConnect, bootTestAlice.UID)
	if _, err := e.Handle(context.Background(), bootTestRoot, ipc.Request{Version: 1, Channel: "openvpn", Method: "importAndConnect"}); err == nil {
		t.Fatal("importAndConnect without a profile accepted")
	}
	if run.ctx.Err() == nil {
		t.Fatal("a tunnel request of root did not stop the boot connection")
	}
}

// F074: the boot connection re-checks, once it holds the engine lock, that
// no client took over while it waited.
func TestBootAttemptRecheckedUnderTheLock(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	run := bootTestFakeRun(e, bootAutoConnect, bootTestAlice.UID)
	guarded := withOperationGuard(run.ctx, func() *ipc.Error { return e.bootStillWanted(run) })

	_, done, err := e.beginOperation(guarded, bootTestAlice)
	if err != nil {
		t.Fatalf("idle engine: %+v", err)
	}
	done()

	e.state.Lock()
	e.ovpnProc = &ovpn.Process{}
	e.state.Unlock()
	if _, _, err := e.beginOperation(guarded, bootTestAlice); err == nil || err.Code != errBootSuperseded.Code {
		t.Fatalf("with a client tunnel up: %+v, want %s", err, errBootSuperseded.Code)
	}
	e.state.Lock()
	e.ovpnProc = nil
	e.state.Unlock()
	if !e.mu.TryLock() {
		t.Fatal("engine lock kept after a refused attempt")
	}
	e.mu.Unlock()

	// The attempt waits for the lock; the user's own request arrives
	// meanwhile and wins.
	args := bootTestArgs(t)
	e.mu.Lock()
	result := make(chan *ipc.Error, 1)
	go func() { result <- e.connectWireGuard(guarded, bootTestAlice, args, bootTestOptions) }()
	e.supersedeBoot(bootTestAlice, "importAndConnect")
	e.mu.Unlock()
	select {
	case err := <-result:
		if err == nil || err.Code != errBootSuperseded.Code {
			t.Fatalf("boot attempt after the user's request = %+v, want %s", err, errBootSuperseded.Code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("boot attempt did not return")
	}
	e.state.RLock()
	armed := e.prot != nil
	e.state.RUnlock()
	if armed {
		t.Fatal("the superseded boot attempt installed a protection")
	}
}

// F075: once Shutdown has begun, no operation and no background goroutine
// changes anything, even one that was waiting for the engine lock.
func TestNothingRunsAfterShutdown(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	e.state.Lock()
	e.prot = &protection{Owner: bootTestAlice.UID, Protocol: WireGuard, Options: bootTestOptions, Phase: firewall.PhasePrepared}
	e.state.Unlock()

	// A bridge change queued behind an operation holding the lock.
	e.mu.Lock()
	if !e.goBackground(func() { e.reapplyLocalNetworks(context.Background()) }) {
		t.Fatal("background goroutine refused before Shutdown")
	}
	run := bootTestFakeRun(e, bootAutoConnect, bootTestAlice.UID)
	if got := e.beginShutdown(); got != run || run.ctx.Err() == nil {
		t.Fatal("Shutdown did not stop the boot connection")
	}
	e.mu.Unlock()
	if !e.waitBackground(10 * time.Second) {
		t.Fatal("background goroutine still running")
	}
	if e.fwDirty.Load() || e.fwPresent.Load() {
		t.Fatal("the protection was re-applied after Shutdown began")
	}

	if e.goBackground(func() {}) {
		t.Fatal("background goroutine accepted after Shutdown")
	}
	e.state.Lock()
	e.prot = nil
	e.state.Unlock()
	if _, _, err := e.beginOperation(context.Background(), bootTestAlice); err == nil || err.Code != errShuttingDown.Code {
		t.Fatalf("operation after Shutdown: %+v, want %s", err, errShuttingDown.Code)
	}
	if err := e.connectWireGuard(context.Background(), bootTestAlice, bootTestArgs(t), bootTestOptions); err == nil || err.Code != errShuttingDown.Code {
		t.Fatalf("connection after Shutdown: %+v, want %s", err, errShuttingDown.Code)
	}
	if !e.mu.TryLock() {
		t.Fatal("engine lock kept after a refused operation")
	}
	e.mu.Unlock()
	if _, err := os.Stat(e.protectionPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("protection persisted after Shutdown (%v)", err)
	}
}

func bootTestReadResume(t *testing.T, e *Engine) (resumeIntent, bool) {
	t.Helper()
	data, err := os.ReadFile(e.resumePath())
	if errors.Is(err, os.ErrNotExist) {
		return resumeIntent{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	var intent resumeIntent
	if err := json.Unmarshal(data, &intent); err != nil {
		t.Fatal(err)
	}
	return intent, true
}

func bootTestWriteResume(t *testing.T, e *Engine, intent resumeIntent) {
	t.Helper()
	data, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.resumePath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// F024: Shutdown records the WireGuard connection that was up, or a resume
// still being attempted, and nothing else.
func TestShutdownRecordsTheConnectionToResume(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	args := bootTestArgs(t)
	ctx := context.Background()
	save := func(run *bootRun) {
		e.mu.Lock()
		e.saveResumeLocked(ctx, run)
		e.mu.Unlock()
	}

	e.state.Lock()
	e.wgTunnel = &wg.Tunnel{}
	e.wgOwner = bootTestAlice.UID
	e.wgReconnect = &wgReconnectCache{uid: bootTestAlice.UID, account: "acct-1", publicKey: "public", args: args, opts: bootTestOptions}
	e.state.Unlock()
	save(nil)
	intent, ok := bootTestReadResume(t, e)
	if !ok || intent.UID != bootTestAlice.UID || intent.Name != "alice" || intent.Source != bootSourceFiles || intent.BootID != "boot-a" ||
		intent.AccountID != "acct-1" || intent.PublicKey != "public" || intent.Args.Endpoint != args.Endpoint || !intent.Options.KillSwitch {
		t.Fatalf("resume record = %+v (present %v)", intent, ok)
	}

	// A cache of another account than the tunnel's is not this tunnel.
	e.state.Lock()
	e.wgOwner = bootTestRoot.UID
	e.state.Unlock()
	save(nil)
	if _, ok := bootTestReadResume(t, e); ok {
		t.Fatal("resume recorded for a tunnel the cache does not describe")
	}
	e.state.Lock()
	e.wgTunnel = nil
	e.wgReconnect = nil
	e.state.Unlock()

	// A resume interrupted again is kept; a settled one or a boot
	// connection is not (the setting restarts the latter).
	run := &bootRun{kind: bootResume, uid: bootTestBob.UID, name: "bob", source: bootSourceFiles, account: "acct-2", publicKey: "key-2", args: args, opts: bootTestOptions}
	save(run)
	if intent, ok := bootTestReadResume(t, e); !ok || intent.UID != bootTestBob.UID || intent.Name != "bob" || intent.Source != bootSourceFiles || intent.PublicKey != "key-2" {
		t.Fatalf("pending resume not kept: %+v (present %v)", intent, ok)
	}
	run.settled.Store(true)
	save(run)
	if _, ok := bootTestReadResume(t, e); ok {
		t.Fatal("settled resume recorded again")
	}
	save(&bootRun{kind: bootAutoConnect, uid: bootTestBob.UID, args: args})
	if _, ok := bootTestReadResume(t, e); ok {
		t.Fatal("boot connection recorded as a resume")
	}

	// A resume that a client stopped (disconnect, sign-out) is not recorded
	// either, even when Shutdown finds it before it ended: the next start
	// would reconnect, and arm again, what the user just released.
	for _, stop := range []struct {
		name string
		fn   func(*bootRun)
	}{
		{"disconnect", func(run *bootRun) { e.supersedeBoot(ipc.Caller{UID: run.uid}, "disconnect") }},
		{"sign-out", func(run *bootRun) {
			if err := e.forgetAccount(ipc.Caller{UID: run.uid}); err != nil {
				t.Fatalf("forgetAccount: %v", err)
			}
		}},
	} {
		run := bootTestFakeRun(e, bootResume, bootTestBob.UID)
		run.name, run.source, run.account, run.publicKey, run.args, run.opts = "bob", bootSourceFiles, "acct-2", "key-2", args, bootTestOptions
		save(run)
		if _, ok := bootTestReadResume(t, e); !ok {
			t.Fatalf("%s: pending resume not kept", stop.name)
		}
		stop.fn(run)
		if run.ctx.Err() == nil {
			t.Fatalf("%s: the resume was not stopped", stop.name)
		}
		// The cancelled run has not cleared e.boot yet.
		save(run)
		if _, ok := bootTestReadResume(t, e); ok {
			t.Fatalf("%s: resume recorded after a client stopped it", stop.name)
		}
		e.clearBoot(run)
	}
}

// A disconnect that the server accepted before the signal may run after
// BeginShutdown, once the cancelled resume has cleared e.boot: it still
// keeps Shutdown from recording that resume.
func TestStopAfterBeginShutdownKeepsTheResumeOut(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	run := bootTestFakeRun(e, bootResume, bootTestBob.UID)
	run.name, run.source, run.account, run.publicKey, run.args, run.opts = "bob", bootSourceFiles, "acct-2", "key-2", bootTestArgs(t), bootTestOptions
	e.BeginShutdown()
	// runBoot ends.
	e.clearBoot(run)
	e.supersedeBoot(ipc.Caller{UID: run.uid}, "disconnect")
	if !run.stopped.Load() {
		t.Fatal("the disconnect did not reach the resume Shutdown records")
	}
	e.mu.Lock()
	e.saveResumeLocked(context.Background(), e.beginShutdown())
	e.mu.Unlock()
	if _, ok := bootTestReadResume(t, e); ok {
		t.Fatal("resume recorded after the user disconnected")
	}
}

// A connection request handled after BeginShutdown is refused
// (service_stopping) and changes nothing: it must not keep Shutdown from
// recording the resume, or an upgrade restart would lose the connection.
func TestRefusedConnectAfterBeginShutdownKeepsTheResume(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	for _, method := range []string{"connect", "importAndConnect", "reconnect"} {
		e := bootTestEngine(t)
		run := bootTestFakeRun(e, bootResume, bootTestBob.UID)
		run.name, run.source, run.account, run.publicKey, run.args, run.opts = "bob", bootSourceFiles, "acct-2", "key-2", bootTestArgs(t), bootTestOptions
		e.BeginShutdown()
		// runBoot ends.
		e.clearBoot(run)
		e.supersedeBoot(ipc.Caller{UID: run.uid}, method)
		if run.stopped.Load() {
			t.Fatalf("%s refused at shutdown marked the resume as stopped", method)
		}
		e.mu.Lock()
		e.saveResumeLocked(context.Background(), e.beginShutdown())
		e.mu.Unlock()
		if _, ok := bootTestReadResume(t, e); !ok {
			t.Fatalf("%s refused at shutdown dropped the resume", method)
		}
	}
}

// F115: a panic in the boot connection ends the run, not the service, and
// the run still cleans up after itself.
func TestBootConnectionSurvivesAPanic(t *testing.T) {
	saved := bootConnect
	bootConnect = func(*Engine, context.Context, ipc.Caller, wgConnectArgs, Options) *ipc.Error {
		panic("boot connection failure")
	}
	// Restored after the engine's cleanup, which waits for the run.
	t.Cleanup(func() { bootConnect = saved })
	e := bootTestEngine(t)
	run := &bootRun{kind: bootAutoConnect, uid: 1000, args: bootTestArgs(t), opts: bootTestOptions}
	e.launchBoot(context.Background(), run)
	if !e.waitBackground(10 * time.Second) {
		t.Fatal("the boot connection did not end")
	}
	if bootTestCurrentRun(e) != nil || run.ctx.Err() == nil {
		t.Fatal("the boot connection did not clean up after the panic")
	}
	// The service goes on: later background work still runs.
	ran := make(chan struct{})
	if !e.goBackground(func() { close(ran) }) {
		t.Fatal("background work refused after the panic")
	}
	select {
	case <-ran:
	case <-time.After(10 * time.Second):
		t.Fatal("background work did not run after the panic")
	}
}

// F024: the record is used only by a start of the same boot shortly after
// the stop. It stays until the resumption it describes ends (runBoot).
func TestResumeRecordOnlyForARestartOfTheSameBoot(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	fresh := resumeIntent{UID: bootTestAlice.UID, Name: "alice", BootID: "boot-a", AccountID: "acct-1", Args: bootTestArgs(t), SavedAt: time.Now().UTC()}

	bootTestWriteResume(t, e, fresh)
	if got := e.readResumeIntent(); got == nil || got.UID != fresh.UID {
		t.Fatalf("fresh record = %+v", got)
	}
	if _, ok := bootTestReadResume(t, e); !ok {
		t.Fatal("record removed before the resumption ended")
	}

	rebooted := fresh
	rebooted.BootID = "boot-b"
	bootTestWriteResume(t, e, rebooted)
	if got := e.readResumeIntent(); got != nil {
		t.Fatal("record of a previous boot used")
	}
	if _, ok := bootTestReadResume(t, e); ok {
		t.Fatal("record of a previous boot kept")
	}

	old := fresh
	old.SavedAt = time.Now().Add(-time.Hour).UTC()
	bootTestWriteResume(t, e, old)
	if got := e.readResumeIntent(); got != nil {
		t.Fatal("record of a stop an hour ago used")
	}
	if _, ok := bootTestReadResume(t, e); ok {
		t.Fatal("record of a stop an hour ago kept")
	}
}

// F024/F008: a resume is refused when the account or its identity changed.
func TestResumeRefusedWhenTheAccountChanged(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	public := bootTestRecords(t, e, bootTestAlice.UID)
	intent := &resumeIntent{UID: bootTestAlice.UID, Name: "alice", AccountID: "acct-1", PublicKey: "another key", Args: bootTestArgs(t), Options: bootTestOptions}
	if e.startResume(context.Background(), intent) {
		t.Fatal("resume started with a replaced identity")
	}
	intent.PublicKey = public
	intent.Name = "mallory"
	if e.startResume(context.Background(), intent) {
		t.Fatal("resume started for a uid now carrying another name")
	}
	if bootTestCurrentRun(e) != nil {
		t.Fatal("boot connection started")
	}
}

func TestRestoredKillSwitchOfARemovedAccountBecomesReleasable(t *testing.T) {
	dir := bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	ctx := context.Background()

	kept := &protection{Owner: bootTestAlice.UID, Protocol: WireGuard, Options: bootTestOptions}
	e.adoptOrphanProtection(ctx, kept)
	if kept.Owner != bootTestAlice.UID {
		t.Fatalf("owner of an existing account changed to %d", kept.Owner)
	}

	orphan := &protection{Owner: 1002, Protocol: WireGuard, Options: bootTestOptions}
	e.adoptOrphanProtection(ctx, orphan)
	if orphan.Owner != ownerAnyone {
		t.Fatalf("owner = %d, want anyone", orphan.Owner)
	}
	saved, err := e.savedProtection()
	if err != nil || saved == nil || saved.Owner != ownerAnyone {
		t.Fatalf("persisted protection = %+v (%v)", saved, err)
	}

	// With a directory among the sources, getent's "not found" may be an
	// unreachable directory: the owner keeps the kill switch, whether its
	// account is of the directory (1700) or was removed from the file
	// (1002). A getent failure changes nothing either.
	bootTestFakeGetent(t, dir)
	for _, uid := range []uint32{1700, 1002, 1800} {
		undecided := &protection{Owner: uid, Protocol: WireGuard, Options: bootTestOptions}
		e.adoptOrphanProtection(ctx, undecided)
		if undecided.Owner != uid {
			t.Fatalf("owner %d changed on an undecided lookup: %d", uid, undecided.Owner)
		}
	}
	saved, err = e.savedProtection()
	if err != nil || saved == nil || saved.Owner != ownerAnyone {
		t.Fatalf("persisted protection changed by an undecided lookup: %+v (%v)", saved, err)
	}

	// Local sources only: getent's "not found" is decisive.
	bootTestNSSwitch(t, dir, "files systemd")
	gone := &protection{Owner: 1700, Protocol: WireGuard, Options: bootTestOptions}
	e.adoptOrphanProtection(ctx, gone)
	if gone.Owner != ownerAnyone {
		t.Fatalf("owner = %d with local sources only, want anyone", gone.Owner)
	}
}

// F024 review: the administrator recovery forgets the connection the stop
// of the service recorded.
func TestForgetResume(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestEngine(t)
	bootTestWriteResume(t, e, resumeIntent{UID: bootTestAlice.UID, Name: "alice", BootID: "boot-a", SavedAt: time.Now().UTC()})
	if err := ForgetResume(e.cfg); err != nil {
		t.Fatalf("ForgetResume: %v", err)
	}
	if _, ok := bootTestReadResume(t, e); ok {
		t.Fatal("resume record kept")
	}
	if got := e.readResumeIntent(); got != nil {
		t.Fatalf("resume after the recovery: %+v", got)
	}
	if err := ForgetResume(e.cfg); err != nil {
		t.Fatalf("ForgetResume without a record: %v", err)
	}
}

// Root tests: real boot connections in a network namespace.

// bootTestRootEngine is disconnectTestEngine, shut down at the end so the
// boot connection stops before the fixtures are restored.
func bootTestRootEngine(t *testing.T) *Engine {
	t.Helper()
	e := disconnectTestEngine(t)
	t.Cleanup(e.Shutdown)
	return e
}

// bootTestNextAttempt returns the next attempt, which must have failed
// with a retryable error.
func bootTestNextAttempt(t *testing.T, attempts <-chan *ipc.Error) *ipc.Error {
	t.Helper()
	select {
	case err := <-attempts:
		if err == nil {
			t.Fatal("boot connection established, want a failure")
		}
		return err
	case <-time.After(60 * time.Second):
		t.Fatal("no boot attempt")
	}
	return nil
}

func bootTestWaitStopped(t *testing.T, e *Engine) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for bootTestCurrentRun(e) != nil {
		if time.Now().After(deadline) {
			t.Fatal("boot connection still running")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func bootTestAssertRetryable(t *testing.T, err *ipc.Error) {
	t.Helper()
	switch err.Code {
	case errInvalidConfig.Code, errKeyUnavailable.Code, errOwnedByAnotherUser.Code, errBootSuperseded.Code, errShuttingDown.Code:
		t.Fatalf("attempt failed with %s, want a retryable failure", err.Code)
	}
}

// F023/F067: the boot connection keeps retrying past the twelve attempts of
// the earlier loop, with the protection of its account in place, and a
// refused request of another account does not stop it.
func TestRootBootConnectionKeepsRetrying(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	attempts := bootTestDelays(t, time.Millisecond, 5*time.Millisecond)
	// The owner is at the computer (disconnectTestEngine): another account
	// may not release her protection, so its disconnect is refused and must
	// not stop her run.
	e := bootTestRootEngine(t)
	bootTestRecords(t, e, disconnectTestUser.UID)
	bootTestEnable(t, e, disconnectTestUser.UID, "alice", bootSourceFiles, false)
	e.Restore(context.Background())

	for i := 0; i < 15; i++ {
		bootTestAssertRetryable(t, bootTestNextAttempt(t, attempts))
	}
	run := bootTestCurrentRun(e)
	if run == nil || run.uid != disconnectTestUser.UID || run.kind != bootAutoConnect {
		t.Fatalf("boot connection = %+v, want the one of uid %d still running", run, disconnectTestUser.UID)
	}
	disconnectTestAssertProtected(t, e, WireGuard)

	e.supersedeBoot(bootTestBob, "disconnect")
	bootTestAssertRetryable(t, bootTestNextAttempt(t, attempts))
	if bootTestCurrentRun(e) != run {
		t.Fatal("another account's refused request stopped the boot connection")
	}

	e.supersedeBoot(disconnectTestUser, "disconnect")
	bootTestWaitStopped(t, e)
}

// F023: a network change starts the next attempt at once.
func TestRootBootConnectionWakesOnNetworkChanges(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	attempts := bootTestDelays(t, time.Hour, time.Hour)
	e := bootTestRootEngine(t)
	bootTestRecords(t, e, disconnectTestUser.UID)
	bootTestEnable(t, e, disconnectTestUser.UID, "alice", bootSourceFiles, false)
	e.Restore(context.Background())
	bootTestAssertRetryable(t, bootTestNextAttempt(t, attempts))

	deadline := time.After(30 * time.Second)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-attempts:
			if err == nil {
				t.Fatal("boot connection established, want a failure")
			}
			return
		case <-ticker.C:
			e.events.publish("networkAvailable")
		case <-deadline:
			t.Fatal("a network change did not start a new attempt")
		}
	}
}

// The command takes over from an attempt in progress with a preparation: the
// attempt ends at once with its tunnel, which carried nothing, and the API is
// reached beside it, although the service was not asked to suspend anything.
func TestRootPreparationEndsAnAttemptOfTheService(t *testing.T) {
	if !leakNamespace(t) {
		return
	}
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	attempts := bootTestDelays(t, time.Hour, time.Hour)
	e := newLeakNet(t, "eth0").e
	t.Cleanup(e.Shutdown)
	alice, _, _ := startupTestClients(t, e)
	api := netip.MustParseAddr("203.0.113.7")
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return []netip.Addr{api}, nil })
	bootTestRecords(t, e, alice.UID)
	args := bootTestArgs(t)
	args.Endpoint = leakServer4 + ":51820" // where nothing answers
	last := lastWireGuard{AccountID: "acct-1", Args: args, Options: bootTestOptions, SavedAt: time.Now().UTC()}
	if err := e.vault.WriteJSON(alice.UID, lastWireGuardRecord, last); err != nil {
		t.Fatal(err)
	}
	bootTestEnable(t, e, alice.UID, "alice", bootSourceFiles, false)
	addresses := func() []string {
		t.Helper()
		answer, err := startupTestRequest(e, alice, "wireguard", "resolveApiAddresses", nil)
		if err != nil {
			t.Fatalf("resolveApiAddresses: %+v", err)
		}
		return answer.([]string)
	}
	e.Restore(context.Background())
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		e.state.RLock()
		phase := firewall.PhasePrepared
		if e.prot != nil {
			phase = e.prot.Phase
		}
		e.state.RUnlock()
		if phase == firewall.PhaseTunnel {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the attempt never took the traffic")
		}
	}
	status := e.status(context.Background(), alice)
	if tunnel, _ := status["tunnel"].(map[string]any); tunnel["reason"] != reasonConnecting || status["reconnecting"] != true || status["preparing"] != false {
		t.Fatalf("during the attempt: %+v", status)
	}
	if got := addresses(); len(got) != 0 {
		t.Fatalf("addresses beside the tunnel during the attempt: %v", got)
	}
	begun := time.Now()
	if _, err := startupTestRequest(e, alice, "wireguard", "prepareConnection", bootTestOptions); err != nil {
		t.Fatalf("prepareConnection: %+v", err)
	}
	if err := bootTestNextAttempt(t, attempts); err.Code != errCancelled.Code {
		t.Errorf("the attempt ended with %+v", err)
	}
	if waited := time.Since(begun); waited > 5*time.Second {
		t.Errorf("the attempt went on for %v", waited)
	}
	bootTestWaitStopped(t, e)
	status = e.status(context.Background(), alice)
	if status["tunnel"] != nil || status["reconnecting"] != false {
		t.Errorf("after the preparation: %+v", status)
	}
	disconnectTestAssertProtected(t, e, WireGuard)
	if got := addresses(); !slices.Equal(got, []string{api.String()}) {
		t.Errorf("addresses after the preparation: %v", got)
	}
}

// F023: a boot connection abandoned for good releases the protection its
// attempts installed, but never a kill switch restored from the previous
// run.
func TestRootAbandonedBootConnectionReleasesItsProtection(t *testing.T) {
	for _, restored := range []bool{false, true} {
		name := "installed by the attempts"
		if restored {
			name = "restored kill switch"
		}
		t.Run(name, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			attempts := bootTestDelays(t, time.Millisecond, 5*time.Millisecond)
			e := bootTestRootEngine(t)
			bootTestRecords(t, e, disconnectTestUser.UID)
			bootTestEnable(t, e, disconnectTestUser.UID, "alice", bootSourceFiles, false)
			if restored {
				if err := e.persistProtection(&protection{Owner: disconnectTestUser.UID, Protocol: WireGuard, Options: bootTestOptions}); err != nil {
					t.Fatal(err)
				}
			}
			e.Restore(context.Background())
			bootTestAssertRetryable(t, bootTestNextAttempt(t, attempts))
			disconnectTestAssertProtected(t, e, WireGuard)

			// The identity disappears: the configuration can never connect.
			if err := e.wgIDs.Delete(disconnectTestUser.UID); err != nil {
				t.Fatal(err)
			}
			for {
				err := bootTestNextAttempt(t, attempts)
				if err.Code == errKeyUnavailable.Code {
					break
				}
				bootTestAssertRetryable(t, err)
			}
			bootTestWaitStopped(t, e)
			if restored {
				disconnectTestAssertProtected(t, e, WireGuard)
			} else {
				disconnectTestAssertReleased(t, e)
			}
		})
	}
}

// F024: a WireGuard connection interrupted by a service restart is resumed
// by the next start of the same boot, without the connection at startup
// being enabled; a resume interrupted again is kept, and a reboot discards
// it.
func TestRootConnectionResumedAfterAServiceRestart(t *testing.T) {
	dir := bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	attempts := bootTestDelays(t, time.Millisecond, 5*time.Millisecond)
	e := bootTestRootEngine(t)
	public := bootTestRecords(t, e, disconnectTestUser.UID)
	disconnectTestStartWireGuard(t, e)
	e.state.Lock()
	e.wgReconnect = &wgReconnectCache{uid: disconnectTestUser.UID, account: "acct-1", publicKey: public, args: bootTestArgs(t), opts: bootTestOptions}
	e.state.Unlock()

	e.Shutdown()
	intent, ok := bootTestReadResume(t, e)
	if !ok || intent.UID != disconnectTestUser.UID || intent.Name != "alice" || intent.BootID != "boot-a" {
		t.Fatalf("resume record = %+v (present %v)", intent, ok)
	}

	next, err := New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(next.Shutdown)
	// main gives Restore the process context, which SIGTERM cancels before
	// Shutdown runs.
	processCtx, sigterm := context.WithCancel(context.Background())
	defer sigterm()
	next.Restore(processCtx)
	bootTestAssertRetryable(t, bootTestNextAttempt(t, attempts))
	if _, ok := bootTestReadResume(t, next); !ok {
		t.Fatal("resume record removed before the resumption ended")
	}
	run := bootTestCurrentRun(next)
	if run == nil || run.kind != bootResume || run.uid != disconnectTestUser.UID {
		t.Fatalf("boot connection = %+v, want the resume of uid %d", run, disconnectTestUser.UID)
	}
	if next.autoConnectEnabledFor(disconnectTestUser.UID) {
		t.Fatal("the connection at startup was enabled by the resume")
	}

	sigterm()
	// The resume keeps trying until Shutdown: two more attempts, where a run
	// ended by the context would report at most the one in progress.
	for drained := false; !drained; {
		select {
		case <-attempts:
		default:
			drained = true
		}
	}
	bootTestAssertRetryable(t, bootTestNextAttempt(t, attempts))
	bootTestAssertRetryable(t, bootTestNextAttempt(t, attempts))
	if bootTestCurrentRun(next) != run {
		t.Fatal("the end of the process context stopped the resume")
	}
	next.Shutdown()
	if intent, ok := bootTestReadResume(t, next); !ok || intent.UID != disconnectTestUser.UID {
		t.Fatalf("interrupted resume not kept: %+v (present %v)", intent, ok)
	}

	if err := os.WriteFile(filepath.Join(dir, "boot_id"), []byte("boot-b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rebooted, err := New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rebooted.Shutdown)
	rebooted.Restore(context.Background())
	if bootTestCurrentRun(rebooted) != nil {
		t.Fatal("connection resumed after a reboot")
	}
	if _, ok := bootTestReadResume(t, rebooted); ok {
		t.Fatal("resume record of the previous boot kept")
	}
}

// F075: Shutdown leaves nothing that a late operation reinstalls.
func TestRootNoProtectionReinstalledAfterShutdown(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e := bootTestRootEngine(t)
	bootTestRecords(t, e, disconnectTestUser.UID)
	if err := disconnectTestCall(t, e, WireGuard, "prepareConnection", map[string]any{"killSwitch": false}); err != nil {
		t.Fatalf("prepareConnection: %+v", err)
	}
	e.Shutdown()
	if err := e.connectWireGuard(context.Background(), disconnectTestUser, bootTestArgs(t), bootTestOptions); err == nil || err.Code != errShuttingDown.Code {
		t.Fatalf("connection after Shutdown: %+v, want %s", err, errShuttingDown.Code)
	}
	disconnectTestAssertReleased(t, e)
}
