// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/stealth"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// Tests of the connections the service makes by itself, with their real
// attempts (connectWireGuard, connectOpenVPNWith): the recovery of a lost
// tunnel, the resumption after a restart or a crash of the service, and the
// connection at startup. The firewall is a stub. As an ordinary user an
// attempt fails before its tunnel exists; the tests that need one are
// skipped then, and run as root in a network namespace of their own.

// startupTable records what the engine asks of the firewall.
type startupTable struct {
	mu       sync.Mutex
	policies []firewall.Policy
	removals *int
}

// assertBlocking checks that the kill switch was in every table applied so
// far, and that no table was removed.
func (s *startupTable) assertBlocking(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.policies, func(p firewall.Policy) bool { return !p.KillSwitch }) {
		t.Fatal("a table without the kill switch was applied")
	}
	if *s.removals != 0 {
		t.Fatalf("the table was removed %d times", *s.removals)
	}
}

func (s *startupTable) applied() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.policies)
}

// startupTestEngine is an engine whose accounts are those of
// bootTestAccounts, whose firewall is a stub and whose attempts find no
// network: no name resolves. The stubs of the attempts must be installed
// before: the background work of the engine ends before they are restored.
func startupTestEngine(t *testing.T) (*Engine, *startupTable) {
	t.Helper()
	reconnectTestGuard(t)
	table := &startupTable{}
	saved := applyTable
	applyTable = func(_ context.Context, p firewall.Policy) error {
		table.mu.Lock()
		defer table.mu.Unlock()
		table.policies = append(table.policies, p)
		return nil
	}
	t.Cleanup(func() { applyTable = saved })
	table.removals = stubTableRemoval(t, true, new(error))
	bootProtectionTestOffline(t)
	e := apiTestEngine(t)
	if os.Geteuid() == 0 {
		t.Cleanup(func() {
			e.mu.Lock()
			e.stopWireGuardLocked()
			e.mu.Unlock()
			_ = e.routing.Remove()
		})
	}
	recoveryTestSettle(t, e)
	return e, table
}

// startupTestNext is the next run of the service on the state of e, which
// was killed: it had no time to write or to remove anything.
func startupTestNext(t *testing.T, e *Engine) *Engine {
	t.Helper()
	e.beginShutdown()
	if !e.waitBackground(10 * time.Second) {
		t.Fatal("background goroutines still running")
	}
	next, err := New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	recoveryTestSettle(t, next)
	return next
}

// startupTestRestore is what Restore does of the protection and of the
// connection of the previous run.
func startupTestRestore(t *testing.T, e *Engine) {
	t.Helper()
	interrupted := e.interruptedProtection()
	saved, err := e.savedProtection()
	if err != nil {
		t.Fatal(err)
	}
	if saved != nil {
		e.restoreProtection(saved)
	}
	e.startBootConnection(context.Background(), interrupted)
}

// startupTestRecords gives uid the identity and the last configuration of a
// connection with args, and returns that connection.
func startupTestRecords(t *testing.T, e *Engine, uid uint32, args wgConnectArgs, opts Options) *wgReconnectCache {
	t.Helper()
	id, err := e.idsFor(args).Create(uid, "acct-1")
	if err != nil {
		t.Fatal(err)
	}
	public, err := id.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.vault.WriteJSON(uid, lastWireGuardRecord, lastWireGuard{AccountID: "acct-1", Args: args, Options: opts, SavedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if args.DeviceID != "" {
		// The device it was made for is still the one of this computer.
		if err := e.store.Write(uid, "current_device_id", args.DeviceID); err != nil {
			t.Fatal(err)
		}
	}
	return &wgReconnectCache{uid: uid, account: "acct-1", publicKey: public, args: args, opts: opts}
}

// startupTestTunnel puts the engine in the state of a connected WireGuard
// tunnel of cache, whose record says it is to be resumed.
func startupTestTunnel(t *testing.T, e *Engine, cache *wgReconnectCache) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.state.Lock()
	e.prot = &protection{Owner: cache.uid, Protocol: WireGuard, Options: cache.opts, Phase: firewall.PhaseTunnel}
	e.state.Unlock()
	e.wireGuardConnectedLocked(cache)
	if err := e.setWireGuardResumeLocked(true); err != nil {
		t.Fatal(err)
	}
}

// startupTestStealth is a Stealth connection whose entries expire at until.
func startupTestStealth(t *testing.T, until time.Time) wgConnectArgs {
	t.Helper()
	args := bootTestArgs(t)
	args.DeviceID = "dev-1"
	args.Stealth = stealthTestStealth(t)
	args.Stealth.ValidUntil = until.UTC().Format(time.RFC3339)
	return args
}

// startupTestNow sets the clock the Stealth entries are compared with.
func startupTestNow(t *testing.T, now time.Time) func(time.Time) {
	t.Helper()
	var current atomic.Int64
	current.Store(now.UnixNano())
	saved := stealthNow
	stealthNow = func() time.Time { return time.Unix(0, current.Load()) }
	t.Cleanup(func() { stealthNow = saved })
	return func(now time.Time) { current.Store(now.UnixNano()) }
}

// startupAttempt is one attempt of the service.
type startupAttempt struct {
	args wgConnectArgs
	opts Options
}

// startupTestAttempts records the WireGuard attempts, which answer result,
// or go on for real without one.
func startupTestAttempts(t *testing.T, result func(e *Engine, ctx context.Context) *ipc.Error) <-chan startupAttempt {
	t.Helper()
	attempts := make(chan startupAttempt, 4096)
	saved := bootConnect
	bootConnect = func(e *Engine, ctx context.Context, caller ipc.Caller, args wgConnectArgs, opts Options) *ipc.Error {
		attempts <- startupAttempt{args, opts}
		if result != nil {
			return result(e, ctx)
		}
		return e.connectWireGuard(ctx, caller, args, opts)
	}
	t.Cleanup(func() { bootConnect = saved })
	return attempts
}

func startupTestNextAttempt(t *testing.T, attempts <-chan startupAttempt) startupAttempt {
	t.Helper()
	select {
	case attempt := <-attempts:
		return attempt
	case <-time.After(20 * time.Second):
		t.Fatal("no attempt")
	}
	return startupAttempt{}
}

// startupTestWake announces the network until the run ends another attempt,
// and returns what that one answered.
func startupTestWake(t *testing.T, e *Engine, attempts <-chan *ipc.Error) *ipc.Error {
	t.Helper()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.After(20 * time.Second)
	for {
		select {
		case err := <-attempts:
			return err
		case <-ticker.C:
			e.events.publish("networkAvailable")
		case <-deadline:
			t.Fatal("a network change did not start a new attempt")
		}
	}
}

// startupTestWakeUntil announces the network until an attempt answers something
// else than code, which one more attempt may still do for an earlier event.
func startupTestWakeUntil(t *testing.T, e *Engine, attempts <-chan *ipc.Error, code string) *ipc.Error {
	t.Helper()
	for range 10 {
		if err := startupTestWake(t, e, attempts); err == nil || err.Code != code {
			return err
		}
	}
	t.Fatalf("every attempt answers %s", code)
	return nil
}

// startupTestAssertArmed checks that the kill switch is on, also while an
// attempt has its tunnel up.
func startupTestAssertArmed(t *testing.T, e *Engine) {
	t.Helper()
	e.state.RLock()
	defer e.state.RUnlock()
	if e.prot == nil || !e.prot.Options.KillSwitch {
		t.Fatalf("protection = %+v, want the kill switch kept", e.prot)
	}
}

func startupTestReconnecting(t *testing.T, e *Engine, caller ipc.Caller) bool {
	t.Helper()
	reconnecting, _ := recoveryTestStatus(t, e, caller)
	return reconnecting
}

// silentOpenVPN is an OpenVPN client whose server does not answer.
type silentOpenVPN struct{ *fakeOpenVPN }

func (silentOpenVPN) WaitConnected(context.Context, time.Duration) (ovpn.Status, error) {
	return ovpn.Status{}, &ovpn.Failure{Code: "openvpn_no_server_response"}
}

func newSilentOpenVPN() openVPNProcess {
	return silentOpenVPN{&fakeOpenVPN{changed: make(chan struct{}), done: make(chan struct{})}}
}

// startupTestOpenVPN makes start stand for the OpenVPN client, and counts its
// starts. It must be called before the engine is created.
func startupTestOpenVPN(t *testing.T, start func() (openVPNProcess, error)) *atomic.Int32 {
	t.Helper()
	starts := new(atomic.Int32)
	savedSupported, savedStart, savedModule := ovpnSupported, ovpnStart, ovpnLoadModule
	ovpnSupported = func() bool { return true }
	ovpnLoadModule = func(context.Context) string { return "" }
	ovpnStart = func(context.Context, string, string, string) (openVPNProcess, error) {
		starts.Add(1)
		return start()
	}
	t.Cleanup(func() { ovpnSupported, ovpnStart, ovpnLoadModule = savedSupported, savedStart, savedModule })
	return starts
}

// startupTestActivation is an activation of the OpenVPN identity of alice.
func startupTestActivation(t *testing.T, e *Engine) ovpnActivationArgs {
	t.Helper()
	// The profile only accepts a management socket under /run, where nothing
	// is created.
	e.cfg.RunDir = "/run/fuzevpn-test-startup"
	return openVPNFailureTestArgs(t, e, "203.0.113.10")
}

// startupTestLoseOpenVPN is the loss of a connected OpenVPN tunnel of cache,
// as the watchdog finds it.
func startupTestLoseOpenVPN(t *testing.T, e *Engine, cache *ovpnReconnectCache) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.openVPNConnectedLocked(cache, false)
	e.tunnelLostLocked(context.Background(), OpenVPN)
}

// Whatever the connection and whatever interrupted it, a cause that passes (a
// name that does not resolve, a server that does not answer) never ends the
// attempts: the service says it is reconnecting, a network change starts the
// next one, and the kill switch stays in place throughout.
func TestAttemptsGoOnAfterAPassingFailure(t *testing.T) {
	connections := []struct {
		name string
		args func(*testing.T) wgConnectArgs // nil: OpenVPN
	}{
		{"wireguard", bootTestArgs},
		{"amneziawg", amneziaTestArgs},
		{"stealth", func(t *testing.T) wgConnectArgs { return startupTestStealth(t, time.Now().Add(time.Hour)) }},
		{"openvpn", nil},
	}
	for _, connection := range connections {
		triggers := []string{"lost tunnel", "service restart", "crash", "computer restart"}
		causes := []string{"name", "silent server"}
		if connection.args == nil {
			// OpenVPN is not brought back by another run of the service, and
			// its server is given by address.
			triggers, causes = triggers[:1], causes[1:]
		}
		for _, trigger := range triggers {
			for _, cause := range causes {
				t.Run(connection.name+"/"+trigger+"/"+cause, func(t *testing.T) {
					silent := cause == "silent server"
					if silent && connection.args != nil {
						disconnectTestRequireRoot(t)
					}
					bootTestAccounts(t, bootTestPasswd, bootTestGroup)
					results := bootTestDelays(t, time.Hour, time.Hour)
					startupTestOpenVPN(t, func() (openVPNProcess, error) { return newSilentOpenVPN(), nil })
					want := errNetworkUnavailable.Code
					if silent {
						want = startupTestSilentServer(t, connection.name)
					}
					e, table := startupTestEngine(t)
					if silent {
						stubConnectivity(t, netconf.ConnectivityUnknown, new(int))
						stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
							return []netip.Addr{netip.MustParseAddr(stealthRootServer)}, nil
						})
					}
					if connection.args == nil {
						e.state.Lock()
						e.prot = &protection{Owner: bootTestAlice.UID, Protocol: OpenVPN, Options: bootTestOptions, Phase: firewall.PhasePrepared}
						e.state.Unlock()
						startupTestLoseOpenVPN(t, e, &ovpnReconnectCache{uid: bootTestAlice.UID, args: startupTestActivation(t, e), opts: bootTestOptions})
					} else {
						cache := startupTestRecords(t, e, bootTestAlice.UID, connection.args(t), bootTestOptions)
						e.state.Lock()
						e.prot = preparedProtection(bootTestAlice.UID)
						e.state.Unlock()
						switch trigger {
						case "lost tunnel":
							recoveryTestLoseWireGuard(t, e, cache)
						case "service restart":
							startupTestResume(t, e, cache, "alice", bootSourceFiles)
							e.startBootConnection(context.Background(), nil)
						case "crash":
							startupTestTunnel(t, e, cache)
							e = startupTestNext(t, e)
							startupTestRestore(t, e)
						case "computer restart":
							bootTestEnable(t, e, cache.uid, "alice", bootSourceFiles, false)
							e.startBootConnection(context.Background(), nil)
						}
					}

					for attempt := 1; attempt <= 3; attempt++ {
						// The first one starts at once.
						var err *ipc.Error
						if attempt == 1 {
							err = bootTestNextAttempt(t, results)
						} else {
							err = startupTestWake(t, e, results)
						}
						if err == nil || err.Code != want {
							t.Fatalf("attempt %d: %+v, want %s", attempt, err, want)
						}
						if !startupTestReconnecting(t, e, bootTestAlice) {
							t.Fatalf("after attempt %d the service does not say it is reconnecting", attempt)
						}
						startupTestAssertArmed(t, e)
					}
					table.assertBlocking(t)
					// A client ends it.
					e.supersedeBoot(bootTestAlice, "prepareConnection")
					bootTestWaitStopped(t, e)
					recoveryTestAssertBlocking(t, e)
				})
			}
		}
	}
}

// startupTestSilentServer shortens the wait for a server that does not
// answer, and returns the code of a connection of that name to it.
func startupTestSilentServer(t *testing.T, connection string) string {
	t.Helper()
	if connection == "openvpn" {
		return "openvpn_no_server_response"
	}
	saved := handshakeTimeout
	handshakeTimeout = 50 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = saved })
	stealthRootNamespace(t)
	if connection == "stealth" {
		stealthTestBudgets(t, 50*time.Millisecond, time.Minute)
		stealthRootRelays(t, stealthRootTarget{endpoint: netip.MustParseAddrPort(stealthRootServer + ":51820")}, func(stealth.Attempt) bool { return true })
		return "stealth_entries_failed"
	}
	return errHandshake.Code
}

// The delay between the attempts grows; a network change or the end of a
// suspend starts the next one and the delays over: the failures that came
// before say nothing of the new network.
func TestDelayStartsOverAfterAnEvent(t *testing.T) {
	bootTestDelays(t, time.Millisecond, 8*time.Millisecond)
	e, _ := startupTestEngine(t)
	run := bootTestFakeRun(e, bootAutoConnect, bootTestAlice.UID)
	wake := make(chan struct{}, 1)
	for _, c := range []struct{ delay, want time.Duration }{{time.Millisecond, 2 * time.Millisecond}, {4 * time.Millisecond, 8 * time.Millisecond}, {8 * time.Millisecond, 8 * time.Millisecond}} {
		if next, ok := e.bootPause(run, wake, c.delay); !ok || next != c.want {
			t.Fatalf("after a pause of %v: %v, %v, want %v", c.delay, next, ok, c.want)
		}
	}
	wake <- struct{}{}
	if next, ok := e.bootPause(run, wake, time.Hour); !ok || next != bootRetryFirst {
		t.Fatalf("after an event: %v, %v, want %v", next, ok, bootRetryFirst)
	}
	run.cancel()
	if _, ok := e.bootPause(run, wake, time.Hour); ok {
		t.Fatal("a stopped run goes on")
	}
}

// The attempts to bring a lost WireGuard tunnel back go on by themselves, and
// the configuration they replay stays for a reconnection a client asks.
func TestFailedRecoveryKeepsItsConfiguration(t *testing.T) {
	results := bootTestDelays(t, time.Millisecond, time.Millisecond)
	e, _ := startupTestEngine(t)
	cache := startupTestRecords(t, e, bootTestAlice.UID, bootTestArgs(t), bootTestOptions)
	e.state.Lock()
	e.prot = preparedProtection(cache.uid)
	e.ovpnReconnect = &ovpnReconnectCache{uid: cache.uid}
	e.state.Unlock()
	recoveryTestLoseWireGuard(t, e, cache)
	for attempt := 1; attempt <= 5; attempt++ {
		if err := bootTestNextAttempt(t, results); err.Code != errNetworkUnavailable.Code {
			t.Fatalf("attempt %d: %+v, want %s", attempt, err, errNetworkUnavailable.Code)
		}
	}
	e.state.RLock()
	kept, openVPN := e.wgReconnect, e.ovpnReconnect
	e.state.RUnlock()
	if kept != cache || openVPN != nil {
		t.Fatalf("caches after the attempts: WireGuard %+v, OpenVPN %+v, want the first alone", kept, openVPN)
	}
}

// startupDirectory is a directory service that knows carol, uid 70001. The
// service finds the account through getent, and the vault through its own
// lookup: each answers only once told to.
type startupDirectory struct {
	dir   string
	vault *switchableAccount
}

const startupTestCarol = 70001

func startupTestDirectory(t *testing.T) *startupDirectory {
	t.Helper()
	d := &startupDirectory{dir: bootTestAccounts(t, bootTestPasswd, bootTestGroup), vault: &switchableAccount{visible: true}}
	script := filepath.Join(d.dir, "getent")
	content := "#!/bin/sh\necho >>'" + d.dir + "/asked'\ncat '" + d.dir + "/answer' 2>/dev/null || exit 2\n"
	if err := os.WriteFile(script, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	bootTestNSSwitch(t, d.dir, "files sss")
	bootGetent = script
	return d
}

// install gives e a vault whose accounts are those of the directory. The
// vault is the one the engine made, with another lookup.
func (d *startupDirectory) install(t *testing.T, e *Engine) {
	t.Helper()
	v, err := vault.New(e.cfg.StateDir, vault.WithAccountLookup(d.vault.lookup))
	if err != nil {
		t.Fatal(err)
	}
	e.vault, e.wgIDs, e.ovpnIDs = v, identity.WireGuardStore{Vault: v}, identity.OpenVPNStore{Vault: v}
	e.awgIDs = identity.WireGuardStore{Vault: v, Record: identity.AmneziaWGRecord}
	e.store = vault.NewStore(v)
}

// answer makes getent find uid 70001 under name.
func (d *startupDirectory) answer(t *testing.T, name string) {
	t.Helper()
	line := name + ":x:70001:70001::/home/" + name + ":/bin/bash\n"
	if err := vault.WriteFileAtomic(filepath.Join(d.dir, "answer"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
}

// waitTurns waits until getent was asked n more times: a run that waits for
// its account asks once per turn.
func (d *startupDirectory) waitTurns(t *testing.T, n int) {
	t.Helper()
	asked := func() int {
		data, err := os.ReadFile(filepath.Join(d.dir, "asked"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return len(data)
	}
	start := asked()
	waitFor(t, func() bool { return asked() >= start+n })
}

// startupTestResume records connection as the one Shutdown interrupted.
func startupTestResume(t *testing.T, e *Engine, connection *wgReconnectCache, name, source string) {
	t.Helper()
	bootTestWriteResume(t, e, resumeIntent{UID: connection.uid, Name: name, Source: source, BootID: "boot-a", AccountID: connection.account,
		PublicKey: connection.publicKey, Args: connection.args, Options: connection.opts, SavedAt: time.Now().UTC()})
}

// An account of a directory (SSSD, LDAP, systemd-homed) that does not answer
// yet when the service starts is waited for, whatever the service has to
// bring back, also when it is killed meanwhile. Nothing is armed until the
// account resolves; then the attempt starts.
func TestStartupWaitsForADirectoryAccount(t *testing.T) {
	for _, trigger := range []string{"computer restart", "service restart", "crash"} {
		for _, restored := range []bool{false, true} {
			name := trigger
			if restored {
				name += " under a kill switch"
			}
			t.Run(name, func(t *testing.T) {
				results := bootTestDelays(t, 5*time.Millisecond, 5*time.Millisecond)
				attempts := startupTestAttempts(t, nil)
				d := startupTestDirectory(t)
				e, table := startupTestEngine(t)
				d.install(t, e)
				carol := ipc.Caller{UID: startupTestCarol, GID: startupTestCarol}
				opts := Options{DNSProtection: true}
				if restored {
					opts.KillSwitch = true
				}
				cache := startupTestRecords(t, e, carol.UID, bootTestArgs(t), opts)
				switch trigger {
				case "computer restart":
					bootTestEnable(t, e, carol.UID, "carol", bootSourceNSS, false)
				case "service restart":
					startupTestResume(t, e, cache, "carol", bootSourceNSS)
				case "crash":
					startupTestTunnel(t, e, cache)
				}
				if restored && trigger != "crash" {
					if err := e.persistProtection(&protection{Owner: carol.UID, Protocol: WireGuard, Options: opts}); err != nil {
						t.Fatal(err)
					}
				}
				d.vault.set(false)

				waiting := func(why string) {
					t.Helper()
					if !startupTestReconnecting(t, e, carol) {
						t.Fatalf("%s: the service does not say it is reconnecting", why)
					}
					if len(attempts) != 0 || table.applied() != 0 || *table.removals != 0 {
						t.Fatalf("%s: %d attempts, %d tables applied, %d removed, want nothing done", why, len(attempts), table.applied(), *table.removals)
					}
					if e.protected() != restored {
						t.Fatalf("%s: protection in place = %v, want %v", why, e.protected(), restored)
					}
				}
				e = startupTestNext(t, e)
				d.install(t, e)
				startupTestRestore(t, e)
				d.waitTurns(t, 3)
				waiting("account not found")

				// Killed while it waits, the service waits again.
				e = startupTestNext(t, e)
				d.install(t, e)
				startupTestRestore(t, e)
				d.waitTurns(t, 3)
				waiting("service killed during the wait")

				d.answer(t, "carol")
				d.vault.waitTurns(t, 6)
				waiting("account not known to the vault")

				d.vault.set(true)
				attempt := startupTestNextAttempt(t, attempts)
				if attempt.args.ServerPublicKey != cache.args.ServerPublicKey {
					t.Fatalf("attempt with %+v, want the connection of the account", attempt.args)
				}
				if err := bootTestNextAttempt(t, results); err.Code != errNetworkUnavailable.Code {
					t.Fatalf("attempt: %+v, want %s", err, errNetworkUnavailable.Code)
				}
				e.state.RLock()
				defer e.state.RUnlock()
				if e.prot == nil || e.prot.Owner != carol.UID || !e.prot.Options.DNSProtection || e.prot.Options.KillSwitch != restored {
					t.Fatalf("protection of the attempt = %+v", e.prot)
				}
			})
		}
	}
}

// The attempts that follow the wait for an account have delays of their own:
// the first pause is the short one, however long the wait was.
func TestDelaysOfTheAttemptsStartAfterTheWait(t *testing.T) {
	var log shutdownTestLog
	saved := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(saved) })
	results := bootTestDelays(t, time.Millisecond, time.Hour)
	d := startupTestDirectory(t)
	e, _ := startupTestEngine(t)
	d.install(t, e)
	startupTestRecords(t, e, startupTestCarol, bootTestArgs(t), bootTestOptions)
	bootTestEnable(t, e, startupTestCarol, "carol", bootSourceNSS, false)
	d.vault.set(false)
	startupTestRestore(t, e)
	d.waitTurns(t, 5)
	d.answer(t, "carol")
	d.vault.set(true)
	bootTestNextAttempt(t, results)
	failed := regexp.MustCompile(`msg="boot connection attempt failed".*retry_in=(\S+)`)
	waitFor(t, func() bool { return failed.MatchString(log.String()) })
	if retry := failed.FindStringSubmatch(log.String())[1]; retry != "1ms" {
		t.Fatalf("pause after the first attempt = %s, want 1ms", retry)
	}
}

// A normal stop of the service while the account of a resumption is still
// waited for records the connection again.
func TestShutdownRecordsAResumptionThatWaits(t *testing.T) {
	bootTestDelays(t, 5*time.Millisecond, 5*time.Millisecond)
	attempts := startupTestAttempts(t, nil)
	d := startupTestDirectory(t)
	e, _ := startupTestEngine(t)
	d.install(t, e)
	cache := startupTestRecords(t, e, startupTestCarol, bootTestArgs(t), bootTestOptions)
	startupTestResume(t, e, cache, "carol", bootSourceNSS)
	startupTestRestore(t, e)
	d.waitTurns(t, 2)

	run := e.beginShutdown()
	if !e.waitBackground(10 * time.Second) {
		t.Fatal("background goroutines still running")
	}
	if err := os.Remove(e.resumePath()); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.saveResumeLocked(context.Background(), run)
	e.mu.Unlock()
	intent, ok := bootTestReadResume(t, e)
	if !ok || intent.UID != startupTestCarol || intent.Name != "carol" || intent.Source != bootSourceNSS || intent.BootID != "boot-a" ||
		intent.AccountID != cache.account || intent.PublicKey != cache.publicKey || intent.Args.Endpoint != cache.args.Endpoint || !intent.Options.KillSwitch {
		t.Fatalf("resume record = %+v (present %v), want the connection that waited", intent, ok)
	}
	if len(attempts) != 0 {
		t.Fatal("an attempt was made although the account never resolved")
	}
}

// When the account a resumption waited for turns out not to be the one that
// was connected, the connection at startup applies, as it would have at
// once. When a client ended the wait, nothing follows.
func TestWaitingResumptionLeavesItsPlaceToTheConnectionAtStartup(t *testing.T) {
	for _, c := range []struct {
		name    string
		end     func(t *testing.T, e *Engine, d *startupDirectory)
		follows bool
	}{
		{"account renamed", func(t *testing.T, _ *Engine, d *startupDirectory) { d.answer(t, "dave") }, true},
		{"another identity", func(t *testing.T, e *Engine, d *startupDirectory) {
			if _, err := e.wgIDs.Create(startupTestCarol, "acct-2"); err != nil {
				t.Fatal(err)
			}
			d.answer(t, "carol")
		}, true},
		{"stopped by its account", func(t *testing.T, e *Engine, _ *startupDirectory) {
			e.supersedeBoot(ipc.Caller{UID: startupTestCarol}, "disconnectAll")
		}, false},
		{"signed out", func(t *testing.T, e *Engine, _ *startupDirectory) {
			if err := e.forgetAccount(ipc.Caller{UID: startupTestCarol}); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"setting switched off meanwhile", func(t *testing.T, e *Engine, d *startupDirectory) {
			if err := e.setAutoConnect(context.Background(), bootTestAlice, false); err != nil {
				t.Fatal(err)
			}
			d.answer(t, "dave")
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			results := bootTestDelays(t, 5*time.Millisecond, 5*time.Millisecond)
			attempts := startupTestAttempts(t, nil)
			d := startupTestDirectory(t)
			e, _ := startupTestEngine(t)
			d.install(t, e)
			startupTestResume(t, e, startupTestRecords(t, e, startupTestCarol, bootTestArgs(t), bootTestOptions), "carol", bootSourceNSS)
			startup := startupTestRecords(t, e, bootTestAlice.UID, bootTestArgs(t), bootTestOptions)
			bootTestEnable(t, e, bootTestAlice.UID, "alice", bootSourceFiles, false)
			startupTestRestore(t, e)
			d.waitTurns(t, 2)
			if run := bootTestCurrentRun(e); run == nil || run.kind != bootResume || run.uid != startupTestCarol {
				t.Fatalf("run = %+v, want the resumption of carol", run)
			}

			c.end(t, e, d)
			if !c.follows {
				bootTestWaitStopped(t, e)
				if len(attempts) != 0 {
					t.Fatal("an attempt followed")
				}
			} else {
				if attempt := startupTestNextAttempt(t, attempts); attempt.args.ServerPublicKey != startup.args.ServerPublicKey {
					t.Fatalf("attempt with %+v, want the connection at startup of alice", attempt.args)
				}
				bootTestNextAttempt(t, results)
				if run := bootTestCurrentRun(e); run == nil || run.kind != bootAutoConnect || run.uid != bootTestAlice.UID {
					t.Fatalf("run = %+v, want the connection at startup of alice", run)
				}
			}
			if _, ok := bootTestReadResume(t, e); ok {
				t.Fatal("the record of the resumption is still there")
			}
			// Its account stops the run that followed.
			e.supersedeBoot(bootTestAlice, "disconnectAll")
			bootTestWaitStopped(t, e)
		})
	}
}

// The connection at startup that waits for its account ends without an
// attempt when the account is certainly gone, which switches the setting off,
// when a protection of another account came in the meantime, or when a client
// acts.
func TestWaitingConnectionAtStartupEnds(t *testing.T) {
	for _, c := range []struct {
		name string
		end  func(t *testing.T, e *Engine, d *startupDirectory)
		kept bool
	}{
		{"account deleted", func(t *testing.T, _ *Engine, d *startupDirectory) { bootTestNSSwitch(t, d.dir, "files") }, false},
		{"protection of another account", func(t *testing.T, e *Engine, d *startupDirectory) {
			e.state.Lock()
			e.prot = preparedProtection(bootTestAlice.UID)
			e.state.Unlock()
			d.answer(t, "carol")
		}, true},
		{"connection of its account", func(t *testing.T, e *Engine, _ *startupDirectory) {
			e.supersedeBoot(ipc.Caller{UID: startupTestCarol}, "connect")
		}, true},
		{"setting switched off", func(t *testing.T, e *Engine, _ *startupDirectory) {
			if err := e.setAutoConnect(context.Background(), ipc.Caller{UID: startupTestCarol}, false); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			bootTestDelays(t, 5*time.Millisecond, 5*time.Millisecond)
			attempts := startupTestAttempts(t, nil)
			d := startupTestDirectory(t)
			e, table := startupTestEngine(t)
			d.install(t, e)
			startupTestRecords(t, e, startupTestCarol, bootTestArgs(t), bootTestOptions)
			bootTestEnable(t, e, startupTestCarol, "carol", bootSourceNSS, false)
			startupTestRestore(t, e)
			d.waitTurns(t, 2)
			_, seq := tunnelStateTestEvents(e, 0)

			c.end(t, e, d)
			bootTestWaitStopped(t, e)
			if len(attempts) != 0 || table.applied() != 0 || *table.removals != 0 {
				t.Fatalf("%d attempts, %d tables applied, %d removed, want nothing done", len(attempts), table.applied(), *table.removals)
			}
			if e.autoConnectEnabledFor(startupTestCarol) != c.kept {
				t.Fatalf("connection at startup enabled = %v, want %v", !c.kept, c.kept)
			}
			if startupTestReconnecting(t, e, ipc.Caller{UID: startupTestCarol}) {
				t.Fatal("the service still says it is reconnecting")
			}
			waitFor(t, func() bool { names, _ := tunnelStateTestEvents(e, seq); return slices.Contains(names, "statusChanged") })
		})
	}
}

// A connection the service replays never replaces the options of the
// protection in place by its own: a kill switch armed for one protocol while
// the tunnel of the other was still up survives the loss of that tunnel, in
// memory and on disk.
func TestRecoveryKeepsAKillSwitchArmedForTheOtherProtocol(t *testing.T) {
	for _, lost := range []Protocol{OpenVPN, WireGuard} {
		t.Run(string(lost)+" lost", func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			results := bootTestDelays(t, time.Millisecond, time.Millisecond)
			startupTestOpenVPN(t, func() (openVPNProcess, error) { return nil, &ovpn.Failure{Code: "openvpn_adapter_failed"} })
			e, table := startupTestEngine(t)
			// The connection was made with everything off. The protection was
			// then armed for the other protocol.
			if _, err := e.prepareConnection(context.Background(), bootTestAlice, disconnectTestOther(lost), nil); err != nil {
				t.Fatal(err)
			}
			if lost == OpenVPN {
				startupTestLoseOpenVPN(t, e, &ovpnReconnectCache{uid: bootTestAlice.UID, args: startupTestActivation(t, e)})
			} else {
				cache := startupTestRecords(t, e, bootTestAlice.UID, bootTestArgs(t), Options{})
				e.mu.Lock()
				e.wireGuardConnectedLocked(cache)
				e.tunnelLostLocked(context.Background(), WireGuard)
				e.mu.Unlock()
			}
			for attempt := 1; attempt <= 3; attempt++ {
				bootTestNextAttempt(t, results)
			}
			e.supersedeBoot(bootTestAlice, "prepareConnection")
			bootTestWaitStopped(t, e)
			recoveryTestAssertBlocking(t, e)
			table.assertBlocking(t)
			saved, err := e.savedProtection()
			if err != nil || saved == nil || !saved.Options.KillSwitch || !saved.Options.DNSProtection || !saved.Options.WebRTCProtection {
				t.Fatalf("protection.json = %+v (%v), want the options armed last", saved, err)
			}
		})
	}
}

// The options in force when the service ends are those of the connection it
// brings back, whatever those of its last success: a preparation may have
// added a protection since. It cannot have removed one.
func TestResumptionKeepsTheOptionsInForce(t *testing.T) {
	for _, c := range []struct {
		name                   string
		connected, after, want Options
	}{
		{"protections added", Options{}, Options{DNSProtection: true, WebRTCProtection: true}, Options{DNSProtection: true, WebRTCProtection: true}},
		{"protections left out", bootTestOptions, Options{WebRTCProtection: true}, bootTestOptions},
		{"kill switch added", Options{}, bootTestOptions, bootTestOptions},
	} {
		for _, killed := range []bool{false, true} {
			name := c.name + ", stopped"
			if killed {
				name = c.name + ", killed"
			}
			t.Run(name, func(t *testing.T) {
				bootTestAccounts(t, bootTestPasswd, bootTestGroup)
				results := bootTestDelays(t, time.Hour, time.Hour)
				e, _ := startupTestEngine(t)
				cache := startupTestRecords(t, e, bootTestAlice.UID, bootTestArgs(t), c.connected)
				startupTestTunnel(t, e, cache)
				e.state.Lock()
				e.wgTunnel, e.wgOwner = &wg.Tunnel{}, cache.uid
				e.state.Unlock()
				raw, err := json.Marshal(map[string]bool{
					"killSwitch": c.after.KillSwitch, "dnsProtection": c.after.DNSProtection, "webRtcProtection": c.after.WebRTCProtection,
				})
				if err != nil {
					t.Fatal(err)
				}
				if _, ipcErr := e.prepareConnection(context.Background(), bootTestAlice, WireGuard, raw); ipcErr != nil {
					t.Fatal(ipcErr)
				}
				if !killed {
					e.Shutdown()
				}
				next := startupTestNext(t, e)
				startupTestRestore(t, next)
				if err := bootTestNextAttempt(t, results); err.Code != errNetworkUnavailable.Code {
					t.Fatalf("attempt: %+v, want %s", err, errNetworkUnavailable.Code)
				}
				next.state.RLock()
				defer next.state.RUnlock()
				if next.prot == nil || !reflect.DeepEqual(next.prot.Options, c.want) {
					t.Fatalf("protection of the resumption = %+v, want the options %+v", next.prot, c.want)
				}
			})
		}
	}
}

// A service killed while it resumes a connection that a normal stop
// interrupted takes it up again. A client that stopped the resumption has the
// last word, whatever happens to the service next.
func TestResumptionSurvivesTheEndOfTheService(t *testing.T) {
	for _, method := range []string{"", "disconnect", "disconnectAll", "connect", "prepareConnection"} {
		name := method
		if name == "" {
			name = "no client"
		}
		t.Run(name, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			results := bootTestDelays(t, time.Millisecond, time.Millisecond)
			e, _ := startupTestEngine(t)
			cache := startupTestRecords(t, e, bootTestAlice.UID, bootTestArgs(t), bootTestOptions)
			startupTestResume(t, e, cache, "alice", bootSourceFiles)
			startupTestRestore(t, e)
			for range 2 {
				bootTestNextAttempt(t, results)
			}
			if method != "" {
				e.supersedeBoot(bootTestAlice, method)
				if _, ok := bootTestReadResume(t, e); ok {
					t.Fatal("the record of the resumption is still there once a client stopped it")
				}
				bootTestWaitStopped(t, e)
			}
			next := startupTestNext(t, e)
			startupTestRestore(t, next)
			run := bootTestCurrentRun(next)
			if method != "" {
				if run != nil {
					t.Fatalf("run = %+v, want none after a client stopped the resumption", run)
				}
				return
			}
			if run == nil || run.kind != bootResume || run.uid != cache.uid || run.target().publicKey != cache.publicKey {
				t.Fatalf("run = %+v, want the same resumption", run)
			}
		})
	}
}

// The record of a resumption goes with it, whether it connected or can never
// connect.
func TestResumptionRecordGoesWithItsEnd(t *testing.T) {
	for _, end := range []*ipc.Error{nil, errKeyUnavailable} {
		bootTestAccounts(t, bootTestPasswd, bootTestGroup)
		bootTestDelays(t, time.Millisecond, time.Millisecond)
		var calls atomic.Int32
		startupTestAttempts(t, func(e *Engine, _ context.Context) *ipc.Error {
			if _, ok := bootTestReadResume(t, e); !ok {
				t.Error("no record during an attempt")
			}
			if calls.Add(1) < 3 {
				return errHandshake
			}
			return end
		})
		e, _ := startupTestEngine(t)
		startupTestResume(t, e, startupTestRecords(t, e, bootTestAlice.UID, bootTestArgs(t), bootTestOptions), "alice", bootSourceFiles)
		startupTestRestore(t, e)
		bootTestWaitStopped(t, e)
		if _, ok := bootTestReadResume(t, e); ok || calls.Load() != 3 {
			t.Fatalf("ended with %v after %d attempts: record present = %v, want none after 3", end, calls.Load(), ok)
		}
	}
}

// startupTestRequest sends what a client sends, after the authorization.
func startupTestRequest(e *Engine, caller ipc.Caller, channel, method string, args any) (any, *ipc.Error) {
	raw, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	return e.Handle(context.Background(), caller, ipc.Request{Version: 1, Channel: channel, Method: method, Args: raw})
}

// startupTestClients gives e the accounts alice and bob, both allowed to
// control the VPN, whose sessions are active.
func startupTestClients(t *testing.T, e *Engine) (alice, bob ipc.Caller, d *fakeDirectory) {
	t.Helper()
	e.access, d = newTestAccess(t)
	account := d.accounts[1000]
	account.groups = append(account.groups, testControlGID)
	d.accounts[1000] = account
	d.states = map[uint32]string{1000: "active", 1001: "active"}
	return testCaller(1000, newFakePeer()), testCaller(1001, newFakePeer()), d
}

// The window, which prepares its own connection, and fuzevpn disconnect both
// end what the service brings back, while it tries and while it waits. No
// attempt follows.
func TestClientsEndARun(t *testing.T) {
	for _, during := range []string{"attempt", "wait"} {
		for _, method := range []string{"prepareConnection", "disconnectAll"} {
			t.Run(method+" during the "+during, func(t *testing.T) {
				bootTestAccounts(t, bootTestPasswd, bootTestGroup)
				results := bootTestDelays(t, time.Hour, time.Hour)
				attempts := startupTestAttempts(t, nil)
				e, _ := startupTestEngine(t)
				resolving := make(chan struct{}, 1)
				if during == "attempt" {
					// Under the engine lock, until the attempt is cancelled.
					var calls atomic.Int32
					stubResolver(t, func(ctx context.Context, _ string, _ uint32) ([]netip.Addr, error) {
						if calls.Add(1) == 1 {
							resolving <- struct{}{}
							<-ctx.Done()
						}
						return nil, errors.New("no answer")
					})
				}
				if err := e.persistProtection(&protection{Owner: bootTestAlice.UID, Protocol: WireGuard, Options: bootTestOptions}); err != nil {
					t.Fatal(err)
				}
				alice, _, _ := startupTestClients(t, e)
				cache := startupTestRecords(t, e, alice.UID, bootTestArgs(t), bootTestOptions)
				startupTestResume(t, e, cache, "alice", bootSourceFiles)
				startupTestRestore(t, e)
				startupTestNextAttempt(t, attempts)
				if during == "attempt" {
					select {
					case <-resolving:
					case <-time.After(10 * time.Second):
						t.Fatal("the attempt did not start")
					}
				} else {
					bootTestNextAttempt(t, results)
				}

				if _, err := startupTestRequest(e, alice, "wireguard", method, map[string]any{}); err != nil {
					t.Fatalf("%s: %+v", method, err)
				}
				bootTestWaitStopped(t, e)
				e.events.publish("networkAvailable")
				if len(attempts) != 0 {
					t.Fatal("an attempt followed")
				}
				if _, ok := bootTestReadResume(t, e); ok {
					t.Fatal("the next start of the service would resume the connection")
				}
				if armed := e.protected(); armed != (method == "prepareConnection") {
					t.Fatalf("protection in place = %v after %s", armed, method)
				}
			})
		}
	}
}

// Another account neither takes the connection of the first one over nor ends
// it while its owner is there. Once the owner is away, the release of the
// protection that the rules allow ends it.
func TestSecondAccountAndTheRunOfTheFirst(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	results := bootTestDelays(t, time.Hour, time.Hour)
	attempts := startupTestAttempts(t, nil)
	e, _ := startupTestEngine(t)
	alice, bob, d := startupTestClients(t, e)
	cache := startupTestRecords(t, e, alice.UID, bootTestArgs(t), bootTestOptions)
	e.state.Lock()
	e.prot = preparedProtection(alice.UID)
	e.state.Unlock()
	recoveryTestLoseWireGuard(t, e, cache)
	startupTestNextAttempt(t, attempts)
	bootTestNextAttempt(t, results)
	run := bootTestCurrentRun(e)

	for _, method := range []string{"reconnect", "prepareConnection", "disconnect", "disconnectAll"} {
		if result, err := startupTestRequest(e, bob, "wireguard", method, map[string]any{}); err == nil && result != false {
			t.Fatalf("%s of another account answered %v while the owner is there", method, result)
		}
		if bootTestCurrentRun(e) != run || run.ctx.Err() != nil {
			t.Fatalf("%s of another account ended the run while its owner is there", method)
		}
		startupTestAssertArmed(t, e)
	}
	if startupTestReconnecting(t, e, bob) {
		t.Fatal("another account is told that its connection comes back")
	}
	if len(attempts) != 0 {
		t.Fatal("another account started an attempt")
	}

	d.mu.Lock()
	d.states[alice.UID] = "offline"
	d.mu.Unlock()
	e.access.mu.Lock()
	e.access.presence = presenceEntry{}
	e.access.mu.Unlock()
	if _, err := startupTestRequest(e, bob, "wireguard", "disconnectAll", nil); err != nil {
		t.Fatalf("release of the protection of an account that is away: %+v", err)
	}
	bootTestWaitStopped(t, e)
	if e.protected() || len(attempts) != 0 {
		t.Fatalf("protection in place = %v, %d attempts, want neither", e.protected(), len(attempts))
	}
}

// A recovery checks the identity before each attempt: a connection made with
// another key, or by another account, is never tried again.
func TestRecoveryRefusesAnotherIdentity(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*wgReconnectCache)
	}{
		{"another key", func(cache *wgReconnectCache) { cache.publicKey = wgTestArgs(t).ServerPublicKey }},
		{"another account", func(cache *wgReconnectCache) { cache.account = "acct-2" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			results := bootTestDelays(t, time.Millisecond, time.Millisecond)
			attempts := startupTestAttempts(t, nil)
			e, table := startupTestEngine(t)
			cache := startupTestRecords(t, e, bootTestAlice.UID, bootTestArgs(t), bootTestOptions)
			c.change(cache)
			e.state.Lock()
			e.prot = preparedProtection(cache.uid)
			e.state.Unlock()
			recoveryTestLoseWireGuard(t, e, cache)
			if err := bootTestNextAttempt(t, results); err.Code != errKeyUnavailable.Code {
				t.Fatalf("recovery: %+v, want %s", err, errKeyUnavailable.Code)
			}
			bootTestWaitStopped(t, e)
			if len(attempts) != 0 || len(results) != 0 {
				t.Fatal("the connection of another identity was tried")
			}
			if reconnecting, lost := recoveryTestStatus(t, e, bootTestAlice); reconnecting || !lost {
				t.Fatalf("reconnecting=%v connectionLost=%v, want only the loss", reconnecting, lost)
			}
			recoveryTestAssertBlocking(t, e)
			table.assertBlocking(t)
		})
	}
}

// An OpenVPN recovery ends at once, with the kill switch kept, when only a
// client can make the next connection: the activation belongs to other keys,
// the server refuses the certificate, the installed OpenVPN refuses the
// profile. What comes from this computer or its network at that moment does
// not end it.
func TestOpenVPNRecoveryEndsOnlyForGood(t *testing.T) {
	for _, c := range []struct {
		name  string
		start string // failure of the client
		stale bool   // the activation of another identity
		want  string
		final bool
	}{
		{"activation of other keys", "", true, errProfileRejected, true},
		{"certificate refused", "openvpn_client_certificate_rejected", false, "openvpn_client_certificate_rejected", true},
		{"profile refused by OpenVPN", "openvpn_dco_profile_incompatible", false, "openvpn_dco_profile_incompatible", true},
		{"interface not created", "openvpn_adapter_failed", false, "openvpn_adapter_failed", false},
		{"server certificate not valid", "openvpn_certificate_validation_failed", false, "openvpn_certificate_validation_failed", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			results := bootTestDelays(t, time.Millisecond, time.Millisecond)
			starts := startupTestOpenVPN(t, func() (openVPNProcess, error) { return nil, &ovpn.Failure{Code: c.start} })
			e, table := startupTestEngine(t)
			args := startupTestActivation(t, e)
			if c.stale {
				args = openVPNFailureTestArgs(t, openVPNTestEngine(t), "203.0.113.10")
			}
			e.state.Lock()
			e.prot = &protection{Owner: bootTestAlice.UID, Protocol: OpenVPN, Options: bootTestOptions, Phase: firewall.PhasePrepared}
			e.state.Unlock()
			startupTestLoseOpenVPN(t, e, &ovpnReconnectCache{uid: bootTestAlice.UID, args: args, opts: bootTestOptions})
			attempts := 1
			if !c.final {
				attempts = 3
			}
			for attempt := 1; attempt <= attempts; attempt++ {
				if err := bootTestNextAttempt(t, results); err.Code != c.want {
					t.Fatalf("attempt %d: %+v, want %s", attempt, err, c.want)
				}
			}
			if c.final {
				bootTestWaitStopped(t, e)
				if len(results) != 0 || c.stale && starts.Load() != 0 {
					t.Fatalf("%d attempts followed, OpenVPN started %d times", len(results), starts.Load())
				}
				if reconnecting, lost := recoveryTestStatus(t, e, bootTestAlice); reconnecting || !lost {
					t.Fatalf("reconnecting=%v connectionLost=%v, want only the loss", reconnecting, lost)
				}
			} else if !startupTestReconnecting(t, e, bootTestAlice) {
				t.Fatal("the recovery ended")
			}
			recoveryTestAssertBlocking(t, e)
			table.assertBlocking(t)
		})
	}
}

// While the directory of the account does not answer, nothing is known of its
// OpenVPN identity: the recovery goes on, a reconnection keeps the activation
// for later, and a certificate request does not replace the keys.
func TestOpenVPNIdentityThatCannotBeVerified(t *testing.T) {
	setup := func(t *testing.T) (*Engine, *switchableAccount, *ovpnReconnectCache) {
		t.Helper()
		e, _ := startupTestEngine(t)
		account := &switchableAccount{visible: true}
		(&startupDirectory{vault: account}).install(t, e)
		e.state.Lock()
		e.prot = &protection{Owner: bootTestAlice.UID, Protocol: OpenVPN, Options: bootTestOptions, Phase: firewall.PhasePrepared}
		e.state.Unlock()
		return e, account, &ovpnReconnectCache{uid: bootTestAlice.UID, args: startupTestActivation(t, e), opts: bootTestOptions}
	}
	t.Run("recovery", func(t *testing.T) {
		results := bootTestDelays(t, time.Millisecond, time.Millisecond)
		starts := startupTestOpenVPN(t, func() (openVPNProcess, error) { return newSilentOpenVPN(), nil })
		e, account, cache := setup(t)
		account.set(false)
		startupTestLoseOpenVPN(t, e, cache)
		for attempt := 1; attempt <= 3; attempt++ {
			if err := bootTestNextAttempt(t, results); err.Code != errStorage.Code {
				t.Fatalf("attempt %d: %+v, want %s", attempt, err, errStorage.Code)
			}
		}
		if starts.Load() != 0 {
			t.Fatal("OpenVPN started without an identity")
		}
		account.set(true)
		waitFor(t, func() bool { return starts.Load() > 0 })
		recoveryTestAssertBlocking(t, e)
	})
	t.Run("reconnect", func(t *testing.T) {
		e, account, cache := setup(t)
		e.state.Lock()
		e.ovpnReconnect = cache
		e.state.Unlock()
		account.set(false)
		if result, err := openVPNTestCall(t, e, "reconnect", nil); err != nil || result != false {
			t.Fatalf("reconnect = %v, %+v, want false", result, err)
		}
		e.state.RLock()
		defer e.state.RUnlock()
		if e.ovpnReconnect != cache {
			t.Fatal("the activation to bring back is forgotten")
		}
	})
	t.Run("certificate request", func(t *testing.T) {
		e, _, _ := setup(t)
		before, err := e.ovpnIDs.Load(bootTestAlice.UID)
		if err != nil {
			t.Fatal(err)
		}
		// One lookup fails, and the next one answers.
		answering := (&startupDirectory{vault: &switchableAccount{visible: true}})
		var lookups atomic.Int32
		v, err := vault.New(e.cfg.StateDir, vault.WithAccountLookup(func(uint32) (vault.Account, error) {
			if lookups.Add(1) == 1 {
				return vault.Account{}, vault.ErrNoAccount
			}
			return vault.Account{Name: "carol"}, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		e.vault, e.ovpnIDs = v, identity.OpenVPNStore{Vault: v}
		for _, method := range []string{"getOrCreateCsr", "renewCsr"} {
			lookups.Store(0)
			if result, err := openVPNTestCall(t, e, method, map[string]string{"accountId": "account-1", "deviceId": "device-1"}); err != errStorage {
				t.Fatalf("%s = %v, %+v, want %s", method, result, err, errStorage.Code)
			}
		}
		answering.install(t, e)
		after, err := e.ovpnIDs.Load(bootTestAlice.UID)
		if err != nil || after.Active.KeyPEM != before.Active.KeyPEM || after.Pending != nil {
			t.Fatalf("the identity was replaced (%v)", err)
		}
	})
}

// A network of the moment that covers the address of an OpenVPN tunnel does
// not end its recovery, which connects from the next one. An excluded range,
// which comes with the options, does.
func TestOpenVPNRecoveryUnderAnAddressConflict(t *testing.T) {
	t.Run("excluded range", func(t *testing.T) {
		results := bootTestDelays(t, time.Millisecond, time.Millisecond)
		starts := startupTestOpenVPN(t, func() (openVPNProcess, error) { return newSilentOpenVPN(), nil })
		e, _ := startupTestEngine(t)
		excluded := bootTestOptions
		excluded.SplitMode, excluded.SplitRanges = firewall.SplitExclude, []string{"10.8.0.0/24"}
		e.state.Lock()
		e.prot = &protection{Owner: bootTestAlice.UID, Protocol: OpenVPN, Options: excluded, Phase: firewall.PhasePrepared}
		e.state.Unlock()
		startupTestLoseOpenVPN(t, e, &ovpnReconnectCache{uid: bootTestAlice.UID, args: startupTestActivation(t, e), opts: excluded})
		if err := bootTestNextAttempt(t, results); err != errOpenVPNExcludedRange {
			t.Fatalf("attempt: %+v, want %+v", err, errOpenVPNExcludedRange)
		}
		bootTestWaitStopped(t, e)
		if starts.Load() != 0 || len(results) != 0 {
			t.Fatal("the refused activation was tried again")
		}
		recoveryTestAssertBlocking(t, e)
	})
	t.Run("local network", func(t *testing.T) {
		disconnectTestRequireRoot(t)
		results := bootTestDelays(t, time.Millisecond, time.Millisecond)
		starts := startupTestOpenVPN(t, func() (openVPNProcess, error) { return newSilentOpenVPN(), nil })
		e, table := startupTestEngine(t)
		localBridgeTestAdd(t, "fz-test-lan", "10.8.0.1/24")
		e.state.Lock()
		e.prot = &protection{Owner: bootTestAlice.UID, Protocol: OpenVPN, Options: bootTestOptions, Phase: firewall.PhasePrepared}
		e.state.Unlock()
		startupTestLoseOpenVPN(t, e, &ovpnReconnectCache{uid: bootTestAlice.UID, args: startupTestActivation(t, e), opts: bootTestOptions})
		for attempt := 1; attempt <= 3; attempt++ {
			if err := bootTestNextAttempt(t, results); err.Code != errProfileRejected || err.Details["reason"] != "network_conflict" {
				t.Fatalf("attempt %d: %+v, want %s with the network conflict", attempt, err, errProfileRejected)
			}
		}
		if starts.Load() != 0 {
			t.Fatal("OpenVPN started with an address of a local network")
		}
		if err := netconf.DeleteLink("fz-test-lan"); err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool { return starts.Load() > 0 })
		startupTestAssertArmed(t, e)
		table.assertBlocking(t)
	})
}
