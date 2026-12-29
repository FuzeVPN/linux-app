// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// stubClock replaces the readings of the clock until the end of the test:
// unsynchronized and synchronized are what a running time daemon and the
// kernel flag say (both false: no time daemon, or the flag unreadable).
func stubClock(t *testing.T, now time.Time, unsynchronized, synchronized bool) {
	t.Helper()
	savedNow, savedUnsync, savedSync := clockNow, clockUnsynchronized, clockSynchronized
	clockNow = func() time.Time { return now }
	clockUnsynchronized = func() bool { return unsynchronized }
	clockSynchronized = func() bool { return synchronized }
	t.Cleanup(func() { clockNow, clockUnsynchronized, clockSynchronized = savedNow, savedUnsync, savedSync })
}

// clockTestEngine is an engine with a vault of its own, whose accounts all
// resolve, and no other state.
func clockTestEngine(t *testing.T) *Engine {
	t.Helper()
	v, err := vault.New(t.TempDir(), vault.WithAccountLookup(func(uint32) (vault.Account, error) {
		return vault.Account{Name: "alice", Local: true}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return &Engine{vault: v, wgIDs: identity.WireGuardStore{Vault: v}, awgIDs: identity.WireGuardStore{Vault: v, Record: identity.AmneziaWGRecord}, ovpnIDs: identity.OpenVPNStore{Vault: v}}
}

const clockTestUID = 1000

func clockTestLastConnection(t *testing.T, e *Engine, savedAt time.Time) {
	t.Helper()
	if err := e.vault.WriteJSON(clockTestUID, lastWireGuardRecord, lastWireGuard{AccountID: "acct-1", SavedAt: savedAt}); err != nil {
		t.Fatal(err)
	}
}

func TestClockSuspectBehindTheLastConnection(t *testing.T) {
	e := clockTestEngine(t)
	saved := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

	stubClock(t, saved.Add(-time.Hour), false, false)
	if reason := e.clockSuspect(clockTestUID); reason != "" {
		t.Fatalf("without a last connection: suspect (%s)", reason)
	}

	clockTestLastConnection(t, e, saved)
	for _, c := range []struct {
		name    string
		now     time.Time
		suspect bool
	}{
		{"two hours behind", saved.Add(-2 * time.Hour), true},
		{"just over the tolerance", saved.Add(-clockBehindTolerance - time.Second), true},
		{"within the tolerance", saved.Add(-clockBehindTolerance + time.Second), false},
		{"later", saved.Add(24 * time.Hour), false},
	} {
		stubClock(t, c.now, false, false)
		if got := e.clockSuspect(clockTestUID) != ""; got != c.suspect {
			t.Errorf("%s: suspect %v, want %v", c.name, got, c.suspect)
		}
	}
	// Another account's last connection says nothing about this one.
	stubClock(t, saved.Add(-2*time.Hour), false, false)
	if reason := e.clockSuspect(clockTestUID + 1); reason != "" {
		t.Errorf("another account: suspect (%s)", reason)
	}

	// The kernel flag alone is enough.
	stubClock(t, saved.Add(time.Hour), true, false)
	if reason := e.clockSuspect(clockTestUID); reason == "" {
		t.Error("STA_UNSYNC ignored")
	}
	if reason := e.clockSuspect(clockTestUID + 1); reason == "" {
		t.Error("STA_UNSYNC ignored without a last connection")
	}

	// A running time daemon synchronized the clock after the last
	// connection: the clock is right now and was ahead then, which neither
	// a disconnect nor setting the time would mend.
	stubClock(t, saved.Add(-2*time.Hour), false, true)
	if reason := e.clockSuspect(clockTestUID); reason != "" {
		t.Errorf("clock synchronized since a connection made while it was ahead: suspect (%s)", reason)
	}
}

// After a handshake timeout: captive_portal_suspected first (C7), then
// clock_unsynchronized, then tunnel_handshake_timeout (C8).
func TestHandshakeFailurePrecedence(t *testing.T) {
	e := clockTestEngine(t)
	saved := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	clockTestLastConnection(t, e, saved)
	behind, fine := saved.Add(-2*time.Hour), saved.Add(time.Hour)
	ctx := context.Background()

	cases := []struct {
		name    string
		prot    *protection
		portal  bool
		now     time.Time
		unsync  bool
		sync    bool
		want    string
		probing bool
	}{
		{"portal and suspect clock", preparedProtection(clockTestUID), true, behind, true, false, "captive_portal_suspected", true},
		{"suspect clock", preparedProtection(clockTestUID), false, behind, false, false, "clock_unsynchronized", true},
		{"unsynchronized clock", preparedProtection(clockTestUID), false, fine, true, false, "clock_unsynchronized", true},
		{"clock right", preparedProtection(clockTestUID), false, fine, false, true, "tunnel_handshake_timeout", true},
		// The clock was ahead at the last connection and is right now: the
		// ordinary error lets the clients try OpenVPN, which carries no
		// handshake timestamp.
		{"ahead at the last connection, clock now synchronized", preparedProtection(clockTestUID), false, behind, false, true, "tunnel_handshake_timeout", true},
		// Without a blocking protection there is nothing to probe; the clock
		// is still checked.
		{"nothing blocks", nil, true, behind, false, false, "clock_unsynchronized", false},
		{"nothing blocks, clock right", nil, true, fine, false, false, "tunnel_handshake_timeout", false},
	}
	for _, c := range cases {
		e.state.Lock()
		e.prot = c.prot
		e.state.Unlock()
		calls := 0
		stubPortal(t, c.portal, &calls)
		stubClock(t, c.now, c.unsync, c.sync)
		got := e.handshakeFailure(ctx, clockTestUID, errHandshake)
		if got == nil || got.Code != c.want {
			t.Errorf("%s: %+v, want %s", c.name, got, c.want)
		}
		if probed := calls > 0; probed != c.probing {
			t.Errorf("%s: portal probed %v, want %v", c.name, probed, c.probing)
		}
	}

	// A cancelled connection keeps its own error.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	e.state.Lock()
	e.prot = preparedProtection(clockTestUID)
	e.state.Unlock()
	stubClock(t, behind, true, false)
	if got := e.handshakeFailure(cancelled, clockTestUID, errTunnel); got != errTunnel {
		t.Errorf("cancelled: %+v", got)
	}
}

// OpenVPN gives the same code when its log shows a server certificate
// refused for its dates by the local verification.
func TestOpenVPNFailureReportsCertificateDates(t *testing.T) {
	e := clockTestEngine(t)
	notYetValid := []string{"TLS: Initial packet from [AF_INET]198.51.100.7:1194", "VERIFY ERROR: depth=1, error=certificate is not yet valid: CN=FuzeVPN CA"}
	unknownCA := []string{"VERIFY ERROR: depth=1, error=unable to get local issuer certificate: CN=FuzeVPN CA"}
	for _, c := range []struct {
		code string
		log  []string
		want string
	}{
		{"openvpn_certificate_validation_failed", notYetValid, "clock_unsynchronized"},
		{"openvpn_certificate_validation_failed", unknownCA, "openvpn_certificate_validation_failed"},
		{"openvpn_certificate_validation_failed", nil, "openvpn_certificate_validation_failed"},
		{"openvpn_client_certificate_rejected", notYetValid, "openvpn_client_certificate_rejected"},
		{"openvpn_connection_timeout", notYetValid, "openvpn_connection_timeout"},
	} {
		if got := e.openVPNFailure(context.Background(), c.code, c.log); got.Code != c.want {
			t.Errorf("%s with %q: %s, want %s", c.code, c.log, got.Code, c.want)
		}
	}
}

// F124: an OpenVPN connection that got no answer, timed out or failed the
// TLS negotiation under a blocking protection in its prepared phase runs
// the portal probe (contract C7), as a WireGuard handshake that timed out.
// The certificate dates still point at the clock first.
func TestOpenVPNFailureReportsCaptivePortal(t *testing.T) {
	e := clockTestEngine(t)
	ctx := context.Background()
	held := []string{"openvpn_no_server_response", "openvpn_connection_timeout", "openvpn_client_certificate_unconfirmed", "openvpn_tls_handshake_failed"}
	e.prot = &protection{Owner: clockTestUID, Protocol: OpenVPN, Options: Options{KillSwitch: true}, Phase: firewall.PhasePrepared}

	calls := 0
	stubPortal(t, true, &calls)
	for _, code := range held {
		if got := e.openVPNFailure(ctx, code, nil); got.Code != "captive_portal_suspected" {
			t.Errorf("%s behind a portal: %s, want captive_portal_suspected", code, got.Code)
		}
	}
	notYetValid := []string{"VERIFY ERROR: depth=0, error=certificate is not yet valid: CN=vpn.example"}
	if got := e.openVPNFailure(ctx, "openvpn_certificate_validation_failed", notYetValid); got.Code != "clock_unsynchronized" {
		t.Errorf("certificate dates behind a portal: %s, want clock_unsynchronized", got.Code)
	}
	if got := e.openVPNFailure(ctx, "openvpn_client_certificate_rejected", nil); got.Code != "openvpn_client_certificate_rejected" {
		t.Errorf("refused certificate: %s", got.Code)
	}
	if calls != len(held) {
		t.Errorf("%d probes, want %d (only for the failures a portal explains)", calls, len(held))
	}

	calls = 0
	stubPortal(t, false, &calls)
	for _, code := range held {
		if got := e.openVPNFailure(ctx, code, nil); got.Code != code {
			t.Errorf("%s without a portal: %s", code, got.Code)
		}
	}

	// Nothing blocks the network: nothing to probe.
	calls = 0
	stubPortal(t, true, &calls)
	e.prot.Options = Options{}
	if got := e.openVPNFailure(ctx, "openvpn_connection_timeout", nil); got.Code != "openvpn_connection_timeout" || calls != 0 {
		t.Errorf("without a blocking protection: %s after %d probes", got.Code, calls)
	}
	e.prot = nil
	if got := e.openVPNFailure(ctx, "openvpn_connection_timeout", nil); got.Code != "openvpn_connection_timeout" || calls != 0 {
		t.Errorf("without a protection: %s after %d probes", got.Code, calls)
	}
}

// A server that fell silent once it had the certificate of this device may
// refuse it; while this computer is offline, the network explains it. A
// sign-in page still comes first.
func TestOpenVPNFailureReportsOffline(t *testing.T) {
	const unconfirmed = "openvpn_client_certificate_unconfirmed"
	e := clockTestEngine(t)
	e.prot = &protection{Owner: clockTestUID, Protocol: OpenVPN, Options: Options{KillSwitch: true}, Phase: firewall.PhasePrepared}
	ctx := context.Background()
	calls := 0
	stubPortal(t, false, &calls)
	for _, state := range []netconf.Connectivity{netconf.ConnectivityOnline, netconf.ConnectivityUnknown, netconf.ConnectivityNoAnswer} {
		stubConnectivity(t, state, nil)
		if got := e.openVPNFailure(ctx, unconfirmed, nil); got.Code != unconfirmed {
			t.Errorf("%s: %s, want %s", state, got.Code, unconfirmed)
		}
	}
	stubConnectivity(t, netconf.ConnectivityOffline, nil)
	if got := e.openVPNFailure(ctx, unconfirmed, nil); got != errNetworkUnavailable {
		t.Errorf("offline: %s, want %s", got.Code, errNetworkUnavailable.Code)
	}
	// A refusal the server announced went through the network.
	if got := e.openVPNFailure(ctx, "openvpn_client_certificate_rejected", nil); got.Code != "openvpn_client_certificate_rejected" {
		t.Errorf("refused certificate: %s", got.Code)
	}
	stubPortal(t, true, &calls)
	if got := e.openVPNFailure(ctx, unconfirmed, nil); got != errCaptivePortal {
		t.Errorf("behind a portal: %s, want %s", got.Code, errCaptivePortal.Code)
	}
}

// The boot connection and the resume after a service restart keep trying
// after clock_unsynchronized: the clock may synchronize meanwhile.
func TestBootKeepsRetryingWhenTheClockIsSuspect(t *testing.T) {
	for _, kind := range []bootKind{bootAutoConnect, bootResume} {
		t.Run(string(kind), func(t *testing.T) {
			attempts := bootTestDelays(t, time.Millisecond, time.Millisecond)
			var calls atomic.Int32
			saved := bootConnect
			bootConnect = func(*Engine, context.Context, ipc.Caller, wgConnectArgs, Options) *ipc.Error {
				if calls.Add(1) <= 2 {
					return errClockUnsynchronized
				}
				return nil
			}
			// Restored after the engine's cleanup, which waits for the run.
			t.Cleanup(func() { bootConnect = saved })
			e := bootTestEngine(t)
			run := &bootRun{kind: kind, uid: 1000, args: bootTestArgs(t), opts: bootTestOptions}
			e.launchBoot(context.Background(), run)
			for i, want := range []string{"clock_unsynchronized", "clock_unsynchronized", ""} {
				select {
				case err := <-attempts:
					got := ""
					if err != nil {
						got = err.Code
					}
					if got != want {
						t.Fatalf("attempt %d: %q, want %q", i+1, got, want)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("attempt %d never made", i+1)
				}
			}
			select {
			case <-run.ctx.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("boot connection still running after it connected")
			}
			if !run.settled.Load() {
				t.Fatal("boot connection not settled after it connected")
			}
		})
	}
}

type fakeProcess struct {
	comm            string
	real, effective uint32
}

// fakeProc writes a /proc tree with the given processes, and makes
// timeDaemonRunning read it until the end of the test.
func fakeProc(t *testing.T, processes ...fakeProcess) {
	t.Helper()
	root := t.TempDir()
	// Entries that are not processes are skipped.
	if err := os.WriteFile(filepath.Join(root, "uptime"), []byte("1 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sys"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i, process := range processes {
		dir := filepath.Join(root, strconv.Itoa(100+i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\t%s\nUmask:\t0022\nUid:\t%d\t%d\t%[3]d\t%[3]d\nGid:\t0\t0\t0\t0\n", process.comm, process.real, process.effective)
		for name, content := range map[string]string{"comm": process.comm + "\n", "status": status} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A process that exits while the directory is read has no comm.
	if err := os.MkdirAll(filepath.Join(root, "999"), 0o755); err != nil {
		t.Fatal(err)
	}
	savedRoot, savedDefs := procRoot, accessLoginDefsFile
	procRoot = root
	accessLoginDefsFile = filepath.Join(root, "login.defs") // absent: UID_MIN is 1000
	t.Cleanup(func() { procRoot, accessLoginDefsFile = savedRoot, savedDefs })
}

// STA_UNSYNC stays set forever without a time daemon: it counts only while
// one runs, so a handshake that times out on such a system is not blamed on
// the clock and the clients may still try the other protocol. A program of
// an ordinary account that takes the name of a time daemon does not count,
// nor does a setuid program that such an account starts under that name.
func TestTimeDaemonRunning(t *testing.T) {
	for _, c := range []struct {
		name      string
		processes []fakeProcess
		want      bool
	}{
		{"no time daemon", []fakeProcess{{"systemd", 0, 0}, {"sshd", 0, 0}, {"fuzevpnd", 0, 0}, {"systemd-timedat", 0, 0}}, false},
		{"systemd-timesyncd (comm truncated to 15 characters)", []fakeProcess{{"systemd", 0, 0}, {"systemd-timesyn", 996, 996}}, true},
		{"chrony", []fakeProcess{{"bash", 1000, 1000}, {"chronyd", 105, 105}}, true},
		{"ntpd as root", []fakeProcess{{"ntpd", 0, 0}}, true},
		{"ntpd-rs", []fakeProcess{{"ntp-daemon", 995, 995}}, true},
		{"names taken by ordinary accounts", []fakeProcess{{"chronyd", 1000, 1000}, {"ntpd", 1001, 1001}, {"systemd-timesyn", 100000, 100000}, {"ntp-daemon", 65534, 65534}}, false},
		{"setuid program started by an ordinary account", []fakeProcess{{"chronyd", 1000, 0}}, false},
		{"a time daemon beside a program with its name", []fakeProcess{{"chronyd", 1000, 1000}, {"chronyd", 105, 105}}, true},
		{"no process", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fakeProc(t, c.processes...)
			if got := timeDaemonRunning(); got != c.want {
				t.Fatalf("timeDaemonRunning() = %v, want %v", got, c.want)
			}
		})
	}
	saved := procRoot
	procRoot = filepath.Join(t.TempDir(), "absent")
	defer func() { procRoot = saved }()
	if timeDaemonRunning() {
		t.Fatal("an unreadable /proc (hidepid) shows a time daemon")
	}
}

// The account of a process is told whatever the process does: its status
// stays readable, with its uids, when it is not dumpable.
func TestProcessOwner(t *testing.T) {
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, uintptr(dumpable), 0, 0, 0) }()
	if uid, ok := processOwner("/proc/self"); !ok || uid != uint32(os.Geteuid()) {
		t.Fatalf("owner of this process = %d (%v), want %d", uid, ok, os.Geteuid())
	}
	if _, ok := processOwner(filepath.Join(t.TempDir(), "gone")); ok {
		t.Fatal("a process that is gone has an owner")
	}
}
