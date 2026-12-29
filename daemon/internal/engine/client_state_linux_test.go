// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// These tests cover what the status tells a client that opens or comes back:
// whether another program is preparing a connection (preparing), whether the
// service has one to replay for it (resumable), and the events that say to
// read the status again.

// clientTestProcesses stands for /proc: the processes of the tests, by pid.
type clientTestProcesses struct {
	mu      sync.Mutex
	started map[int32]uint64
}

func newClientTestProcesses(t *testing.T) *clientTestProcesses {
	t.Helper()
	p := &clientTestProcesses{started: map[int32]uint64{}}
	saved := processAlive
	processAlive = func(pid int32, started uint64, _ uint32) bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		current, ok := p.started[pid]
		return ok && current == started
	}
	t.Cleanup(func() { processAlive = saved })
	return p
}

// caller starts a process of uid.
func (p *clientTestProcesses) caller(uid uint32, pid int32, started uint64) ipc.Caller {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.started[pid] = started
	peer := newFakePeer()
	peer.start = started
	return ipc.Caller{UID: uid, GID: uid, PID: pid, Process: peer}
}

func (p *clientTestProcesses) exit(caller ipc.Caller) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.started, caller.PID)
}

// clientTestRequest is startupTestRequest for a client that must succeed.
func clientTestRequest(t *testing.T, e *Engine, caller ipc.Caller, protocol Protocol, method string, args any) {
	t.Helper()
	if _, err := startupTestRequest(e, caller, string(protocol), method, args); err != nil {
		t.Fatalf("%s %s: %+v", protocol, method, err)
	}
}

// A connection being prepared belongs to a process, which leaves nothing
// behind it but the protection: the status tells the other processes of the
// account whether it is still at work, through all its requests.
func TestPreparingFollowsTheProcessThatPrepares(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, _ := startupTestEngine(t)
	_, _, _ = startupTestClients(t, e)
	processes := newClientTestProcesses(t)
	command, window := processes.caller(1000, 101, 11), processes.caller(1000, 102, 12)
	bob, root := processes.caller(1001, 103, 13), processes.caller(0, 104, 14)
	expect := func(step string, want bool) {
		t.Helper()
		for name, c := range map[string]struct {
			caller ipc.Caller
			want   bool
		}{
			"the window":  {window, want},
			"root":        {root, want},
			"the command": {command, false},
			// The protection of the command is another account's for bob.
			"another account": {bob, false},
		} {
			if got := e.status(context.Background(), c.caller)["preparing"]; got != c.want {
				t.Fatalf("%s: preparing=%v for %s, want %v", step, got, name, c.want)
			}
		}
	}
	expect("nothing done", false)
	clientTestRequest(t, e, command, WireGuard, "prepareConnection", bootTestOptions)
	expect("prepared", true)
	clientTestRequest(t, e, command, OpenVPN, "prepareConnection", bootTestOptions)
	expect("the other protocol prepared", true)
	clientTestRequest(t, e, command, OpenVPN, "suspendForMigration", nil)
	expect("suspended", true)
	if _, err := startupTestRequest(e, command, "openvpn", "suspendForMigration", nil); err != errCancelled {
		t.Fatalf("second suspension: %+v", err)
	}
	clientTestRequest(t, e, command, WireGuard, "prepareConnection", bootTestOptions)

	// While it connects, which holds the engine lock, and once that failed.
	args := bootTestArgs(t)
	startupTestRecords(t, e, command.UID, args, bootTestOptions)
	during := false
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
		during = true
		expect("connecting", true)
		return nil, context.DeadlineExceeded
	})
	if err := e.connectWireGuard(context.Background(), command, args, bootTestOptions); err == nil || !during {
		t.Fatalf("connection without a network: %+v, attempted=%v", err, during)
	}
	// Another protocol may follow.
	expect("the connection failed", true)

	// Another process that got its pid is not that command.
	late := processes.caller(1000, command.PID, 99)
	if e.status(context.Background(), window)["preparing"] != false || e.status(context.Background(), late)["preparing"] != false {
		t.Fatal("a later process with the pid of the command prepares")
	}
	processes.caller(command.UID, command.PID, 11)
	expect("the command again", true)
	// Nor is one that had it before, whose connection a child still uses.
	earlier := newFakePeer()
	earlier.start = 5
	if e.status(context.Background(), ipc.Caller{UID: 1000, PID: command.PID, Process: earlier})["preparing"] != true {
		t.Fatal("an earlier process with the pid of the command takes itself for it")
	}
	// A caller whose process is not known is told by its pid.
	unknown := ipc.Caller{UID: 1000, PID: command.PID}
	if e.status(context.Background(), unknown)["preparing"] != false {
		t.Fatal("the command takes itself for another process")
	}

	// A connection, even of another client, ends what was prepared.
	e.mu.Lock()
	e.clientConnectedLocked()
	e.mu.Unlock()
	expect("connected", false)
	clientTestRequest(t, e, command, WireGuard, "prepareConnection", bootTestOptions)
	expect("prepared again", true)
	// The newest preparation is the only one.
	clientTestRequest(t, e, window, WireGuard, "prepareConnection", bootTestOptions)
	if e.status(context.Background(), window)["preparing"] != false || e.status(context.Background(), command)["preparing"] != true {
		t.Fatal("the preparation of the command outlived that of the window")
	}
	clientTestRequest(t, e, command, WireGuard, "prepareConnection", bootTestOptions)
	clientTestRequest(t, e, window, WireGuard, "disconnect", nil)
	expect("disconnected", false)

	// A process the service could not identify is not known to be alive.
	e.prot = preparedProtection(1000)
	e.prepared.Store(&preparedCommand{uid: 1000, pid: processes.caller(1000, 105, 0).PID, protocol: WireGuard, generation: e.stopGeneration(1000)})
	expect("prepared by an unknown process", false)
}

// clientTestPause lets the program that prepares send nothing for d.
func clientTestPause(e *Engine, d time.Duration) {
	work := e.prepared.Load().work
	work.mu.Lock()
	defer work.mu.Unlock()
	work.last = work.last.Add(-d)
}

// The window stays open after a connection that failed for good. It is not
// preparing one for as long as that: the status of the other clients tells the
// blocking again. Its next request for the same attempt resumes it, and the
// pause takes nothing from its rights.
func TestPreparingEndsWithAnAttemptThatFailed(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, _ := startupTestEngine(t)
	_, _, _ = startupTestClients(t, e)
	processes := newClientTestProcesses(t)
	window, command := processes.caller(1000, 101, 11), processes.caller(1000, 102, 12)
	args := bootTestArgs(t)
	startupTestRecords(t, e, window.UID, args, bootTestOptions)
	expect := func(step string, want bool) {
		t.Helper()
		status := e.status(context.Background(), command)
		if status["preparing"] != want || status["protection"] == nil {
			t.Fatalf("%s: preparing=%v, want %v, protection %v", step, status["preparing"], want, status["protection"])
		}
	}
	clientTestRequest(t, e, window, WireGuard, "prepareConnection", bootTestOptions)
	generation := e.stopGeneration(window.UID)
	clientTestPause(e, attemptIdle-10*time.Second)
	expect("waiting for the API", true)

	// The connection itself lasts as long as it needs.
	during := false
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
		during = true
		clientTestPause(e, 2*attemptIdle)
		expect("connecting", true)
		return nil, context.DeadlineExceeded
	})
	if _, err := startupTestRequest(e, window, "wireguard", "connect", args); err == nil || !during {
		t.Fatalf("connection without a network: %+v, attempted=%v", err, during)
	}
	expect("another protocol may follow", true)
	clientTestPause(e, attemptIdle)
	expect("nothing followed", false)

	for _, request := range []struct {
		name            string
		caller          ipc.Caller
		channel, method string
		args            any
		resumes         bool
	}{
		{"its reading of the status", window, "system", "status", nil, false},
		{"its reading of a setting", window, "store", "read", map[string]string{"key": "selected_location"}, false},
		{"its preparation of profiles", window, "wireguard", "getPublicKeyForPreparation", map[string]string{"accountId": "acct-1"}, false},
		{"the check of another program", command, "system", "status", map[string]bool{"trackStop": true, "generationOnly": true}, false},
		{"the city another program names", command, "wireguard", "deviceMoved", map[string]string{"locationId": "paris-01"}, false},
		{"its check between two requests to the API", window, "system", "status", map[string]bool{"trackStop": true, "generationOnly": true}, true},
		{"the city it names", window, "wireguard", "deviceMoved", map[string]string{"locationId": "paris-01"}, true},
		{"its key", window, "wireguard", "getOrCreatePublicKey", map[string]string{"accountId": "acct-1"}, true},
		{"its connection", window, "wireguard", "connect", args, true},
		{"its next protocol", window, "openvpn", "prepareConnection", map[string]any{"killSwitch": true, "trackStop": true, "stopGeneration": generation}, true},
	} {
		clientTestPause(e, 2*attemptIdle)
		expect("before "+request.name, false)
		_, _ = startupTestRequest(e, request.caller, request.channel, request.method, request.args)
		expect("after "+request.name, request.resumes)
	}
	if got := e.stopGeneration(window.UID); got != generation {
		t.Fatalf("generation %s, want %s", got, generation)
	}
	clientTestPause(e, attemptIdle)
	clientTestRequest(t, e, window, OpenVPN, "suspendForMigration", map[string]string{"stopGeneration": generation})
	expect("suspended", true)
}

// The end of the process that prepares changes the status, and nobody else
// can tell: the watchdog announces it, once, also while an operation holds
// the engine.
func TestEndOfThePreparingProcessIsAnnounced(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, _ := startupTestEngine(t)
	_, _, _ = startupTestClients(t, e)
	processes := newClientTestProcesses(t)
	command := processes.caller(1000, 101, 11)
	var w watchdogState
	events := func() string {
		t.Helper()
		_, seq := tunnelStateTestEvents(e, 0)
		// Held by an operation, which the pass does not wait for.
		e.mu.Lock()
		e.watchdogPass(context.Background(), &w)
		e.mu.Unlock()
		names, _ := tunnelStateTestEvents(e, seq)
		return strings.Join(names, ",")
	}
	for step := range 2 {
		clientTestRequest(t, e, command, WireGuard, "prepareConnection", bootTestOptions)
		if got := events(); got != "" {
			t.Fatalf("preparation %d, alive: %q", step, got)
		}
		processes.exit(command)
		if got := events(); got != "statusChanged" {
			t.Fatalf("preparation %d, the process is gone: %q, want statusChanged", step, got)
		}
		if got := events(); got != "" {
			t.Fatalf("preparation %d, announced again: %q", step, got)
		}
		command = processes.caller(1000, 101, 21+uint64(step))
	}
	// The end of an attempt whose program stays is announced too, each time.
	clientTestRequest(t, e, command, WireGuard, "prepareConnection", bootTestOptions)
	for step := range 2 {
		if got := events(); got != "" {
			t.Fatalf("attempt %d, at work: %q", step, got)
		}
		clientTestPause(e, attemptIdle)
		if got := events(); got != "statusChanged" {
			t.Fatalf("attempt %d, given up: %q, want statusChanged", step, got)
		}
		if got := events(); got != "" {
			t.Fatalf("attempt %d, announced again: %q", step, got)
		}
		clientTestRequest(t, e, command, WireGuard, "deviceMoved", map[string]string{"locationId": "paris-01"})
	}
	clientTestPause(e, attemptIdle)
	if got := events(); got != "statusChanged" {
		t.Fatalf("given up: %q, want statusChanged", got)
	}
	processes.exit(command)
	if got := events(); got != "" {
		t.Fatalf("the process is gone after its attempt ended: %q", got)
	}
	// A connection and a stop announced themselves, and nothing is prepared
	// any more.
	for name, end := range map[string]func(){
		"a connection": func() {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.clientConnectedLocked()
		},
		"a stop": func() { clientTestRequest(t, e, command, WireGuard, "disconnect", nil) },
	} {
		command = processes.caller(1000, 101, 31)
		clientTestRequest(t, e, command, WireGuard, "prepareConnection", bootTestOptions)
		end()
		processes.exit(command)
		if got := events(); got != "" {
			t.Fatalf("after %s: %q", name, got)
		}
	}
}

// An attempt of a client that ends without a connection changed the status:
// every client is told, and the one that asked knows it is its own. The
// attempts of the service announce the end of their run, and a reconnection
// that finds nothing to replay changed nothing.
func TestFailedAttemptIsAnnounced(t *testing.T) {
	openVPN := func(t *testing.T, e *Engine, caller ipc.Caller) *ovpnReconnectCache {
		t.Helper()
		startupTestOpenVPN(t, func() (openVPNProcess, error) { return nil, &ovpn.Failure{Code: "openvpn_adapter_failed"} })
		return &ovpnReconnectCache{uid: caller.UID, args: startupTestActivation(t, e), opts: bootTestOptions}
	}
	for name, c := range map[string]struct {
		attempt func(t *testing.T, e *Engine, caller ipc.Caller) *ipc.Error
		want    string
	}{
		"WireGuard": {func(t *testing.T, e *Engine, caller ipc.Caller) *ipc.Error {
			args := bootTestArgs(t)
			startupTestRecords(t, e, caller.UID, args, bootTestOptions)
			return e.connectWireGuard(context.Background(), caller, args, bootTestOptions)
		}, "statusChanged"},
		"WireGuard again": {func(t *testing.T, e *Engine, caller ipc.Caller) *ipc.Error {
			e.wgReconnect = startupTestRecords(t, e, caller.UID, bootTestArgs(t), bootTestOptions)
			_, err := startupTestRequest(e, caller, "wireguard", "reconnect", nil)
			return err
		}, "statusChanged"},
		"OpenVPN": {func(t *testing.T, e *Engine, caller ipc.Caller) *ipc.Error {
			cache := openVPN(t, e, caller)
			return e.connectOpenVPN(context.Background(), caller, cache.args, cache.opts)
		}, "statusChanged"},
		"an attempt of the service": {func(t *testing.T, e *Engine, caller ipc.Caller) *ipc.Error {
			args := bootTestArgs(t)
			startupTestRecords(t, e, caller.UID, args, bootTestOptions)
			return e.connectWireGuard(withArmedOptions(context.Background()), caller, args, bootTestOptions)
		}, ""},
		"nothing to replay any more": {func(t *testing.T, e *Engine, caller ipc.Caller) *ipc.Error {
			args := bootTestArgs(t)
			startupTestRecords(t, e, caller.UID, args, bootTestOptions)
			return e.connectWireGuardWith(context.Background(), caller, args, bootTestOptions, func() bool { return false })
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			e, _ := startupTestEngine(t)
			alice, _, _ := startupTestClients(t, e)
			_, seq := tunnelStateTestEvents(e, 0)
			if err := c.attempt(t, e, alice); err == nil {
				t.Fatal("connected without a network")
			}
			if names, _ := tunnelStateTestEvents(e, seq); strings.Join(names, ",") != c.want {
				t.Fatalf("events %v, want %q", names, c.want)
			}
			if c.want == "" {
				return
			}
			window := alice
			window.PID++
			for caller, own := range map[ipc.Caller]bool{alice: true, window: false} {
				if got := preferenceTestWait(t, e, caller, seq, time.Second); got.Event != c.want || got.Own == nil || *got.Own != own {
					t.Fatalf("pid %d got %+v, want %s and own=%v", caller.PID, got, c.want, own)
				}
			}
		})
	}
}

// resumable is what a reconnect of the same caller would do, for a connection
// to the city still selected.
func TestResumableIsWhatReconnectWouldDo(t *testing.T) {
	const city = "city-a"
	// Each case starts with a WireGuard connection of alice, kept in memory,
	// whose protection stays without its tunnel.
	type fixture struct {
		e     *Engine
		alice ipc.Caller
		d     *startupDirectory
	}
	write := func(t *testing.T, f fixture, key, value string) {
		t.Helper()
		if err := f.e.store.Write(1000, key, value); err != nil {
			t.Fatal(err)
		}
	}
	record := func(f fixture) {
		// As after a restart of the service: the record of the restored
		// protection, and no cache.
		f.e.wgReconnect, f.e.wgResumeLast = nil, true
	}
	// Another run of the service, which got no answer about any account.
	unverified := func(t *testing.T, f fixture) {
		f.d.vault.set(false)
		f.d.install(t, f.e)
	}
	openVPN := func(t *testing.T, f fixture) {
		// The OpenVPN identity of the tests is of another FuzeVPN account.
		if err := f.e.wgIDs.Delete(1000); err != nil {
			t.Fatal(err)
		}
		startupTestOpenVPN(t, func() (openVPNProcess, error) { return nil, &ovpn.Failure{Code: "openvpn_adapter_failed"} })
		args := startupTestActivation(t, f.e)
		args.LocationID = city
		f.e.prot.Protocol = OpenVPN
		f.e.wgReconnect, f.e.ovpnReconnect = nil, &ovpnReconnectCache{uid: 1000, args: args, opts: bootTestOptions}
	}
	for name, c := range map[string]struct {
		change func(t *testing.T, f fixture)
		want   bool
		// reconnects is set where a reconnect does something else: it does
		// not look at the selected city, and may wait for the account.
		reconnects *bool
	}{
		"same connection":       {func(*testing.T, fixture) {}, true, nil},
		"same city selected":    {func(t *testing.T, f fixture) { write(t, f, "selected_location", city) }, true, nil},
		"another city selected": {func(t *testing.T, f fixture) { write(t, f, "selected_location", "city-b") }, false, new(true)},
		"another city selected, unknown one": {func(t *testing.T, f fixture) {
			write(t, f, "selected_location", "city-b")
			f.e.wgReconnect.args.LocationID = ""
		}, true, nil},
		"device moved":   {func(_ *testing.T, f fixture) { f.e.knownCities = map[uint32]locationID{1000: "city-b"} }, false, nil},
		"another device": {func(t *testing.T, f fixture) { write(t, f, "current_device_id", "dev-2") }, false, nil},
		"new keys": {func(t *testing.T, f fixture) {
			if _, err := f.e.wgIDs.Create(1000, "acct-1"); err != nil {
				t.Fatal(err)
			}
		}, false, nil},
		"no identity": {func(t *testing.T, f fixture) {
			if err := f.e.wgIDs.Delete(1000); err != nil {
				t.Fatal(err)
			}
		}, false, nil},
		"Stealth entries": {func(t *testing.T, f fixture) {
			f.e.wgReconnect.args.Stealth = startupTestStealth(t, time.Now().Add(time.Hour)).Stealth
		}, true, nil},
		"expired Stealth entries": {func(t *testing.T, f fixture) {
			f.e.wgReconnect.args.Stealth = startupTestStealth(t, time.Now().Add(-time.Hour)).Stealth
		}, false, nil},
		"connection of another account":  {func(_ *testing.T, f fixture) { f.e.wgReconnect.uid = 1001 }, false, nil},
		"nothing kept":                   {func(_ *testing.T, f fixture) { f.e.wgReconnect = nil }, false, nil},
		"protection of another protocol": {func(_ *testing.T, f fixture) { f.e.prot.Protocol = OpenVPN }, false, nil},
		"restored protection":            {func(_ *testing.T, f fixture) { record(f) }, true, nil},
		"restored protection, another city selected": {func(t *testing.T, f fixture) {
			record(f)
			write(t, f, "selected_location", "city-b")
		}, false, new(true)},
		"restored protection, device moved": {func(_ *testing.T, f fixture) {
			record(f)
			f.e.knownCities = map[uint32]locationID{1000: "city-b"}
		}, false, nil},
		"restored protection, expired Stealth entries": {func(t *testing.T, f fixture) {
			args := startupTestStealth(t, time.Now().Add(-time.Hour))
			startupTestRecords(t, f.e, 1000, args, bootTestOptions)
			record(f)
		}, false, nil},
		"restored protection of another protocol": {func(_ *testing.T, f fixture) {
			record(f)
			f.e.prot.Protocol = OpenVPN
		}, false, nil},
		// The caches decide without the store, and there is no record.
		"account not verified yet": {func(t *testing.T, f fixture) {
			write(t, f, "selected_location", "city-b")
			unverified(t, f)
		}, true, new(false)},
		"account not verified yet, device moved": {func(t *testing.T, f fixture) {
			f.e.knownCities = map[uint32]locationID{1000: "city-b"}
			unverified(t, f)
		}, false, nil},
		"account not verified yet, expired Stealth entries": {func(t *testing.T, f fixture) {
			f.e.wgReconnect.args.Stealth = startupTestStealth(t, time.Now().Add(-time.Hour)).Stealth
			unverified(t, f)
		}, false, nil},
		"account not verified yet, restored protection": {func(t *testing.T, f fixture) {
			record(f)
			unverified(t, f)
		}, false, nil},
		"OpenVPN": {openVPN, true, nil},
		"OpenVPN, another city selected": {func(t *testing.T, f fixture) {
			openVPN(t, f)
			write(t, f, "selected_location", "city-b")
		}, false, new(true)},
		"OpenVPN, device moved": {func(t *testing.T, f fixture) {
			openVPN(t, f)
			f.e.knownCities = map[uint32]locationID{1000: "city-b"}
		}, false, nil},
		"OpenVPN, new keys": {func(t *testing.T, f fixture) {
			openVPN(t, f)
			id, err := f.e.ovpnIDs.Load(1000)
			if err == nil {
				id.Active, err = identity.NewOpenVPNKey()
			}
			if err == nil {
				err = f.e.ovpnIDs.Save(1000, id)
			}
			if err != nil {
				t.Fatal(err)
			}
		}, false, nil},
		"OpenVPN, account not verified yet": {func(t *testing.T, f fixture) {
			openVPN(t, f)
			unverified(t, f)
		}, true, new(false)},
	} {
		t.Run(name, func(t *testing.T) {
			d := startupTestDirectory(t)
			e, _ := startupTestEngine(t)
			d.install(t, e)
			alice, bob, _ := startupTestClients(t, e)
			args := bootTestArgs(t)
			args.DeviceID, args.LocationID = "dev-1", city
			e.wgReconnect = startupTestRecords(t, e, 1000, args, bootTestOptions)
			e.prot = preparedProtection(1000)
			f := fixture{e, alice, d}
			c.change(t, f)

			if got := e.status(context.Background(), alice)["resumable"]; got != c.want {
				t.Fatalf("resumable=%v, want %v", got, c.want)
			}
			if e.status(context.Background(), bob)["resumable"] != false {
				t.Fatal("the connection of alice is resumable for bob")
			}
			cache, openVPNCache := e.wgReconnect, e.ovpnReconnect

			want := c.want
			if c.reconnects != nil {
				want = *c.reconnects
			}
			if other := disconnectTestOther(e.prot.Protocol); e.wgReconnect == nil || other == OpenVPN {
				// The connection of one protocol is never the other's.
				if result, err := startupTestRequest(e, alice, string(other), "reconnect", nil); err != nil || result != false {
					t.Fatalf("%s reconnect: %v %+v, want false", other, result, err)
				}
			}
			result, err := startupTestRequest(e, alice, string(e.prot.Protocol), "reconnect", nil)
			// Without a network, a reconnection that starts fails.
			if attempted := err != nil; attempted != want || !attempted && result != false {
				t.Fatalf("reconnect: %v %+v, want an attempt: %v", result, err, want)
			}
			if cache != nil && c.want && (e.wgReconnect != cache || e.ovpnReconnect != openVPNCache) {
				t.Fatal("the connection to replay was forgotten")
			}
		})
	}
}

// Only a protection without a tunnel, and not another account's, has a
// connection to resume; the members are there in every state.
func TestStatusOfAConnectionToResume(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, _ := startupTestEngine(t)
	alice, _, _ := startupTestClients(t, e)
	expect := func(step string, want bool) {
		t.Helper()
		status := e.status(context.Background(), alice)
		if got := (map[string]any{"preparing": status["preparing"], "resumable": status["resumable"]}); !maps.Equal(got, map[string]any{"preparing": false, "resumable": want}) {
			t.Fatalf("%s: %v, want resumable=%v", step, got, want)
		}
	}
	expect("nothing done", false)
	e.wgReconnect = startupTestRecords(t, e, 1000, bootTestArgs(t), bootTestOptions)
	expect("no protection", false)
	e.prot = preparedProtection(1000)
	expect("no tunnel", true)
	e.prot.Owner = 1001
	expect("protection of another account", false)
	e.prot.Owner = 1000

	// The OpenVPN identity of the tests is of another FuzeVPN account.
	if err := e.wgIDs.Delete(1000); err != nil {
		t.Fatal(err)
	}
	// OpenVPN is connected, then a WireGuard connection is prepared.
	process := &fakeOpenVPN{changed: make(chan struct{}), done: make(chan struct{}), status: ovpn.Status{Connected: true}}
	e.ovpnProc, e.ovpnOwner, e.ovpnConfirmed = process, 1000, true
	e.ovpnReconnect = &ovpnReconnectCache{uid: 1000, args: startupTestActivation(t, e), opts: bootTestOptions}
	e.prot.Protocol, e.prot.Phase = OpenVPN, firewall.PhaseTunnel
	e.iface, e.route = ovpn.InterfaceName, &netconf.RouteSpec{Interface: ovpn.InterfaceName}
	expect("connected", false)
	process.set(func(s *ovpn.Status) { s.Connected = false })
	expect("server silent", true)
	process.set(func(s *ovpn.Status) { s.Connected = true })
	e.prot.Protocol, e.prot.Phase = WireGuard, firewall.PhasePrepared
	expect("replaced, and nothing kept for the new protocol", false)
	e.wgReconnect = startupTestRecords(t, e, 1000, bootTestArgs(t), bootTestOptions)
	expect("replaced", true)
	e.ovpnProc = nil
}

// The status answers at once: it does not ask the name service for the
// account, which a reconnection does.
func TestResumableStartsNoNameService(t *testing.T) {
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, _ := startupTestEngine(t)
	// The accounts of the system, and a name service that knows carol.
	dir := t.TempDir()
	script := "#!/bin/sh\necho >>'" + dir + "/asked'\necho \"carol:x:$2:$2::/home/carol:/bin/sh\"\n"
	if err := os.WriteFile(filepath.Join(dir, "getent"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	restart := func() {
		t.Helper()
		v, err := vault.New(e.cfg.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		e.vault, e.wgIDs, e.store = v, identity.WireGuardStore{Vault: v}, vault.NewStore(v)
	}
	asked := func() int64 {
		info, err := os.Stat(filepath.Join(dir, "asked"))
		if err != nil {
			return 0
		}
		return info.Size()
	}
	restart()
	cache := startupTestRecords(t, e, startupTestCarol, bootTestArgs(t), bootTestOptions)
	carol := testCaller(startupTestCarol, newFakePeer())
	e.prot = preparedProtection(startupTestCarol)
	for name, c := range map[string]struct {
		cache *wgReconnectCache
		// before and after the account was asked for.
		before, after bool
	}{"kept in memory": {cache, true, true}, "from the record": {nil, false, true}} {
		restart()
		e.wgReconnect, e.wgResumeLast = c.cache, c.cache == nil
		before := asked()
		if before == 0 {
			t.Fatal("the name service of the test is not used")
		}
		if got := e.status(context.Background(), carol)["resumable"]; got != c.before {
			t.Fatalf("%s, account not known: resumable=%v, want %v", name, got, c.before)
		}
		if asked() != before {
			t.Fatalf("%s: the status asked the name service", name)
		}
		if _, state := e.reconnectTarget(e.records(), carol, WireGuard); state != replayReady || asked() == before {
			t.Fatalf("%s: a reconnection gets %v, name service asked: %v", name, state, asked() != before)
		}
		if got := e.status(context.Background(), carol)["resumable"]; got != c.after {
			t.Fatalf("%s, account known: resumable=%v, want %v", name, got, c.after)
		}
	}
}
