// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/stealth"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// These tests need no privilege: the Stealth engine (startStealth) and the
// handshakes of the tunnel are faked, and nothing is connected.

// stealthTestTransport is a transport as the API gives it.
func stealthTestTransport(t *testing.T, kind string, change func(map[string]any)) json.RawMessage {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	transport := map[string]any{
		"type":        kind,
		"uuid":        "6f1c2a3e-8b4d-4c5e-9f60-7a8b9c0d1e2f",
		"serverName":  "www.example.test",
		"publicKey":   base64.RawURLEncoding.EncodeToString(key),
		"shortId":     "0123456789abcdef",
		"fingerprint": "chrome",
	}
	if kind == stealth.TransportXHTTP {
		transport["path"] = "/a1b2c3"
		transport["mode"] = "auto"
	}
	if change != nil {
		change(transport)
	}
	raw, err := json.Marshal(transport)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// stealthTestStealth gives two entries, the second listing XHTTP first, and
// valid for an hour.
func stealthTestStealth(t *testing.T) *stealthArgs {
	t.Helper()
	return &stealthArgs{
		Entries: []stealthEntryArgs{
			{EntryID: "ent_a", Address: "203.0.113.24", Port: 443, Transports: []json.RawMessage{
				stealthTestTransport(t, stealth.TransportRaw, nil), stealthTestTransport(t, stealth.TransportXHTTP, nil),
			}},
			{EntryID: "ent_b", Address: "203.0.113.25", Port: 8443, Transports: []json.RawMessage{
				stealthTestTransport(t, stealth.TransportXHTTP, nil), stealthTestTransport(t, stealth.TransportRaw, nil),
			}},
		},
		PersistentKeepalive:    25,
		MaxParallelConnections: 2,
		ValidUntil:             time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
}

func stealthTestArgs(t *testing.T) wgConnectArgs {
	t.Helper()
	args := wgTestArgs(t)
	args.Stealth = stealthTestStealth(t)
	return args
}

type stealthTestStep struct {
	entry, transport string
}

func stealthTestSteps(attempts []stealth.Attempt) []stealthTestStep {
	var steps []stealthTestStep
	for _, a := range attempts {
		steps = append(steps, stealthTestStep{a.Entry.ID, a.Transport.Type})
	}
	return steps
}

func TestStealthPlanOrdersAttempts(t *testing.T) {
	s := stealthTestStealth(t)
	// A transport of a newer API, whatever its fields, is skipped, and so is
	// an entry left with none.
	future := json.RawMessage(`{"type":"vless-reality-grpc","port":{"x":1},"uuid":7}`)
	s.Entries[0].Transports = append([]json.RawMessage{future}, s.Entries[0].Transports...)
	s.Entries = append(s.Entries, stealthEntryArgs{EntryID: "ent_c", Address: "203.0.113.26", Port: 443, Transports: []json.RawMessage{future}})
	s.PersistentKeepalive, s.MaxParallelConnections = 0, 0
	plan, ok := s.plan()
	if !ok {
		t.Fatal("stealth configuration refused")
	}
	want := []stealthTestStep{
		{"ent_a", stealth.TransportRaw}, {"ent_a", stealth.TransportXHTTP},
		{"ent_b", stealth.TransportRaw}, {"ent_b", stealth.TransportXHTTP},
	}
	if got := stealthTestSteps(plan.attempts); !slices.Equal(got, want) {
		t.Fatalf("attempts = %v, want %v", got, want)
	}
	if plan.keepalive != 25*time.Second || plan.maxConnections != stealth.DefaultMaxConnections {
		t.Fatalf("defaults: keepalive %v, connections %d", plan.keepalive, plan.maxConnections)
	}
	first := plan.attempts[0]
	if first.Entry.Address != netip.MustParseAddr("203.0.113.24") || first.Entry.Port != 443 || first.Transport.Fingerprint != "chrome" {
		t.Fatalf("first attempt = %+v", first)
	}
	if b := plan.attempts[2].Entry; b.Port != 8443 || len(b.Transports) != 2 {
		t.Fatalf("second entry = %+v", b)
	}

	// Defaults filled in: fingerprint and XHTTP mode.
	s = stealthTestStealth(t)
	s.Entries[0].Transports = []json.RawMessage{stealthTestTransport(t, stealth.TransportXHTTP, func(m map[string]any) {
		delete(m, "fingerprint")
		delete(m, "mode")
	})}
	s.PersistentKeepalive, s.MaxParallelConnections = 120, 1
	if plan, ok = s.plan(); !ok {
		t.Fatal("transport without fingerprint and mode refused")
	}
	if tr := plan.attempts[0].Transport; tr.Fingerprint != "chrome" || tr.Mode != "auto" {
		t.Fatalf("defaults of the transport: %+v", tr)
	}
	if plan.keepalive != 120*time.Second || plan.maxConnections != 1 {
		t.Fatalf("keepalive %v, connections %d", plan.keepalive, plan.maxConnections)
	}
}

type stealthTestFamilyStep struct {
	entry, transport, address string
}

func stealthTestFamilySteps(attempts []stealth.Attempt) []stealthTestFamilyStep {
	var steps []stealthTestFamilyStep
	for _, a := range attempts {
		steps = append(steps, stealthTestFamilyStep{a.Entry.ID, a.Transport.Type, a.Entry.Address.String()})
	}
	return steps
}

// The node entry comes first and the relay after, as the API ranks them;
// each transport is tried on the IPv4 address of the entry, then on its IPv6
// address when this network has a route to it, before the next transport.
func TestStealthPlanTriesEachFamilyOfATransport(t *testing.T) {
	s := stealthTestStealth(t)
	// The node is the first entry: its address is the WireGuard endpoint.
	s.Entries[0].Address, s.Entries[0].AddressIPv6 = "198.51.100.10", "2001:db8::10"
	plan, ok := s.plan()
	if !ok {
		t.Fatal("stealth configuration refused")
	}
	want := []stealthTestFamilyStep{
		{"ent_a", stealth.TransportRaw, "198.51.100.10"}, {"ent_a", stealth.TransportRaw, "2001:db8::10"},
		{"ent_a", stealth.TransportXHTTP, "198.51.100.10"}, {"ent_a", stealth.TransportXHTTP, "2001:db8::10"},
		{"ent_b", stealth.TransportRaw, "203.0.113.25"}, {"ent_b", stealth.TransportXHTTP, "203.0.113.25"},
	}
	if got := stealthTestFamilySteps(plan.attempts); !slices.Equal(got, want) {
		t.Fatalf("attempts = %v, want %v", got, want)
	}

	// Without IPv6 on the network, the IPv6 attempts are skipped.
	var looked []netip.AddrPort
	stubStealthRoutes(t, func(to netip.AddrPort) bool {
		looked = append(looked, to)
		return to.Addr().Is4()
	})
	usable := plan.usable(0x6675)
	want = []stealthTestFamilyStep{
		{"ent_a", stealth.TransportRaw, "198.51.100.10"}, {"ent_a", stealth.TransportXHTTP, "198.51.100.10"},
		{"ent_b", stealth.TransportRaw, "203.0.113.25"}, {"ent_b", stealth.TransportXHTTP, "203.0.113.25"},
	}
	if got := stealthTestFamilySteps(usable.attempts); !slices.Equal(got, want) {
		t.Fatalf("attempts without IPv6 = %v, want %v", got, want)
	}
	if len(looked) != 3 {
		t.Fatalf("routes looked up: %v, want one per address", looked)
	}
	if len(plan.attempts) != 6 {
		t.Fatal("usable changed the plan it filters")
	}

	// On an IPv6-only network, only the IPv6 attempts are left.
	stubStealthRoutes(t, func(to netip.AddrPort) bool { return to.Addr().Is6() })
	want = []stealthTestFamilyStep{{"ent_a", stealth.TransportRaw, "2001:db8::10"}, {"ent_a", stealth.TransportXHTTP, "2001:db8::10"}}
	if got := stealthTestFamilySteps(plan.usable(0x6675).attempts); !slices.Equal(got, want) {
		t.Fatalf("attempts on IPv6 only = %v, want %v", got, want)
	}

	// Without any route, every attempt is kept: they fail at once, and the
	// failure tells an offline computer.
	stubStealthRoutes(t, func(netip.AddrPort) bool { return false })
	if got := plan.usable(0x6675).attempts; len(got) != 6 {
		t.Fatalf("%d attempts without any route, want 6", len(got))
	}
}

// Every address an attempt may connect to reaches the policy, once: the
// answers of an IPv6 one must pass the reverse path filter of the system.
func TestStealthEntriesReachThePolicy(t *testing.T) {
	args := stealthTestStealth(t)
	args.Entries[0].Address, args.Entries[0].AddressIPv6 = "198.51.100.10", "2001:db8::10"
	plan, ok := args.plan()
	if !ok {
		t.Fatal("invalid configuration")
	}
	port := uint16(args.Entries[0].Port)
	want := []netip.AddrPort{
		netip.AddrPortFrom(netip.MustParseAddr("198.51.100.10"), port),
		netip.AddrPortFrom(netip.MustParseAddr("2001:db8::10"), port),
		netip.MustParseAddrPort("203.0.113.25:8443"),
	}
	e := wgTestEngine(t)
	e.prot = &protection{Owner: 1000, Protocol: WireGuard, Phase: firewall.PhasePrepared}
	e.wgStealth = &stealthTunnel{listen: netip.MustParseAddrPort("127.0.0.1:40123"), entries: plan.entries()}
	if _, p := e.firewallPolicy(); !slices.Equal(p.StealthEntries, want) {
		t.Fatalf("entries of the policy: %v, want %v", p.StealthEntries, want)
	}
}

// The guard of the return rules outlives everything but their removal.
func TestReturnGuardDuringTeardown(t *testing.T) {
	e := wgTestEngine(t)
	e.prot = &protection{Owner: 1000, Protocol: WireGuard, Phase: firewall.PhasePrepared}
	guard := firewall.ReturnGuard{Sources: []netip.Addr{netip.MustParseAddr("192.0.2.19")}}
	e.returnGuard = guard
	e.route = &netconf.RouteSpec{ReturnSources: guard.Sources}
	e.recordRouteRefresh(errors.New("no route")) // while this tunnel was up
	e.forgetRoutes(errors.New("routing cleanup failed"))
	if _, p := e.firewallPolicy(); e.route != nil || e.routesDirty || e.routesFault != "" || !p.ReturnGuard.Equal(guard) {
		t.Fatal("failed cleanup must stop route repair while preserving the guard")
	}
	e.forgetRoutes(nil)
	if _, p := e.firewallPolicy(); len(p.ReturnGuard.Sources) != 0 {
		t.Fatal("guard persisted after teardown")
	}
}

// The connections of the Stealth transport are checked at every change of the
// network, also one that leaves the local networks as they were: the route to
// the entry may have moved to another address.
func TestStealthConnectionsCheckedAtEveryNetworkChange(t *testing.T) {
	e := wgTestEngine(t)
	transport := &stealthFakeEngine{}
	e.wgStealth = &stealthTunnel{engine: transport}
	e.onLocalNetworksChanged(context.Background())
	e.onLocalNetworksChanged(context.Background())
	if n := transport.checked.Load(); n != 2 {
		t.Fatalf("connections checked %d times after 2 changes", n)
	}
	if !e.waitBackground(10 * time.Second) {
		t.Fatal("the change of network is still being applied")
	}
}

// A failed nft transaction must prevent the local relay from listening,
// including the very first attempt before WireGuard is brought up.
func TestStealthNoRelayBeforePortGuard(t *testing.T) {
	if os.Geteuid() == 0 {
		disconnectTestRequireRoot(t)
	}
	e := apiTestEngine(t)
	if _, err := e.wgIDs.Create(disconnectTestUser.UID, "test"); err != nil {
		t.Fatal(err)
	}
	savedApply, savedListen := applyTable, stealthListen
	t.Cleanup(func() { applyTable, stealthListen = savedApply, savedListen })
	closed := false
	stealthListen = func() (netip.AddrPort, io.Closer, error) {
		return netip.MustParseAddrPort("127.0.0.1:40123"), stealthTestCloser{closed: func() { closed = true }}, nil
	}
	fake := &stealthFake{}
	stubStealth(t, fake)
	stubTablePresent(t, true, nil)
	applyTable = func(_ context.Context, policy firewall.Policy) error {
		if policy.StealthPort != 0 {
			return errors.New("port guard refused")
		}
		return nil
	}
	_, failure := stealthTestCall(t, e, "connectStealth", stealthTestRequest(t, stealthTestArgs(t)))
	if failure == nil || failure.Code != "network_protection_failed" || !closed || e.wgStealth != nil {
		t.Fatalf("failed port protection did not tear down the reservation: %v", failure)
	}
	if len(fake.started) != 0 {
		t.Fatal("relay accepted local packets before nft confirmed its port guard")
	}
}

func TestStealthPlanRefusesMalformedConfigurations(t *testing.T) {
	transport := func(kind string, change func(map[string]any)) func(*testing.T, *stealthArgs) {
		return func(t *testing.T, s *stealthArgs) {
			s.Entries[0].Transports = []json.RawMessage{stealthTestTransport(t, kind, change)}
		}
	}
	entry := func(change func(*stealthEntryArgs)) func(*testing.T, *stealthArgs) {
		return func(_ *testing.T, s *stealthArgs) { change(&s.Entries[0]) }
	}
	set := func(key string, value any) func(map[string]any) {
		return func(m map[string]any) { m[key] = value }
	}
	cases := map[string]func(*testing.T, *stealthArgs){
		"no entry": func(_ *testing.T, s *stealthArgs) { s.Entries = nil },
		"four entries": func(_ *testing.T, s *stealthArgs) {
			s.Entries = append(s.Entries, s.Entries[0], s.Entries[1])
		},
		"keepalive too short":   func(_ *testing.T, s *stealthArgs) { s.PersistentKeepalive = 5 },
		"keepalive too long":    func(_ *testing.T, s *stealthArgs) { s.PersistentKeepalive = 121 },
		"negative keepalive":    func(_ *testing.T, s *stealthArgs) { s.PersistentKeepalive = -1 },
		"too many connections":  func(_ *testing.T, s *stealthArgs) { s.MaxParallelConnections = 4 },
		"negative connections":  func(_ *testing.T, s *stealthArgs) { s.MaxParallelConnections = -1 },
		"no validity":           func(_ *testing.T, s *stealthArgs) { s.ValidUntil = "" },
		"validity not RFC 3339": func(_ *testing.T, s *stealthArgs) { s.ValidUntil = "2026-12-16 10:00" },
		"no entry id":           entry(func(e *stealthEntryArgs) { e.EntryID = "" }),
		"space in entry id":     entry(func(e *stealthEntryArgs) { e.EntryID = "ent a" }),
		"long entry id":         entry(func(e *stealthEntryArgs) { e.EntryID = "ent_" + strings.Repeat("a", 77) }),
		"no address":            entry(func(e *stealthEntryArgs) { e.Address = "" }),
		"private address":       entry(func(e *stealthEntryArgs) { e.Address = "10.0.0.1" }),
		"loopback address":      entry(func(e *stealthEntryArgs) { e.Address = "127.0.0.1" }),
		"IPv6 address":          entry(func(e *stealthEntryArgs) { e.Address = "2001:db8::24" }),
		"mapped address":        entry(func(e *stealthEntryArgs) { e.Address = "::ffff:203.0.113.24" }),
		"name as address":       entry(func(e *stealthEntryArgs) { e.Address = "entry.example.test" }),
		"private IPv6 address":  entry(func(e *stealthEntryArgs) { e.AddressIPv6 = "fd00::24" }),
		"IPv4 as IPv6 address":  entry(func(e *stealthEntryArgs) { e.AddressIPv6 = "203.0.113.24" }),
		"zero port":             entry(func(e *stealthEntryArgs) { e.Port = 0 }),
		"port too large":        entry(func(e *stealthEntryArgs) { e.Port = 65536 }),
		"no transport":          entry(func(e *stealthEntryArgs) { e.Transports = nil }),
		"duplicate transport": entry(func(e *stealthEntryArgs) {
			e.Transports = append(e.Transports, e.Transports[0])
		}),
		"nine transports": func(t *testing.T, s *stealthArgs) {
			s.Entries[0].Transports = nil
			for range 9 {
				s.Entries[0].Transports = append(s.Entries[0].Transports, stealthTestTransport(t, stealth.TransportRaw, nil))
			}
		},
		"transport not an object": entry(func(e *stealthEntryArgs) { e.Transports = []json.RawMessage{json.RawMessage(`"raw"`)} }),
		"uppercase uuid":          transport(stealth.TransportRaw, set("uuid", "6F1C2A3E-8B4D-4C5E-9F60-7A8B9C0D1E2F")),
		"nil uuid":                transport(stealth.TransportRaw, set("uuid", "00000000-0000-0000-0000-000000000000")),
		"uuid of another type":    transport(stealth.TransportRaw, set("uuid", 7)),
		"padded public key":       transport(stealth.TransportRaw, set("publicKey", base64.URLEncoding.EncodeToString(make([]byte, 32)))),
		"short public key":        transport(stealth.TransportRaw, set("publicKey", base64.RawURLEncoding.EncodeToString(make([]byte, 31)))),
		"odd short id":            transport(stealth.TransportRaw, set("shortId", "abc")),
		"uppercase short id":      transport(stealth.TransportRaw, set("shortId", "ABCD")),
		"IP as server name":       transport(stealth.TransportRaw, set("serverName", "203.0.113.24")),
		"single label name":       transport(stealth.TransportRaw, set("serverName", "localhost")),
		"other fingerprint":       transport(stealth.TransportRaw, set("fingerprint", "firefox")),
		"XHTTP path":              transport(stealth.TransportXHTTP, set("path", "a1b2")),
		"XHTTP query":             transport(stealth.TransportXHTTP, set("path", "/a?b=c")),
		"XHTTP mode":              transport(stealth.TransportXHTTP, set("mode", "grpc")),
		"only unknown transports": func(_ *testing.T, s *stealthArgs) {
			for i := range s.Entries {
				s.Entries[i].Transports = []json.RawMessage{json.RawMessage(`{"type":"vless-reality-grpc"}`)}
			}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s := stealthTestStealth(t)
			change(t, s)
			if plan, ok := s.plan(); ok {
				t.Fatalf("accepted: %v", stealthTestSteps(plan.attempts))
			}
		})
	}
	var missing *stealthArgs
	if _, ok := missing.plan(); ok {
		t.Fatal("missing stealth object accepted")
	}
}

// stealthTestCall sends one wireguard request as the clients do, after the
// access check, and returns its answer.
func stealthTestCall(t *testing.T, e *Engine, method string, args any) (any, *ipc.Error) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	return e.handleWireGuard(context.Background(), disconnectTestUser, ipc.Request{Version: 1, Channel: "wireguard", Method: method, Args: raw})
}

// stealthTestRequest merges the connection arguments and the options, as
// the clients send them.
func stealthTestRequest(t *testing.T, args wgConnectArgs) map[string]any {
	t.Helper()
	data, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	var request map[string]any
	if err := json.Unmarshal(data, &request); err != nil {
		t.Fatal(err)
	}
	for key, value := range disconnectTestOptions {
		request[key] = value
	}
	return request
}

// connectStealth refuses what it cannot use before it changes anything:
// no stealth object, a malformed one, expired entries. The plain connect
// ignores the stealth object, as the versions before it did.
func TestConnectStealthRefusesBeforeStarting(t *testing.T) {
	e := wgTestEngine(t)
	saved := startStealth
	startStealth = func(context.Context, stealth.StartConfig) (stealthEngine, error) {
		t.Error("stealth engine started")
		return nil, errors.New("not in this test")
	}
	t.Cleanup(func() { startStealth = saved })
	unchanged := func(name string) {
		t.Helper()
		e.state.RLock()
		defer e.state.RUnlock()
		if e.prot != nil || e.wgStealth != nil || e.wgTunnel != nil {
			t.Fatalf("%s changed the engine state", name)
		}
	}

	direct := stealthTestRequest(t, wgTestArgs(t))
	if _, ipcErr := stealthTestCall(t, e, "connectStealth", direct); ipcErr == nil || ipcErr.Code != errInvalidConfig.Code {
		t.Fatalf("without stealth: %+v, want %s", ipcErr, errInvalidConfig.Code)
	}
	unchanged("connectStealth without stealth")

	malformed := stealthTestArgs(t)
	malformed.Stealth.Entries[0].Address = "10.0.0.1"
	if _, ipcErr := stealthTestCall(t, e, "connectStealth", stealthTestRequest(t, malformed)); ipcErr == nil || ipcErr.Code != errInvalidConfig.Code {
		t.Fatalf("malformed stealth: %+v, want %s", ipcErr, errInvalidConfig.Code)
	}
	unchanged("malformed connectStealth")

	expired := stealthTestArgs(t)
	expired.Stealth.ValidUntil = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	if _, ipcErr := stealthTestCall(t, e, "connectStealth", stealthTestRequest(t, expired)); ipcErr == nil || ipcErr.Code != errStealthExpired.Code {
		t.Fatalf("expired stealth: %+v, want %s", ipcErr, errStealthExpired.Code)
	}
	unchanged("expired connectStealth")
	// The configuration of the tunnel is checked first.
	expired.DNS = nil
	if _, ipcErr := stealthTestCall(t, e, "connectStealth", stealthTestRequest(t, expired)); ipcErr == nil || ipcErr.Code != errInvalidConfig.Code {
		t.Fatalf("expired stealth, invalid tunnel: %+v, want %s", ipcErr, errInvalidConfig.Code)
	}

	// Without an identity, a valid request goes as far as the key, for
	// either method; the plain connect never looks at the stealth object.
	if _, ipcErr := stealthTestCall(t, e, "connectStealth", stealthTestRequest(t, stealthTestArgs(t))); ipcErr == nil || ipcErr.Code != errKeyUnavailable.Code {
		t.Fatalf("valid connectStealth: %+v, want %s", ipcErr, errKeyUnavailable.Code)
	}
	for name, value := range map[string]any{"expired": stealthTestRequest(t, expired)["stealth"], "malformed": "not an object"} {
		request := direct
		request["stealth"] = value
		if _, ipcErr := stealthTestCall(t, e, "connect", request); ipcErr == nil || ipcErr.Code != errKeyUnavailable.Code {
			t.Fatalf("connect with a %s stealth object: %+v, want %s", name, ipcErr, errKeyUnavailable.Code)
		}
	}
	unchanged("connect without identity")
}

// stealthFake stands for the engines of package stealth.
type stealthFake struct {
	mu      sync.Mutex
	started []stealth.StartConfig
	engines []*stealthFakeEngine
	// fail makes Start fail for an attempt, with failErr when set; dial
	// gives the connection results an engine reports once started; onClose
	// runs when an engine stops, once.
	fail    func(stealth.Attempt) bool
	failErr error
	dial    func(stealth.Attempt) []error
	onClose func(stealth.Attempt)
}

type stealthFakeEngine struct {
	checked atomic.Int32 // calls of DropStale
	attempt stealth.Attempt
	closed  atomic.Bool
	onClose func(stealth.Attempt)
}

func (f *stealthFakeEngine) DropStale() int {
	f.checked.Add(1)
	return 0
}

func (f *stealthFakeEngine) Close() error {
	if !f.closed.Swap(true) && f.onClose != nil {
		f.onClose(f.attempt)
	}
	return nil
}

// stubStealthRoutes replaces the route lookup of the entries by routable.
func stubStealthRoutes(t *testing.T, routable func(netip.AddrPort) bool) {
	t.Helper()
	saved := stealthRouteSource
	stealthRouteSource = func(to netip.AddrPort, mark uint32) (netip.Addr, bool) {
		if mark != 0x6675 {
			t.Errorf("route to an entry looked up with mark %#x", mark)
		}
		return netip.Addr{}, routable(to)
	}
	t.Cleanup(func() { stealthRouteSource = saved })
}

func stubStealth(t *testing.T, f *stealthFake) {
	t.Helper()
	stubStealthRoutes(t, func(netip.AddrPort) bool { return true })
	saved := startStealth
	startStealth = func(ctx context.Context, cfg stealth.StartConfig) (stealthEngine, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.started = append(f.started, cfg)
		for _, running := range f.engines {
			if !running.closed.Load() {
				t.Errorf("attempt %s/%s started beside a running engine", cfg.Attempt.Entry.ID, cfg.Attempt.Transport.Type)
			}
		}
		if f.fail != nil && f.fail(cfg.Attempt) {
			if f.failErr != nil {
				return nil, f.failErr
			}
			return nil, errors.New("engine refused")
		}
		engine := &stealthFakeEngine{attempt: cfg.Attempt, onClose: f.onClose}
		f.engines = append(f.engines, engine)
		if f.dial != nil {
			for _, err := range f.dial(cfg.Attempt) {
				go cfg.OnDial(err)
			}
		}
		return engine, nil
	}
	t.Cleanup(func() { startStealth = saved })
}

func (f *stealthFake) steps() []stealthTestStep {
	f.mu.Lock()
	defer f.mu.Unlock()
	var steps []stealthTestStep
	for _, cfg := range f.started {
		steps = append(steps, stealthTestStep{cfg.Attempt.Entry.ID, cfg.Attempt.Transport.Type})
	}
	return steps
}

// stealthTestBudgets shortens the limits of the attempts.
func stealthTestBudgets(t *testing.T, attempt, operation time.Duration) {
	t.Helper()
	savedAttempt, savedOperation, savedProbe, savedSettle := stealthAttemptBudget, stealthOperationBudget, stealthProbeInterval, stealthSwitchSettle
	stealthAttemptBudget, stealthOperationBudget, stealthProbeInterval, stealthSwitchSettle = attempt, operation, 10*time.Millisecond, time.Millisecond
	t.Cleanup(func() {
		stealthAttemptBudget, stealthOperationBudget, stealthProbeInterval, stealthSwitchSettle = savedAttempt, savedOperation, savedProbe, savedSettle
	})
}

func stealthTestTraffic(context.Context) (bool, error) { return true, nil }

// stealthTestWatch is a tunnel that completes a handshake when traffic goes
// through the engine of the attempt that answers: the time of its last
// handshake starts at an older one, which counts for no attempt.
func stealthTestWatch(e *Engine, answers func(stealth.Attempt) bool) handshakeWatch {
	var last atomic.Int64
	last.Store(time.Now().Add(-time.Hour).UnixNano())
	return handshakeWatch{
		confirm: stealthTestTraffic,
		last:    func() time.Time { return time.Unix(0, last.Load()) },
		probe: func() {
			e.state.RLock()
			var engine *stealthFakeEngine
			if e.wgStealth != nil {
				engine, _ = e.wgStealth.engine.(*stealthFakeEngine)
			}
			e.state.RUnlock()
			if engine != nil && !engine.closed.Load() && answers(engine.attempt) {
				last.Store(time.Now().UnixNano())
			}
		},
	}
}

func stealthTestRun(t *testing.T, e *Engine, ctx context.Context, f *stealthFake, answers func(stealth.Attempt) bool) (stealth.Attempt, bool, stealth.StartConfig) {
	t.Helper()
	attempt, base, err := stealthTestRunWatch(t, e, ctx, stealthTestWatch(e, answers))
	if err != nil && err != errStealthNoHandshake {
		t.Fatalf("attempts: %v", err)
	}
	return attempt, err == nil, base
}

// stealthTestRunWatch runs the attempts of the test configuration with the
// tunnel w.
func stealthTestRunWatch(t *testing.T, e *Engine, ctx context.Context, w handshakeWatch) (stealth.Attempt, stealth.StartConfig, error) {
	t.Helper()
	plan, ok := stealthTestStealth(t).plan()
	if !ok {
		t.Fatal("stealth configuration refused")
	}
	base := stealth.StartConfig{
		Listen: netip.MustParseAddrPort("127.0.0.1:40123"), Destination: netip.MustParseAddrPort("198.51.100.10:51820"),
		Mark: e.cfg.Mark, MaxConnections: plan.maxConnections,
	}
	e.state.Lock()
	e.wgStealth = &stealthTunnel{listen: base.Listen}
	e.state.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	attempt, err := e.runStealthAttemptsLocked(ctx, plan, base, nil, w)
	return attempt, base, err
}

// The attempts go in order, raw then XHTTP for each entry, one engine at a
// time on the same local port, until a handshake newer than the attempt
// comes through.
func TestStealthAttemptsInOrderUntilAHandshake(t *testing.T) {
	stealthTestBudgets(t, 150*time.Millisecond, time.Minute)
	e := wgTestEngine(t)
	f := &stealthFake{}
	stubStealth(t, f)
	attempt, ok, base := stealthTestRun(t, e, context.Background(), f, func(a stealth.Attempt) bool {
		return a.Entry.ID == "ent_b" && a.Transport.Type == stealth.TransportRaw
	})
	if !ok || attempt.Entry.ID != "ent_b" || attempt.Transport.Type != stealth.TransportRaw {
		t.Fatalf("attempt = %s/%s, %v; want ent_b/raw", attempt.Entry.ID, attempt.Transport.Type, ok)
	}
	want := []stealthTestStep{{"ent_a", stealth.TransportRaw}, {"ent_a", stealth.TransportXHTTP}, {"ent_b", stealth.TransportRaw}}
	if got := f.steps(); !slices.Equal(got, want) {
		t.Fatalf("attempts = %v, want %v", got, want)
	}
	for i, cfg := range f.started {
		if cfg.Listen != base.Listen || cfg.Destination != base.Destination || cfg.Mark != 0x6675 || cfg.MaxConnections != 2 || cfg.OnDial == nil {
			t.Fatalf("attempt %d started with %+v", i, cfg)
		}
	}
	for i, engine := range f.engines {
		if last := i == len(f.engines)-1; engine.closed.Load() == last {
			t.Fatalf("engine %d closed: %v", i, engine.closed.Load())
		}
	}
	got := e.tunnelTransport()
	if got["stealth"] != false {
		t.Fatalf("transport without a tunnel: %v", got)
	}
	e.state.Lock()
	e.wgTunnel = &wg.Tunnel{}
	e.state.Unlock()
	got = e.tunnelTransport()
	if got["stealth"] != true || got["entryId"] != "ent_b" || got["transport"] != stealth.TransportRaw {
		t.Fatalf("transport = %v", got)
	}

	// The stop of the tunnel stops the engine and forgets the transport.
	e.state.Lock()
	e.wgTunnel = nil
	e.state.Unlock()
	e.mu.Lock()
	e.stopStealthLocked()
	e.mu.Unlock()
	if !f.engines[len(f.engines)-1].closed.Load() || e.wgStealth != nil {
		t.Fatal("stealth engine left running")
	}
}

// A connection to the entry that fails before any succeeded ends its
// attempt at once; one that fails after a success does not.
func TestStealthFailedDialEndsTheAttempt(t *testing.T) {
	stealthTestBudgets(t, 5*time.Second, time.Minute)
	e := wgTestEngine(t)
	refused := errors.New("connection refused")
	f := &stealthFake{dial: func(a stealth.Attempt) []error {
		if a.Entry.ID == "ent_a" {
			return []error{refused}
		}
		return nil
	}}
	stubStealth(t, f)
	start := time.Now()
	attempt, ok, _ := stealthTestRun(t, e, context.Background(), f, func(a stealth.Attempt) bool { return a.Entry.ID == "ent_b" })
	if !ok || attempt.Entry.ID != "ent_b" || attempt.Transport.Type != stealth.TransportRaw {
		t.Fatalf("attempt = %s/%s, %v; want ent_b/raw", attempt.Entry.ID, attempt.Transport.Type, ok)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("unreachable entry waited for %v", elapsed)
	}

	stealthTestBudgets(t, 300*time.Millisecond, time.Minute)
	f = &stealthFake{dial: func(a stealth.Attempt) []error {
		if a.Transport.Type == stealth.TransportRaw {
			// A failure that follows a success, as a dropped connection.
			return []error{nil}
		}
		return nil
	}}
	stubStealth(t, f)
	e = wgTestEngine(t)
	plan, _ := stealthTestStealth(t).plan()
	e.wgStealth = &stealthTunnel{}
	e.mu.Lock()
	try, err := e.startStealthLocked(context.Background(), stealth.StartConfig{}, plan.attempts[0], time.Time{})
	e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// The success is reported by a goroutine of the engine: the failure
	// only follows it once it is recorded.
	waitFor(t, try.connected.Load)
	try.failed <- struct{}{}
	start = time.Now()
	never := handshakeWatch{last: func() time.Time { return time.Time{} }, probe: func() {}}
	if waitStealthHandshake(context.Background(), try, 300*time.Millisecond, never) {
		t.Fatal("handshake without one")
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Fatalf("attempt that connected ended after %v, before its budget", elapsed)
	}
}

// An engine that does not start costs its attempt only; the attempts stop
// when the operation runs out of time or is cancelled.
func TestStealthAttemptsLimits(t *testing.T) {
	t.Run("engine not started", func(t *testing.T) {
		stealthTestBudgets(t, 100*time.Millisecond, time.Minute)
		e := wgTestEngine(t)
		f := &stealthFake{fail: func(a stealth.Attempt) bool { return a.Transport.Type == stealth.TransportRaw }}
		stubStealth(t, f)
		attempt, ok, _ := stealthTestRun(t, e, context.Background(), f, func(a stealth.Attempt) bool { return true })
		if !ok || attempt.Entry.ID != "ent_a" || attempt.Transport.Type != stealth.TransportXHTTP {
			t.Fatalf("attempt = %s/%s, %v; want ent_a/xhttp", attempt.Entry.ID, attempt.Transport.Type, ok)
		}
	})
	t.Run("operation budget", func(t *testing.T) {
		e := wgTestEngine(t)
		synctest.Test(t, func(t *testing.T) {
			stealthTestBudgets(t, 100*time.Millisecond, 250*time.Millisecond)
			f := &stealthFake{}
			stubStealth(t, f)
			start := time.Now()
			if _, ok, _ := stealthTestRun(t, e, context.Background(), f, func(stealth.Attempt) bool { return false }); ok {
				t.Fatal("attempt succeeded without a handshake")
			}
			if n := len(f.steps()); n != 3 {
				t.Fatalf("%d attempts within the budget of the operation, want 3", n)
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("attempts went on for %v", elapsed)
			}
			// The engine of the last attempt is left to the stop of the tunnel.
			if f.engines[len(f.engines)-1].closed.Load() {
				t.Fatal("engine of the last attempt closed before the tunnel")
			}
		})
	})
	t.Run("cancelled", func(t *testing.T) {
		e := wgTestEngine(t)
		synctest.Test(t, func(t *testing.T) {
			stealthTestBudgets(t, 10*time.Second, time.Minute)
			f := &stealthFake{}
			stubStealth(t, f)
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			start := time.Now()
			if _, ok, _ := stealthTestRun(t, e, ctx, f, func(stealth.Attempt) bool { return false }); ok {
				t.Fatal("cancelled attempts succeeded")
			}
			if elapsed := time.Since(start); elapsed > 2*time.Second || len(f.steps()) != 1 {
				t.Fatalf("cancelled after %v and %d attempts", elapsed, len(f.steps()))
			}
		})
	})
	t.Run("engine already running", func(t *testing.T) {
		stealthTestBudgets(t, 100*time.Millisecond, time.Minute)
		e := wgTestEngine(t)
		f := &stealthFake{}
		stubStealth(t, f)
		plan, _ := stealthTestStealth(t).plan()
		e.wgStealth = &stealthTunnel{}
		e.mu.Lock()
		defer e.mu.Unlock()
		watch := stealthTestWatch(e, func(a stealth.Attempt) bool { return a.Transport.Type == stealth.TransportXHTTP })
		first, err := e.startStealthLocked(context.Background(), stealth.StartConfig{}, plan.attempts[0], watch.last())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.runStealthAttemptsLocked(context.Background(), plan, stealth.StartConfig{}, first, watch); err != nil {
			t.Fatalf("no attempt succeeded: %v", err)
		}
		want := []stealthTestStep{{"ent_a", stealth.TransportRaw}, {"ent_a", stealth.TransportXHTTP}}
		if got := f.steps(); !slices.Equal(got, want) {
			t.Fatalf("attempts = %v, want %v (the first one started once)", got, want)
		}
	})
}

// stealthTestTunnel is a tunnel whose handshakes the test sets.
type stealthTestTunnel struct {
	last atomic.Int64
}

func newStealthTestTunnel() *stealthTestTunnel {
	tunnel := &stealthTestTunnel{}
	// An older handshake, which counts for no attempt.
	tunnel.last.Store(time.Now().Add(-time.Hour).UnixNano())
	return tunnel
}

func (tunnel *stealthTestTunnel) handshake() { tunnel.last.Store(time.Now().UnixNano()) }

func (tunnel *stealthTestTunnel) watch(probe func()) handshakeWatch {
	return handshakeWatch{last: func() time.Time { return time.Unix(0, tunnel.last.Load()) }, probe: probe, confirm: stealthTestTraffic}
}

// stealthTestCurrent is the attempt whose engine runs, if any.
func stealthTestCurrent(e *Engine) (stealth.Attempt, bool) {
	e.state.RLock()
	defer e.state.RUnlock()
	if e.wgStealth == nil {
		return stealth.Attempt{}, false
	}
	engine, _ := e.wgStealth.engine.(*stealthFakeEngine)
	if engine == nil || engine.closed.Load() {
		return stealth.Attempt{}, false
	}
	return engine.attempt, true
}

// A handshake that completes after the last look of an attempt, before its
// deadline, counts for that attempt: read again when the wait ends, it is
// never taken as the start of the next attempt, which WireGuard, holding a
// fresh session, would leave without a handshake of its own.
func TestStealthLateHandshakeCountsForItsAttempt(t *testing.T) {
	e := wgTestEngine(t)
	synctest.Test(t, func(t *testing.T) {
		stealthTestBudgets(t, 150*time.Millisecond, time.Minute)
		// One look at the start of each attempt, one at its deadline.
		stealthProbeInterval = time.Hour
		f := &stealthFake{}
		stubStealth(t, f)
		tunnel := newStealthTestTunnel()
		var scheduled atomic.Bool
		watch := tunnel.watch(func() {
			if current, ok := stealthTestCurrent(e); ok && current.Transport.Type == stealth.TransportRaw && current.Entry.ID == "ent_a" && !scheduled.Swap(true) {
				time.AfterFunc(50*time.Millisecond, tunnel.handshake)
			}
		})
		attempt, _, err := stealthTestRunWatch(t, e, context.Background(), watch)
		if err != nil || attempt.Entry.ID != "ent_a" || attempt.Transport.Type != stealth.TransportRaw {
			t.Fatalf("attempt = %s/%s, %v; want ent_a/raw", attempt.Entry.ID, attempt.Transport.Type, err)
		}
		if got := f.steps(); len(got) != 1 {
			t.Fatalf("attempts = %v, want the first one only", got)
		}
	})
}

// A handshake carried by an attempt while its engine stops, or handled by
// WireGuard just after, is that attempt's: its engine starts again and the
// connection names it, never the next attempt, whose engine carried nothing.
func TestStealthHandshakeDuringSwitchKeepsItsAttempt(t *testing.T) {
	for name, deliver := range map[string]func(*stealthTestTunnel){
		"while the engine stops": func(tunnel *stealthTestTunnel) { tunnel.handshake() },
		// Kernel WireGuard handles the response on a work queue.
		"handled after the stop": func(tunnel *stealthTestTunnel) { time.AfterFunc(5*time.Millisecond, tunnel.handshake) },
	} {
		t.Run(name, func(t *testing.T) {
			e := wgTestEngine(t)
			synctest.Test(t, func(t *testing.T) {
				stealthTestBudgets(t, 100*time.Millisecond, time.Minute)
				stealthSwitchSettle = 50 * time.Millisecond
				tunnel := newStealthTestTunnel()
				f := &stealthFake{onClose: func(a stealth.Attempt) {
					if a.Entry.ID == "ent_a" && a.Transport.Type == stealth.TransportRaw {
						deliver(tunnel)
					}
				}}
				stubStealth(t, f)
				attempt, _, err := stealthTestRunWatch(t, e, context.Background(), tunnel.watch(func() {}))
				if err != nil || attempt.Entry.ID != "ent_a" || attempt.Transport.Type != stealth.TransportRaw {
					t.Fatalf("attempt = %s/%s, %v; want ent_a/raw", attempt.Entry.ID, attempt.Transport.Type, err)
				}
				want := []stealthTestStep{{"ent_a", stealth.TransportRaw}, {"ent_a", stealth.TransportRaw}}
				if got := f.steps(); !slices.Equal(got, want) {
					t.Fatalf("attempts = %v, want %v (the first one started again)", got, want)
				}
				if current, ok := stealthTestCurrent(e); !ok || current.Entry.ID != "ent_a" || current.Transport.Type != stealth.TransportRaw {
					t.Fatalf("running engine %s/%s (%v), want ent_a/raw", current.Entry.ID, current.Transport.Type, ok)
				}
				e.state.Lock()
				e.wgTunnel = &wg.Tunnel{}
				e.state.Unlock()
				if got := e.tunnelTransport(); got["entryId"] != "ent_a" || got["transport"] != stealth.TransportRaw {
					t.Fatalf("transport = %v", got)
				}
			})
		})
	}
	// A handshake of an attempt never counts for the next one: here the
	// second attempt carries one of its own.
	t.Run("next attempt", func(t *testing.T) {
		stealthTestBudgets(t, 100*time.Millisecond, time.Minute)
		e := wgTestEngine(t)
		f := &stealthFake{}
		stubStealth(t, f)
		tunnel := newStealthTestTunnel()
		attempt, _, err := stealthTestRunWatch(t, e, context.Background(), tunnel.watch(func() {
			if current, ok := stealthTestCurrent(e); ok && current.Transport.Type == stealth.TransportXHTTP {
				tunnel.handshake()
			}
		}))
		if err != nil || attempt.Entry.ID != "ent_a" || attempt.Transport.Type != stealth.TransportXHTTP {
			t.Fatalf("attempt = %s/%s, %v; want ent_a/xhttp", attempt.Entry.ID, attempt.Transport.Type, err)
		}
	})
}

// An engine that cannot listen on the local port ends the attempts: the
// caller stops the tunnel, whose endpoint the port is.
func TestStealthPortLostEndsTheAttempts(t *testing.T) {
	stealthTestBudgets(t, 50*time.Millisecond, time.Minute)
	e := wgTestEngine(t)
	f := &stealthFake{
		fail:    func(a stealth.Attempt) bool { return a.Transport.Type == stealth.TransportXHTTP },
		failErr: fmt.Errorf("stealth engine not started: %w", &net.OpError{Op: "listen", Net: "udp", Err: os.NewSyscallError("bind", syscall.EADDRINUSE)}),
	}
	stubStealth(t, f)
	_, _, err := stealthTestRunWatch(t, e, context.Background(), newStealthTestTunnel().watch(func() {}))
	if !errors.Is(err, errStealthPortLost) {
		t.Fatalf("attempts: %v, want %v", err, errStealthPortLost)
	}
	want := []stealthTestStep{{"ent_a", stealth.TransportRaw}, {"ent_a", stealth.TransportXHTTP}}
	if got := f.steps(); !slices.Equal(got, want) {
		t.Fatalf("attempts = %v, want %v", got, want)
	}
}

// stealthTestCloser records when it is closed.
type stealthTestCloser struct {
	closed func()
}

func (c stealthTestCloser) Close() error {
	c.closed()
	return nil
}

// The reservation of the port outlives every engine: the stop of the
// tunnel frees it last.
func TestStealthReservationFreedLast(t *testing.T) {
	stealthTestBudgets(t, 50*time.Millisecond, time.Minute)
	e := wgTestEngine(t)
	var order []string
	f := &stealthFake{onClose: func(a stealth.Attempt) { order = append(order, a.Entry.ID+"/"+a.Transport.Type) }}
	stubStealth(t, f)
	plan, _ := stealthTestStealth(t).plan()
	e.wgStealth = &stealthTunnel{
		listen:      netip.MustParseAddrPort("127.0.0.1:40123"),
		reservation: stealthTestCloser{closed: func() { order = append(order, "reservation") }},
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, err := e.runStealthAttemptsLocked(context.Background(), plan, stealth.StartConfig{}, nil, newStealthTestTunnel().watch(func() {})); err != errStealthNoHandshake {
		t.Fatalf("attempts: %v", err)
	}
	if slices.Contains(order, "reservation") {
		t.Fatalf("reservation closed during the attempts: %v", order)
	}
	e.stopStealthLocked()
	if len(order) != 5 || order[4] != "reservation" {
		t.Fatalf("closed in order %v, want the 4 engines then the reservation", order)
	}
}

// When every attempt failed: a sign-in page, then a wrong clock, then an
// offline computer, else the entries.
func TestStealthFailureOrder(t *testing.T) {
	ctx := context.Background()
	e := wgTestEngine(t)
	calls := 0
	stubPortal(t, false, &calls)
	stubClock(t, time.Now(), false, false)
	// Online, or on a network where nothing answered (F-27): the entries.
	for _, state := range []netconf.Connectivity{netconf.ConnectivityOnline, netconf.ConnectivityNoAnswer} {
		stubConnectivity(t, state, nil)
		if got := e.stealthFailure(ctx, disconnectTestUser.UID); got != errStealthFailed {
			t.Fatalf("%s: failure = %+v, want %s", state, got, errStealthFailed.Code)
		}
	}
	stubConnectivity(t, netconf.ConnectivityOffline, nil)
	if got := e.stealthFailure(ctx, disconnectTestUser.UID); got != errNetworkUnavailable {
		t.Fatalf("offline: %+v, want %s", got, errNetworkUnavailable.Code)
	}
	stubClock(t, time.Now(), true, false)
	if got := e.stealthFailure(ctx, disconnectTestUser.UID); got != errClockUnsynchronized {
		t.Fatalf("clock: %+v, want %s", got, errClockUnsynchronized.Code)
	}
	e.prot = preparedProtection(disconnectTestUser.UID)
	stubPortal(t, true, &calls)
	if got := e.stealthFailure(ctx, disconnectTestUser.UID); got != errCaptivePortal {
		t.Fatalf("portal: %+v, want %s", got, errCaptivePortal.Code)
	}
}

// tunnelTransport answers any account without authorization; connectStealth
// is a connection like connect: it supersedes the boot connection, is
// refused once the service stops and may outlive its request.
func TestStealthMethodsRegistered(t *testing.T) {
	if !readOnlyMethods["wireguard"]["tunnelTransport"] {
		t.Error("tunnelTransport needs an authorization")
	}
	if readOnlyMethods["wireguard"]["connectStealth"] {
		t.Error("connectStealth needs no authorization")
	}
	for name, list := range map[string]map[string]bool{
		"userActionMethods": userActionMethods, "bootSharedMethods": bootSharedMethods,
		"connectionMethods": connectionMethods, "detachableMethods": detachableMethods["wireguard"],
	} {
		if !list["connectStealth"] {
			t.Errorf("connectStealth missing from %s", name)
		}
		if list["tunnelTransport"] {
			t.Errorf("tunnelTransport in %s", name)
		}
	}
	parent, cancel := context.WithCancel(context.Background())
	ctx := operationContext(parent, ipc.Request{Channel: "wireguard", Method: "connectStealth", Args: json.RawMessage(`{"detach":true}`)})
	cancel()
	if ctx.Err() != nil {
		t.Error("detached connectStealth cancelled with its request")
	}

	// Through Handle, as any account.
	e := wgTestEngine(t)
	result, ipcErr := e.Handle(context.Background(), ipc.Caller{UID: 1234, GID: 1234}, ipc.Request{Version: 1, Channel: "wireguard", Method: "tunnelTransport"})
	if ipcErr != nil {
		t.Fatalf("tunnelTransport: %+v", ipcErr)
	}
	if got, _ := result.(map[string]any); len(got) != 1 || got["stealth"] != false {
		t.Fatalf("tunnelTransport without a tunnel = %v", result)
	}
}

// system.hello names the engine and its version, which the clients send to
// the API; system.status tells how the WireGuard tunnel goes.
func TestStealthInHelloAndStatus(t *testing.T) {
	e := wgTestEngine(t)
	hello, _ := e.hello()["stealth"].(map[string]any)
	if hello["engine"] != "xray-core" || hello["version"] != "26.11.9" ||
		!slices.Equal(hello["transports"].([]string), []string{"vless-reality-raw", "vless-reality-xhttp"}) {
		t.Fatalf("hello stealth = %v", hello)
	}
	if hello["version"] != stealth.Version() {
		t.Fatalf("hello version %v, engine %s", hello["version"], stealth.Version())
	}
	caller := ipc.Caller{UID: 1000, GID: 1000}
	// A tunnel of another account: the status reads no counter of it.
	e.wgTunnel, e.wgOwner = &wg.Tunnel{}, 1001
	tunnel := func() map[string]any {
		t.Helper()
		tunnel, _ := e.status(context.Background(), caller)["tunnel"].(map[string]any)
		return tunnel
	}
	if got := tunnel(); got["protocol"] != "wireguard" || got["transport"] != "direct" {
		t.Fatalf("direct tunnel = %v", got)
	}
	e.wgStealth = &stealthTunnel{listen: netip.MustParseAddrPort("127.0.0.1:40123"), entryID: "ent_a", transport: stealth.TransportXHTTP}
	if got := tunnel(); got["transport"] != "stealth" {
		t.Fatalf("stealth tunnel = %v", got)
	}
	for _, leak := range []string{"ent_a", "40123", "127.0.0.1"} {
		data, _ := json.Marshal(e.status(context.Background(), caller))
		if strings.Contains(string(data), leak) {
			t.Fatalf("status shows %s: %s", leak, data)
		}
	}
	got := e.tunnelTransport()
	if got["stealth"] != true || got["entryId"] != "ent_a" || got["transport"] != stealth.TransportXHTTP || len(got) != 3 {
		t.Fatalf("tunnelTransport = %v", got)
	}
}

// The firewall guards the local port of the engine while it exists.
func TestStealthPortInFirewallPolicy(t *testing.T) {
	e := wgTestEngine(t)
	e.prot = &protection{Owner: 1000, Protocol: WireGuard, Options: Options{KillSwitch: true}, Phase: firewall.PhasePrepared}
	if _, policy := e.firewallPolicy(); policy.StealthPort != 0 {
		t.Fatalf("stealth port %d without the engine", policy.StealthPort)
	}
	e.wgStealth = &stealthTunnel{listen: netip.MustParseAddrPort("127.0.0.1:40123")}
	if _, policy := e.firewallPolicy(); policy.StealthPort != 40123 || policy.Endpoints != nil {
		t.Fatalf("policy: port %d, endpoints %v", policy.StealthPort, policy.Endpoints)
	}
}

// The stealth arguments go wherever the connection arguments go: the last
// configuration (the vault of the account) and the resume record, from
// which they connect again the same way.
func TestStealthArgumentsPersisted(t *testing.T) {
	e := wgTestEngine(t)
	const uid = 1000
	if _, err := e.wgIDs.Create(uid, "account-a"); err != nil {
		t.Fatal(err)
	}
	args := stealthTestArgs(t)
	want, ok := args.Stealth.plan()
	if !ok {
		t.Fatal("stealth configuration refused")
	}
	if err := e.saveLastWireGuard(uid, args, Options{KillSwitch: true}); err != nil {
		t.Fatal(err)
	}
	var last lastWireGuard
	if err := e.vault.ReadJSON(uid, lastWireGuardRecord, &last); err != nil {
		t.Fatal(err)
	}
	intent := resumeIntent{UID: uid, Args: last.Args}
	data, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	var resumed resumeIntent
	if err := json.Unmarshal(data, &resumed); err != nil {
		t.Fatal(err)
	}
	for name, saved := range map[string]wgConnectArgs{"wireguard-last.json": last.Args, "resume.json": resumed.Args} {
		got, ok := saved.Stealth.plan()
		if !ok || !slices.Equal(stealthTestSteps(got.attempts), stealthTestSteps(want.attempts)) ||
			got.attempts[0].Transport != want.attempts[0].Transport || !got.validUntil.Equal(want.validUntil) || got.maxConnections != 2 {
			t.Fatalf("%s: stealth arguments not kept: %+v", name, saved.Stealth)
		}
	}
	// A direct configuration stays without them.
	data, err = json.Marshal(wgTestArgs(t))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "stealth") {
		t.Fatalf("direct configuration with a stealth field: %s", data)
	}
}

// Expired entries never come back by themselves: the boot connection and
// the resume give up on them, as on an invalid configuration.
func TestBootAbandonsExpiredStealthEntries(t *testing.T) {
	for _, kind := range []bootKind{bootAutoConnect, bootResume} {
		t.Run(string(kind), func(t *testing.T) {
			attempts := bootTestDelays(t, time.Millisecond, time.Millisecond)
			start := time.Now()
			stubClock(t, start, false, true)
			setNow := startupTestNow(t, start)
			args := startupTestStealth(t, start.Add(time.Hour))
			var calls atomic.Int32
			saved := bootConnect
			bootConnect = func(*Engine, context.Context, ipc.Caller, wgConnectArgs, Options) *ipc.Error {
				calls.Add(1)
				// They expire while the attempt goes through them.
				setNow(start.Add(2 * time.Hour))
				return errStealthExpired
			}
			// Restored after the engine's cleanup, which waits for the run.
			t.Cleanup(func() { bootConnect = saved })
			e := bootTestEngine(t)
			run := &bootRun{kind: kind, uid: 1000, args: args, opts: bootTestOptions}
			e.launchBoot(context.Background(), run)
			select {
			case err := <-attempts:
				if err == nil || err.Code != errStealthExpired.Code {
					t.Fatalf("attempt: %+v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("no attempt made")
			}
			select {
			case <-run.ctx.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("boot connection still running after its entries expired")
			}
			if !run.settled.Load() || calls.Load() != 1 {
				t.Fatalf("settled %v after %d attempts", run.settled.Load(), calls.Load())
			}
		})
	}
}

// The nominal budget covers twelve waits including a stalled session and
// switching costs. The interface allows six minutes with setup and checks.
func TestStealthBudgetsFitEveryAttempt(t *testing.T) {
	const attempts = maxStealthEntries * 2 * 2 // entries × transports × address families
	if stealthOperationBudget < attempts*(stealthAttemptBudget+initialTrafficTimeout+stealthSwitchSettle) {
		t.Fatalf("operation budget %v below %d complete attempts", stealthOperationBudget, attempts)
	}
	if stealthOperationBudget > 5*time.Minute {
		t.Fatalf("operation budget %v leaves too little of the six minutes the interface waits", stealthOperationBudget)
	}
}

// Each engine takes 10 ms to start and 5 ms to stop, and each switch
// settles for 10 ms. Those costs also come out of the overall budget.
func TestStealthAttemptsShareOneDeadline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		budget time.Duration
		starts int
	}{
		{"first start", 35 * time.Millisecond, 1},
		{"during switch", 120 * time.Millisecond, 1},
		{"last wait", 200 * time.Millisecond, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := wgTestEngine(t)
			synctest.Test(t, func(t *testing.T) {
				stealthTestBudgets(t, 100*time.Millisecond, tc.budget)
				stealthSwitchSettle = 10 * time.Millisecond
				f := &stealthFake{
					fail: func(stealth.Attempt) bool {
						time.Sleep(10 * time.Millisecond)
						return false
					},
					onClose: func(stealth.Attempt) { time.Sleep(5 * time.Millisecond) },
				}
				stubStealth(t, f)
				start := time.Now()
				if _, ok, _ := stealthTestRun(t, e, context.Background(), f, func(stealth.Attempt) bool { return false }); ok {
					t.Fatal("attempt succeeded without a handshake")
				}
				if elapsed := time.Since(start); elapsed != tc.budget || len(f.steps()) != tc.starts {
					t.Fatalf("%d engines in %v, want %d in %v", len(f.steps()), elapsed, tc.starts, tc.budget)
				}
			})
		})
	}
}
