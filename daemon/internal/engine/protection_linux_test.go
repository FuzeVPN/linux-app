// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

func testAddrs(values ...string) []netip.Addr {
	result := make([]netip.Addr, len(values))
	for i, v := range values {
		result[i] = netip.MustParseAddr(v)
	}
	return result
}

func testAddrRange(prefix string, count int) []netip.Addr {
	result := make([]netip.Addr, count)
	a := netip.MustParseAddr(prefix)
	for i := range result {
		a = a.Next()
		result[i] = a
	}
	return result
}

// apiTestEngine is an engine whose state directories are temporary. Its API
// host is a literal, so no lookup ever leaves the computer.
func apiTestEngine(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	cfg := DefaultConfig("test")
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.RunDir = filepath.Join(dir, "run")
	cfg.APIHost = "192.0.2.10"
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// stubResolver replaces the marked resolution for the test.
func stubResolver(t *testing.T, resolve func(ctx context.Context, host string, mark uint32) ([]netip.Addr, error)) {
	t.Helper()
	saved := resolveMarked
	resolveMarked = resolve
	t.Cleanup(func() { resolveMarked = saved })
}

func stubPortal(t *testing.T, suspected bool, calls *int) {
	t.Helper()
	saved := portalSuspected
	portalSuspected = func(context.Context, uint32) bool {
		*calls++
		return suspected
	}
	t.Cleanup(func() { portalSuspected = saved })
}

func preparedProtection(owner uint32) *protection {
	return &protection{
		Owner:    owner,
		Protocol: WireGuard,
		Options:  Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true},
		Phase:    firewall.PhasePrepared,
	}
}

// Each answer replaces the API exception: the latest answer and the one
// before are let through, older addresses disappear, and every address of
// the latest answer fits whatever came before.
func TestAPIExceptionsReplaceOlderAnswers(t *testing.T) {
	first, second, third := testAddrRange("198.51.100.0", 8), testAddrRange("198.51.100.100", 8), testAddrRange("203.0.113.0", 8)
	var x *apiExceptions
	x = x.update(first)
	x = x.update(second)
	if got, want := x.addresses(), append(append([]netip.Addr(nil), second...), first...); !reflect.DeepEqual(got, want) {
		t.Fatalf("after two answers: %v, want %v", got, want)
	}
	x = x.update(third)
	if got, want := x.addresses(), append(append([]netip.Addr(nil), third...), second...); !reflect.DeepEqual(got, want) {
		t.Fatalf("after three answers: %v, want %v", got, want)
	}
	// A full set never keeps a new answer out.
	full := testAddrRange("192.0.2.0", maxAPIAddresses)
	x = x.update(full)
	if got := x.addresses(); !reflect.DeepEqual(got, full) {
		t.Fatalf("full answer: %v", got)
	}
	fresh := testAddrs("198.18.0.1", "2001:db8::1")
	x = x.update(fresh)
	if got := x.addresses(); len(got) != maxAPIAddresses || got[0] != fresh[0] || got[1] != fresh[1] {
		t.Fatalf("new answer not let through: %v", got)
	}
	if (*apiExceptions)(nil).update(nil) != nil {
		t.Fatal("an empty answer lets nothing through")
	}
}

func TestAPIExceptionAccounts(t *testing.T) {
	x := (*apiExceptions)(nil).update(testAddrs("198.51.100.7"))
	if got := apiUIDs(1000, x.withGuest(1001)); !reflect.DeepEqual(got, []uint32{1000}) {
		t.Fatalf("owner: %v", got)
	}
	if got := apiUIDs(ownerAnyone, x); len(got) != 0 {
		t.Fatalf("unknown owner without guest: %v", got)
	}
	x = x.withGuest(1001).withGuest(1002).withGuest(1001)
	if got := apiUIDs(ownerAnyone, x); !reflect.DeepEqual(got, []uint32{1001, 1002}) {
		t.Fatalf("guests: %v", got)
	}
	for uid := uint32(2000); uid < 2100; uid++ {
		x = x.withGuest(uid)
	}
	if len(x.guests) != maxAPIGuests {
		t.Fatalf("guests not bounded: %d", len(x.guests))
	}
	// Guests survive the next answer.
	if got := x.update(testAddrs("198.51.100.8")).guests; len(got) != maxAPIGuests {
		t.Fatalf("guests lost: %v", got)
	}
}

// A resolution that ends after the protection was released must not leave
// API addresses behind.
func TestResolveAPIAfterReleaseLeavesNothing(t *testing.T) {
	e := apiTestEngine(t)
	e.prot = preparedProtection(1000)
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
		// What releaseLocked does while the resolution is in flight.
		e.state.Lock()
		e.prot = nil
		e.apiAddrs = nil
		e.state.Unlock()
		return testAddrs("198.51.100.7"), nil
	})
	result, ipcErr := e.resolveAPI(context.Background(), ipc.Caller{UID: 1000}, false)
	if ipcErr != nil || len(result) != 0 {
		t.Fatalf("result %v, error %+v", result, ipcErr)
	}
	if e.apiAddrs != nil {
		t.Fatalf("API addresses outlived the release: %v", e.apiAddrs.addresses())
	}
}

// Only the accounts the exception admits may change it or get addresses
// from it: another account's sockets could not reach them, and its answers
// would push out the owner's.
func TestResolveAPIRefusesAccountsTheExceptionDrops(t *testing.T) {
	e := apiTestEngine(t)
	e.prot = preparedProtection(1000)
	answer := testAddrs("198.51.100.7")
	// The same answer again changes nothing, so no apply is needed.
	held := (*apiExceptions)(nil).update(answer)
	e.apiAddrs = held
	resolved := 0
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
		resolved++
		return testAddrs("203.0.113.66"), nil
	})
	if _, ipcErr := e.resolveAPI(context.Background(), ipc.Caller{UID: 1001}, false); ipcErr == nil || ipcErr.Code != "runtime_owned_by_another_user" {
		t.Fatalf("other account: %+v", ipcErr)
	}
	if resolved != 0 || e.apiAddrs != held {
		t.Fatalf("another account changed the exception: %d resolutions, %v", resolved, e.apiAddrs.addresses())
	}

	// The owner may, and root on its behalf.
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return answer, nil })
	for _, caller := range []ipc.Caller{{UID: 1000}, {UID: 0}} {
		e.apiAddrs = held
		result, ipcErr := e.resolveAPI(context.Background(), caller, false)
		if ipcErr != nil || !reflect.DeepEqual(result, []string{"198.51.100.7"}) {
			t.Fatalf("uid %d: %v %+v", caller.UID, result, ipcErr)
		}
	}

	// Without a known owner, an account beyond the guest places is refused
	// instead of getting addresses its sockets cannot reach.
	e.prot = preparedProtection(ownerAnyone)
	full := held
	for uid := uint32(2000); uid < 2000+maxAPIGuests; uid++ {
		full = full.withGuest(uid)
	}
	e.apiAddrs = full
	if _, ipcErr := e.resolveAPI(context.Background(), ipc.Caller{UID: 3000}, false); ipcErr == nil || ipcErr.Code != "api_bootstrap_unavailable" {
		t.Fatalf("account beyond the guests: %+v", ipcErr)
	}
	if e.apiAddrs != full {
		t.Fatal("a refused account changed the exception")
	}
	e.apiAddrs = full
	if result, ipcErr := e.resolveAPI(context.Background(), ipc.Caller{UID: 2001}, false); ipcErr != nil || len(result) != 1 {
		t.Fatalf("guest: %v %+v", result, ipcErr)
	}

	// A prepared protection that blocks neither the system resolver nor a
	// direct connection to the API: another account gets the empty list,
	// which sends it to the system resolver, and the exception is left
	// alone. Any option that blocks DNS (or UDP, with it) keeps the refusal.
	for _, c := range []struct {
		name string
		opts Options
		open bool
	}{
		{"nothing blocked", Options{}, true},
		{"WebRTC protection in inclusion mode", Options{WebRTCProtection: true, SplitMode: firewall.SplitInclude, SplitRanges: []string{"203.0.113.0/24"}}, true},
		{"DNS protection", Options{DNSProtection: true}, false},
		{"kill switch", Options{KillSwitch: true}, false},
		{"WebRTC protection", Options{WebRTCProtection: true}, false},
		{"WebRTC protection in exclusion mode", Options{WebRTCProtection: true, SplitMode: firewall.SplitExclude, SplitRanges: []string{"203.0.113.0/24"}}, false},
	} {
		e.prot = &protection{Owner: 1000, Protocol: WireGuard, Options: c.opts, Phase: firewall.PhasePrepared}
		e.apiAddrs = held
		resolved = 0
		stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
			resolved++
			return testAddrs("203.0.113.66"), nil
		})
		result, ipcErr := e.resolveAPI(context.Background(), ipc.Caller{UID: 1001}, false)
		switch {
		case c.open && (ipcErr != nil || result == nil || len(result) != 0):
			t.Errorf("%s: other account got %v %+v, want the empty list", c.name, result, ipcErr)
		case !c.open && (ipcErr == nil || ipcErr.Code != "runtime_owned_by_another_user"):
			t.Errorf("%s: other account got %v %+v, want runtime_owned_by_another_user", c.name, result, ipcErr)
		}
		if resolved != 0 || e.apiAddrs != held {
			t.Errorf("%s: another account changed the exception: %d resolutions, %v", c.name, resolved, e.apiAddrs.addresses())
		}
	}
}

// Contract C10: after an API request of the client failed at the transport
// level, a sign-in page that answers DNS but holds the connections is
// probed before the resolution, which would succeed. Without the flag, or
// when nothing blocks the network, the answer is the usual one.
func TestResolveAPIProbesAfterClientTransportFailure(t *testing.T) {
	e := apiTestEngine(t)
	e.prot = preparedProtection(1000)
	answer := testAddrs("198.51.100.7")
	// The same answer again changes nothing, so no apply is needed.
	held := (*apiExceptions)(nil).update(answer)
	resolved := 0
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
		resolved++
		return answer, nil
	})
	owner := ipc.Caller{UID: 1000}
	ctx := context.Background()
	addresses := func(step string, result []string, ipcErr *ipc.Error) {
		t.Helper()
		if ipcErr != nil || !reflect.DeepEqual(result, []string{"198.51.100.7"}) {
			t.Fatalf("%s: %v %+v, want the addresses", step, result, ipcErr)
		}
	}

	calls := 0
	stubPortal(t, true, &calls)
	e.apiAddrs = held
	if _, ipcErr := e.resolveAPI(ctx, owner, true); ipcErr == nil || ipcErr.Code != "captive_portal_suspected" {
		t.Fatalf("API unreachable behind a portal: %+v", ipcErr)
	}
	if calls != 1 || resolved != 0 {
		t.Fatalf("%d probes, %d resolutions: the probe comes first", calls, resolved)
	}
	// Without the flag, nothing changes: no probe once the resolution works.
	result, ipcErr := e.resolveAPI(ctx, owner, false)
	addresses("without the flag", result, ipcErr)
	if calls != 1 {
		t.Fatalf("probed without the flag (%d probes)", calls)
	}

	// No portal: the addresses, as without the flag.
	calls = 0
	stubPortal(t, false, &calls)
	result, ipcErr = e.resolveAPI(ctx, owner, true)
	addresses("no portal", result, ipcErr)
	if calls != 1 {
		t.Fatalf("%d probes, want 1", calls)
	}

	// Nothing to probe when the protection blocks nothing the portal needs,
	// in the tunnel phase, or for an account the exception does not admit.
	calls = 0
	stubPortal(t, true, &calls)
	e.prot.Options = Options{}
	result, ipcErr = e.resolveAPI(ctx, owner, true)
	addresses("protection that does not block", result, ipcErr)
	e.prot = preparedProtection(1000)
	e.prot.Phase = firewall.PhaseTunnel
	if result, ipcErr := e.resolveAPI(ctx, owner, true); ipcErr != nil || result == nil || len(result) != 0 {
		t.Fatalf("tunnel phase: %v %+v", result, ipcErr)
	}
	e.prot.Phase = firewall.PhasePrepared
	if _, ipcErr := e.resolveAPI(ctx, ipc.Caller{UID: 1001}, true); ipcErr == nil || ipcErr.Code != "runtime_owned_by_another_user" {
		t.Fatalf("other account: %+v", ipcErr)
	}
	if calls != 0 {
		t.Fatalf("%d probes, want none", calls)
	}
	// The WebRTC protection alone blocks the queries to the resolver.
	e.prot.Options = Options{WebRTCProtection: true}
	if _, ipcErr := e.resolveAPI(ctx, owner, true); ipcErr == nil || ipcErr.Code != "captive_portal_suspected" || calls != 1 {
		t.Fatalf("WebRTC protection alone: %+v after %d probes", ipcErr, calls)
	}
	e.prot = preparedProtection(1000)

	// Both channels take the optional argument; an older client sends none.
	for _, channel := range []Protocol{WireGuard, OpenVPN} {
		for _, c := range []struct {
			args json.RawMessage
			want string
		}{
			{json.RawMessage(`{"apiUnreachable":true}`), "captive_portal_suspected"},
			{json.RawMessage(`{"apiUnreachable":false}`), ""},
			{nil, ""},
		} {
			req := ipc.Request{Version: 1, Channel: string(channel), Method: "resolveApiAddresses", Args: c.args}
			var result any
			var ipcErr *ipc.Error
			e.apiAddrs = held
			if channel == WireGuard {
				result, ipcErr = e.handleWireGuard(ctx, owner, req)
			} else {
				result, ipcErr = e.handleOpenVPN(ctx, owner, req)
			}
			got := ""
			if ipcErr != nil {
				got = ipcErr.Code
			}
			if got != c.want {
				t.Fatalf("%s.resolveApiAddresses(%s): %v %+v, want %q", channel, c.args, result, ipcErr, c.want)
			}
			if c.want == "" && !reflect.DeepEqual(result, []string{"198.51.100.7"}) {
				t.Fatalf("%s.resolveApiAddresses(%s): %v", channel, c.args, result)
			}
		}
	}
}

// When newer answers pushed a resolution's addresses out before it read the
// set, it answers with the latest addresses, never with an empty list (the
// client's signal that nothing blocks the system resolver).
func TestAPIAnswerNeverEmptyWhileAddressesAreAllowed(t *testing.T) {
	a, b, c := testAddrs("198.51.100.1"), testAddrs("198.51.100.2"), testAddrs("198.51.100.3", "2001:db8::3")
	current := (*apiExceptions)(nil).update(a).update(b).update(c)
	if got := current.answer(b); !reflect.DeepEqual(got, []string{"198.51.100.2"}) {
		t.Fatalf("answer still allowed: %v", got)
	}
	if got := current.answer(a); !reflect.DeepEqual(got, []string{"198.51.100.3", "2001:db8::3"}) {
		t.Fatalf("answer pushed out: %v", got)
	}
	if got := (*apiExceptions)(nil).answer(a); len(got) != 0 {
		t.Fatalf("nothing allowed: %v", got)
	}
}

func TestResolveAPIReportsCaptivePortal(t *testing.T) {
	e := apiTestEngine(t)
	e.prot = preparedProtection(1000)
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
		return nil, errors.New("no usable address")
	})
	calls := 0
	stubPortal(t, true, &calls)
	caller := ipc.Caller{UID: 1000}
	if _, ipcErr := e.resolveAPI(context.Background(), caller, false); ipcErr == nil || ipcErr.Code != "captive_portal_suspected" {
		t.Fatalf("portal: %+v", ipcErr)
	}
	// The WebRTC protection alone drops UDP, the DNS queries included: the
	// portal cannot open either.
	e.prot.Options = Options{WebRTCProtection: true}
	if _, ipcErr := e.resolveAPI(context.Background(), caller, false); ipcErr == nil || ipcErr.Code != "captive_portal_suspected" {
		t.Fatalf("WebRTC protection alone: %+v", ipcErr)
	}
	// No probe without a blocking protection.
	for _, opts := range []Options{
		{},
		{WebRTCProtection: true, SplitMode: firewall.SplitInclude, SplitRanges: []string{"203.0.113.0/24"}},
	} {
		e.prot.Options = opts
		if _, ipcErr := e.resolveAPI(context.Background(), caller, false); ipcErr == nil || ipcErr.Code != "api_bootstrap_unavailable" {
			t.Fatalf("without blocking (%+v): %+v", opts, ipcErr)
		}
	}
	if calls != 2 {
		t.Fatalf("%d probes", calls)
	}

	e.prot = preparedProtection(1000)
	calls = 0
	stubPortal(t, false, &calls)
	if _, ipcErr := e.resolveAPI(context.Background(), caller, false); ipcErr == nil || ipcErr.Code != "api_bootstrap_unavailable" {
		t.Fatalf("no portal: %+v", ipcErr)
	}
	// The tunnel phase needs no exception and never probes.
	e.prot.Phase = firewall.PhaseTunnel
	if result, ipcErr := e.resolveAPI(context.Background(), caller, false); ipcErr != nil || len(result) != 0 {
		t.Fatalf("tunnel: %v %+v", result, ipcErr)
	}
	if calls != 1 {
		t.Fatalf("%d probes", calls)
	}
}

// networkProtectionStatus, system.status and system.localDiagnostics agree
// with the ownership checks, whatever the state of the table.
func TestStatusReadsAgreeWithOwnership(t *testing.T) {
	e := apiTestEngine(t)
	owner, other := ipc.Caller{UID: 1000}, ipc.Caller{UID: 1001}
	protectionOf := func(caller ipc.Caller) map[string]any {
		p, _ := e.status(context.Background(), caller)["protection"].(map[string]any)
		if p == nil {
			t.Fatal("system.status shows no protection")
		}
		return p
	}

	// Restored from an unreadable record, table not installed.
	e.prot = preparedProtection(ownerAnyone)
	e.fwPresent.Store(false)
	status := e.statusFor(context.Background(), other, WireGuard)
	// Reported, with its stop action, but never as blocking traffic.
	if status["active"] != true || status["phase"] != "prepared" || status["ownedByAnotherUser"] != false || status["enforced"] != false || status["killSwitch"] != false {
		t.Fatalf("networkProtectionStatus: %v", status)
	}
	if p := protectionOf(other); p["ownedByAnotherUser"] != false || p["enforced"] != false || p["killSwitch"] != false || p["dnsProtection"] != false {
		t.Fatalf("system.status: %v", p)
	}
	if !e.callerOwns(other) {
		t.Fatal("anyone may release this protection")
	}

	// Owned by another account, table installed.
	e.prot = preparedProtection(owner.UID)
	e.fwPresent.Store(true)
	for _, caller := range []ipc.Caller{owner, other, {UID: 0}} {
		status := e.statusFor(context.Background(), caller, WireGuard)
		want := !e.callerOwns(caller)
		if status["ownedByAnotherUser"] != want || protectionOf(caller)["ownedByAnotherUser"] != want || status["enforced"] != true ||
			status["killSwitch"] != true || protectionOf(caller)["killSwitch"] != true {
			t.Fatalf("uid %d: status %v, system.status %v", caller.UID, status, protectionOf(caller))
		}
		if status["splitTunnel"] != "off" {
			t.Fatalf("uid %d: split tunnel %v", caller.UID, status["splitTunnel"])
		}
	}
	if status := e.statusFor(context.Background(), owner, OpenVPN); status["active"] != false || status["phase"] != "inactive" {
		t.Fatalf("other protocol: %v", status)
	}

	// The kill switch of an inclusion only blocks the listed addresses: both
	// answers say which one it is.
	e.prot.Options.SplitMode, e.prot.Options.SplitRanges = firewall.SplitInclude, []string{"203.0.113.0/24"}
	if status := e.statusFor(context.Background(), owner, WireGuard); status["killSwitch"] != true || status["splitTunnel"] != "include" ||
		protectionOf(owner)["splitTunnel"] != "include" {
		t.Fatalf("inclusion: status %v, system.status %v", status, protectionOf(owner))
	}

	// The diagnostics read the cached table state.
	if e.localDiagnostics(context.Background(), other)["firewallTablePresent"] != true {
		t.Fatal("diagnostics ignore the cached table state")
	}
	e.fwPresent.Store(false)
	if e.localDiagnostics(context.Background(), other)["firewallTablePresent"] != false {
		t.Fatal("diagnostics ignore the cached table state")
	}
}

// When nftables refuses to arm the protection, nothing stays armed: no owner
// refuses the other accounts and no record would arm it at the next start.
// As a regular user, nft cannot change the firewall, which provides the
// refusal.
func TestFailedArmingLeavesNoOwner(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs nft to fail: runs as a regular user")
	}
	e := apiTestEngine(t)
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return nil, errors.New("offline") })
	caller, other := ipc.Caller{UID: 1000}, ipc.Caller{UID: 1001}
	e.mu.Lock()
	ipcErr := e.prepareLocked(context.Background(), caller, WireGuard, Options{KillSwitch: true, DNSProtection: true})
	e.mu.Unlock()
	if ipcErr == nil || ipcErr.Code != "network_protection_failed" {
		t.Fatalf("prepare: %+v", ipcErr)
	}
	if e.prot != nil || e.apiAddrs != nil {
		t.Fatalf("protection left behind: %+v", e.prot)
	}
	if _, err := os.Stat(e.protectionPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("protection record left behind: %v", err)
	}
	if status := e.statusFor(context.Background(), other, WireGuard); status["active"] != false || status["ownedByAnotherUser"] != false {
		t.Fatalf("status: %v", status)
	}
	if !e.callerOwns(other) {
		t.Fatal("another account is refused after a failed arming")
	}
}

// The root tests below run in a network namespace of their own, like those
// of disconnect_linux_test.go.

func protectionTestTable(t *testing.T) string {
	t.Helper()
	nft := ""
	for _, candidate := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
		if _, err := os.Stat(candidate); err == nil {
			nft = candidate
			break
		}
	}
	out, err := exec.Command(nft, "list", "table", "inet", firewall.TableName).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list table: %v\n%s", err, out)
	}
	return string(out)
}

// Arming depends on the protection alone: addresses left from an earlier
// protection never skip the lookup of the addresses the clients use.
func TestArmingLooksUpTheAPIWhateverWasLeft(t *testing.T) {
	e := disconnectTestEngine(t)
	e.apiAddrs = (*apiExceptions)(nil).update(testAddrs("203.0.113.99"))
	looked := false
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
		looked = true
		return testAddrs("198.51.100.20"), nil
	})
	disconnectTestPrepare(t, e, WireGuard)
	if !looked {
		t.Fatal("arming skipped the API lookup")
	}
	got := e.apiAddrs.addresses()
	if !reflect.DeepEqual(got, testAddrs("198.51.100.20")) {
		t.Fatalf("API addresses after arming: %v", got)
	}
	table := protectionTestTable(t)
	if strings.Contains(table, "203.0.113.99") || !strings.Contains(table, "198.51.100.20") || !strings.Contains(table, "skuid") {
		t.Fatalf("unexpected API exception:\n%s", table)
	}
	disconnectTestStop(t, e, WireGuard)
}

// resolveApiAddresses replaces the exception at each answer, returns only
// addresses the table lets through, and limits them to the owner and root.
func TestResolveAPIReplacesTheException(t *testing.T) {
	e := disconnectTestEngine(t)
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return nil, errors.New("offline") })
	disconnectTestPrepare(t, e, WireGuard)
	answers := [][]netip.Addr{testAddrs("198.51.100.1"), testAddrs("198.51.100.2", "2001:db8::2"), testAddrs("198.51.100.3")}
	for _, answer := range answers {
		answer := answer
		stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return answer, nil })
		result, ipcErr := e.resolveAPI(context.Background(), disconnectTestUser, false)
		if ipcErr != nil {
			t.Fatalf("resolveAPI: %+v", ipcErr)
		}
		want := make([]string, len(answer))
		for i, a := range answer {
			want[i] = a.String()
		}
		if !reflect.DeepEqual(result, want) {
			t.Fatalf("result %v, want %v", result, want)
		}
	}
	table := protectionTestTable(t)
	if strings.Contains(table, "198.51.100.1 ") || strings.Contains(table, "198.51.100.1,") || strings.Contains(table, "198.51.100.1\n") {
		t.Fatalf("address of an old answer still allowed:\n%s", table)
	}
	for _, want := range []string{"198.51.100.2", "198.51.100.3", "2001:db8::2", "skuid"} {
		if !strings.Contains(table, want) {
			t.Fatalf("missing %s:\n%s", want, table)
		}
	}
	for _, line := range strings.Split(table, "\n") {
		if strings.Contains(line, "dport 443") && !strings.Contains(line, "skuid") {
			t.Fatalf("API exception open to every process: %q", line)
		}
	}
	disconnectTestStop(t, e, WireGuard)
	if e.apiAddrs != nil {
		t.Fatal("API addresses outlived the release")
	}
}

// A protection update that nftables refuses puts the previous protection
// back, in the engine and in protection.json.
func TestFailedUpdateRestoresThePreviousProtection(t *testing.T) {
	e := disconnectTestEngine(t)
	stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return nil, errors.New("offline") })
	disconnectTestPrepare(t, e, WireGuard)
	endpoints := []firewall.Endpoint{{Addr: netip.MustParseAddr("203.0.113.10"), Port: 51820, Protocol: "udp"}}
	e.state.Lock()
	e.endpoints = endpoints
	// Refused by the policy check, before nft.
	e.apiAddrs = &apiExceptions{allowed: []netip.Addr{netip.MustParseAddr("fe80::1%lo")}}
	e.state.Unlock()
	ipcErr := disconnectTestCall(t, e, OpenVPN, "prepareConnection", disconnectTestOptions)
	if ipcErr == nil || ipcErr.Code != "network_protection_failed" {
		t.Fatalf("prepare: %+v", ipcErr)
	}
	if e.prot == nil || e.prot.Protocol != WireGuard || e.prot.Owner != disconnectTestUser.UID || !reflect.DeepEqual(e.endpoints, endpoints) {
		t.Fatalf("previous protection not restored: %+v, %v", e.prot, e.endpoints)
	}
	data, err := os.ReadFile(e.protectionPath())
	var saved protection
	if err != nil || json.Unmarshal(data, &saved) != nil || saved.Protocol != WireGuard {
		t.Fatalf("protection record: %s %v", data, err)
	}
	status := e.statusFor(context.Background(), disconnectTestUser, WireGuard)
	if status["active"] != true || status["enforced"] != false || status["killSwitch"] != false {
		t.Fatalf("status: %v", status)
	}
	if !disconnectTestTablePresent(t) {
		t.Fatal("the previous table must stay installed")
	}
	e.state.Lock()
	e.apiAddrs = nil
	e.state.Unlock()
	disconnectTestStop(t, e, WireGuard)
	disconnectTestAssertReleased(t, e)
}
