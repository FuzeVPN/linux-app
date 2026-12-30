// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// These tests need no privilege: they check the validation of the
// configurations and the bookkeeping of the identities and reconnection
// caches, with the state directories in a temporary directory.

func wgTestArgs(t *testing.T) wgConnectArgs {
	t.Helper()
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return wgConnectArgs{
		Address:         "10.10.0.2/24",
		Addresses:       []string{"10.10.0.2/24", "fd42::2/128"},
		DNS:             []string{"10.10.0.1"},
		ServerPublicKey: peer.PublicKey().String(),
		Endpoint:        "198.51.100.10:51820",
		AllowedIPs:      []string{"0.0.0.0/0", "::/0"},
	}
}

func TestWireGuardProfileAndConnectionPlans(t *testing.T) {
	awg := amneziaTestArgs(t)
	if plan, ok := awg.profilePlan(); !ok || plan.amnezia == nil {
		t.Fatal("valid AmneziaWG profile lost its transport")
	}
	awg.Stealth = stealthTestStealth(t)
	if _, ok := awg.profilePlan(); ok {
		t.Fatal("boot accepted two simultaneous transports")
	}
	if _, err := awg.connectionPlan(); err != errInvalidConfig {
		t.Fatalf("manual connection with two transports: %v", err)
	}

	// A stored profile can still be read when its entries expired. Starting
	// a fresh attempt must then report expiration, not a damaged profile.
	expired := stealthTestArgs(t)
	expired.Stealth.ValidUntil = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if _, ok := expired.profilePlan(); !ok {
		t.Fatal("expired Stealth entries invalidated the stored profile")
	}
	if _, err := expired.connectionPlan(); err != errStealthExpired {
		t.Fatalf("manual connection with expired entries: %v", err)
	}
}

func TestPlanAcceptsServiceConfiguration(t *testing.T) {
	plan, ok := wgTestArgs(t).plan()
	if !ok {
		t.Fatal("configuration of the service refused")
	}
	// Installed as host addresses: no prefix route in the main table.
	want := []netip.Prefix{netip.MustParsePrefix("10.10.0.2/32"), netip.MustParsePrefix("fd42::2/128")}
	if len(plan.addresses) != len(want) || plan.addresses[0] != want[0] || plan.addresses[1] != want[1] {
		t.Fatalf("addresses = %v, want %v", plan.addresses, want)
	}
	if !plan.tunnelIPv6 || plan.port != 51820 || plan.host != "198.51.100.10" {
		t.Fatalf("plan = %+v", plan)
	}
	// The announced network is kept, to be routed into the tunnel.
	if len(plan.networks) != 1 || plan.networks[0] != netip.MustParsePrefix("10.10.0.0/24") {
		t.Fatalf("networks = %v, want [10.10.0.0/24]", plan.networks)
	}
	named := wgTestArgs(t)
	named.Endpoint = "wg1.example.com:51820"
	named.Addresses = nil
	named.AllowedIPs = nil
	if plan, ok := named.plan(); !ok || plan.host != "wg1.example.com" || plan.tunnelIPv6 {
		t.Fatalf("named endpoint: ok=%v plan=%+v", ok, plan)
	}
	shared := wgTestArgs(t)
	shared.Addresses = []string{"100.64.3.4/32"}
	if _, ok := shared.plan(); !ok {
		t.Fatal("shared address space refused")
	}
}

// With IPv6 disabled by sysctl, the kernel refuses the IPv6 tunnel address
// (F042): a dual-stack configuration connects over IPv4 only, and one with
// no IPv4 address is refused.
func TestPlanWithoutIPv6(t *testing.T) {
	args := wgTestArgs(t)
	args.DNS = []string{"fd42::1", "10.10.0.1"}
	plan, ok := args.plan()
	if !ok || !plan.tunnelIPv6 || len(plan.addresses) != 2 {
		t.Fatalf("dual-stack plan: ok=%v plan=%+v", ok, plan)
	}
	if got := plan.handshakeProbe(); got != netip.MustParseAddr("fd42::1") {
		t.Fatalf("dual-stack probe = %v, want fd42::1", got)
	}
	v4, ok := plan.withoutIPv6()
	if !ok || v4.tunnelIPv6 {
		t.Fatalf("IPv4-only plan: ok=%v plan=%+v", ok, v4)
	}
	if len(v4.addresses) != 1 || v4.addresses[0] != netip.MustParsePrefix("10.10.0.2/32") {
		t.Fatalf("addresses = %v, want [10.10.0.2/32]", v4.addresses)
	}
	if len(v4.networks) != 1 || v4.networks[0] != netip.MustParsePrefix("10.10.0.0/24") {
		t.Fatalf("networks = %v, want [10.10.0.0/24]", v4.networks)
	}
	// The peer keeps its allowed IPs: they assign no address.
	if len(v4.allowed) != 2 {
		t.Fatalf("allowed = %v", v4.allowed)
	}
	// The IPv6 DNS server is unreachable: the handshake probe uses IPv4.
	if got := v4.handshakeProbe(); got != netip.MustParseAddr("10.10.0.1") {
		t.Fatalf("IPv4-only probe = %v, want 10.10.0.1", got)
	}
	// The original plan is not changed.
	if len(plan.addresses) != 2 || !plan.tunnelIPv6 {
		t.Fatalf("original plan changed: %+v", plan)
	}

	args.Addresses = []string{"fd42::2/128"}
	only6, ok := args.plan()
	if !ok {
		t.Fatal("IPv6-only configuration refused")
	}
	if _, ok := only6.withoutIPv6(); ok {
		t.Fatal("IPv6-only configuration accepted without IPv6")
	}
}

func TestPlanRefusesUnsafeConfiguration(t *testing.T) {
	cases := map[string]func(a *wgConnectArgs){
		// F017: the IPv4-mapped address that panicked the service.
		"mapped address":       func(a *wgConnectArgs) { a.Addresses = []string{"::ffff:10.0.0.2/128"} },
		"mapped short address": func(a *wgConnectArgs) { a.Addresses = []string{"::ffff:10.0.0.2/24"} },
		"mapped allowed IP":    func(a *wgConnectArgs) { a.AllowedIPs = []string{"::ffff:0.0.0.0/96"} },
		"loopback allowed IP":  func(a *wgConnectArgs) { a.AllowedIPs = []string{"127.0.0.0/8"} },
		"multicast allowed IP": func(a *wgConnectArgs) { a.AllowedIPs = []string{"ff02::/16"} },
		"unspecified allowed":  func(a *wgConnectArgs) { a.AllowedIPs = []string{"::/128"} },
		"loopback address":     func(a *wgConnectArgs) { a.Addresses = []string{"127.0.0.2/32"} },
		"multicast address":    func(a *wgConnectArgs) { a.Addresses = []string{"224.0.0.5/32"} },
		"unspecified address":  func(a *wgConnectArgs) { a.Addresses = []string{"0.0.0.0/0"} },
		"link-local address":   func(a *wgConnectArgs) { a.Addresses = []string{"169.254.1.2/16"} },
		"duplicate address":    func(a *wgConnectArgs) { a.Addresses = []string{"10.10.0.2/24", "10.10.0.2/32"} },
		"zone in address":      func(a *wgConnectArgs) { a.Addresses = []string{"fd42::2%eth0/128"} },
		"zone in DNS":          func(a *wgConnectArgs) { a.DNS = []string{"fd42::1%eth0"} },
		"loopback DNS":         func(a *wgConnectArgs) { a.DNS = []string{"127.0.0.53"} },
		"unspecified DNS":      func(a *wgConnectArgs) { a.DNS = []string{"0.0.0.0"} },
		"multicast DNS":        func(a *wgConnectArgs) { a.DNS = []string{"ff02::fb"} },
		"no address":           func(a *wgConnectArgs) { a.Address, a.Addresses = "", nil },
		"bad endpoint":         func(a *wgConnectArgs) { a.Endpoint = "198.51.100.10" },
		"zero port":            func(a *wgConnectArgs) { a.Endpoint = "198.51.100.10:0" },
		"bad key":              func(a *wgConnectArgs) { a.ServerPublicKey = "not a key" },
		"zone in endpoint":     func(a *wgConnectArgs) { a.Endpoint = "[fe80::1%eth0]:51820" },
		"space in endpoint":    func(a *wgConnectArgs) { a.Endpoint = "wg 1.example.com:51820" },
		"too many addresses": func(a *wgConnectArgs) {
			a.Addresses = []string{"10.0.0.1/32", "10.0.0.2/32", "10.0.0.3/32", "10.0.0.4/32", "10.0.0.5/32"}
		},
		"too many DNS": func(a *wgConnectArgs) {
			a.DNS = []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8", "10.0.0.9"}
		},
		"malformed allowed IP":  func(a *wgConnectArgs) { a.AllowedIPs = []string{"0.0.0.0"} },
		"malformed DNS":         func(a *wgConnectArgs) { a.DNS = []string{"10.10.0.1/32"} },
		"malformed address":     func(a *wgConnectArgs) { a.Addresses = []string{"10.10.0.2"} },
		"empty DNS":             func(a *wgConnectArgs) { a.DNS = nil },
		"mapped DNS is the end": func(a *wgConnectArgs) { a.DNS = []string{"::ffff:198.51.100.10"} },

		// F015: addresses outside private space or with a prefix length
		// that would capture traffic (any IPv4 length is installed as /32).
		"public address":       func(a *wgConnectArgs) { a.Addresses = []string{"200.0.0.1/1"} },
		"global IPv6 address":  func(a *wgConnectArgs) { a.Addresses = []string{"10.10.0.2/24", "2001:db8::2/128"} },
		"ULA IPv6 not a host":  func(a *wgConnectArgs) { a.Addresses = []string{"10.10.0.2/24", "fd42::2/64"} },
		"public single legacy": func(a *wgConnectArgs) { a.Addresses, a.Address = nil, "8.8.8.8/32" },
		"network beyond 1918":  func(a *wgConnectArgs) { a.Addresses = []string{"192.168.5.2/8"} },
		"network beyond CGNAT": func(a *wgConnectArgs) { a.Addresses = []string{"100.64.0.2/8"} },

		// F064: DNS must never leave through the endpoint exception.
		"endpoint port 53":     func(a *wgConnectArgs) { a.Endpoint = "198.51.100.10:53" },
		"endpoint port 853":    func(a *wgConnectArgs) { a.Endpoint = "wg1.example.com:853" },
		"DNS is the endpoint":  func(a *wgConnectArgs) { a.DNS = []string{"10.10.0.1", "198.51.100.10"} },
		"private endpoint":     func(a *wgConnectArgs) { a.Endpoint = "192.168.1.1:51820" },
		"ULA endpoint":         func(a *wgConnectArgs) { a.Endpoint = "[fd00::1]:51820" },
		"loopback endpoint":    func(a *wgConnectArgs) { a.Endpoint = "127.0.0.1:51820" },
		"link-local endpoint":  func(a *wgConnectArgs) { a.Endpoint = "169.254.169.254:51820" },
		"multicast endpoint":   func(a *wgConnectArgs) { a.Endpoint = "224.0.0.1:51820" },
		"unspecified endpoint": func(a *wgConnectArgs) { a.Endpoint = "0.0.0.0:51820" },
		"broadcast endpoint":   func(a *wgConnectArgs) { a.Endpoint = "255.255.255.255:51820" },
		"mapped private end":   func(a *wgConnectArgs) { a.Endpoint = "[::ffff:10.1.1.1]:51820" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			args := wgTestArgs(t)
			change(&args)
			if plan, ok := args.plan(); ok {
				t.Fatalf("accepted: %+v", plan)
			}
		})
	}
}

// F015: the announced network is routed into the tunnel unless it overlaps
// a network kept outside it.
func TestRoutedNetworks(t *testing.T) {
	announced := []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24"), netip.MustParsePrefix("172.17.0.0/24")}
	local := []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16"), netip.MustParsePrefix("192.168.1.0/24")}
	if got := routedNetworks(announced, local, Options{}); len(got) != 1 || got[0] != announced[0] {
		t.Fatalf("routed = %v, want only %v", got, announced[0])
	}
	exclude := Options{SplitMode: firewall.SplitExclude, SplitRanges: []string{"10.10.0.128/25"}}
	if got := routedNetworks(announced[:1], nil, exclude); len(got) != 0 {
		t.Fatalf("network overlapping an excluded range routed: %v", got)
	}
	include := Options{SplitMode: firewall.SplitInclude, SplitRanges: []string{"10.10.0.128/25"}}
	if got := routedNetworks(announced[:1], nil, include); len(got) != 1 {
		t.Fatalf("network overlapping an included range left out: %v", got)
	}
}

func TestAddressConflict(t *testing.T) {
	address := []netip.Prefix{netip.MustParsePrefix("192.168.1.77/32")}
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fe80::/64")}
	if !addressConflict(address, lan, Options{}) {
		t.Fatal("address inside the local network accepted")
	}
	if addressConflict(address, []netip.Prefix{netip.MustParsePrefix("192.168.2.0/24")}, Options{}) {
		t.Fatal("address outside the local networks refused")
	}
	bridge := []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")}
	if !addressConflict([]netip.Prefix{netip.MustParsePrefix("172.17.0.9/32")}, bridge, Options{}) {
		t.Fatal("address inside a container bridge accepted")
	}
	tunnel := []netip.Prefix{netip.MustParsePrefix("10.66.0.5/32"), netip.MustParsePrefix("fd42::5/128")}
	exclude := Options{SplitMode: firewall.SplitExclude, SplitRanges: []string{"10.0.0.0/8"}}
	if !addressConflict(tunnel, nil, exclude) {
		t.Fatal("address inside an excluded range accepted")
	}
	include := Options{SplitMode: firewall.SplitInclude, SplitRanges: []string{"10.0.0.0/8"}}
	if addressConflict(tunnel, nil, include) {
		t.Fatal("included range counted as a conflict")
	}
	if addressConflict(tunnel, nil, Options{}) {
		t.Fatal("conflict without any network")
	}
}

func wgTestEngine(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	cfg := DefaultConfig("test")
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.RunDir = filepath.Join(dir, "run")
	cfg.APIHost = "fuzevpn-wireguard-test.invalid"
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestReconnectUsesCurrentProtectionOptions(t *testing.T) {
	e := wgTestEngine(t)
	cached := Options{DNSProtection: true}
	if got := e.resumeOptions(WireGuard, cached); got.KillSwitch || !got.DNSProtection {
		t.Fatalf("without protection: %+v, want the cached options", got)
	}
	current := Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true, SplitMode: firewall.SplitExclude, SplitRanges: []string{"203.0.113.0/24"}}
	e.prot = &protection{Owner: 1000, Protocol: WireGuard, Options: current, Phase: firewall.PhasePrepared}
	if got := e.resumeOptions(WireGuard, cached); !got.KillSwitch || got.splitMode() != firewall.SplitExclude || len(got.SplitRanges) != 1 {
		t.Fatalf("prepared protection: %+v, want its options", got)
	}
	if got := e.resumeOptions(OpenVPN, cached); got.KillSwitch {
		t.Fatalf("protection of the other protocol used: %+v", got)
	}
}

// F048 and F066: after a restart the owner of the restored protection
// resumes its last configuration, which a new identity removes.
func TestLastWireGuardResumesRestoredProtection(t *testing.T) {
	e := wgTestEngine(t)
	ctx := context.Background()
	owner := ipc.Caller{UID: 1000, GID: 1000}
	other := ipc.Caller{UID: 1001, GID: 1001}
	if _, err := e.wgIDs.Create(owner.UID, "account-a"); err != nil {
		t.Fatal(err)
	}
	opts := Options{KillSwitch: true, DNSProtection: true}
	if err := e.saveLastWireGuard(owner.UID, wgTestArgs(t), opts); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.lastWireGuardFor(owner); ok {
		t.Fatal("resumed without a protection waiting for it")
	}
	e.prot = &protection{Owner: owner.UID, Protocol: WireGuard, Options: opts, Phase: firewall.PhasePrepared}
	if _, ok := e.lastWireGuardFor(owner); ok {
		t.Fatal("resumed under a protection that was not restored at startup")
	}
	e.wgResumeLast = true // as Restore sets it
	if last, ok := e.lastWireGuardFor(owner); !ok || last.AccountID != "account-a" {
		t.Fatalf("restored protection not resumed: %+v %v", last, ok)
	}
	if _, ok := e.lastWireGuardFor(other); ok {
		t.Fatal("another account resumed the owner's configuration")
	}
	e.prot.Owner = ownerAnyone
	if _, ok := e.lastWireGuardFor(owner); !ok {
		t.Fatal("protection restored from an unreadable record not resumed")
	}
	e.prot = &protection{Owner: owner.UID, Protocol: OpenVPN, Options: opts, Phase: firewall.PhasePrepared}
	if _, ok := e.lastWireGuardFor(owner); ok {
		t.Fatal("OpenVPN protection resumed with WireGuard")
	}
	e.prot = &protection{Owner: owner.UID, Protocol: WireGuard, Options: opts, Phase: firewall.PhasePrepared}

	// The identity bound to another account no longer matches the record.
	if _, err := e.wgIDs.Create(owner.UID, "account-b"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.lastWireGuardFor(owner); ok {
		t.Fatal("configuration of another account resumed")
	}
	if _, err := e.wgIDs.Create(owner.UID, "account-a"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.lastWireGuardFor(owner); !ok {
		t.Fatal("record lost")
	}
	// A recreated identity (new key, same account) removes the record.
	if _, ipcErr := e.wireGuardIdentity(ctx, owner, "recreateIdentityForAccount", "account-a"); ipcErr != nil {
		t.Fatal(ipcErr)
	}
	if _, ok := e.lastWireGuardFor(owner); ok {
		t.Fatal("configuration of the old key kept after the identity was recreated")
	}

	// A client asking for a new connection ends the resumption.
	if err := e.saveLastWireGuard(owner.UID, wgTestArgs(t), opts); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.lastWireGuardFor(owner); !ok {
		t.Fatal("saved record not resumed")
	}
	// Another account's connect, which the ownership check refuses, does
	// not.
	e.forgetRestoredResumeFor(other)
	if _, ok := e.lastWireGuardFor(owner); !ok {
		t.Fatal("another account's refused connect ended the owner's resumption")
	}
	e.forgetRestoredResumeFor(owner)
	if _, ok := e.lastWireGuardFor(owner); ok {
		t.Fatal("record resumed after a new connection was asked for")
	}
}

// F038: the identity methods of one account never drop the reconnection
// cache of another.
func TestIdentityMethodsKeepOtherAccountCache(t *testing.T) {
	e := wgTestEngine(t)
	ctx := context.Background()
	a := ipc.Caller{UID: 1000, GID: 1000}
	b := ipc.Caller{UID: 1001, GID: 1001}
	cacheA := &wgReconnectCache{uid: a.UID, account: "account-a"}
	e.wgReconnect = cacheA
	for _, method := range []string{"getOrCreatePublicKey", "prepareIdentityForAccount", "recreateIdentityForAccount"} {
		if _, ipcErr := e.wireGuardIdentity(ctx, b, method, "account-b"); ipcErr != nil {
			t.Fatalf("%s: %+v", method, ipcErr)
		}
		if e.wgReconnect != cacheA {
			t.Fatalf("%s of another account dropped the cache", method)
		}
	}
	if ipcErr := e.resetWireGuardIdentity(ctx, b); ipcErr != nil {
		t.Fatal(ipcErr)
	}
	if e.wgReconnect != cacheA {
		t.Fatal("resetIdentity of another account dropped the cache")
	}
	if ipcErr := e.resetWireGuardIdentity(ctx, a); ipcErr != nil {
		t.Fatal(ipcErr)
	}
	if e.wgReconnect != nil {
		t.Fatal("resetIdentity kept the account's own cache")
	}
	e.wgReconnect = cacheA
	if _, ipcErr := e.wireGuardIdentity(ctx, a, "recreateIdentityForAccount", "account-a"); ipcErr != nil {
		t.Fatal(ipcErr)
	}
	if e.wgReconnect != nil {
		t.Fatal("recreated identity kept the account's own cache")
	}
}

// F015: the local networks are compared as sets, whatever the order of the
// links and addresses, so that only a real change re-applies the routes.
func TestLocalNetworksSnapshot(t *testing.T) {
	prefixes := func(values ...string) []netip.Prefix {
		result := make([]netip.Prefix, len(values))
		for i, v := range values {
			result[i] = netip.MustParsePrefix(v)
		}
		return result
	}
	a := networkSnapshot(prefixes("192.168.1.0/24", "10.0.0.0/8", "fd00:1::/64", "192.168.1.0/24"))
	b := networkSnapshot(prefixes("fd00:1::/64", "10.0.0.0/8", "192.168.1.0/24"))
	if !slices.Equal(a, b) {
		t.Fatalf("same networks differ: %v and %v", a, b)
	}
	for _, other := range [][]netip.Prefix{
		prefixes("10.0.0.0/8", "fd00:1::/64"),
		prefixes("192.168.1.0/24", "10.0.0.0/16", "fd00:1::/64"),
		prefixes("192.168.1.0/24", "10.0.0.0/8", "fd00:1::/64", "10.10.0.0/24"),
	} {
		if slices.Equal(a, networkSnapshot(other)) {
			t.Fatalf("%v taken for %v", other, a)
		}
	}

	// Reading the links needs no privilege.
	e := wgTestEngine(t)
	e.refreshLocalNetworks()
	if e.refreshLocalNetworks() {
		t.Fatal("unchanged local networks reported as changed")
	}
	e.state.Lock()
	e.localNets = append(slices.Clone(e.localNets), netip.MustParsePrefix("198.18.0.0/15"))
	e.state.Unlock()
	if !e.refreshLocalNetworks() {
		t.Fatal("changed local networks not reported")
	}
}

// reconnectTestGuard lets a test that may connect run as a regular user,
// who cannot change the network, or as root in a network namespace of its
// own, never on the network of the host.
func reconnectTestGuard(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		disconnectTestRequireRoot(t)
	}
}

// reconnectTestQueued runs reconnect while the engine lock is held, as by a
// disconnect that is stopping the tunnels. Once reconnect, running in fn,
// waits for the lock (lockOwned), release changes the state under it and
// the lock is let go. It returns the answer of reconnect.
func reconnectTestQueued(t *testing.T, e *Engine, fn string, reconnect func() (any, *ipc.Error), release func()) (any, *ipc.Error) {
	t.Helper()
	type answer struct {
		result any
		err    *ipc.Error
	}
	done := make(chan answer, 1)
	e.mu.Lock()
	go func() {
		result, err := reconnect()
		done <- answer{result, err}
	}()
	waiting := false
	buf := make([]byte, 1<<20)
	for deadline := time.Now().Add(10 * time.Second); !waiting && time.Now().Before(deadline); {
		n := runtime.Stack(buf, true)
		for _, g := range strings.Split(string(buf[:n]), "\n\n") {
			if strings.Contains(g, fn) && strings.Contains(g, "(*Engine).lockOwned") {
				waiting = true
				break
			}
		}
		if !waiting {
			time.Sleep(5 * time.Millisecond)
		}
	}
	release()
	e.mu.Unlock()
	if !waiting {
		t.Fatalf("%s never waited for the engine lock", fn)
	}
	select {
	case a := <-done:
		return a.result, a.err
	case <-time.After(30 * time.Second):
		t.Fatal("reconnect still running")
	}
	return nil, nil
}

// F037: a reconnection reads its cache, or the record restored with the
// protection, before it waits for the engine lock. An explicit disconnect
// holding the lock meanwhile, or a newer connection of either protocol, must
// not be undone: both are checked again under the lock, and the reconnection
// then answers that there is nothing to reconnect, without arming anything.
func TestReconnectQueuedBehindDisconnectDoesNotResume(t *testing.T) {
	reconnectTestGuard(t)
	owner := ipc.Caller{UID: 1000, GID: 1000}
	opts := Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true}
	for _, c := range []string{
		"cache, disconnect", "cache, newer connection", "cache, newer OpenVPN connection",
		"record, disconnect", "record, newer OpenVPN connection",
	} {
		t.Run(c, func(t *testing.T) {
			e := wgTestEngine(t)
			stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return nil, errors.New("offline") })
			calls := 0
			stubPortal(t, false, &calls)
			if _, err := e.wgIDs.Create(owner.UID, "account-a"); err != nil {
				t.Fatal(err)
			}
			id, err := e.wgIDs.Load(owner.UID)
			if err != nil {
				t.Fatal(err)
			}
			public, err := id.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			cache := func() *wgReconnectCache {
				return &wgReconnectCache{uid: owner.UID, account: id.AccountID, publicKey: public, args: wgTestArgs(t), opts: opts}
			}
			// What releaseLocked clears, under the state lock.
			disconnect := func() {
				e.state.Lock()
				e.prot = nil
				e.wgReconnect = nil
				e.ovpnReconnect = nil
				e.wgResumeLast = false
				e.state.Unlock()
			}
			// What a successful OpenVPN connection records. The connection
			// itself drops the WireGuard cache before (forgetReconnectLocked);
			// left in place here, the count alone must stop the reconnection.
			openVPNConnected := func() {
				e.openVPNConnectedLocked(&ovpnReconnectCache{uid: owner.UID, opts: opts}, false)
			}
			release := disconnect
			switch c {
			case "cache, disconnect":
				e.wgReconnect = cache()
			case "cache, newer connection":
				e.wgReconnect = cache()
				release = func() { e.wireGuardConnectedLocked(cache()) }
			case "cache, newer OpenVPN connection":
				e.wgReconnect = cache()
				release = openVPNConnected
			case "record, disconnect", "record, newer OpenVPN connection":
				if err := e.saveLastWireGuard(owner.UID, wgTestArgs(t), opts); err != nil {
					t.Fatal(err)
				}
				e.prot = &protection{Owner: owner.UID, Protocol: WireGuard, Options: opts, Phase: firewall.PhasePrepared}
				e.wgResumeLast = true // as Restore sets it
				if _, ok := e.lastWireGuardFor(owner); !ok {
					t.Fatal("record not resumable before the disconnect")
				}
				if c == "record, newer OpenVPN connection" {
					release = openVPNConnected
				}
			}
			// The state as the disconnect or the newer connection left it,
			// which the queued reconnection must not change: the same
			// protection, unchanged, the same caches, no connection.
			type snapshot struct {
				prot        *protection
				owner       uint32
				protocol    Protocol
				phase       firewall.Phase
				wgCache     *wgReconnectCache
				ovpnCache   *ovpnReconnectCache
				connections uint64
			}
			var want snapshot
			take := func() snapshot {
				e.state.RLock()
				defer e.state.RUnlock()
				s := snapshot{prot: e.prot, wgCache: e.wgReconnect, ovpnCache: e.ovpnReconnect, connections: e.connections}
				if e.prot != nil {
					s.owner, s.protocol, s.phase = e.prot.Owner, e.prot.Protocol, e.prot.Phase
				}
				return s
			}
			result, ipcErr := reconnectTestQueued(t, e, "(*Engine).reconnectWireGuard",
				func() (any, *ipc.Error) { return e.reconnectWireGuard(context.Background(), owner) },
				func() { release(); want = take() })
			if ipcErr != nil || result != false {
				t.Fatalf("queued reconnect = %v, %+v, want false", result, ipcErr)
			}
			if got := take(); got != want {
				t.Fatalf("state changed by the queued reconnect: %+v, want %+v", got, want)
			}
		})
	}
}

// The OpenVPN reconnection checks its cache again under the lock as well,
// and gives way to a newer WireGuard connection by the count of connections
// alone, with that cache still in place (a real connection drops it before:
// forgetReconnectLocked).
func TestOpenVPNReconnectQueuedBehindDisconnectDoesNotResume(t *testing.T) {
	reconnectTestGuard(t)
	if !ovpn.Supported() {
		t.Skip("OpenVPN 2.5 or later is not installed")
	}
	activation := ovpnActivationArgs{
		Endpoint:            "198.51.100.20",
		DNS:                 []string{"10.8.0.1"},
		Address:             "10.8.0.2/24",
		Addresses:           []string{"10.8.0.2/24"},
		ServerName:          "vpn.example",
		RemoteCertTLSServer: true,
		Ciphers:             []string{"AES-256-GCM"},
	}
	if _, _, _, ok := activation.validate(); !ok {
		t.Fatal("test activation refused")
	}
	for _, c := range []string{"disconnect", "newer WireGuard connection"} {
		t.Run(c, func(t *testing.T) {
			e := openVPNTestEngine(t)
			// The activation of the identity of the account: one issued
			// for another identity is not replayed at all (F-09).
			cache := &ovpnReconnectCache{uid: 1000, args: openVPNFailureTestArgs(t, e, activation.Endpoint), opts: Options{KillSwitch: true}}
			e.ovpnReconnect = cache
			release := func() {
				e.state.Lock()
				e.prot = nil
				e.wgReconnect = nil
				e.ovpnReconnect = nil
				e.wgResumeLast = false
				e.state.Unlock()
			}
			want := (*ovpnReconnectCache)(nil)
			if c == "newer WireGuard connection" {
				release = func() { e.wireGuardConnectedLocked(&wgReconnectCache{uid: 1000, args: wgTestArgs(t)}) }
				want = cache
			}
			result, ipcErr := reconnectTestQueued(t, e, "(*Engine).handleOpenVPN",
				func() (any, *ipc.Error) { return openVPNTestCall(t, e, "reconnect", nil) }, release)
			if ipcErr != nil || result != false {
				t.Fatalf("queued reconnect = %v, %+v, want false", result, ipcErr)
			}
			e.state.RLock()
			defer e.state.RUnlock()
			if e.prot != nil || e.ovpnReconnect != want || e.ovpnProc != nil {
				t.Fatalf("state changed: protection %+v, cache %v, process %v", e.prot, e.ovpnReconnect != nil, e.ovpnProc != nil)
			}
		})
	}
}

// A name may give addresses this network has no route to: the first one it can
// reach is used, and the first one of all without any route.
func TestRoutableEndpoint(t *testing.T) {
	ipv4, ipv6, other := netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("2606:4700::10"), netip.MustParseAddr("2606:4700::11")
	all := []netip.Addr{ipv4, ipv6, other}
	for name, c := range map[string]struct {
		routable []netip.Addr
		want     netip.Addr
	}{
		"both families":     {all, ipv4},
		"IPv4 alone":        {[]netip.Addr{ipv4}, ipv4},
		"IPv6 alone":        {[]netip.Addr{ipv6, other}, ipv6},
		"one address alone": {[]netip.Addr{other}, other},
		"no network":        {nil, ipv4},
	} {
		stubStealthRoutes(t, func(to netip.AddrPort) bool {
			if to.Port() != 51820 {
				t.Errorf("route looked up for %s", to)
			}
			return slices.Contains(c.routable, to.Addr())
		})
		if got := routableEndpoint(all, 51820, 0x6675); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// The split tunnel a client asks for reaches the routes of WireGuard,
// AmneziaWG and Stealth: excluded ranges stay outside the tunnel, and an
// inclusion never becomes a full tunnel.
func TestWireGuardRoutesFollowTheOptions(t *testing.T) {
	ranges := []string{"203.0.113.0/24", "2001:db8:1::/48"}
	prefixes := []netip.Prefix{netip.MustParsePrefix(ranges[0]), netip.MustParsePrefix(ranges[1])}
	plan := wgPlan{tunnelIPv6: true, dns: []netip.Addr{netip.MustParseAddr("10.64.0.1")}, networks: []netip.Prefix{netip.MustParsePrefix("10.64.0.0/24")}}
	endpoints := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.20:51820")}
	for name, c := range map[string]struct {
		opts   Options
		split  firewall.SplitMode
		ranges []netip.Prefix
		lan    bool
	}{
		"off":                      {Options{KillSwitch: true}, firewall.SplitOff, nil, false},
		"exclusion":                {Options{SplitMode: firewall.SplitExclude, SplitRanges: ranges}, firewall.SplitExclude, prefixes, false},
		"exclusion, LAN reachable": {Options{SplitMode: firewall.SplitExclude, SplitRanges: ranges, SplitLAN: true}, firewall.SplitExclude, prefixes, true},
		"local network alone":      {Options{SplitMode: firewall.SplitExclude, SplitLAN: true}, firewall.SplitExclude, nil, true},
		"inclusion":                {Options{SplitMode: firewall.SplitInclude, SplitRanges: ranges}, firewall.SplitInclude, prefixes, false},
	} {
		got := wireGuardRoutes(plan, endpoints, c.opts)
		if got.Split != c.split || !slices.Equal(got.Ranges, c.ranges) || got.AllowLAN != c.lan {
			t.Errorf("%s: split %q, ranges %v, LAN %v", name, got.Split, got.Ranges, got.AllowLAN)
		}
		if got.Interface != wg.InterfaceName || !got.TunnelIPv6 || !slices.Equal(got.DNS, plan.dns) || !slices.Equal(got.Networks, plan.networks) ||
			!slices.Equal(got.Endpoints, endpoints) {
			t.Errorf("%s: routes of the tunnel: %+v", name, got)
		}
	}
}
