// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
)

func openVPNTestEngine(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	cfg := DefaultConfig("test")
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.RunDir = filepath.Join(dir, "run")
	cfg.APIHost = "fuzevpn-openvpn-test.invalid"
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func openVPNTestCall(t *testing.T, e *Engine, method string, args any) (any, *ipc.Error) {
	t.Helper()
	var raw json.RawMessage
	if args != nil {
		var err error
		if raw, err = json.Marshal(args); err != nil {
			t.Fatal(err)
		}
	}
	return e.handleOpenVPN(context.Background(), ipc.Caller{UID: 1000, GID: 1000},
		ipc.Request{Version: 1, Channel: "openvpn", Method: method, Args: raw})
}

func openVPNTestCSR(t *testing.T, e *Engine, method string, args map[string]string) string {
	t.Helper()
	result, ipcErr := openVPNTestCall(t, e, method, args)
	if ipcErr != nil {
		t.Fatalf("%s: %+v", method, ipcErr)
	}
	csr, ok := result.(string)
	if !ok || csr == "" {
		t.Fatalf("%s returned %#v", method, result)
	}
	return csr
}

// The interface recovers from openvpn_renewal_expired by discarding both keys
// (deleteProfile) and asking renewCsr for a new one, as on Windows. renewCsr
// must then start a new identity instead of failing; it also does so for an
// identity of another account or device.
func TestOpenVPNRenewCSRStartsANewIdentity(t *testing.T) {
	e := openVPNTestEngine(t)
	args := map[string]string{"accountId": "account-1", "deviceId": "device-1"}
	active := openVPNTestCSR(t, e, "getOrCreateCsr", args)
	pending := openVPNTestCSR(t, e, "renewCsr", args)
	if pending == active {
		t.Fatal("renewCsr returned the active key")
	}
	if again := openVPNTestCSR(t, e, "renewCsr", args); again != pending {
		t.Fatal("renewCsr did not replay the pending key")
	}

	if _, ipcErr := openVPNTestCall(t, e, "deleteProfile", nil); ipcErr != nil {
		t.Fatalf("deleteProfile: %+v", ipcErr)
	}
	fresh := openVPNTestCSR(t, e, "renewCsr", args)
	if fresh == active || fresh == pending {
		t.Fatal("renewCsr after deleteProfile reused a discarded key")
	}
	id, err := e.ovpnIDs.Load(1000)
	if err != nil {
		t.Fatal(err)
	}
	if id.AccountID != "account-1" || id.DeviceID != "device-1" || id.Active.CSRPEM != fresh || id.Pending != nil {
		t.Fatalf("new identity: account %q device %q pending %v", id.AccountID, id.DeviceID, id.Pending != nil)
	}
	// The connection with the certificate of that CSR uses the active key.
	if got := openVPNTestCSR(t, e, "getOrCreateCsr", args); got != fresh {
		t.Fatal("getOrCreateCsr does not return the new key")
	}

	// Another device: a new identity too.
	other := map[string]string{"accountId": "account-1", "deviceId": "device-2"}
	moved := openVPNTestCSR(t, e, "renewCsr", other)
	if moved == fresh {
		t.Fatal("renewCsr kept the key of another device")
	}
	if id, err := e.ovpnIDs.Load(1000); err != nil || id.DeviceID != "device-2" || id.Active.CSRPEM != moved {
		t.Fatalf("identity of the other device: %v", err)
	}

	// A damaged record is replaced as well.
	if err := e.vault.WriteJSON(1000, "openvpn.json", map[string]string{"account_id": ""}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ovpnIDs.Load(1000); err == nil {
		t.Fatal("the fixture is not a damaged identity")
	}
	openVPNTestCSR(t, e, "renewCsr", args)
	if id, err := e.ovpnIDs.Load(1000); err != nil || id.AccountID != "account-1" {
		t.Fatalf("damaged identity not replaced: %v", err)
	}
}

// A replay check or a failed connection must leave both keys available.
// Only the candidate returned for a successful renewal uses the new key.
func TestOpenVPNProfileDefersRenewal(t *testing.T) {
	e, next := openVPNTestEngine(t), openVPNTestEngine(t)
	active := openVPNFailureTestArgs(t, e, "198.51.100.20")
	renewal := openVPNFailureTestArgs(t, next, "198.51.100.20")
	caller := disconnectTestUser
	id, err := e.ovpnIDs.Load(caller.UID)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := next.ovpnIDs.Load(caller.UID)
	if err != nil {
		t.Fatal(err)
	}
	id.Pending = &pending.Active
	if err := e.ovpnIDs.Save(caller.UID, id); err != nil {
		t.Fatal(err)
	}

	_, socket := openVPNRunPaths("/run/fuzevpn-test")
	for _, args := range []ovpnActivationArgs{active, renewal} {
		if err := e.openVPNReplayable(e.vault, caller, args); err != nil {
			t.Fatalf("replay check: %v", err)
		}
		_, candidate, failure := e.openVPNProfileLocked(caller.UID, args, netip.MustParseAddr(args.Endpoint), false, socket)
		if failure != nil {
			t.Fatal(failure)
		}
		if !candidate.Active.MatchesCertificate(args.CertificatePEM) || candidate.Active.CertificatePEM != args.CertificatePEM {
			t.Fatal("candidate did not pair the certificate with the matching key")
		}
		if (candidate.Pending == nil) != (args.CertificatePEM == renewal.CertificatePEM) {
			t.Fatal("only the renewal candidate should consume the pending key")
		}
		stored, err := e.ovpnIDs.Load(caller.UID)
		if err != nil || stored.Active != id.Active || stored.Pending == nil || *stored.Pending != *id.Pending {
			t.Fatalf("the stored keys changed before confirmation: %v", err)
		}
	}
}

func TestIPv6EnabledAt(t *testing.T) {
	write := func(t *testing.T, root, path, content string) {
		t.Helper()
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name        string
		inet6       bool
		all, dflt   string
		wantEnabled bool
	}{
		{"enabled", true, "0\n", "0\n", true},
		{"all disabled", true, "1\n", "0\n", false},
		{"default disabled", true, "0\n", "1\n", false},
		{"no IPv6 stack", false, "", "", false},
		{"sysctl missing", true, "", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			if c.inet6 {
				write(t, root, "net/if_inet6", "")
			}
			if c.all != "" {
				write(t, root, "sys/net/ipv6/conf/all/disable_ipv6", c.all)
			}
			if c.dflt != "" {
				write(t, root, "sys/net/ipv6/conf/default/disable_ipv6", c.dflt)
			}
			if got := ipv6EnabledAt(root); got != c.wantEnabled {
				t.Fatalf("ipv6EnabledAt = %v, want %v", got, c.wantEnabled)
			}
		})
	}
}

// ipv6Enabled reads the sysctl of the network namespace: disabling IPv6 for
// new interfaces turns a dual-stack OpenVPN activation into an IPv4-only
// tunnel. Root only, in a network namespace of its own.
func TestIPv6EnabledFollowsSysctl(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, in a network namespace of its own (unshare -n)")
	}
	self, selfErr := os.Readlink("/proc/self/ns/net")
	host, hostErr := os.Readlink("/proc/1/ns/net")
	if selfErr != nil || hostErr != nil || self == host {
		t.Skip("refusing to change the host network: run in a network namespace of its own (unshare -n)")
	}
	const path = "/proc/sys/net/ipv6/conf/default/disable_ipv6"
	previous, err := os.ReadFile(path)
	if err != nil {
		t.Skip("no IPv6 stack")
	}
	t.Cleanup(func() { _ = os.WriteFile(path, previous, 0o644) })
	if err := os.WriteFile(path, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !ipv6Enabled() {
		t.Fatal("IPv6 reported disabled")
	}
	if err := os.WriteFile(path, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ipv6Enabled() {
		t.Fatal("IPv6 reported enabled with default.disable_ipv6=1")
	}
}

func TestOpenVPNExpectedAddresses(t *testing.T) {
	v4 := netip.MustParseAddr("10.8.0.2")
	v6 := netip.MustParseAddr("fd00:8::1000")
	dual := ovpnExpected{IPv4: v4, IPv6: v6}
	single := ovpnExpected{IPv4: v4}
	cases := []struct {
		name     string
		expected ovpnExpected
		got      ovpn.TunnelAddresses
		want     bool
	}{
		{"dual stack", dual, ovpn.TunnelAddresses{IPv4: v4, IPv6: v6}, true},
		{"IPv6 of another prefix", dual, ovpn.TunnelAddresses{IPv4: v4, IPv6: netip.MustParseAddr("2001:db8:1::5")}, false},
		{"IPv6 missing", dual, ovpn.TunnelAddresses{IPv4: v4}, false},
		{"other IPv4", dual, ovpn.TunnelAddresses{IPv4: netip.MustParseAddr("10.8.0.60"), IPv6: v6}, false},
		{"IPv4 only", single, ovpn.TunnelAddresses{IPv4: v4}, true},
		{"unexpected IPv6", single, ovpn.TunnelAddresses{IPv4: v4, IPv6: v6}, false},
		{"no address", single, ovpn.TunnelAddresses{}, false},
	}
	for _, c := range cases {
		if got := c.expected.matches(c.got); got != c.want {
			t.Errorf("%s: matches = %v, want %v", c.name, got, c.want)
		}
	}
	if list := dual.list(); len(list) != 2 || list[0] != v4 || list[1] != v6 {
		t.Errorf("dual list %v", list)
	}
	if list := single.list(); len(list) != 1 || list[0] != v4 {
		t.Errorf("single list %v", list)
	}
}

// The supervision of a connected tunnel configures each new connection again
// when its addresses match the activation, removes the tunnel otherwise or
// on a failure OpenVPN cannot recover from, and leaves transport outages to
// OpenVPN's own retries.
func TestOpenVPNSupervisionDecision(t *testing.T) {
	v4 := netip.MustParseAddr("10.8.0.2")
	expected := ovpnExpected{IPv4: v4}
	same := ovpn.TunnelAddresses{IPv4: v4}
	cases := []struct {
		name   string
		status ovpn.Status
		want   ovpnAction
	}{
		{"still the configured connection", ovpn.Status{Connected: true, Connections: 1, Addresses: same}, ovpnKeep},
		{"reconnected", ovpn.Status{Connected: true, Connections: 2, Addresses: same}, ovpnReconfigure},
		{"reconnected with another address", ovpn.Status{Connected: true, Connections: 2,
			Addresses: ovpn.TunnelAddresses{IPv4: netip.MustParseAddr("10.8.0.60")}}, ovpnStop},
		{"reconnecting", ovpn.Status{Connections: 1, Addresses: same}, ovpnKeep},
		{"transport failure", ovpn.Status{Connections: 1, Failure: "openvpn_tls_handshake_failed"}, ovpnKeep},
		{"certificate refused", ovpn.Status{Connections: 1, Failure: "openvpn_client_certificate_rejected"}, ovpnStop},
		{"server certificate invalid", ovpn.Status{Connections: 1, Failure: "openvpn_certificate_validation_failed"}, ovpnStop},
	}
	for _, c := range cases {
		if got := expected.next(c.status, 1); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// The VPN subnet of an activation (10.8.0.0/24 for 10.8.0.2/24) gets no
// route from the kernel: the address is installed as a host address. Like
// the network announced with a WireGuard address, it is routed through the
// FuzeVPN table in every mode, local network access and inclusion included,
// unless a local network or an excluded range overlaps it.
func TestOpenVPNNetworks(t *testing.T) {
	subnet := netip.MustParsePrefix("10.8.0.0/24")
	if got := openVPNNetworks(netip.MustParsePrefix("10.8.0.2/24")); len(got) != 1 || got[0] != subnet {
		t.Fatalf("networks of 10.8.0.2/24 = %v, want [%v]", got, subnet)
	}
	spec := openVPNRoutes(netip.MustParseAddr("198.51.100.20"), netip.MustParsePrefix("10.8.0.2/24"),
		[]netip.Addr{netip.MustParseAddr("10.8.0.1")}, false, Options{SplitMode: firewall.SplitExclude, SplitRanges: []string{"203.0.113.0/24"}, SplitLAN: true})
	if len(spec.Networks) != 1 || spec.Networks[0] != subnet || !spec.AllowLAN || spec.Split != firewall.SplitExclude || len(spec.Ranges) != 1 ||
		spec.Interface != ovpn.InterfaceName || len(spec.Endpoints) != 1 || spec.Endpoints[0] != netip.MustParseAddrPort("198.51.100.20:1194") {
		t.Fatalf("routes of the tunnel: %+v", spec)
	}
	// A host prefix announces nothing, nor does an address outside the
	// private blocks, which validate does not refuse.
	for _, address := range []string{"10.8.0.2/32", "200.0.0.2/1", "192.168.5.2/8", "100.64.0.2/8"} {
		if got := openVPNNetworks(netip.MustParsePrefix(address)); got != nil {
			t.Errorf("networks of %s = %v, want none", address, got)
		}
	}
	for name, opts := range map[string]Options{
		"full tunnel":              {KillSwitch: true},
		"inclusion":                {SplitMode: firewall.SplitInclude, SplitRanges: []string{"203.0.113.0/24"}},
		"exclusion, LAN reachable": {SplitMode: firewall.SplitExclude, SplitRanges: []string{"203.0.113.0/24"}, SplitLAN: true},
	} {
		if got := routedNetworks([]netip.Prefix{subnet}, nil, opts); len(got) != 1 || got[0] != subnet {
			t.Errorf("%s: routed %v, want [%v]", name, got, subnet)
		}
	}
	if got := routedNetworks([]netip.Prefix{subnet}, []netip.Prefix{netip.MustParsePrefix("10.8.0.0/16")}, Options{}); len(got) != 0 {
		t.Errorf("subnet overlapping a local network routed: %v", got)
	}
	exclude := Options{SplitMode: firewall.SplitExclude, SplitRanges: []string{"10.8.0.0/25"}}
	if got := routedNetworks([]netip.Prefix{subnet}, nil, exclude); len(got) != 0 {
		t.Errorf("subnet overlapping an excluded range routed: %v", got)
	}
}

// openVPNConflictTestArgs is an activation whose tunnel address is address,
// with the DNS servers given.
func openVPNConflictTestArgs(address string, dns ...string) ovpnActivationArgs {
	return ovpnActivationArgs{
		Endpoint: "203.0.113.10", Address: address, Addresses: []string{address}, DNS: dns,
		ServerName: "vpn.example", Ciphers: []string{"AES-256-GCM"}, RemoteCertTLSServer: true,
	}
}

// F-34: the service installs the address of the activation on the tunnel
// interface. One that lies in a network of this computer, or in a range the
// user excluded from the tunnel, is refused as for WireGuard, before
// anything is stopped: it would hide the host of that network with the same
// address (its gateway, for instance) from every account.
func TestOpenVPNActivationRefusesAnAddressOfALocalNetwork(t *testing.T) {
	if os.Geteuid() == 0 {
		disconnectTestRequireRoot(t)
	}
	e := wgTestEngine(t)
	caller := ipc.Caller{UID: 1000, GID: 1000}
	savedSupported, savedStart, savedApply := ovpnSupported, ovpnStart, applyTable
	t.Cleanup(func() { ovpnSupported, ovpnStart, applyTable = savedSupported, savedStart, savedApply })
	ovpnSupported = func() bool { return true }
	ovpnStart = func(context.Context, string, string, string) (openVPNProcess, error) {
		t.Error("OpenVPN started")
		return nil, errors.New("not started in this test")
	}
	applies := 0
	applyTable = func(context.Context, firewall.Policy) error {
		applies++
		return nil
	}
	// The protection in place, which a refused activation leaves alone.
	excluded := Options{KillSwitch: true, SplitMode: firewall.SplitExclude, SplitRanges: []string{"10.8.0.0/24"}}
	armed := &protection{Owner: caller.UID, Protocol: WireGuard, Options: excluded, Phase: firewall.PhasePrepared}
	e.state.Lock()
	e.prot = armed
	e.state.Unlock()
	refused := func(name, address string, opts Options, reason string) {
		t.Helper()
		ipcErr := e.connectOpenVPNWith(context.Background(), caller, openVPNConflictTestArgs(address, "10.8.0.1"), opts, nil)
		if ipcErr == nil || ipcErr.Code != "openvpn_profile_rejected" || ipcErr.Details["reason"] != reason {
			t.Fatalf("%s: activation with the address %s: %+v, want openvpn_profile_rejected because of %s", name, address, ipcErr, reason)
		}
		e.state.RLock()
		defer e.state.RUnlock()
		if applies != 0 || e.prot != armed || armed.Protocol != WireGuard || armed.Phase != firewall.PhasePrepared {
			t.Fatalf("%s: the refused activation changed the protection (%d tables applied, %+v)", name, applies, e.prot)
		}
	}

	refused("excluded range", "10.8.0.2/24", excluded, "excluded_range")

	if os.Geteuid() == 0 {
		localBridgeTestAdd(t, "fz-test-lan", "192.168.77.1/24")
	}
	var local netip.Prefix
	for _, subnet := range e.localSubnets() {
		if subnet.Addr().Is4() && subnet.Bits() < 31 {
			local = subnet.Masked()
			break
		}
	}
	if !local.IsValid() {
		t.Fatal("this computer has no IPv4 network to test with")
	}
	// The first host of the network: where its gateway usually is.
	refused("local network", netip.PrefixFrom(local.Addr().Next(), local.Bits()).String(), Options{KillSwitch: true}, "network_conflict")

	// An address in no network of this computer passes this check: the
	// activation goes on to the identity, which this account does not have.
	ipcErr := e.connectOpenVPNWith(context.Background(), caller, openVPNConflictTestArgs("100.127.255.2/24", "10.8.0.1"), Options{KillSwitch: true}, nil)
	if ipcErr == nil || ipcErr.Code != "openvpn_local_identity_failed" {
		t.Fatalf("activation outside every local network: %+v, want openvpn_local_identity_failed", ipcErr)
	}
}

// The IPv6 address of a dual-stack activation is a real one: an IPv4 address
// written as IPv6 would be installed as a second IPv4 address.
func TestOpenVPNActivationRefusesMappedAddresses(t *testing.T) {
	for ipv6, want := range map[string]bool{
		"fd00:66::3/128":         true,
		"::ffff:10.66.0.3/128":   false,
		"::ffff:192.168.1.3/128": false,
		"2001:db8::3/128":        false,
	} {
		args := openVPNConflictTestArgs("10.8.0.2/24", "10.8.0.1")
		args.IPv6Enabled = true
		args.Addresses = append(args.Addresses, ipv6)
		args.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
		if _, _, _, ok := args.validate(); ok != want {
			t.Errorf("activation with the IPv6 address %s accepted = %t, want %t", ipv6, ok, want)
		}
	}
	if _, _, _, ok := openVPNConflictTestArgs("::ffff:10.8.0.2/120", "10.8.0.1").validate(); ok {
		t.Error("activation with a mapped IPv4 address accepted")
	}
}

// F-34: a DNS server of the activation is an address a host can have. The
// loopback, a link-local address (169.254.169.254), multicast or reserved
// space refuse the profile, as they do for WireGuard.
func TestOpenVPNActivationRefusesUnusableDNS(t *testing.T) {
	if _, _, _, ok := openVPNConflictTestArgs("10.8.0.2/24", "10.8.0.1", "1.1.1.1").validate(); !ok {
		t.Fatal("activation with usable DNS servers refused")
	}
	for _, dns := range []string{"127.0.0.1", "169.254.169.254", "224.0.0.251", "0.0.0.0", "255.255.255.255", "240.0.0.1"} {
		if _, _, _, ok := openVPNConflictTestArgs("10.8.0.2/24", "10.8.0.1", dns).validate(); ok {
			t.Errorf("activation with the DNS server %s accepted", dns)
		}
	}
}
