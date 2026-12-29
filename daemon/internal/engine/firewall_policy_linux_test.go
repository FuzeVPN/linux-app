// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"os/user"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
)

// A bridge whose name nft cannot quote safely is left out; the protection
// is still applied for everything else.
func TestSafeBridgeNamesLeaveOutUnsafeNames(t *testing.T) {
	subnet := netip.MustParsePrefix("172.17.0.0/16")
	got := safeBridges([]netconf.Bridge{{Name: "docker0", Prefixes: []netip.Prefix{subnet}}, {Name: "Br.0"}, {Name: "br*0"}, {Name: `x"y`}, {Name: "fuzevpn-wg"}})
	want := []firewall.Bridge{{Name: "docker0", Prefixes: []netip.Prefix{subnet}}, {Name: "Br.0"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := safeBridges(nil); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

// Absent accounts are ignored, and root is never listed: the policy adds it.
func TestDHCPClientUIDs(t *testing.T) {
	accounts := map[string]string{"systemd-network": "998", "_dhcpcd": "0", "dhcpcd": "101"}
	lookup := func(name string) (*user.User, error) {
		if uid, ok := accounts[name]; ok {
			return &user.User{Username: name, Uid: uid}, nil
		}
		return nil, user.UnknownUserError(name)
	}
	if got, want := accountUIDs(lookup, dhcpClientAccounts), []uint32{998, 101}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// Absent accounts are ignored and root never opens NTP to every root
// process.
func TestTimeDaemonUIDs(t *testing.T) {
	accounts := map[string]string{"systemd-timesync": "105", "_chrony": "0", "chrony": "not a number", "ntp": "123", "ntpd-rs": "994"}
	lookup := func(name string) (*user.User, error) {
		if uid, ok := accounts[name]; ok {
			return &user.User{Username: name, Uid: uid}, nil
		}
		return nil, user.UnknownUserError(name)
	}
	if got, want := timeDaemonUIDs(lookup), []uint32{105, 123, 994}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	none := func(name string) (*user.User, error) { return nil, errors.New("no passwd") }
	if got := timeDaemonUIDs(none); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

// The options of the protection reach the policy the firewall renders, each
// one alone and as it is, in both phases. Only a connection being prepared
// lets the time daemons out: once the tunnel is up, their traffic takes it.
func TestAppliedPolicyFollowsTheOptions(t *testing.T) {
	ranges := []string{"203.0.113.0/24", "2001:db8:1::/48"}
	prefixes := []netip.Prefix{netip.MustParsePrefix(ranges[0]), netip.MustParsePrefix(ranges[1])}
	savedLookup, savedApply := lookupUser, applyTable
	t.Cleanup(func() { lookupUser, applyTable = savedLookup, savedApply })
	lookupUser = func(name string) (*user.User, error) {
		if name == "systemd-timesync" {
			return &user.User{Username: name, Uid: "105"}, nil
		}
		return nil, user.UnknownUserError(name)
	}
	var applied firewall.Policy
	applyTable = func(_ context.Context, policy firewall.Policy) error {
		applied = policy
		return nil
	}
	stubTableRemoval(t, true, new(error))
	e := apiTestEngine(t)
	for name, c := range map[string]struct {
		opts Options
		want firewall.Policy
	}{
		"nothing":           {Options{}, firewall.Policy{Split: firewall.SplitOff}},
		"kill switch":       {Options{KillSwitch: true}, firewall.Policy{KillSwitch: true, Split: firewall.SplitOff}},
		"DNS protection":    {Options{DNSProtection: true}, firewall.Policy{DNSProtection: true, Split: firewall.SplitOff}},
		"WebRTC protection": {Options{WebRTCProtection: true}, firewall.Policy{WebRTCProtection: true, Split: firewall.SplitOff}},
		"exclusion": {Options{SplitMode: firewall.SplitExclude, SplitRanges: ranges},
			firewall.Policy{Split: firewall.SplitExclude, SplitRanges: prefixes}},
		"exclusion of the local network": {Options{KillSwitch: true, SplitMode: firewall.SplitExclude, SplitLAN: true},
			firewall.Policy{KillSwitch: true, Split: firewall.SplitExclude, AllowLAN: true}},
		"inclusion": {Options{DNSProtection: true, SplitMode: firewall.SplitInclude, SplitRanges: ranges},
			firewall.Policy{DNSProtection: true, Split: firewall.SplitInclude, SplitRanges: prefixes}},
	} {
		for _, phase := range []firewall.Phase{firewall.PhasePrepared, firewall.PhaseTunnel} {
			t.Run(name+"/"+string(phase), func(t *testing.T) {
				e.state.Lock()
				e.prot = &protection{Owner: 1000, Protocol: WireGuard, Options: c.opts, Phase: phase}
				e.state.Unlock()
				applied = firewall.Policy{}
				if err := e.applyFirewall(context.Background()); err != nil {
					t.Fatal(err)
				}
				got := firewall.Policy{KillSwitch: applied.KillSwitch, DNSProtection: applied.DNSProtection, WebRTCProtection: applied.WebRTCProtection,
					Split: applied.Split, SplitRanges: applied.SplitRanges, AllowLAN: applied.AllowLAN}
				if !reflect.DeepEqual(got, c.want) || applied.Phase != phase {
					t.Fatalf("policy %+v in phase %s, want %+v", got, applied.Phase, c.want)
				}
				var daemons []uint32
				if phase == firewall.PhasePrepared {
					daemons = []uint32{105}
				}
				if !reflect.DeepEqual(applied.TimeDaemonUIDs, daemons) {
					t.Fatalf("time daemons %v, want %v", applied.TimeDaemonUIDs, daemons)
				}
			})
		}
	}
}

// nftTable lists the FuzeVPN table as installed.
func nftTable(t *testing.T) string {
	t.Helper()
	for _, candidate := range []string{"nft", "/usr/sbin/nft", "/sbin/nft"} {
		if path, err := exec.LookPath(candidate); err == nil {
			out, err := exec.Command(path, "list", "table", "inet", firewall.TableName).CombinedOutput()
			if err != nil {
				t.Fatalf("nft list table: %v\n%s", err, out)
			}
			return string(out)
		}
	}
	t.Fatal("nft not found")
	return ""
}

// nftChain returns the listing of one chain of table.
func nftChain(table, name string) string {
	start := strings.Index(table, "chain "+name+" {")
	if start < 0 {
		return ""
	}
	end := strings.Index(table[start:], "\n\t}")
	if end < 0 {
		return table[start:]
	}
	return table[start : start+end]
}

// The policy built by the engine follows the tunnel: the addresses the
// service configured are guarded, DNS only goes to the VPN servers through
// it, and a bridge with an unsafe name no longer prevents the protection.
// The addresses come from the engine, not from the interface: while OpenVPN
// recreates its interface (persist-tun), here while it does not exist, a
// re-application still guards them.
func TestFirewallPolicyFollowsTheTunnel(t *testing.T) {
	e := disconnectTestEngine(t)
	const name = "fuzevpn-t0"
	if _, err := netlink.LinkByName(name); err == nil {
		t.Fatalf("%s already exists", name)
	}
	addresses := []netip.Addr{netip.MustParseAddr("10.66.0.5"), netip.MustParseAddr("fd00:66::5")}
	savedLookup := lookupUser
	t.Cleanup(func() { lookupUser = savedLookup })
	lookupUser = func(name string) (*user.User, error) {
		if name == "_chrony" {
			return &user.User{Username: name, Uid: "4242"}, nil
		}
		return nil, user.UnknownUserError(name)
	}
	timeDaemon := regexp.MustCompile(`meta skuid (\{ )?4242\b.* udp dport 123 accept`)

	e.state.Lock()
	// Every option off: the DNS restriction of the tunnel does not depend
	// on them.
	e.prot = &protection{Owner: disconnectTestUser.UID, Protocol: WireGuard, Phase: firewall.PhaseTunnel}
	e.iface = name
	e.tunnelAddrs = addresses
	e.route = &netconf.RouteSpec{Interface: name, DNS: []netip.Addr{netip.MustParseAddr("10.64.0.1")}}
	e.bridges = []netconf.Bridge{{Name: "docker0"}, {Name: "br*0"}}
	e.state.Unlock()
	if err := e.applyFirewall(context.Background()); err != nil {
		t.Fatalf("protection not applied: %v", err)
	}
	table := nftTable(t)
	guard := nftChain(table, "tunnel_addresses")
	for _, want := range addresses {
		if !strings.Contains(guard, want.String()) {
			t.Fatalf("tunnel address %s not guarded:\n%s", want, table)
		}
	}
	output := nftChain(table, "output")
	for _, want := range []string{`oifname != "` + name + `" udp dport { 53, 853 } drop`, "10.64.0.1", `oifname "docker0" ip daddr`} {
		if !strings.Contains(output, want) {
			t.Fatalf("missing %q:\n%s", want, table)
		}
	}
	if strings.Contains(table, "br*0") {
		t.Fatalf("a bridge with an unsafe name must be left out:\n%s", table)
	}
	if timeDaemon.MatchString(table) {
		t.Fatalf("the time daemons must use the tunnel:\n%s", table)
	}

	// The other protocol is prepared: the tunnel is still there, and so is its
	// guard. Then the tunnel goes: nothing of it remains, and the time daemons
	// may synchronize the clock.
	e.state.Lock()
	e.prot.Phase, e.prot.Protocol = firewall.PhasePrepared, OpenVPN
	e.state.Unlock()
	if err := e.applyFirewall(context.Background()); err != nil {
		t.Fatalf("protection not applied: %v", err)
	}
	if replaced := nftChain(nftTable(t), "tunnel_addresses"); replaced != guard {
		t.Fatalf("guard of a replaced tunnel:\n%s\nwant:\n%s", replaced, guard)
	}
	e.state.Lock()
	e.iface = ""
	e.route = nil
	e.tunnelAddrs = nil
	e.state.Unlock()
	if err := e.applyFirewall(context.Background()); err != nil {
		t.Fatalf("protection not applied: %v", err)
	}
	table = nftTable(t)
	if strings.Contains(table, "tunnel_addresses") || strings.Contains(table, name) {
		t.Fatalf("the tunnel rules must go with the tunnel:\n%s", table)
	}
	if !timeDaemon.MatchString(nftChain(table, "output")) {
		t.Fatalf("time daemons not allowed:\n%s", table)
	}
}

// The addresses of a tunnel are guarded before its interface may hold them,
// and no longer than a connection that fails.
func TestTunnelAddressesAreGuardedBeforeTheInterface(t *testing.T) {
	refused := &ovpn.Failure{Code: "openvpn_adapter_failed"}
	for _, protocol := range []Protocol{WireGuard, OpenVPN} {
		t.Run(string(protocol), func(t *testing.T) {
			var e *Engine
			var table *startupTable
			var before []netip.Addr
			started := startupTestOpenVPN(t, func() (openVPNProcess, error) {
				before = table.last(t).TunnelAddresses
				return nil, refused
			})
			e, table = startupTestEngine(t)
			var want netip.Addr
			var ipcErr *ipc.Error
			if protocol == OpenVPN {
				want = openVPNStateTestAddress
				ipcErr = e.connectOpenVPN(context.Background(), bootTestAlice, startupTestActivation(t, e), bootTestOptions)
				if started.Load() != 1 {
					t.Fatalf("OpenVPN started %d times: %+v", started.Load(), ipcErr)
				}
			} else {
				bootTestRecords(t, e, bootTestAlice.UID)
				stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
				})
				// The last table before the interface is refused.
				apply := applyTable
				applyTable = func(ctx context.Context, p firewall.Policy) error {
					if len(p.Endpoints) > 0 {
						before = p.TunnelAddresses
						return refused
					}
					return apply(ctx, p)
				}
				defer func() { applyTable = apply }()
				want = netip.MustParseAddr("10.66.0.2")
				ipcErr = e.connectWireGuard(context.Background(), bootTestAlice, bootTestArgs(t), bootTestOptions)
			}
			if ipcErr == nil || !slices.Equal(before, []netip.Addr{want}) {
				t.Fatalf("addresses guarded before the interface: %v, want %v (%+v)", before, want, ipcErr)
			}
			if left := table.last(t).TunnelAddresses; len(left) != 0 {
				t.Fatalf("%v still guarded after the failure", left)
			}
		})
	}
}

// Only WireGuard marks every packet of its transport: the server address
// and port stay an exception for OpenVPN, whose data channel offload sends
// the data packets from the kernel without the mark of the control socket.
func TestFirewallEndpointExceptionFollowsTheProtocol(t *testing.T) {
	e := disconnectTestEngine(t)
	for _, c := range []struct {
		protocol  Protocol
		exception bool
	}{{WireGuard, false}, {OpenVPN, true}} {
		e.state.Lock()
		e.prot = &protection{Owner: disconnectTestUser.UID, Protocol: c.protocol, Phase: firewall.PhasePrepared,
			Options: Options{KillSwitch: true, DNSProtection: true}}
		e.endpoints = []firewall.Endpoint{{Addr: netip.MustParseAddr("203.0.113.10"), Port: 1194, Protocol: "udp"}}
		e.state.Unlock()
		if err := e.applyFirewall(context.Background()); err != nil {
			t.Fatalf("%s: protection not applied: %v", c.protocol, err)
		}
		output := nftChain(nftTable(t), "output")
		exception := strings.Index(output, "ip daddr 203.0.113.10 udp dport 1194 accept")
		if (exception >= 0) != c.exception {
			t.Fatalf("%s: endpoint exception present=%t, want %t:\n%s", c.protocol, exception >= 0, c.exception, output)
		}
		if block := strings.Index(output, "udp dport { 53, 853 } drop"); exception >= 0 && (block < 0 || exception < block) {
			t.Fatalf("%s: the DNS block must precede the endpoint exception:\n%s", c.protocol, output)
		}
	}
}
