// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"os/user"
	"reflect"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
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
	accounts := map[string]string{"systemd-timesync": "105", "_chrony": "0", "chrony": "not a number", "ntp": "123"}
	lookup := func(name string) (*user.User, error) {
		if uid, ok := accounts[name]; ok {
			return &user.User{Username: name, Uid: uid}, nil
		}
		return nil, user.UnknownUserError(name)
	}
	if got, want := timeDaemonUIDs(lookup), []uint32{105, 123}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	none := func(name string) (*user.User, error) { return nil, errors.New("no passwd") }
	if got := timeDaemonUIDs(none); len(got) != 0 {
		t.Fatalf("got %v", got)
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

	// Back to the prepared phase: nothing of the tunnel remains, and the
	// time daemons of this system, if any, may synchronize the clock.
	e.state.Lock()
	e.prot.Phase = firewall.PhasePrepared
	e.iface = ""
	e.route = nil
	e.state.Unlock()
	if err := e.applyFirewall(context.Background()); err != nil {
		t.Fatalf("protection not applied: %v", err)
	}
	table = nftTable(t)
	if strings.Contains(table, "tunnel_addresses") || strings.Contains(table, name) {
		t.Fatalf("the tunnel rules must go with the tunnel phase:\n%s", table)
	}
	if uids := timeDaemonUIDs(user.Lookup); len(uids) > 0 && !strings.Contains(table, "skuid") {
		t.Fatalf("time daemons %v not allowed:\n%s", uids, table)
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
