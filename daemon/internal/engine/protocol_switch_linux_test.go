// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// These tests cover the way to the API while a client changes protocol or
// options: its requests still take the tunnel in place, or the physical
// network when the routes of that tunnel leave the API outside.

const switchTestServer = "203.0.113.9"

// switchTestOpenVPN is an engine whose OpenVPN tunnel, owned by alice, runs
// and routes under the kill switch.
func switchTestOpenVPN(t *testing.T) (*Engine, *startupTable, ipc.Caller) {
	t.Helper()
	bootTestAccounts(t, bootTestPasswd, bootTestGroup)
	e, table := startupTestEngine(t)
	alice, _, _ := startupTestClients(t, e)
	e.state.Lock()
	e.prot = &protection{Owner: 1000, Protocol: OpenVPN, Options: bootTestOptions, Phase: firewall.PhaseTunnel}
	e.iface = ovpn.InterfaceName
	e.route = &netconf.RouteSpec{Interface: ovpn.InterfaceName, Split: firewall.SplitOff}
	e.endpoints = []firewall.Endpoint{{Addr: netip.MustParseAddr(switchTestServer), Port: ovpn.Port, Protocol: "udp"}}
	e.ovpnProc = &fakeOpenVPN{changed: make(chan struct{}), done: make(chan struct{}), status: ovpn.Status{Connected: true}}
	e.ovpnOwner = 1000
	e.ovpnConfirmed = true
	e.state.Unlock()
	return e, table, alice
}

// last returns the policy applied last.
func (s *startupTable) last(t *testing.T) firewall.Policy {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.policies) == 0 {
		t.Fatal("no table applied")
	}
	return s.policies[len(s.policies)-1]
}

// switchTestAccepts reports whether the table applied last lets every
// process send UDP to the server of the OpenVPN tunnel.
func switchTestAccepts(t *testing.T, table *startupTable) bool {
	t.Helper()
	script, err := table.last(t).Render()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Contains(script, "ip daddr "+switchTestServer+" udp dport 1194 accept")
}

func switchTestPrepare(t *testing.T, e *Engine, caller ipc.Caller, protocol Protocol) {
	t.Helper()
	if _, ipcErr := startupTestRequest(e, caller, string(protocol), "prepareConnection", bootTestOptions); ipcErr != nil {
		t.Fatal(ipcErr)
	}
}

// While OpenVPN runs, the requests that lead to a WireGuard connection go
// through its tunnel. The kernel sends its data packets without the mark
// (data channel offload): its server stays an exception through as many
// preparations as the client makes, and no longer than OpenVPN.
func TestPreparationKeepsTheWayOfTheOpenVPNTunnel(t *testing.T) {
	for name, stop := range map[string]func(*testing.T, *Engine, ipc.Caller){
		"the WireGuard connection": func(t *testing.T, e *Engine, caller ipc.Caller) {
			// It leaves OpenVPN, then finds no network.
			args := bootTestArgs(t)
			startupTestRecords(t, e, caller.UID, args, bootTestOptions)
			if ipcErr := e.connectWireGuard(context.Background(), caller, args, bootTestOptions); ipcErr == nil {
				t.Fatal("connected without a network")
			}
		},
		"a stop of OpenVPN": func(t *testing.T, e *Engine, caller ipc.Caller) {
			if _, ipcErr := startupTestRequest(e, caller, "openvpn", "disconnect", nil); ipcErr != nil {
				t.Fatal(ipcErr)
			}
		},
		"a suspension": func(t *testing.T, e *Engine, caller ipc.Caller) {
			switchTestPrepare(t, e, caller, OpenVPN)
			if _, ipcErr := startupTestRequest(e, caller, "openvpn", "suspendForMigration", nil); ipcErr != nil {
				t.Fatal(ipcErr)
			}
		},
		"the end of the process": func(t *testing.T, e *Engine, _ ipc.Caller) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.removeTunnelLocked(context.Background(), tunnelState{protocol: OpenVPN, reason: reasonReplaced}, false, errors.New("exited"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, table, alice := switchTestOpenVPN(t)
			for _, protocol := range []Protocol{WireGuard, WireGuard, OpenVPN, WireGuard} {
				switchTestPrepare(t, e, alice, protocol)
				if policy := table.last(t); !switchTestAccepts(t, table) || policy.Phase != firewall.PhasePrepared || len(policy.Endpoints) != 0 ||
					!reflect.DeepEqual(policy.UnmarkedEndpoints, []firewall.Endpoint{{Addr: netip.MustParseAddr(switchTestServer), Port: ovpn.Port, Protocol: "udp"}}) {
					t.Fatalf("%s prepared: %+v", protocol, policy)
				}
			}
			stop(t, e, alice)
			if switchTestAccepts(t, table) {
				t.Fatalf("OpenVPN stopped, and its server still open: %+v", table.last(t))
			}
			table.assertBlocking(t)
			// Nothing brings it back.
			switchTestPrepare(t, e, alice, WireGuard)
			if switchTestAccepts(t, table) {
				t.Fatal("the exception came back with the next preparation")
			}
		})
	}
}

// The transport of WireGuard is marked: while its tunnel runs beside a
// protection prepared for OpenVPN, its server needs no exception, but its
// answers still pass the reverse path filter of the system over IPv6. No
// longer than that tunnel, and a preparation nftables refuses changes nothing.
func TestPreparationKeepsTheAnswersOfTheWireGuardTunnel(t *testing.T) {
	server := []firewall.Endpoint{{Addr: netip.MustParseAddr("2001:db8::9"), Port: 51820, Protocol: "udp"}}
	for name, stop := range map[string]func(e *Engine, caller ipc.Caller) *ipc.Error{
		"a stop of WireGuard": func(e *Engine, caller ipc.Caller) *ipc.Error {
			_, ipcErr := startupTestRequest(e, caller, "wireguard", "disconnect", nil)
			return ipcErr
		},
		"the end of the tunnel": func(e *Engine, _ ipc.Caller) *ipc.Error {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.removeTunnelLocked(context.Background(), tunnelState{protocol: WireGuard, reason: reasonReplaced}, false, errors.New("gone"))
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			e, table := startupTestEngine(t)
			alice, _, _ := startupTestClients(t, e)
			e.state.Lock()
			e.prot = &protection{Owner: alice.UID, Protocol: WireGuard, Options: bootTestOptions, Phase: firewall.PhaseTunnel}
			e.iface = wg.InterfaceName
			e.route = &netconf.RouteSpec{Interface: wg.InterfaceName, Split: firewall.SplitOff}
			e.endpoints = server
			e.wgTunnel, e.wgOwner, e.wgConfirmed = &wg.Tunnel{}, alice.UID, true
			e.state.Unlock()

			apply := applyTable
			applyTable = func(context.Context, firewall.Policy) error {
				applyTable = apply
				return errors.New("refused")
			}
			if _, ipcErr := startupTestRequest(e, alice, "openvpn", "prepareConnection", bootTestOptions); ipcErr == nil {
				t.Fatal("prepared without a table")
			}
			if policy := table.last(t); !reflect.DeepEqual(policy.Endpoints, server) || len(policy.MarkedEndpoints) != 0 {
				t.Fatalf("after a refused preparation: %+v", policy)
			}
			for _, protocol := range []Protocol{OpenVPN, OpenVPN, WireGuard, OpenVPN} {
				switchTestPrepare(t, e, alice, protocol)
				policy := table.last(t)
				if !reflect.DeepEqual(policy.MarkedEndpoints, server) || len(policy.Endpoints)+len(policy.UnmarkedEndpoints) != 0 {
					t.Fatalf("%s prepared: %+v", protocol, policy)
				}
			}
			if ipcErr := stop(e, alice); ipcErr != nil {
				t.Fatal(ipcErr)
			}
			if policy := table.last(t); len(policy.MarkedEndpoints) != 0 {
				t.Fatalf("WireGuard stopped, and its server still there: %+v", policy)
			}
			switchTestPrepare(t, e, alice, WireGuard)
			if policy := table.last(t); len(policy.MarkedEndpoints) != 0 {
				t.Fatalf("the server came back with the next preparation: %+v", policy)
			}
		})
	}
}

// A preparation nftables refuses leaves the exception as it was.
func TestRefusedPreparationKeepsTheWayOfTheOpenVPNTunnel(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		e, table, alice := switchTestOpenVPN(t)
		if prepared {
			switchTestPrepare(t, e, alice, WireGuard)
		}
		next := WireGuard
		if prepared {
			next = OpenVPN
		}
		apply, refused := applyTable, false
		applyTable = func(ctx context.Context, p firewall.Policy) error {
			if !refused {
				refused = true
				return errors.New("refused")
			}
			return apply(ctx, p)
		}
		_, ipcErr := startupTestRequest(e, alice, string(next), "prepareConnection", bootTestOptions)
		applyTable = apply
		if ipcErr == nil || ipcErr.Code != "network_protection_failed" {
			t.Fatalf("after a preparation %t: %+v", prepared, ipcErr)
		}
		policy := table.last(t)
		if !switchTestAccepts(t, table) || (len(policy.UnmarkedEndpoints) == 1) != prepared || (len(policy.Endpoints) == 1) == prepared {
			t.Fatalf("after a preparation %t: %+v", prepared, policy)
		}
	}
}

// A tunnel the service brought back in inclusion mode leaves the API outside
// its routes. Once a preparation has ended the inclusion under the kill
// switch, the API needs its exception although the tunnel is up. With the
// routes of a full tunnel, it goes through the tunnel and nothing is asked.
func TestAPIStaysReachableAfterTheInclusionEnds(t *testing.T) {
	include := bootTestOptions
	include.SplitMode, include.SplitRanges = firewall.SplitInclude, []string{"10.20.0.0/16"}
	for name, c := range map[string]struct {
		routes firewall.SplitMode
		opts   Options
		want   []string
	}{
		"inclusion ended":                         {firewall.SplitInclude, bootTestOptions, []string{"198.51.100.7"}},
		"inclusion ended without the kill switch": {firewall.SplitInclude, Options{DNSProtection: true, WebRTCProtection: true}, []string{}},
		"inclusion":                               {firewall.SplitInclude, include, []string{}},
		"full tunnel":                             {firewall.SplitOff, bootTestOptions, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			bootTestAccounts(t, bootTestPasswd, bootTestGroup)
			e, table := startupTestEngine(t)
			alice, bob, _ := startupTestClients(t, e)
			stubResolver(t, func(context.Context, string, uint32) ([]netip.Addr, error) { return testAddrs("198.51.100.7"), nil })
			e.state.Lock()
			e.prot = &protection{Owner: 1000, Protocol: WireGuard, Options: c.opts, Phase: firewall.PhaseTunnel}
			e.iface = "fuzevpn-wg"
			e.route = &netconf.RouteSpec{Interface: "fuzevpn-wg", Split: c.routes}
			e.state.Unlock()
			answer, ipcErr := e.resolveAPI(context.Background(), alice, false)
			if ipcErr != nil || !reflect.DeepEqual(answer, c.want) {
				t.Fatalf("addresses %v %+v, want %v", answer, ipcErr, c.want)
			}
			if len(c.want) == 0 {
				if table.applied() != 0 {
					t.Fatal("the table was applied for nothing")
				}
				return
			}
			policy := table.last(t)
			script, err := policy.Render()
			if err != nil || policy.Phase != firewall.PhaseTunnel || !strings.Contains(script, "ip daddr { "+c.want[0]+" } tcp dport 443 accept") {
				t.Fatalf("policy %+v %v:\n%s", policy, err, script)
			}
			// Only the owner may change it, as in the prepared phase.
			if _, ipcErr := e.resolveAPI(context.Background(), bob, false); ipcErr != errOwnedByAnotherUser {
				t.Fatalf("another account: %+v", ipcErr)
			}
		})
	}
}
