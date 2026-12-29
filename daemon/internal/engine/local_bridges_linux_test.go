// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os/user"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
)

// localBridgeTestAdd adds a bridge without ports, as the bridge of a
// container engine with nothing running, removed at the end of the test.
func localBridgeTestAdd(t *testing.T, name, address string) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
		t.Fatalf("bridge %s: %v", name, err)
	}
	t.Cleanup(func() { _ = netconf.DeleteLink(name) })
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := netlink.ParseAddr(address)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatalf("address %s of %s: %v", address, name, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	return link
}

// localBridgeTestUplink makes link a way out of the computer: a default
// route through gateway.
func localBridgeTestUplink(t *testing.T, link netlink.Link, gateway string) {
	t.Helper()
	route := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		Gw:        net.ParseIP(gateway),
		Flags:     int(netlink.FLAG_ONLINK),
	}
	if err := netlink.RouteAdd(route); err != nil {
		t.Fatalf("default route through %s: %v", link.Attrs().Name, err)
	}
}

func localBridgeTestAccepted(t *testing.T, name string) bool {
	t.Helper()
	return strings.Contains(nftChain(nftTable(t), "output"), `oifname "`+name+`" ip daddr`)
}

func localBridgeTestKnown(e *Engine, name string) bool {
	e.state.RLock()
	defer e.state.RUnlock()
	return slices.ContainsFunc(e.bridges, func(b netconf.Bridge) bool { return b.Name == name })
}

// F-57: the kill switch to restore is installed before the cleanup of the
// previous run, which may take seconds, and already with the local bridges:
// fuzevpnd.service wants the early-boot unit, so both run at every restart
// of the service (upgrade, crash), with containers and virtual machines
// running that this table must not cut off.
func TestRestoreInstallsTheKillSwitchFirstWithTheLocalBridges(t *testing.T) {
	disconnectTestRequireRoot(t)
	const bridge = "rv-docker0"
	var (
		mu      sync.Mutex
		applies int
		first   []firewall.Bridge
		stale   bool
	)
	saved := applyTable
	applyTable = func(ctx context.Context, policy firewall.Policy) error {
		mu.Lock()
		if applies == 0 {
			first = policy.LocalBridges
			_, err := netlink.LinkByName(ovpn.InterfaceName)
			stale = err == nil
		}
		applies++
		mu.Unlock()
		return saved(ctx, policy)
	}
	// Restored after the cleanup of the engines.
	t.Cleanup(func() { applyTable = saved })

	e := bootTestRootEngine(t)
	ctx := context.Background()
	localBridgeTestAdd(t, bridge, "172.30.9.1/24")
	record := &protection{Owner: disconnectTestUser.UID, Protocol: WireGuard, Options: bootTestOptions}
	if err := e.persistProtection(record); err != nil {
		t.Fatal(err)
	}

	// The early-boot unit.
	early, err := New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(early.Shutdown)
	if err := early.RestoreEarlyBoot(ctx); err != nil {
		t.Fatal(err)
	}
	if !localBridgeTestAccepted(t, bridge) {
		t.Fatalf("the table of the early-boot unit cuts the local bridge off:\n%s", nftTable(t))
	}

	// The service, with an interface the previous run left.
	routeTestLink(t, ovpn.InterfaceName, netip.Prefix{})
	mu.Lock()
	applies = 0
	mu.Unlock()
	e.Restore(ctx)
	mu.Lock()
	count, bridges, before := applies, first, stale
	mu.Unlock()
	if count == 0 {
		t.Fatal("kill switch not restored")
	}
	if !before {
		t.Fatal("the cleanup of the previous run came before the kill switch")
	}
	if _, err := netlink.LinkByName(ovpn.InterfaceName); err == nil {
		t.Fatal("interface of the previous run left: the cleanup this test relies on did not run")
	}
	if !slices.ContainsFunc(bridges, func(b firewall.Bridge) bool {
		return b.Name == bridge && slices.Contains(b.Prefixes, netip.MustParsePrefix("172.30.9.0/24"))
	}) {
		t.Fatalf("first table restored without the local bridge: %+v", bridges)
	}
	if !localBridgeTestAccepted(t, bridge) {
		t.Fatalf("local bridge absent from the restored table:\n%s", nftTable(t))
	}
	disconnectTestAssertProtected(t, e, WireGuard)
}

// F-57: a bridge that comes during the cleanup of Restore (a container engine
// starting beside the service) is in the table when Restore returns. The
// network watch starts afterwards and finds the bridges already read: it
// would apply nothing, and the bridge would stay cut off until the minute
// pass of the watchdog.
func TestRestoreFollowsABridgeThatComesDuringItsCleanup(t *testing.T) {
	disconnectTestRequireRoot(t)
	const bridge = "rv-podman0"
	var once sync.Once
	saved := applyTable
	applyTable = func(ctx context.Context, policy firewall.Policy) error {
		err := saved(ctx, policy)
		// Right after the first table of Restore.
		once.Do(func() { localBridgeTestAdd(t, bridge, "172.30.5.1/24") })
		return err
	}
	t.Cleanup(func() { applyTable = saved })

	e := bootTestRootEngine(t)
	record := &protection{Owner: disconnectTestUser.UID, Protocol: WireGuard, Options: bootTestOptions}
	if err := e.persistProtection(record); err != nil {
		t.Fatal(err)
	}
	e.Restore(context.Background())
	if !localBridgeTestKnown(e, bridge) {
		t.Fatal("bridge not read at the end of Restore: this test proves nothing")
	}
	if !localBridgeTestAccepted(t, bridge) {
		t.Fatalf("bridge known to the engine and absent from the table:\n%s", nftTable(t))
	}
	disconnectTestAssertProtected(t, e, WireGuard)
}

// F-02: a bridge that becomes a way out of the computer loses its exception
// at once, also while an operation holds the engine lock (a connection holds
// it for a minute and more).
func TestABridgeThatBecomesAWayOutLosesItsExceptionDuringAnOperation(t *testing.T) {
	e := disconnectTestEngine(t)
	ctx := context.Background()
	const bridge = "rv-virbr0"
	link := localBridgeTestAdd(t, bridge, "172.30.8.1/24")
	disconnectTestPrepare(t, e, WireGuard)
	e.onLocalNetworksChanged(ctx)
	if !localBridgeTestAccepted(t, bridge) {
		t.Fatalf("local bridge not accepted:\n%s", nftTable(t))
	}

	e.mu.Lock()
	localBridgeTestUplink(t, link, "172.30.8.254")
	e.onLocalNetworksChanged(ctx)
	accepted := localBridgeTestAccepted(t, bridge)
	e.mu.Unlock()
	if accepted {
		t.Fatalf("a bridge with a default route is still accepted while an operation runs:\n%s", nftTable(t))
	}
	if !e.waitBackground(10 * time.Second) {
		t.Fatal("refresh of the local networks still running")
	}
	if localBridgeTestAccepted(t, bridge) {
		t.Fatalf("the refresh behind the engine lock accepted the bridge again:\n%s", nftTable(t))
	}
	disconnectTestAssertProtected(t, e, WireGuard)
}

// F-02: the watchdog reads the bridges again every minute, for the changes
// the network watch missed or that came before it started.
func TestWatchdogReadsTheLocalBridgesAgainEveryMinute(t *testing.T) {
	e := disconnectTestEngine(t)
	ctx := context.Background()
	const bridge = "rv-lxdbr0"
	disconnectTestPrepare(t, e, WireGuard)
	e.refreshBridges()
	e.refreshLocalNetworks()
	// No network watch runs in this engine: nothing reports the bridge.
	link := localBridgeTestAdd(t, bridge, "172.30.7.1/24")

	// Also while an operation holds the engine lock.
	e.mu.Lock()
	w := watchdogState{tick: 11}
	e.watchdogPass(ctx, &w)
	early := localBridgeTestAccepted(t, bridge)
	w.tick = 12
	e.watchdogPass(ctx, &w)
	accepted := localBridgeTestAccepted(t, bridge)
	localBridgeTestUplink(t, link, "172.30.7.254")
	w.tick = 24
	e.watchdogPass(ctx, &w)
	kept := localBridgeTestAccepted(t, bridge)
	e.mu.Unlock()
	if early {
		t.Fatal("bridges read on a pass that is not the minute one: this test proves nothing")
	}
	if !accepted {
		t.Fatalf("bridge not read by the minute pass:\n%s", nftTable(t))
	}
	if kept {
		t.Fatalf("bridge with a default route still accepted after the minute pass:\n%s", nftTable(t))
	}
	if !e.waitBackground(10 * time.Second) {
		t.Fatal("refresh of the local networks still running")
	}
}

// F-02: the network watch reads the bridges when it starts (what changed
// before its subscriptions raised no event) and after a route change, which
// comes without any link or address event.
func TestNetworkWatchFollowsTheRoutesOfABridge(t *testing.T) {
	e := disconnectTestEngine(t)
	const bridge = "rv-cni0"
	link := localBridgeTestAdd(t, bridge, "172.30.6.1/24")
	// The end of the address detection of the bridge would raise an address
	// event after the watch started, and hide a missing first reading.
	deadline := time.Now().Add(10 * time.Second)
	for {
		addrs, err := netlink.AddrList(link, netlink.FAMILY_V6)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(addrs, func(a netlink.Addr) bool { return a.Flags&0x40 != 0 }) { // IFA_F_TENTATIVE
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("address detection of the bridge never ended")
		}
		time.Sleep(100 * time.Millisecond)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.watchNetlink(ctx, new(networkState))
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	wait := func(want bool, limit time.Duration, failure string) {
		t.Helper()
		deadline := time.Now().Add(limit)
		for localBridgeTestKnown(e, bridge) != want {
			if time.Now().After(deadline) {
				t.Fatal(failure)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	// Well under the delay the watch waits after an event (2 s).
	wait(true, 1500*time.Millisecond, "bridge that existed before the watch started not read when it starts")
	localBridgeTestUplink(t, link, "172.30.6.254")
	wait(false, 15*time.Second, "bridge still local after it got a default route: route changes not watched")
}

// F-11: the policy applied names the accounts of the DHCP clients of the
// system, in both phases.
func TestAppliedPolicyNamesTheDHCPClients(t *testing.T) {
	savedLookup := lookupUser
	lookupUser = func(name string) (*user.User, error) {
		if name == "systemd-network" {
			return &user.User{Uid: "4242", Username: name}, nil
		}
		return nil, user.UnknownUserError(name)
	}
	var (
		mu      sync.Mutex
		applied []firewall.Policy
	)
	savedApply := applyTable
	applyTable = func(_ context.Context, policy firewall.Policy) error {
		mu.Lock()
		applied = append(applied, policy)
		mu.Unlock()
		return nil
	}
	t.Cleanup(func() {
		lookupUser = savedLookup
		applyTable = savedApply
	})
	var removed error
	stubTableRemoval(t, true, &removed)
	e := bootTestEngine(t)
	for _, phase := range []firewall.Phase{firewall.PhasePrepared, firewall.PhaseTunnel} {
		p := preparedProtection(1000)
		p.Phase = phase
		e.state.Lock()
		e.prot = p
		e.state.Unlock()
		if err := e.applyFirewall(context.Background()); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		last := applied[len(applied)-1]
		mu.Unlock()
		if !slices.Equal(last.DHCPClientUIDs, []uint32{4242}) {
			t.Fatalf("phase %s: DHCP clients = %v, want the account of systemd-network", phase, last.DHCPClientUIDs)
		}
	}
	e.state.Lock()
	e.prot = nil
	e.state.Unlock()
}

// openVPNFailureTestArgs returns an activation the engine accepts for the
// identity it creates for disconnectTestUser.
func openVPNFailureTestArgs(t *testing.T, e *Engine, server string) ovpnActivationArgs {
	t.Helper()
	csrPEM := openVPNTestCSR(t, e, "getOrCreateCsr", map[string]string{"accountId": "account-1", "deviceId": "device-1"})
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		t.Fatal("unreadable CSR")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "device"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return ovpnActivationArgs{
		CertificatePEM:      cert,
		CACertificatePEM:    cert,
		TLSCryptV2ClientKey: "-----BEGIN OpenVPN tls-crypt-v2 client key-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\nYWJjZA==\n-----END OpenVPN tls-crypt-v2 client key-----\n",
		Endpoint:            server,
		DNS:                 []string{"10.8.0.1"},
		Address:             "10.8.0.2/24",
		Addresses:           []string{"10.8.0.2/24"},
		AllowedIPs:          []string{"0.0.0.0/0"},
		ServerName:          "node-01.openvpn.vpn1euro.internal",
		RemoteCertTLSServer: true,
		Ciphers:             []string{"AES-256-GCM"},
	}
}

// F-12: a connection that fails after it opened the exception of the OpenVPN
// server (nftables refuses the table, OpenVPN does not start) closes it: the
// kill switch that stays must not let UDP 1194 to that server through.
func TestFailedOpenVPNConnectionLeavesNoServerException(t *testing.T) {
	disconnectTestRequireRoot(t)
	const server = "203.0.113.10"
	for _, failing := range []string{"table", "start"} {
		t.Run(failing, func(t *testing.T) {
			savedSupported, savedStart, savedModule, savedApply := ovpnSupported, ovpnStart, ovpnLoadModule, applyTable
			t.Cleanup(func() {
				ovpnSupported, ovpnStart, ovpnLoadModule, applyTable = savedSupported, savedStart, savedModule, savedApply
			})
			e := disconnectTestEngine(t)
			args := openVPNFailureTestArgs(t, e, server)
			// The profile only accepts a management socket under /run;
			// nothing is created there, OpenVPN never starts.
			e.cfg.RunDir = "/run/fuzevpn-test-" + failing

			var mu sync.Mutex
			refused, opened, started := 0, false, false
			ovpnSupported = func() bool { return true }
			// Kernel modules are not per network namespace: none is loaded
			// on the computer running the tests.
			ovpnLoadModule = func(context.Context) string { return "" }
			ovpnStart = func(context.Context, string, string, string) (openVPNProcess, error) {
				mu.Lock()
				started = true
				opened = strings.Contains(nftChain(nftTable(t), "output"), server)
				mu.Unlock()
				return nil, errors.New("openvpn: executable file not found")
			}
			want := "openvpn_adapter_failed"
			if failing == "table" {
				want = "network_protection_failed"
				applyTable = func(ctx context.Context, policy firewall.Policy) error {
					if len(policy.Endpoints) != 0 {
						mu.Lock()
						refused++
						mu.Unlock()
						return errors.New("nft: Operation not supported")
					}
					return savedApply(ctx, policy)
				}
			}

			ipcErr := e.connectOpenVPNWith(context.Background(), disconnectTestUser, args, bootTestOptions, nil)
			if ipcErr == nil || ipcErr.Code != want {
				t.Fatalf("connection: %+v, want %s", ipcErr, want)
			}
			mu.Lock()
			defer mu.Unlock()
			switch failing {
			case "table":
				if refused == 0 || started {
					t.Fatalf("table refused %d times, OpenVPN started: %v: this test proves nothing", refused, started)
				}
			case "start":
				if !started || !opened {
					t.Fatalf("OpenVPN started: %v, exception opened before: %v: this test proves nothing", started, opened)
				}
			}
			e.state.RLock()
			left := len(e.endpoints)
			e.state.RUnlock()
			if table := nftTable(t); left != 0 || strings.Contains(table, server) {
				t.Fatalf("server exception left after the failure (%d endpoints):\n%s", left, table)
			}
			disconnectTestAssertProtected(t, e, OpenVPN)
		})
	}
}
