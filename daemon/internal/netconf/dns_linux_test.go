// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
)

// fakeResolved stands for the D-Bus API of systemd-resolved. No test talks
// to the real one: a root test would change the links of the host.
type fakeResolved struct {
	index    map[string]int
	byIndex  map[int]*resolvedLink
	tunnels  map[int][]netip.Addr
	reverted []int
	refuse   map[int]bool
	// fail makes setRouting fail on a link without changing it; partial
	// makes it remove the domains, then fail before the default route.
	fail    map[int]error
	partial map[int]bool
	// routingCalls counts setRouting calls by link index.
	routingCalls map[int]int
	failTunnel   bool
	// absent is a resolved that does not run; calls counts what it is asked
	// beside its presence.
	absent bool
	calls  int
	// failReread makes revert and reread fail, and rereads counts the
	// successful calls of the second one.
	failReread error
	rereads    int
	// conf is the resolv.conf it reads, unless that is uplink, the file it
	// writes, and global the servers it read there.
	conf, uplink string
	global       []netip.Addr
}

// sync does what resolved does at each change: it reads resolv.conf unless
// there is none or that is its own file, then writes its own.
func (f *fakeResolved) sync() {
	if f.conf == "" {
		return
	}
	info, err := os.Stat(f.conf)
	own, ownErr := os.Stat(f.uplink)
	if err == nil && (ownErr != nil || !os.SameFile(info, own)) {
		data, _ := os.ReadFile(f.conf)
		f.global, _ = parseNameservers(data)
	}
	servers := slices.Clone(f.global)
	for _, link := range f.byIndex {
		servers = append(servers, link.Servers...)
	}
	content := "# This is " + f.uplink + "\n"
	for _, server := range servers {
		content += "nameserver " + server.String() + "\n"
	}
	if err := os.WriteFile(f.uplink, []byte(content), 0o644); err != nil {
		panic(err)
	}
}

func (f *fakeResolved) running(context.Context) (bool, error) { return !f.absent, nil }

func newFakeResolved(links ...resolvedLink) *fakeResolved {
	f := &fakeResolved{
		index:        map[string]int{},
		byIndex:      map[int]*resolvedLink{},
		tunnels:      map[int][]netip.Addr{},
		refuse:       map[int]bool{},
		fail:         map[int]error{},
		partial:      map[int]bool{},
		routingCalls: map[int]int{},
	}
	for _, link := range links {
		f.add(link)
	}
	return f
}

func (f *fakeResolved) add(link resolvedLink) {
	if old := f.byIndex[link.Index]; old != nil {
		delete(f.index, old.Name)
	}
	f.index[link.Name] = link.Index
	f.byIndex[link.Index] = &link
}

func (f *fakeResolved) linkIndex(name string) (int, error) {
	index, ok := f.index[name]
	if !ok {
		return 0, errors.New("link " + name + " not found")
	}
	return index, nil
}

func (f *fakeResolved) setTunnel(_ context.Context, ifindex int, servers []netip.Addr) error {
	f.calls++
	defer f.sync()
	if f.failTunnel {
		return errors.New("refused")
	}
	f.tunnels[ifindex] = servers
	link := f.byIndex[ifindex]
	link.Servers = slices.Clone(servers)
	link.Domains = []resolvedDomain{{Domain: ".", RouteOnly: true}}
	link.DefaultRoute = true
	return nil
}

func (f *fakeResolved) revert(_ context.Context, ifindex int) error {
	f.calls++
	if f.failReread != nil {
		return f.failReread
	}
	defer f.sync()
	f.reverted = append(f.reverted, ifindex)
	delete(f.tunnels, ifindex)
	if link := f.byIndex[ifindex]; link != nil {
		link.Servers, link.Domains, link.DefaultRoute = nil, nil, false
	}
	return nil
}

func (f *fakeResolved) reread(context.Context) error {
	f.calls++
	if f.failReread != nil {
		return f.failReread
	}
	f.rereads++
	f.sync()
	return nil
}

func (f *fakeResolved) links(context.Context) ([]resolvedLink, error) {
	f.calls++
	var out []resolvedLink
	for _, link := range f.byIndex {
		copied := *link
		copied.Domains = slices.Clone(link.Domains)
		out = append(out, copied)
	}
	slices.SortFunc(out, func(a, b resolvedLink) int { return a.Index - b.Index })
	return out, nil
}

func (f *fakeResolved) setRouting(_ context.Context, ifindex int, domains []resolvedDomain, defaultRoute bool) error {
	f.calls++
	defer f.sync()
	f.routingCalls[ifindex]++
	if f.refuse[ifindex] {
		return dbus.Error{Name: "org.freedesktop.resolve1.LinkBusy"}
	}
	if err := f.fail[ifindex]; err != nil {
		return err
	}
	link, ok := f.byIndex[ifindex]
	if !ok {
		return dbus.Error{Name: "org.freedesktop.resolve1.NoSuchLink"}
	}
	link.Domains = slices.Clone(domains)
	if f.partial[ifindex] {
		return context.DeadlineExceeded
	}
	link.DefaultRoute = defaultRoute
	return nil
}

func (f *fakeResolved) routing(t *testing.T, index int) resolvedLink {
	t.Helper()
	link, ok := f.byIndex[index]
	if !ok {
		t.Fatalf("link %d missing", index)
	}
	return *link
}

var testServers = []netip.Addr{netip.MustParseAddr("10.64.0.1")}
var lanServers = []netip.Addr{netip.MustParseAddr("192.168.1.1")}

const stubResolvConf = "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch lan\n"

// testDNS returns a DNS whose resolver file, state directory and resolved
// API all live in the test.
func testDNS(t *testing.T, content string, api *fakeResolved) *DNS {
	t.Helper()
	dir := t.TempDir()
	d := &DNS{
		StateDir:   filepath.Join(dir, "state"),
		resolvPath: filepath.Join(dir, "etc", "resolv.conf"),
		fallbacks:  []resolvFallback{},
		copiesRoot: dir,
		resolved:   api,
	}
	if err := os.MkdirAll(filepath.Dir(d.resolvPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.resolvPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return d
}

// restarted returns a new DNS on the same files, as after a daemon restart.
func restarted(d *DNS, api *fakeResolved) *DNS {
	return &DNS{StateDir: d.StateDir, resolvPath: d.resolvPath, fallbacks: d.fallbacks, resolvedFiles: d.resolvedFiles, copiesRoot: d.copiesRoot, resolved: api}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// wifi is a NetworkManager link with a DHCP search domain and the "~." NM
// sets on the link that carries the default route.
func wifi() resolvedLink {
	return resolvedLink{
		Index: 2, Name: "wlan0", Servers: lanServers, DefaultRoute: true,
		Domains: []resolvedDomain{{Domain: "lan"}, {Domain: ".", RouteOnly: true}},
	}
}

func tunnelAndLinks() *fakeResolved {
	return newFakeResolved(
		wifi(),
		resolvedLink{Index: 3, Name: "docker0", DefaultRoute: true},
		resolvedLink{Index: 4, Name: "eth1", Servers: lanServers, Domains: []resolvedDomain{{Domain: "corp", RouteOnly: true}}},
		resolvedLink{Index: 7, Name: "fuzevpn-ovpn", Servers: testServers, DefaultRoute: true, Domains: []resolvedDomain{{Domain: ".", RouteOnly: true}}},
		resolvedLink{Index: 9, Name: "fuzevpn-wg"},
	)
}

func TestTunnelLinkKeepsGlobalDNSSECAndDNSOverTLS(t *testing.T) {
	calls := tunnelCalls(9, []netip.Addr{netip.MustParseAddr("::ffff:10.64.0.1"), netip.MustParseAddr("fd00::1")})
	var methods []string
	for _, c := range calls {
		methods = append(methods, c.method)
		if c.method == "SetLinkDNSSEC" || c.method == "SetLinkDNSOverTLS" {
			t.Fatalf("%s forced on the tunnel link; the global setting must apply", c.method)
		}
	}
	want := []string{"SetLinkDNS", "SetLinkDomains", "SetLinkDefaultRoute", "SetLinkLLMNR", "SetLinkMulticastDNS", "FlushCaches"}
	if !slices.Equal(methods, want) {
		t.Fatalf("methods = %v, want %v", methods, want)
	}
	addresses := calls[0].args[1].([]resolvedAddress)
	if len(addresses) != 2 || addresses[0].Family != 2 || len(addresses[0].Address) != 4 || addresses[1].Family != 10 {
		t.Fatalf("addresses = %+v", addresses)
	}
	domains := calls[1].args[1].([]resolvedDomain)
	if len(domains) != 1 || domains[0] != (resolvedDomain{Domain: ".", RouteOnly: true}) || !calls[1].required {
		t.Fatalf("domains = %+v", domains)
	}
	if calls[2].args[1] != true {
		t.Fatalf("default route = %v", calls[2].args[1])
	}
}

func TestResolvedIsolatesOtherLinksAndRestoresThem(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if d.Mode() != "resolved" || len(api.tunnels[9]) != 1 {
		t.Fatalf("mode %q, tunnels %v", d.Mode(), api.tunnels)
	}
	for _, index := range []int{2, 4} {
		if link := api.routing(t, index); !link.isolated() {
			t.Fatalf("%s keeps its DNS routing during the tunnel: %+v", link.Name, link)
		}
	}
	// No DNS server: resolved sends it nothing, so it is left alone. The
	// tunnels, ours or the other protocol's, are never saved.
	for _, index := range []int{3, 7, 9} {
		if api.routingCalls[index] != 0 {
			t.Fatalf("link %d changed", index)
		}
	}
	if !exists(d.linksPath()) {
		t.Fatal("previous routing not saved in the state directory")
	}
	if got := readFile(t, d.resolvPath); got != stubResolvConf {
		t.Fatalf("resolv.conf changed in resolved mode: %q", got)
	}
	if d.Maintain() {
		t.Fatal("Maintain reported a change with nothing reconfigured")
	}

	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(api.reverted, []int{9}) {
		t.Fatalf("reverted %v", api.reverted)
	}
	if got := api.routing(t, 2); !got.DefaultRoute || !slices.Equal(got.Domains, wifi().Domains) {
		t.Fatalf("wlan0 not restored: %+v", got)
	}
	if got := api.routing(t, 4); got.DefaultRoute || len(got.Domains) != 1 || got.Domains[0].Domain != "corp" {
		t.Fatalf("eth1 not restored: %+v", got)
	}
	if exists(d.linksPath()) {
		t.Fatal("links backup left after the restore")
	}
}

func TestResolvedMaintainFollowsTheNetworkManager(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	// Roaming: NetworkManager pushes the new network's domains, and a cable
	// is plugged in.
	home := []resolvedDomain{{Domain: "home"}, {Domain: ".", RouteOnly: true}}
	api.byIndex[2].Domains, api.byIndex[2].DefaultRoute = slices.Clone(home), true
	api.add(resolvedLink{Index: 5, Name: "eth0", Servers: lanServers, DefaultRoute: true})
	if !d.Maintain() {
		t.Fatal("Maintain left the reconfigured links alone")
	}
	for _, index := range []int{2, 5} {
		if link := api.routing(t, index); !link.isolated() {
			t.Fatalf("%s keeps its DNS routing: %+v", link.Name, link)
		}
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := api.routing(t, 2); !got.DefaultRoute || !slices.Equal(got.Domains, home) {
		t.Fatalf("wlan0 must get the latest configuration back: %+v", got)
	}
	if got := api.routing(t, 5); !got.DefaultRoute || len(got.Domains) != 0 {
		t.Fatalf("eth0 not restored: %+v", got)
	}
}

func TestResolvedMaintainRestoresTunnel(t *testing.T) {
	for _, drift := range []string{"restart", "servers", "domain", "default-route"} {
		t.Run(drift, func(t *testing.T) {
			api := tunnelAndLinks()
			d := testDNS(t, stubResolvConf, api)
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			switch drift {
			case "restart":
				// The interface survived, but resolved lost its link state.
				api.add(resolvedLink{Index: 9, Name: "fuzevpn-wg"})
				delete(api.tunnels, 9)
			case "servers":
				api.byIndex[9].Servers = lanServers
			case "domain":
				api.byIndex[9].Domains = nil
			case "default-route":
				api.byIndex[9].DefaultRoute = false
			}
			api.failTunnel = true
			if d.Maintain() {
				t.Fatal("repair reported success while resolved was refusing calls")
			}
			api.failTunnel = false
			if !d.Maintain() {
				t.Fatal("tunnel DNS not restored when resolved recovered")
			}
			link := api.routing(t, 9)
			if !slices.Equal(api.tunnels[9], testServers) || !link.DefaultRoute ||
				!slices.Equal(link.Domains, []resolvedDomain{{Domain: ".", RouteOnly: true}}) {
				t.Fatalf("unexpected tunnel state after recovery: %+v", link)
			}
			if d.Maintain() {
				t.Fatal("untouched tunnel repeatedly reconfigured")
			}
			if err := d.Revert(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestResolvedMaintainHandlesReplacementOfStub(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	// NetworkManager now writes a resolv.conf that bypasses resolved.
	if err := os.WriteFile(d.resolvPath, []byte(networkB), 0o644); err != nil {
		t.Fatal(err)
	}
	if !d.Maintain() || d.Mode() != "file" {
		t.Fatal("the system resolver no longer uses the stub or the tunnel")
	}
	servers, stub := parseNameservers([]byte(readFile(t, d.resolvPath)))
	if stub || !slices.Equal(servers, testServers) || d.Maintain() {
		t.Fatalf("unexpected resolv.conf after recovery: %v", servers)
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if readFile(t, d.resolvPath) != networkB || !slices.Equal(api.reverted, []int{9}) {
		t.Fatal("did not release both the new file and the original resolved link")
	}
}

func TestResolvedMaintainRecognizesRestoredStub(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-ovpn", testServers); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.resolvPath, []byte(networkB), 0o644); err != nil {
		t.Fatal(err)
	}
	if !d.Maintain() || d.Mode() != "file" {
		t.Fatal("resolv.conf not protected")
	}
	// NSS may keep using resolved directly even with a regular file.
	api.byIndex[7].Servers = nil
	if !d.Maintain() || !slices.Equal(api.byIndex[7].Servers, testServers) {
		t.Fatal("lost the resolved link while also maintaining the file")
	}
	if err := os.WriteFile(d.resolvPath, []byte(stubResolvConf), 0o644); err != nil {
		t.Fatal(err)
	}
	if d.Maintain() || d.Mode() != "resolved" {
		t.Fatal("rewrote the stub or kept reporting file mode")
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if readFile(t, d.resolvPath) != stubResolvConf || exists(d.backupPath()) {
		t.Fatal("the latest stub should take precedence over the intermediate file")
	}
}

func TestResolvedMaintainSkipsUnchangedOrReusedLink(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, stubResolvConf, api)
	input := []netip.Addr{netip.MustParseAddr("::ffff:10.64.0.1"), testServers[0]}
	if err := d.Apply("fuzevpn-wg", input); err != nil {
		t.Fatal(err)
	}
	input[0] = lanServers[0]
	link := api.byIndex[9]
	link.DefaultRoute, link.noDefaultRouteProperty = false, true
	if d.Maintain() || !slices.Equal(link.Servers, testServers) {
		t.Fatal("rewrote an unchanged link on a resolved without DefaultRoute")
	}
	api.add(resolvedLink{Index: 9, Name: "eth0"})
	if d.Maintain() || len(api.byIndex[9].Servers) != 0 {
		t.Fatal("installed tunnel DNS on a different link reusing the index")
	}
	api.add(*link)
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
}

func TestResolvedReusedIndexDoesNotBelongToTunnel(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	// A new physical link reuses the departed tunnel's index.
	other := wifi()
	other.Name, other.Index = "eth3", 9
	api.add(other)
	if !d.Maintain() || !api.routing(t, 9).isolated() {
		t.Error("physical link exempted from DNS isolation by a reused index")
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if len(api.reverted) != 0 || api.rereads != 1 || !slices.Equal(api.routing(t, 9).Domains, other.Domains) {
		t.Fatal("RevertLink for a physical link, loss of its domains, or resolved not told that the tunnel is gone")
	}
}

func TestResolvedMixedFile(t *testing.T) {
	const mixed = "nameserver 192.168.1.1\nnameserver 127.0.0.53\noptions rotate\n"
	for _, step := range []string{"apply", "maintain"} {
		t.Run(step, func(t *testing.T) {
			api := tunnelAndLinks()
			initial := mixed
			if step == "maintain" {
				initial = stubResolvConf
			}
			d := testDNS(t, initial, api)
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			if step == "maintain" {
				if err := os.WriteFile(d.resolvPath, []byte(mixed), 0o644); err != nil {
					t.Fatal(err)
				}
				d.Maintain()
			}
			servers, stub := parseNameservers([]byte(readFile(t, d.resolvPath)))
			if stub || !slices.Equal(servers, testServers) || !api.routing(t, 9).matchesTunnel(testServers) {
				t.Fatal("resolv.conf or resolved can still select a non-tunnel server")
			}
			if d.Maintain() {
				t.Fatal("unchanged DNS rewritten")
			}
			if err := d.Revert(); err != nil {
				t.Fatal(err)
			}
			if readFile(t, d.resolvPath) != mixed {
				t.Fatal("mixed configuration not restored")
			}
		})
	}
}

func TestResolvedOpenVPNReapplyWithReplacedStub(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-ovpn", testServers); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.resolvPath, []byte(networkB), 0o644); err != nil {
		t.Fatal(err)
	}
	if !d.Maintain() || d.Mode() != "file" {
		t.Fatal("resolv.conf not protected")
	}
	// OpenVPN reconnects and reapplies DNS over our own file.
	if err := d.Apply("fuzevpn-ovpn", testServers); err != nil {
		t.Fatal(err)
	}
	api.byIndex[7].Servers = nil
	if !d.Maintain() || !api.routing(t, 7).matchesTunnel(testServers) {
		t.Error("reapplication lost resolved maintenance")
	}
	// The file still supplies VPN DNS while resolved restarts.
	api.failTunnel = true
	api.byIndex[7].Servers = nil
	if err := d.Apply("fuzevpn-ovpn", testServers); err != nil {
		t.Fatal(err)
	}
	api.failTunnel = false
	if !d.Maintain() || !api.routing(t, 7).matchesTunnel(testServers) {
		t.Error("temporary resolved failure caused permanent loss of maintenance")
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if readFile(t, d.resolvPath) != networkB || !slices.Equal(api.reverted, []int{7}) {
		t.Fatal("reapplication lost cleanup of one of the resolvers")
	}
}

func TestResolvedDeletedStubIsRestored(t *testing.T) {
	for _, kind := range []string{"regular", "symlink-after-file", "symlink-before-next-check"} {
		t.Run(kind, func(t *testing.T) {
			api := tunnelAndLinks()
			d := testDNS(t, stubResolvConf, api)
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(t.TempDir(), "stub")
			if kind != "regular" {
				if err := os.WriteFile(d.resolvPath, []byte(networkB), 0o644); err != nil {
					t.Fatal(err)
				}
				d.Maintain()
				if err := os.WriteFile(target, []byte(stubResolvConf), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(d.resolvPath); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, d.resolvPath); err != nil {
					t.Fatal(err)
				}
				d.Maintain()
			}
			if err := os.Remove(d.resolvPath); err != nil {
				t.Fatal(err)
			}
			if kind != "symlink-before-next-check" && (!d.Maintain() || d.Mode() != "file") {
				t.Fatal("missing resolv.conf not repaired")
			}
			if err := restarted(d, api).RestoreAfterCrash(); err != nil {
				t.Fatal(err)
			}
			if readFile(t, d.resolvPath) != stubResolvConf {
				t.Fatal("restored a stale network configuration instead of the latest stub")
			}
			if kind != "regular" {
				if got, err := os.Readlink(d.resolvPath); err != nil || got != target {
					t.Fatal("stub symlink not restored")
				}
			}
		})
	}
}

func TestResolvedRestoreLeavesReconfiguredLinksAlone(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	// After the last Maintain: the network manager configured wlan0 again,
	// and eth1 was replaced by another link with the same index.
	api.byIndex[2].Domains = []resolvedDomain{{Domain: "office"}}
	api.byIndex[4].Name = "usb0"
	calls := api.routingCalls[2] + api.routingCalls[4]
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if api.routingCalls[2]+api.routingCalls[4] != calls {
		t.Fatal("restore overwrote a link configured since")
	}
	if got := api.routing(t, 2); len(got.Domains) != 1 || got.Domains[0].Domain != "office" {
		t.Fatalf("wlan0 = %+v", got)
	}
}

func TestResolvedRestoreAfterCrash(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	// The daemon dies; the next one restores at startup.
	if err := restarted(d, api).RestoreAfterCrash(); err != nil {
		t.Fatal(err)
	}
	if got := api.routing(t, 2); !got.DefaultRoute || !slices.Equal(got.Domains, wifi().Domains) {
		t.Fatalf("wlan0 not restored after a crash: %+v", got)
	}
	if exists(d.linksPath()) {
		t.Fatal("links backup left after the restore")
	}
}

func TestResolvedBackupOfAnotherBootIsDropped(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	saved := bootID
	bootID = func() string { return "another-boot" }
	t.Cleanup(func() { bootID = saved })
	calls := api.routingCalls[2]
	if err := restarted(d, api).RestoreAfterCrash(); err != nil {
		t.Fatal(err)
	}
	if api.routingCalls[2] != calls {
		t.Fatal("routing of a previous boot put back")
	}
	if exists(d.linksPath()) {
		t.Fatal("stale links backup kept")
	}
}

func TestResolvedRefusedLinkIsNotRetried(t *testing.T) {
	api := tunnelAndLinks()
	api.refuse[2] = true // managed by systemd-networkd
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if d.Maintain() || d.Maintain() {
		t.Fatal("Maintain reported a change")
	}
	if api.routingCalls[2] != 1 {
		t.Fatalf("refused link tried %d times", api.routingCalls[2])
	}
	api.refuse[2] = false
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if api.routingCalls[2] != 1 {
		t.Fatal("refused link restored although never changed")
	}
}

func TestResolvedRefusalFallsBackToTheFile(t *testing.T) {
	api := tunnelAndLinks()
	api.failTunnel = true
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if d.Mode() != "file" || api.routingCalls[2] != 0 {
		t.Fatalf("mode %q, wlan0 changed %d times", d.Mode(), api.routingCalls[2])
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); got != stubResolvConf {
		t.Fatalf("resolv.conf = %q", got)
	}
}

const (
	networkA = "# Generated by NetworkManager\nnameserver 192.168.1.1\n"
	networkB = "# Generated by NetworkManager\nnameserver 10.0.0.1\n"
)

func TestFileMaintainKeepsTheLatestSystemConfiguration(t *testing.T) {
	d := testDNS(t, networkA, newFakeResolved())
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	written := readFile(t, d.resolvPath)
	if !strings.HasPrefix(written, generatedHeader) || !strings.Contains(written, "nameserver 10.64.0.1\n") {
		t.Fatalf("resolv.conf = %q", written)
	}
	if d.Maintain() {
		t.Fatal("Maintain rewrote an untouched file")
	}
	// Roaming: NetworkManager writes the new network's server.
	if err := os.WriteFile(d.resolvPath, []byte(networkB), 0o644); err != nil {
		t.Fatal(err)
	}
	if !d.Maintain() || readFile(t, d.resolvPath) != written {
		t.Fatal("Maintain did not put the VPN servers back")
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); got != networkB {
		t.Fatalf("restored %q, want the configuration written during the connection", got)
	}
	if exists(d.backupPath()) {
		t.Fatal("backup left after the restore")
	}
}

func TestFileMaintainSavesASymlinkReplacement(t *testing.T) {
	d := testDNS(t, networkA, newFakeResolved())
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "resolvconf.conf")
	if err := os.WriteFile(target, []byte(networkB), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(d.resolvPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, d.resolvPath); err != nil {
		t.Fatal(err)
	}
	if !d.Maintain() {
		t.Fatal("Maintain left the symlink")
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(d.resolvPath); err != nil || got != target {
		t.Fatalf("symlink not restored: %q, %v", got, err)
	}
}

func TestFileMaintainKeepsTheBackupWhenTheFileIsDeleted(t *testing.T) {
	d := testDNS(t, networkA, newFakeResolved())
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(d.resolvPath); err != nil {
		t.Fatal(err)
	}
	if !d.Maintain() {
		t.Fatal("Maintain did not rewrite the deleted file")
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); got != networkA {
		t.Fatalf("restored %q", got)
	}
}

func TestFileApplyRefreshesABackupOverwrittenSince(t *testing.T) {
	d := testDNS(t, networkA, newFakeResolved())
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	// A backup that was not restored, and a file the system rewrote since.
	if err := os.WriteFile(d.resolvPath, []byte(networkB), 0o644); err != nil {
		t.Fatal(err)
	}
	d2 := restarted(d, newFakeResolved())
	if err := d2.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	// Applied again over our own file: the backup stays.
	if err := d2.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if err := d2.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); got != networkB {
		t.Fatalf("restored %q", got)
	}
}

// ownFile is what a lost backup leaves behind: the VPN servers, unreachable
// without the tunnel.
const ownFile = generatedHeader + " while the VPN is connected.\nnameserver 10.64.0.1\n"

func TestFileNeverSavesItsOwnFileAsTheOriginal(t *testing.T) {
	d := testDNS(t, ownFile, newFakeResolved())
	nm := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
	d.fallbacks = []resolvFallback{
		{path: filepath.Join(t.TempDir(), "absent-stub.conf"), link: true},
		{path: nm},
	}
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	// NetworkManager's copy appears or changes while connected; the restore
	// uses it as it is at that time.
	if err := os.WriteFile(nm, []byte(networkB), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); got != networkB {
		t.Fatalf("restored %q, want NetworkManager's configuration", got)
	}
}

func TestFileWithoutAnySourceKeepsTheBackupForLater(t *testing.T) {
	d := testDNS(t, ownFile, newFakeResolved())
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if err := d.Revert(); err == nil {
		t.Fatal("restore without any source reported success")
	}
	if !exists(d.backupPath()) {
		t.Fatal("backup dropped although nothing was restored")
	}
	stub := filepath.Join(t.TempDir(), "stub-resolv.conf")
	if err := os.WriteFile(stub, []byte(stubResolvConf), 0o644); err != nil {
		t.Fatal(err)
	}
	d2 := restarted(d, newFakeResolved())
	d2.fallbacks = []resolvFallback{{path: stub, link: true}}
	if err := d2.RestoreAfterCrash(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(d.resolvPath); err != nil || got != stub {
		t.Fatalf("resolv.conf not linked to the stub: %q, %v", got, err)
	}
}

func TestFileDamagedBackupIsKeptAsideAndReplaced(t *testing.T) {
	for name, backup := range map[string]string{"truncated": `{"content":"bmFtZXNl`, "null": "null"} {
		t.Run(name, func(t *testing.T) {
			d := testDNS(t, ownFile, newFakeResolved())
			stub := filepath.Join(t.TempDir(), "stub-resolv.conf")
			if err := os.WriteFile(stub, []byte(stubResolvConf), 0o644); err != nil {
				t.Fatal(err)
			}
			d.fallbacks = []resolvFallback{{path: stub, link: true}}
			if err := os.MkdirAll(d.StateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(d.backupPath(), []byte(backup), 0o600); err != nil {
				t.Fatal(err)
			}
			err := d.RestoreAfterCrash()
			if err == nil || !strings.Contains(err.Error(), "damaged") {
				t.Fatalf("error = %v, want the damaged backup reported", err)
			}
			if got := readFile(t, d.backupPath()+".corrupt"); got != backup {
				t.Fatalf("damaged backup not kept: %q", got)
			}
			if exists(d.backupPath()) {
				t.Fatal("damaged backup still in place")
			}
			if got, err := os.Readlink(d.resolvPath); err != nil || got != stub {
				t.Fatalf("resolv.conf not linked to the stub: %q, %v", got, err)
			}
			// The next connection does not take the stub link for ours.
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			if err := d.Revert(); err != nil {
				t.Fatal(err)
			}
			if got, err := os.Readlink(d.resolvPath); err != nil || got != stub {
				t.Fatalf("stub link not restored: %q, %v", got, err)
			}
		})
	}
}

func TestFileOldBackupOfAGeneratedFileIsRegenerated(t *testing.T) {
	d := testDNS(t, ownFile, newFakeResolved())
	nm := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
	if err := os.WriteFile(nm, []byte(networkA), 0o644); err != nil {
		t.Fatal(err)
	}
	d.fallbacks = []resolvFallback{{path: nm}}
	// Written by an earlier version that saved its own file.
	if err := os.MkdirAll(d.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.saveBackup(resolvBackup{Content: []byte(ownFile)}); err != nil {
		t.Fatal(err)
	}
	if err := d.RestoreAfterCrash(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); got != networkA {
		t.Fatalf("restored %q", got)
	}
}

func TestFileRegenerationLeavesAFileRewrittenSince(t *testing.T) {
	d := testDNS(t, ownFile, newFakeResolved())
	nm := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
	if err := os.WriteFile(nm, []byte(networkA), 0o644); err != nil {
		t.Fatal(err)
	}
	d.fallbacks = []resolvFallback{{path: nm}}
	if err := d.saveBackup(resolvBackup{Regenerate: true}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.resolvPath, []byte(networkB), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := d.RestoreAfterCrash(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); got != networkB {
		t.Fatalf("resolv.conf = %q", got)
	}
}

func TestFileDamagedBackupWithoutAnySourceIsRetried(t *testing.T) {
	d := testDNS(t, ownFile, newFakeResolved())
	if err := os.MkdirAll(d.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.backupPath(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.RestoreAfterCrash(); err == nil {
		t.Fatal("restore reported success")
	}
	if !exists(d.backupPath() + ".corrupt") {
		t.Fatal("damaged backup not kept aside")
	}
	nm := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
	if err := os.WriteFile(nm, []byte(networkA), 0o644); err != nil {
		t.Fatal(err)
	}
	d2 := restarted(d, newFakeResolved())
	d2.fallbacks = []resolvFallback{{path: nm}}
	if err := d2.RestoreAfterCrash(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); got != networkA {
		t.Fatalf("restored %q", got)
	}
}

func TestResolvedDamagedLinksBackupDoesNotStopTheIsolation(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, stubResolvConf, api)
	if err := os.MkdirAll(d.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.linksPath(), []byte(`{"bootId":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if !exists(d.linksPath()+".corrupt") || !api.routing(t, 2).isolated() {
		t.Fatal("damaged links backup not set aside or wlan0 not isolated")
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := api.routing(t, 2); !got.DefaultRoute || !slices.Equal(got.Domains, wifi().Domains) {
		t.Fatalf("wlan0 not restored: %+v", got)
	}
}

func TestResolvedTransientFailureIsRetried(t *testing.T) {
	api := tunnelAndLinks()
	api.fail[2] = dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply"}
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if d.Maintain() {
		t.Fatal("Maintain reported a change that failed")
	}
	tries := api.routingCalls[2]
	if tries != 2 {
		t.Fatalf("wlan0 tried %d times, want a retry on every call", tries)
	}
	delete(api.fail, 2)
	if !d.Maintain() || !api.routing(t, 2).isolated() {
		t.Fatal("wlan0 not isolated once resolved answers again")
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := api.routing(t, 2); !got.DefaultRoute || !slices.Equal(got.Domains, wifi().Domains) {
		t.Fatalf("wlan0 not restored: %+v", got)
	}
}

func TestResolvedHalfAppliedChangeKeepsTheOriginalRouting(t *testing.T) {
	for _, retried := range []bool{true, false} {
		name := "revert"
		if retried {
			name = "retried"
		}
		t.Run(name, func(t *testing.T) {
			api := tunnelAndLinks()
			// The domains go, then the default route call fails: wlan0 shows
			// no domain and the default route, as a link configured afresh.
			api.partial[2] = true
			d := testDNS(t, stubResolvConf, api)
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			if got := api.routing(t, 2); len(got.Domains) != 0 || !got.DefaultRoute {
				t.Fatalf("wlan0 = %+v, want the half change", got)
			}
			if retried {
				// Retried while still failing, then succeeding: the values
				// saved first must survive both.
				d.Maintain()
				delete(api.partial, 2)
				if !d.Maintain() || !api.routing(t, 2).isolated() {
					t.Fatal("wlan0 not isolated on retry")
				}
			}
			// resolved answers again at the disconnect; without the retry,
			// wlan0 is still half changed then.
			delete(api.partial, 2)
			if err := d.Revert(); err != nil {
				t.Fatal(err)
			}
			if got := api.routing(t, 2); !got.DefaultRoute || !slices.Equal(got.Domains, wifi().Domains) {
				t.Fatalf("wlan0 lost its domains: %+v", got)
			}
		})
	}
}

func TestResolvedHalfAppliedChangeRestoredAfterCrash(t *testing.T) {
	api := tunnelAndLinks()
	api.partial[2] = true
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	delete(api.partial, 2)
	if err := restarted(d, api).RestoreAfterCrash(); err != nil {
		t.Fatal(err)
	}
	if got := api.routing(t, 2); !got.DefaultRoute || !slices.Equal(got.Domains, wifi().Domains) {
		t.Fatalf("wlan0 not restored after a crash: %+v", got)
	}
}

func TestResolvedReconfiguredLinkWithoutDomainsIsSavedAgain(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	// The network manager connects wlan0 to a network without any domain.
	api.byIndex[2].Domains, api.byIndex[2].DefaultRoute = nil, true
	if !d.Maintain() {
		t.Fatal("Maintain left the reconfigured link alone")
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := api.routing(t, 2); !got.DefaultRoute || len(got.Domains) != 0 {
		t.Fatalf("wlan0 must get the latest configuration back: %+v", got)
	}
}

func TestFileRevertKeepsAFileRewrittenBeforeMaintain(t *testing.T) {
	d := testDNS(t, networkA, newFakeResolved())
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	// NetworkManager writes the new network's server, and the tunnel goes
	// before Maintain has seen it.
	if err := os.WriteFile(d.resolvPath, []byte(networkB), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); got != networkB {
		t.Fatalf("restored %q, want the configuration written since", got)
	}
	if exists(d.backupPath()) {
		t.Fatal("stale backup kept")
	}
	// The next connection saves network B, not network A.
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); got != networkB {
		t.Fatalf("restored %q after a reconnection", got)
	}
}

func TestFileRestoreAfterCrashKeepsAFileRewrittenSince(t *testing.T) {
	for name, rewrite := range map[string]func(t *testing.T, path string){
		"content": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(networkB), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"symlink": func(t *testing.T, path string) {
			target := filepath.Join(t.TempDir(), "stub-resolv.conf")
			if err := os.WriteFile(target, []byte(stubResolvConf), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := testDNS(t, networkA, newFakeResolved())
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			// Crash, reboot on another network: NetworkManager writes the
			// file before fuzevpnd starts.
			rewrite(t, d.resolvPath)
			before, _, err := d.captureResolvConf()
			if err != nil {
				t.Fatal(err)
			}
			if err := restarted(d, newFakeResolved()).RestoreAfterCrash(); err != nil {
				t.Fatal(err)
			}
			after, _, err := d.captureResolvConf()
			if err != nil {
				t.Fatal(err)
			}
			if after.Symlink != before.Symlink || string(after.Content) != string(before.Content) {
				t.Fatalf("resolv.conf replaced by the stale backup: %+v", after)
			}
			if exists(d.backupPath()) {
				t.Fatal("stale backup kept")
			}
		})
	}
}
