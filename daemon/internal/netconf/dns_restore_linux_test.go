// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// linkedDNS is testDNS with resolv.conf a symbolic link to the file resolved
// writes, which it does as the real one: fakeResolved.sync.
func linkedDNS(t *testing.T, api *fakeResolved) *DNS {
	t.Helper()
	d := testDNS(t, "", api)
	api.conf = d.resolvPath
	api.uplink = filepath.Join(filepath.Dir(d.StateDir), "run", "resolv.conf")
	d.resolvedFiles = []string{api.uplink}
	if err := os.MkdirAll(filepath.Dir(api.uplink), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(d.resolvPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../run/resolv.conf", d.resolvPath); err != nil {
		t.Fatal(err)
	}
	api.byIndex[7].Servers = nil
	api.sync()
	return d
}

func write(t *testing.T, path, content string) {
	t.Helper()
	// As a program that replaces the file: a link is not followed.
	if err := os.WriteFile(path+".new", []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

// networkOnly requires the resolvers of the system to know the servers of the
// network alone.
func networkOnly(t *testing.T, d *DNS, api *fakeResolved) {
	t.Helper()
	if data, err := os.ReadFile(d.resolvPath); !errors.Is(err, os.ErrNotExist) { // some systems have none
		servers, stub := parseNameservers(data)
		if len(servers) == 0 && !stub || slices.Contains(servers, testServers[0]) {
			t.Errorf("resolv.conf names %v", servers)
		}
	}
	if slices.Contains(api.global, testServers[0]) {
		t.Errorf("resolved keeps the servers of the VPN: %v", api.global)
	}
	for _, link := range api.byIndex {
		if slices.Contains(link.Servers, testServers[0]) {
			t.Errorf("%s keeps the servers of the VPN", link.Name)
		}
	}
	if got := api.routing(t, 2); !got.DefaultRoute || !slices.Equal(got.Domains, wifi().Domains) {
		t.Errorf("wlan0 not restored: %+v", got)
	}
	if exists(d.backupPath()) || exists(d.linksPath()) || d.RestorePending() {
		t.Error("the restore is not complete")
	}
}

// A program may ask resolved whatever resolv.conf names.
func TestResolvedIsConfiguredBesideTheFile(t *testing.T) {
	api := tunnelAndLinks()
	d := testDNS(t, networkA, api)
	api.byIndex[7].Servers = nil
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if d.Mode() != "file" || !strings.Contains(readFile(t, d.resolvPath), "nameserver 10.64.0.1\n") {
		t.Fatalf("mode %q, resolv.conf %q", d.Mode(), readFile(t, d.resolvPath))
	}
	if !api.routing(t, 9).matchesTunnel(testServers) || !api.routing(t, 2).isolated() {
		t.Fatalf("resolved still uses the network: tunnel %+v, wlan0 %+v", api.routing(t, 9), api.routing(t, 2))
	}
	if d.Maintain() {
		t.Fatal("unchanged configuration rewritten")
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); got != networkA {
		t.Fatalf("restored %q", got)
	}
	networkOnly(t, d, api)
}

func TestAbsentResolvedIsNeverAsked(t *testing.T) {
	api := tunnelAndLinks()
	api.absent = true
	d := testDNS(t, stubResolvConf, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if d.Maintain() || api.calls != 0 || d.Mode() != "file" {
		t.Fatalf("mode %q, %d calls to a resolved that does not run", d.Mode(), api.calls)
	}
	// It starts during the connection.
	api.absent = false
	if !d.Maintain() || !api.routing(t, 9).matchesTunnel(testServers) || !api.routing(t, 2).isolated() {
		t.Fatal("resolved started during the connection and was not configured")
	}
	api.absent = true
	calls := api.calls
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if api.calls != calls || readFile(t, d.resolvPath) != stubResolvConf {
		t.Fatalf("%d calls at the end, resolv.conf %q", api.calls-calls, readFile(t, d.resolvPath))
	}
	// Its links wait for it, without an error.
	if d.RestorePending() || d.Maintain() || api.calls != calls {
		t.Fatal("the absence of resolved counts as a failure")
	}
	api.absent = false
	if !d.Maintain() || exists(d.linksPath()) || !slices.Equal(api.routing(t, 2).Domains, wifi().Domains) {
		t.Fatal("wlan0 not restored once resolved is back")
	}
}

func TestResolvedThatRefusedAtFirstIsAskedAgain(t *testing.T) {
	for name, content := range map[string]string{"stub": stubResolvConf, "file": networkA} {
		t.Run(name, func(t *testing.T) {
			api := tunnelAndLinks()
			api.failTunnel = true
			d := testDNS(t, content, api)
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			if d.Mode() != "file" || d.Maintain() || api.routingCalls[2] != 0 {
				t.Fatalf("mode %q, wlan0 changed %d times before the tunnel is configured", d.Mode(), api.routingCalls[2])
			}
			api.failTunnel = false
			if !d.Maintain() || !api.routing(t, 9).matchesTunnel(testServers) || !api.routing(t, 2).isolated() {
				t.Fatal("resolved answers again and still does not use the tunnel")
			}
			if err := d.Revert(); err != nil {
				t.Fatal(err)
			}
			if got := readFile(t, d.resolvPath); got != content || !slices.Equal(api.routing(t, 2).Domains, wifi().Domains) {
				t.Fatalf("restored %q, wlan0 %+v", got, api.routing(t, 2))
			}
		})
	}
}

// silentResolved runs and never answers.
type silentResolved struct{ *fakeResolved }

func (s silentResolved) setTunnel(ctx context.Context, _ int, _ []netip.Addr) error {
	s.calls++
	<-ctx.Done()
	return ctx.Err()
}

func (s silentResolved) links(ctx context.Context) ([]resolvedLink, error) {
	return nil, s.setTunnel(ctx, 0, nil)
}

func (s silentResolved) reread(ctx context.Context) error { return s.setTunnel(ctx, 0, nil) }

func (s silentResolved) revert(ctx context.Context, _ int) error { return s.setTunnel(ctx, 0, nil) }

// Each pass over resolved runs under the engine lock: one that does not
// answer is left alone for a while, during the connection and after it.
func TestSilentResolvedIsNotAskedAtEachPass(t *testing.T) {
	saved := resolvedTimeout
	resolvedTimeout = 50 * time.Millisecond
	defer func() { resolvedTimeout = saved }()
	api := tunnelAndLinks()
	d := testDNS(t, networkA, nil)
	d.resolved = silentResolved{api}
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if calls := api.calls; calls != 1 || d.Maintain() || api.calls != calls {
		t.Fatalf("%d calls during Apply, %d after a pass", calls, api.calls)
	}
	if err := d.Revert(); err == nil || !d.RestorePending() {
		t.Fatalf("restore with a silent resolved: %v", err)
	}
	if calls := api.calls; d.Maintain() || api.calls != calls {
		t.Fatal("asked again at once after a restore that ran out of time")
	}
	if got := readFile(t, d.resolvPath); got != networkA {
		t.Fatalf("resolv.conf waits for resolved: %q", got)
	}
	// It answers again.
	d.resolved, d.resolvedRetry = api, time.Time{}
	if !d.Maintain() || d.RestorePending() || exists(d.backupPath()) {
		t.Fatal("restore not completed once resolved answers")
	}
}

// resolved keeps the servers it read in the file of FuzeVPN when that file is
// replaced by a link to one of its own, by a link that leads to no file or by
// nothing.
func TestResolvedForgetsTheServersReadInTheFile(t *testing.T) {
	const ownFile = "../run/resolv.conf"
	// The links resolv.conf is at first, "" for no file.
	everywhere := []string{ownFile, "../run/none.conf", ""}
	for _, end := range []struct {
		name  string
		links []string
		run   func(t *testing.T, d *DNS, api *fakeResolved) *DNS
	}{
		{"disconnection", everywhere, func(t *testing.T, d *DNS, api *fakeResolved) *DNS {
			if err := d.Revert(); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(api.reverted, []int{9}) || api.rereads != 0 {
				t.Errorf("reverted %v, %d temporary interfaces", api.reverted, api.rereads)
			}
			return d
		}},
		{"tunnel already gone", everywhere, func(t *testing.T, d *DNS, api *fakeResolved) *DNS {
			delete(api.byIndex, 9)
			delete(api.index, "fuzevpn-wg")
			if err := d.Revert(); err != nil {
				t.Fatal(err)
			}
			if len(api.reverted) != 0 || api.rereads != 1 {
				t.Errorf("reverted %v, %d temporary interfaces", api.reverted, api.rereads)
			}
			return d
		}},
		{"crash", everywhere, func(t *testing.T, d *DNS, api *fakeResolved) *DNS {
			d = restarted(d, api)
			if err := d.RestoreAfterCrash("fuzevpn-wg", "fuzevpn-ovpn"); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(api.reverted, []int{9, 7}) || api.rereads != 0 {
				t.Errorf("reverted %v, %d temporary interfaces", api.reverted, api.rereads)
			}
			return d
		}},
		{"crash without any interface left", everywhere, func(t *testing.T, d *DNS, api *fakeResolved) *DNS {
			for name, index := range map[string]int{"fuzevpn-wg": 9, "fuzevpn-ovpn": 7} {
				delete(api.byIndex, index)
				delete(api.index, name)
			}
			d = restarted(d, api)
			if err := d.RestoreAfterCrash("fuzevpn-wg", "fuzevpn-ovpn"); err != nil {
				t.Fatal(err)
			}
			if len(api.reverted) != 0 || api.rereads != 1 {
				t.Errorf("reverted %v, %d temporary interfaces", api.reverted, api.rereads)
			}
			return d
		}},
		{"link put back by another program", []string{ownFile}, func(t *testing.T, d *DNS, api *fakeResolved) *DNS {
			if err := os.Remove(d.resolvPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(api.uplink, d.resolvPath); err != nil {
				t.Fatal(err)
			}
			if err := d.Revert(); err != nil {
				t.Fatal(err)
			}
			return d
		}},
		{"resolved silent at first", everywhere, func(t *testing.T, d *DNS, api *fakeResolved) *DNS {
			api.failReread = context.DeadlineExceeded
			if err := d.Revert(); err == nil || !d.RestorePending() {
				t.Fatalf("servers kept by resolved not reported: %v", err)
			}
			if data, err := os.ReadFile(d.resolvPath); err == nil && isGenerated(data) {
				t.Error("resolv.conf waits for resolved")
			}
			api.failReread = nil
			delete(api.byIndex, 9) // the engine removes the tunnel
			delete(api.index, "fuzevpn-wg")
			if !d.Maintain() || api.rereads != 1 {
				t.Error("not tried again")
			}
			return d
		}},
		{"lost backup", []string{ownFile}, func(t *testing.T, d *DNS, api *fakeResolved) *DNS {
			if err := os.Remove(d.backupPath()); err != nil {
				t.Fatal(err)
			}
			d.fallbacks = []resolvFallback{{path: api.uplink, link: true}}
			if err := d.Revert(); err != nil {
				t.Fatal(err)
			}
			return d
		}},
	} {
		for _, link := range end.links {
			t.Run(fmt.Sprintf("%s, link %q", end.name, link), func(t *testing.T) {
				api := tunnelAndLinks()
				d := linkedDNS(t, api)
				if link != ownFile {
					if err := os.Remove(d.resolvPath); err != nil {
						t.Fatal(err)
					}
				}
				if link != ownFile && link != "" {
					if err := os.Symlink(link, d.resolvPath); err != nil {
						t.Fatal(err)
					}
				}
				if err := d.Apply("fuzevpn-wg", testServers); err != nil {
					t.Fatal(err)
				}
				api.sync() // any event of the network
				if !slices.Equal(api.global, testServers) {
					t.Fatalf("resolved read %v in the file of FuzeVPN: this test proves nothing", api.global)
				}
				d = end.run(t, d, api)
				networkOnly(t, d, api)
				got, err := os.Readlink(d.resolvPath)
				if link == "" && !errors.Is(err, os.ErrNotExist) || link != "" && filepath.Base(got) != filepath.Base(link) {
					t.Errorf("resolv.conf leads to %q (%v), want %q", got, err, link)
				}
				if exists(d.resolvPath + ".fuzevpn-restore") {
					t.Error("temporary link left")
				}
			})
		}
	}
}

// The same when the file and the backup are both lost: what was there before is
// unknown, and no file is written.
func TestResolvedForgetsTheServersOfALostFile(t *testing.T) {
	api := tunnelAndLinks()
	d := linkedDNS(t, api)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	api.sync()
	write(t, d.backupPath(), "{")
	if err := os.Remove(d.resolvPath); err != nil {
		t.Fatal(err)
	}
	if err := d.Revert(); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("damaged backup not reported: %v", err)
	}
	networkOnly(t, d, api)
	if exists(d.resolvPath) {
		t.Error("a resolv.conf was made up")
	}
}

// The service may be killed while resolved reads the empty file: the link must
// be known to the next run, also when another program had just written it.
func TestCrashDuringTheRestoreKeepsTheConfiguration(t *testing.T) {
	for _, relinked := range []bool{false, true} {
		api := tunnelAndLinks()
		d := linkedDNS(t, api)
		if relinked {
			write(t, d.resolvPath, networkA)
		}
		if err := d.Apply("fuzevpn-wg", testServers); err != nil {
			t.Fatal(err)
		}
		if relinked {
			if err := os.Remove(d.resolvPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(api.uplink, d.resolvPath); err != nil {
				t.Fatal(err)
			}
		}
		d.resolved = dyingResolved{api}
		func() {
			defer func() { _ = recover() }()
			_ = d.Revert()
		}()
		if data := readFile(t, d.resolvPath); !isGenerated([]byte(data)) || strings.Contains(data, "nameserver") {
			t.Fatalf("resolv.conf while resolved reads it: %q", data)
		}
		d = restarted(d, api)
		if err := d.RestoreAfterCrash("fuzevpn-wg"); err != nil {
			t.Fatal(err)
		}
		networkOnly(t, d, api)
		if _, err := os.Readlink(d.resolvPath); err != nil {
			t.Fatal(err)
		}
	}
}

// dyingResolved ends the service during its call.
type dyingResolved struct{ *fakeResolved }

func (dyingResolved) revert(context.Context, int) error { panic("killed") }

// Without anything of FuzeVPN in place, the start of the service and an
// extra disconnection ask resolved nothing.
func TestRestoreWithoutAnythingToRestore(t *testing.T) {
	api := newFakeResolved(wifi())
	d := testDNS(t, stubResolvConf, api)
	if err := d.RestoreAfterCrash("fuzevpn-wg", "fuzevpn-ovpn"); err != nil {
		t.Fatal(err)
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if d.Maintain() || api.calls != 0 || readFile(t, d.resolvPath) != stubResolvConf {
		t.Fatalf("%d calls to resolved", api.calls)
	}
}

// A restore that fails at the disconnection is tried again without another
// request, and reported meanwhile.
func TestFailedRestoreIsTriedAgain(t *testing.T) {
	t.Run("links", func(t *testing.T) {
		for _, crashed := range []bool{false, true} {
			api := tunnelAndLinks()
			api.byIndex[7].Servers = nil
			d := testDNS(t, stubResolvConf, api)
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			api.fail[2] = dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply"}
			var err error
			if crashed {
				d = restarted(d, api)
				err = d.RestoreAfterCrash("fuzevpn-wg")
			} else {
				err = d.Revert()
			}
			if err == nil || !d.RestorePending() {
				t.Fatalf("failure not reported: %v", err)
			}
			if d.Maintain() || !d.RestorePending() {
				t.Fatal("reported as restored while resolved refuses")
			}
			tries := api.routingCalls[2]
			if d.Maintain() || api.routingCalls[2] != tries {
				t.Fatal("tried at every pass")
			}
			delete(api.fail, 2)
			d.resolvedRetry = time.Time{}
			if !d.Maintain() {
				t.Fatal("not restored once resolved accepts")
			}
			networkOnly(t, d, api)
		}
	})
	t.Run("file", func(t *testing.T) {
		d := testDNS(t, networkA, newFakeResolved(wifi()))
		if err := d.Apply("fuzevpn-wg", testServers); err != nil {
			t.Fatal(err)
		}
		// Nothing can be written beside the file.
		etc := filepath.Dir(d.resolvPath)
		if err := os.Rename(etc, etc+".away"); err != nil {
			t.Fatal(err)
		}
		if err := d.Revert(); err == nil || !d.RestorePending() {
			t.Fatalf("failure not reported: %v", err)
		}
		if err := os.Rename(etc+".away", etc); err != nil {
			t.Fatal(err)
		}
		if !d.Maintain() || d.RestorePending() || readFile(t, d.resolvPath) != networkA {
			t.Fatalf("resolv.conf still %q", readFile(t, d.resolvPath))
		}
		// A new connection starts from there.
		if err := d.Apply("fuzevpn-wg", testServers); err != nil {
			t.Fatal(err)
		}
		if err := d.Revert(); err != nil || readFile(t, d.resolvPath) != networkA {
			t.Fatalf("%v, resolv.conf %q", err, readFile(t, d.resolvPath))
		}
	})
}

func TestLostBackupIsRebuilt(t *testing.T) {
	for _, crashed := range []bool{false, true} {
		for _, source := range []bool{true, false} {
			d := testDNS(t, networkA, newFakeResolved())
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(d.backupPath()); err != nil {
				t.Fatal(err)
			}
			copied := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
			d.fallbacks = []resolvFallback{{path: copied}}
			if source {
				write(t, copied, networkB)
			}
			var err error
			if crashed {
				d = restarted(d, newFakeResolved())
				err = d.RestoreAfterCrash()
			} else {
				err = d.Revert()
			}
			if !source {
				if err == nil || !d.RestorePending() || !exists(d.backupPath()) {
					t.Fatalf("crashed %t: the servers of the VPN stay without an error (%v)", crashed, err)
				}
				write(t, copied, networkB)
				if !d.Maintain() {
					t.Fatal("not rebuilt once a source exists")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if got := readFile(t, d.resolvPath); got != networkB || exists(d.backupPath()) {
				t.Fatalf("crashed %t: resolv.conf = %q", crashed, got)
			}
		}
	}
	// Lost or damaged, the backup is replaced by the same source.
	for name, lose := range map[string]func(path string) error{
		"lost":    os.Remove,
		"damaged": func(path string) error { return os.WriteFile(path, []byte("{"), 0o600) },
	} {
		for _, again := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, connected again %t", name, again), func(t *testing.T) {
				d := testDNS(t, networkA, newFakeResolved())
				if err := d.Apply("fuzevpn-wg", testServers); err != nil {
					t.Fatal(err)
				}
				if err := lose(d.backupPath()); err != nil {
					t.Fatal(err)
				}
				stub, copied := filepath.Join(t.TempDir(), "stub-resolv.conf"), filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
				write(t, stub, stubResolvConf)
				write(t, copied, networkManagerHeader+"\n"+stubResolvConf)
				d.fallbacks = []resolvFallback{{path: stub, link: true}, {path: copied}}
				if again {
					if err := d.Apply("fuzevpn-wg", testServers); err != nil {
						t.Fatal(err)
					}
				}
				if err := d.Revert(); err != nil && name == "lost" || d.RestorePending() {
					t.Fatalf("not restored: %v", err)
				}
				if got, err := os.Readlink(d.resolvPath); err != nil || got != stub {
					t.Fatalf("resolv.conf not linked to the stub: %q, %v", readFile(t, d.resolvPath), err)
				}
			})
		}
	}
}

const (
	vpncFile      = "#@VPNC_GENERATED@ -- this file is generated by vpnc\n# and will be overwritten by vpnc\nnameserver 10.20.0.53\nsearch corp\n"
	tailscaleFile = "# resolv.conf(5) file generated by tailscale\n# DO NOT EDIT THIS FILE BY HAND -- CHANGES WILL BE OVERWRITTEN\n\nnameserver 100.100.100.100\n"
	// staticFile is written by hand: NetworkManager does not take care of it.
	staticFile = "# kept by the administrator\nnameserver 192.168.1.53\n"
	// offlineFile is the copy of NetworkManager without any DNS server.
	offlineFile = "# Generated by NetworkManager\nsearch lan\n"
)

// stubRoutes makes route the only answer about the way to a server.
func stubRoutes(t *testing.T, route func() (outsideRoute, error)) {
	t.Helper()
	saved := routeOutside
	t.Cleanup(func() { routeOutside = saved })
	routeOutside = func(netip.Addr) (outsideRoute, error) { return route() }
}

// throughVPN is the way to the servers of another VPN while up is set.
func throughVPN(up *bool) func() (outsideRoute, error) {
	return func() (outsideRoute, error) {
		if *up {
			return outsideRoute{name: "tun9", tunnel: true, bits: 32}, nil
		}
		return outsideRoute{name: "eth0"}, nil
	}
}

// Another VPN that writes resolv.conf itself does not put the previous file
// back when it stops during the connection.
func TestFileOfAVPNThatIsGoneIsNotRestored(t *testing.T) {
	for _, c := range []struct {
		name string
		// before is the file at the connection, during those written later.
		before string
		during []string
		// copied is the file of NetworkManager at the end.
		copied string
		stays  bool
		want   string
	}{
		{"started during the connection", networkA, []string{vpncFile}, "", false, networkA},
		{"rewritten several times", networkA, []string{vpncFile, vpncFile + "# again\n"}, "", false, networkA},
		{"two of them", networkA, []string{tailscaleFile, vpncFile}, "", false, networkA},
		{"another network since", networkA, []string{vpncFile}, networkB, false, networkB},
		{"started before the connection", tailscaleFile, nil, networkB, false, networkB},
		{"still there", vpncFile, nil, networkB, true, vpncFile},
		{"started during the connection and still there", networkA, []string{tailscaleFile}, networkB, true, tailscaleFile},
		{"network written after it", networkA, []string{vpncFile, networkB}, "", false, networkB},
		{"file NetworkManager does not write", staticFile, []string{vpncFile}, networkB, false, staticFile},
		{"file NetworkManager does not write, offline", staticFile, []string{tailscaleFile}, offlineFile, false, staticFile},
		{"copy without a server", networkA, []string{vpncFile}, offlineFile, false, networkA},
	} {
		for _, crashed := range []bool{false, true} {
			t.Run(c.name, func(t *testing.T) {
				up := true
				stubRoutes(t, throughVPN(&up))
				d := testDNS(t, c.before, newFakeResolved())
				copied := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
				d.fallbacks = []resolvFallback{{path: filepath.Join(t.TempDir(), "none"), link: true}, {path: copied}}
				if err := d.Apply("fuzevpn-wg", testServers); err != nil {
					t.Fatal(err)
				}
				for _, content := range c.during {
					write(t, d.resolvPath, content)
					if !d.Maintain() {
						t.Fatal("the servers of the VPN not put back")
					}
				}
				up = c.stays
				if c.copied != "" {
					write(t, copied, c.copied)
				}
				var err error
				if crashed {
					d = restarted(d, newFakeResolved())
					err = d.RestoreAfterCrash()
				} else {
					err = d.Revert()
				}
				if err != nil {
					t.Fatal(err)
				}
				if got := readFile(t, d.resolvPath); got != c.want {
					t.Fatalf("restored %q, want %q", got, c.want)
				}
			})
		}
	}
	for _, gone := range []bool{false, true} {
		t.Run(fmt.Sprintf("link of the network, gone %t", gone), func(t *testing.T) {
			up := true
			stubRoutes(t, throughVPN(&up))
			d := testDNS(t, networkA, newFakeResolved())
			target := filepath.Join(t.TempDir(), "resolvconf.conf")
			write(t, target, networkA)
			copied := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
			write(t, copied, networkB)
			d.fallbacks = []resolvFallback{{path: copied}}
			if err := os.Remove(d.resolvPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, d.resolvPath); err != nil {
				t.Fatal(err)
			}
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			write(t, d.resolvPath, vpncFile)
			d.Maintain()
			up = false
			if gone {
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.Revert(); err != nil {
				t.Fatal(err)
			}
			got, err := os.Readlink(d.resolvPath)
			if !gone && (err != nil || got != target) {
				t.Fatalf("link of the network not restored: %q, %v", got, err)
			}
			if gone && readFile(t, d.resolvPath) != networkB {
				t.Fatalf("a link that leads nowhere restored: %q", got)
			}
		})
	}
}

// The other VPN was there before the connection and stops during it: what the
// network had is not known, and comes from the first source of the system, as
// for a lost backup. Without any, the service keeps trying.
func TestFileOfAVPNThatIsGoneWithoutANetworkKnown(t *testing.T) {
	for name, content := range map[string]string{"vpnc": vpncFile, "Tailscale": tailscaleFile} {
		for _, crashed := range []bool{false, true} {
			// connected returns the state after the end of the other VPN, with
			// a stub and a copy of NetworkManager to come.
			connected := func(t *testing.T) (d *DNS, up *bool, stub, copied string) {
				up = new(bool)
				*up = true
				stubRoutes(t, throughVPN(up))
				d = testDNS(t, content, newFakeResolved())
				stub, copied = filepath.Join(t.TempDir(), "stub-resolv.conf"), filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
				d.fallbacks = []resolvFallback{{path: stub, link: true}, {path: copied}}
				if err := d.Apply("fuzevpn-wg", testServers); err != nil {
					t.Fatal(err)
				}
				*up = false
				if crashed {
					d = restarted(d, newFakeResolved())
				}
				return d, up, stub, copied
			}
			end := func(d *DNS) error {
				if crashed {
					return d.RestoreAfterCrash()
				}
				return d.Revert()
			}
			title := fmt.Sprintf("%s, crashed %t, ", name, crashed)
			t.Run(title+"first source", func(t *testing.T) {
				d, _, stub, copied := connected(t)
				write(t, stub, stubResolvConf)
				write(t, copied, networkManagerHeader+"\n"+stubResolvConf)
				if err := end(d); err != nil || d.RestorePending() || exists(d.backupPath()) {
					t.Fatalf("not restored: %v", err)
				}
				if got, err := os.Readlink(d.resolvPath); err != nil || got != stub {
					t.Fatalf("resolv.conf not linked to the stub: %q, %v", readFile(t, d.resolvPath), err)
				}
			})
			t.Run(title+"a source later", func(t *testing.T) {
				d, _, _, copied := connected(t)
				if err := end(d); err == nil || !d.RestorePending() || !exists(d.backupPath()) {
					t.Fatalf("a file whose server does not answer restored without an error: %v, %q", err, readFile(t, d.resolvPath))
				}
				write(t, copied, networkB)
				if !d.Maintain() || d.RestorePending() || readFile(t, d.resolvPath) != networkB || exists(d.backupPath()) {
					t.Fatalf("not rebuilt once a source exists: %q", readFile(t, d.resolvPath))
				}
			})
			t.Run(title+"the other VPN back", func(t *testing.T) {
				d, up, _, _ := connected(t)
				if err := end(d); err == nil {
					t.Fatal("restored without a source")
				}
				*up = true
				if !d.Maintain() || d.RestorePending() || readFile(t, d.resolvPath) != content {
					t.Fatalf("the file of the VPN that runs again not restored: %q", readFile(t, d.resolvPath))
				}
			})
		}
	}
	// No tunnel led to its server at the connection: the computer had this file
	// and nothing better is known.
	stubRoutes(t, func() (outsideRoute, error) { return outsideRoute{name: "eth0"}, nil })
	d := testDNS(t, vpncFile, newFakeResolved())
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if err := d.Revert(); err != nil || d.RestorePending() || readFile(t, d.resolvPath) != vpncFile {
		t.Fatalf("the file the computer had not restored: %v, %q", err, readFile(t, d.resolvPath))
	}
}

// Each VPN program keeps the file it replaced until it stops, and that is the
// configuration of the network when it was there before the connection.
func TestCopyKeptByAnotherVPNGivesTheNetworkBack(t *testing.T) {
	const (
		vpncCopy      = "var/run/vpnc/resolv.conf-backup"
		tailscaleCopy = "etc/resolv.pre-tailscale-backup.conf"
	)
	for _, c := range []struct {
		name, file string
		// copies are the files left, the oldest first.
		copies [][2]string
		want   string
	}{
		{"vpnc", vpncFile, [][2]string{{vpncCopy + ".4242", staticFile}}, staticFile},
		{"former vpnc", vpncFile, [][2]string{{vpncCopy, staticFile}}, staticFile},
		{"vpnc, one killed before", vpncFile, [][2]string{{vpncCopy + ".900", networkA}, {vpncCopy + ".12", staticFile}}, staticFile},
		{"vpnc, one killed before, higher number", vpncFile, [][2]string{{vpncCopy + ".12", networkA}, {vpncCopy + ".900", staticFile}}, staticFile},
		{"vpnc, killed during the other", vpncFile, [][2]string{{vpncCopy + ".12", staticFile}, {vpncCopy + ".900", vpncFile}}, staticFile},
		{"Tailscale", tailscaleFile, [][2]string{{tailscaleCopy, staticFile}}, staticFile},
		{"file of NetworkManager", tailscaleFile, [][2]string{{tailscaleCopy, networkManagerHeader + "\n" + networkA}}, networkB},
		{"copy of another program", tailscaleFile, [][2]string{{vpncCopy + ".12", staticFile}}, networkB},
		{"copy of the file of FuzeVPN", tailscaleFile, [][2]string{{tailscaleCopy, ownFile}}, networkB},
	} {
		for _, outlives := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, outlives the connection %t", c.name, outlives), func(t *testing.T) {
				up := true
				stubRoutes(t, throughVPN(&up))
				d := testDNS(t, c.file, newFakeResolved())
				copied := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
				write(t, copied, networkB)
				d.fallbacks = []resolvFallback{{path: copied}}
				for i, file := range c.copies {
					path := filepath.Join(d.copiesRoot, file[0])
					if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
						t.Fatal(err)
					}
					write(t, path, file[1])
					written := time.Now().Add(time.Duration(i-len(c.copies)) * time.Hour)
					if err := os.Chtimes(path, written, written); err != nil {
						t.Fatal(err)
					}
				}
				if err := d.Apply("fuzevpn-wg", testServers); err != nil {
					t.Fatal(err)
				}
				ours := readFile(t, d.resolvPath)
				stop := func() {
					up = false
					for _, file := range c.copies {
						if err := os.Remove(filepath.Join(d.copiesRoot, file[0])); err != nil {
							t.Fatal(err)
						}
					}
				}
				if !outlives {
					stop()
				}
				if err := d.Revert(); err != nil {
					t.Fatal(err)
				}
				if outlives {
					if got := readFile(t, d.resolvPath); got != c.file || d.Maintain() {
						t.Fatalf("the file of the VPN still running not left alone: %q", got)
					}
					// It had saved the file of FuzeVPN again meanwhile.
					stop()
					write(t, d.resolvPath, ours)
					if !d.Maintain() {
						t.Fatal("the file of FuzeVPN not replaced")
					}
				}
				if got := readFile(t, d.resolvPath); got != c.want || d.RestorePending() {
					t.Fatalf("resolv.conf = %q, want %q", got, c.want)
				}
			})
		}
	}
	// Tailscale moves the file, which may be a link.
	t.Run("link", func(t *testing.T) {
		up := true
		stubRoutes(t, throughVPN(&up))
		d := testDNS(t, tailscaleFile, newFakeResolved())
		write(t, filepath.Join(d.copiesRoot, "network.conf"), networkA)
		if err := os.Symlink("../network.conf", filepath.Join(d.copiesRoot, tailscaleCopy)); err != nil {
			t.Fatal(err)
		}
		if err := d.Apply("fuzevpn-wg", testServers); err != nil {
			t.Fatal(err)
		}
		up = false
		if err := d.Revert(); err != nil {
			t.Fatal(err)
		}
		if got, err := os.Readlink(d.resolvPath); err != nil || got != "../network.conf" || readFile(t, d.resolvPath) != networkA {
			t.Fatalf("link of the network not restored: %q, %v", got, err)
		}
	})
}

// vpnc-script writes through a symbolic link: the file the link leads to then
// names the servers of that VPN, which cannot put it back once FuzeVPN has
// replaced the link.
func TestFileAnotherVPNWroteThroughALink(t *testing.T) {
	for _, c := range []struct {
		name string
		// up is set while the other VPN runs, copied when it kept the file it
		// replaced, written when the program the file belongs to wrote it since,
		// resolved when that program is systemd-resolved.
		up, copied, written, resolved bool
		// link is set when the link must come back, else want is the content.
		link    bool
		want    string
		pending bool
	}{
		{name: "still there", up: true, copied: true, link: true, want: vpncFile},
		{name: "gone", copied: true, want: staticFile},
		{name: "gone, network unknown", pending: true},
		{name: "gone, file written since", copied: true, written: true, link: true, want: networkB},
		{name: "gone, network unknown, file written since", written: true, link: true, want: networkB},
		{name: "gone, file of systemd-resolved", copied: true, resolved: true, link: true, want: vpncFile},
	} {
		t.Run(c.name, func(t *testing.T) {
			up := true
			stubRoutes(t, throughVPN(&up))
			d := testDNS(t, networkA, newFakeResolved())
			target := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
			write(t, target, vpncFile)
			if err := os.Remove(d.resolvPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, d.resolvPath); err != nil {
				t.Fatal(err)
			}
			d.fallbacks = []resolvFallback{{path: target}, {path: target, link: true}}
			d.resolvedFiles = []string{filepath.Join(t.TempDir(), "none")}
			if c.resolved {
				d.resolvedFiles = []string{target}
			}
			if c.copied {
				kept := filepath.Join(d.copiesRoot, "var/run/vpnc")
				if err := os.MkdirAll(kept, 0o755); err != nil {
					t.Fatal(err)
				}
				write(t, filepath.Join(kept, "resolv.conf-backup.12"), staticFile)
			}
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			up = c.up
			if c.written {
				write(t, target, networkB)
			}
			err := d.Revert()
			if c.pending {
				if err == nil || !d.RestorePending() {
					t.Fatalf("restored without a source: %q", readFile(t, d.resolvPath))
				}
				write(t, target, networkB)
				c.link, c.want = true, networkB
				if !d.Maintain() || d.RestorePending() {
					t.Fatal("not restored once the file is written again")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			got, _ := os.Readlink(d.resolvPath)
			if (got == target) != c.link || readFile(t, d.resolvPath) != c.want {
				t.Fatalf("link %q, content %q, want link %t, %q", got, readFile(t, d.resolvPath), c.link, c.want)
			}
			if d.Maintain() || exists(d.networkPath()) != c.up {
				t.Fatal("the configuration of the network not kept as long as the other VPN runs, and no longer")
			}
		})
	}
}

// The file of another VPN is given up only when its server certainly does not
// answer any more.
func TestFileOfAnotherVPNIsKeptWhileItsServerAnswers(t *testing.T) {
	const (
		publicFile = "# resolv.conf(5) file generated by tailscale\nnameserver 9.9.9.9\n"
		lanFile    = "# resolv.conf(5) file generated by tailscale\nnameserver 192.168.1.53\n"
		ownFile    = "# resolv.conf(5) file generated by tailscale\nnameserver fd7a:115c:a1e0::53\n"
		stubFile   = "# resolv.conf(5) file generated by tailscale\nnameserver 127.0.0.1\n"
	)
	vpn := outsideRoute{name: "tailscale0", tunnel: true, bits: 32}
	wifi, cable := outsideRoute{name: "wlan0"}, outsideRoute{name: "eth0"}
	unread := errors.New("interrupted")
	for _, c := range []struct {
		name, content string
		saved, end    outsideRoute
		err           error
		kept          bool
	}{
		{"already stopped at the connection", tailscaleFile, wifi, wifi, nil, false},
		{"already stopped at the connection, IPv6", ownFile, wifi, wifi, nil, false},
		{"route not there yet at the connection", tailscaleFile, wifi, vpn, nil, true},
		{"route of everything not there yet at the connection", vpncFile, wifi, outsideRoute{name: "tun9", tunnel: true}, nil, true},
		{"route not there yet at the connection, then stopped", tailscaleFile, wifi, cable, nil, false},
		{"another tunnel now", tailscaleFile, vpn, outsideRoute{name: "tun9", tunnel: true}, nil, false},
		{"no route any more", tailscaleFile, vpn, outsideRoute{}, nil, false},
		{"routes unread", tailscaleFile, vpn, outsideRoute{}, unread, true},
		{"never a tunnel, no network", tailscaleFile, wifi, outsideRoute{}, nil, true},
		{"public server", publicFile, wifi, cable, nil, true},
		{"public server through the tunnel, then stopped", publicFile, vpn, cable, nil, false},
		{"server of the local network", lanFile, outsideRoute{name: "wlan0", bits: 24}, outsideRoute{name: "eth0", bits: 24}, nil, true},
		{"local server", stubFile, wifi, cable, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			route, err := c.saved, error(nil)
			stubRoutes(t, func() (outsideRoute, error) { return route, err })
			d := testDNS(t, c.content, newFakeResolved())
			copied := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
			write(t, copied, networkB)
			d.fallbacks = []resolvFallback{{path: copied}}
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			route, err = c.end, c.err
			if err := d.Revert(); err != nil {
				t.Fatal(err)
			}
			want := networkB
			if c.kept {
				want = c.content
			}
			if got := readFile(t, d.resolvPath); got != want {
				t.Fatalf("restored %q, want %q", got, want)
			}
		})
	}
}

// The other VPN saved the file of FuzeVPN when it started during the
// connection, and puts it back when it stops after it: the servers of a tunnel
// that is gone. The next check replaces them with those of the network, and
// then leaves the file alone. With that VPN there before the connection, the
// configuration of the network is not known until the system provides it.
func TestFileOfFuzeVPNThatCameBackIsReplaced(t *testing.T) {
	up := true
	stubRoutes(t, throughVPN(&up))
	for source, before := range map[string]string{"at once": networkA, "later": vpncFile} {
		t.Run("a source "+source, func(t *testing.T) {
			d := testDNS(t, before, newFakeResolved())
			copied := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
			d.fallbacks = []resolvFallback{{path: copied}}
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			ours := readFile(t, d.resolvPath)
			write(t, d.resolvPath, vpncFile)
			if !d.Maintain() {
				t.Fatal("the servers of the VPN not put back")
			}
			if err := d.Revert(); err != nil {
				t.Fatal(err)
			}
			if got := readFile(t, d.resolvPath); got != vpncFile || d.Maintain() {
				t.Fatalf("the file of the VPN still running not left alone: %q", got)
			}
			write(t, d.resolvPath, ours)
			if source == "later" {
				write(t, copied, offlineFile)
				if d.Maintain() || !d.RestorePending() || readFile(t, d.resolvPath) != ours {
					t.Fatalf("without a source: pending %v, %q", d.RestorePending(), readFile(t, d.resolvPath))
				}
				if d.Maintain() || !time.Now().Before(d.resolvedRetry) {
					t.Fatal("no pause between two attempts")
				}
				d.resolvedRetry = time.Time{}
			}
			write(t, copied, networkB)
			if !d.Maintain() || d.RestorePending() {
				t.Fatalf("not replaced, pending %v", d.RestorePending())
			}
			if got := readFile(t, d.resolvPath); got != networkB {
				t.Fatalf("resolv.conf = %q, want the one of the network", got)
			}
			if exists(d.backupPath()) {
				t.Fatal("a backup is left")
			}
			write(t, copied, networkA)
			if d.Maintain() || readFile(t, d.resolvPath) != networkB {
				t.Fatal("the file of the network rewritten")
			}
		})
	}
	// Several sources: the first one, as for a lost backup.
	for _, crashed := range []bool{false, true} {
		t.Run(fmt.Sprintf("the first source, service restarted %t", crashed), func(t *testing.T) {
			d := testDNS(t, ownFile, newFakeResolved())
			stub, copied := filepath.Join(t.TempDir(), "stub-resolv.conf"), filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
			write(t, stub, stubResolvConf)
			write(t, copied, networkA)
			d.fallbacks = []resolvFallback{{path: stub, link: true}, {path: copied}}
			if crashed {
				if err := d.RestoreAfterCrash(); err != nil {
					t.Fatal(err)
				}
			} else if !d.Maintain() {
				t.Fatal("not replaced")
			}
			if got, err := os.Readlink(d.resolvPath); err != nil || got != stub || d.RestorePending() {
				t.Fatalf("resolv.conf not linked to the stub: %q, %v, pending %v", readFile(t, d.resolvPath), err, d.RestorePending())
			}
		})
	}
}

// Until the other VPN stops, the configuration the network had before the
// connection is kept, whatever happens meanwhile: nothing else may name the
// servers of the network.
func TestConfigurationOfTheNetworkOutlivesTheBackup(t *testing.T) {
	putBack := func(t *testing.T, d *DNS, ours string) { write(t, d.resolvPath, ours) }
	for name, run := range map[string]func(t *testing.T, d *DNS, ours string, up *bool) *DNS{
		"checked": func(t *testing.T, d *DNS, ours string, _ *bool) *DNS {
			putBack(t, d, ours)
			if !d.Maintain() {
				t.Error("not replaced")
			}
			return d
		},
		"service restarted": func(t *testing.T, d *DNS, ours string, _ *bool) *DNS {
			putBack(t, d, ours)
			d = restarted(d, newFakeResolved())
			if err := d.RestoreAfterCrash("fuzevpn-wg"); err != nil {
				t.Error(err)
			}
			return d
		},
		"connected again meanwhile": func(t *testing.T, d *DNS, _ string, up *bool) *DNS {
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			*up = false
			if err := d.Revert(); err != nil {
				t.Error(err)
			}
			return d
		},
		"connected and disconnected again meanwhile": func(t *testing.T, d *DNS, ours string, _ *bool) *DNS {
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			if err := d.Revert(); err != nil {
				t.Error(err)
			}
			if got := readFile(t, d.resolvPath); got != vpncFile {
				t.Errorf("the file of the VPN still running became %q", got)
			}
			putBack(t, d, ours)
			d.Maintain()
			return d
		},
		"connected again before the check": func(t *testing.T, d *DNS, ours string, _ *bool) *DNS {
			putBack(t, d, ours)
			if err := d.Apply("fuzevpn-wg", testServers); err != nil {
				t.Fatal(err)
			}
			if err := d.Revert(); err != nil {
				t.Error(err)
			}
			return d
		},
	} {
		for _, during := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, file read during the connection %t", name, during), func(t *testing.T) {
				up := true
				stubRoutes(t, throughVPN(&up))
				d := testDNS(t, staticFile, newFakeResolved())
				copied := filepath.Join(t.TempDir(), "NetworkManager-resolv.conf")
				write(t, copied, offlineFile)
				d.fallbacks = []resolvFallback{{path: copied}}
				if err := d.Apply("fuzevpn-wg", testServers); err != nil {
					t.Fatal(err)
				}
				ours := readFile(t, d.resolvPath)
				write(t, d.resolvPath, vpncFile)
				if during && !d.Maintain() {
					t.Fatal("the servers of the VPN not put back")
				}
				if err := d.Revert(); err != nil {
					t.Fatal(err)
				}
				if got := readFile(t, d.resolvPath); got != vpncFile || d.Maintain() || d.RestorePending() {
					t.Fatalf("the file of the VPN still running not left alone: %q", got)
				}
				d = run(t, d, ours, &up)
				if got := readFile(t, d.resolvPath); got != staticFile || d.RestorePending() {
					t.Fatalf("resolv.conf = %q, pending %v, want the one of the network", got, d.RestorePending())
				}
				if d.Maintain() || exists(d.backupPath()) || exists(d.networkPath()) {
					t.Error("something is left to restore")
				}
			})
		}
	}
	// The other VPN gives the network its file back itself: what was kept
	// would only get old.
	up := true
	stubRoutes(t, throughVPN(&up))
	d := testDNS(t, staticFile, newFakeResolved())
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	write(t, d.resolvPath, vpncFile)
	if err := d.Revert(); err != nil || !exists(d.networkPath()) {
		t.Fatalf("the configuration of the network not kept: %v", err)
	}
	write(t, d.resolvPath, staticFile)
	if d.Maintain() || exists(d.networkPath()) || readFile(t, d.resolvPath) != staticFile {
		t.Error("kept once the network has its file back")
	}
}

// A file that cannot be replaced fails the connection, and its end puts
// resolved back.
func TestApplyFailureOfTheFileIsUndone(t *testing.T) {
	api := tunnelAndLinks()
	api.byIndex[7].Servers = nil
	d := testDNS(t, networkA, api)
	etc := filepath.Dir(d.resolvPath)
	if err := os.Rename(etc, etc+".away"); err != nil {
		t.Fatal(err)
	}
	if err := d.Apply("fuzevpn-wg", testServers); err == nil {
		t.Fatal("the servers of the VPN are not in the file")
	}
	if d.Interface() != "fuzevpn-wg" {
		t.Fatalf("interface %q: nothing would undo what resolved took", d.Interface())
	}
	if err := os.Rename(etc+".away", etc); err != nil {
		t.Fatal(err)
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	networkOnly(t, d, api)
	if d.Interface() != "" || errors.Is(d.restoreErr, os.ErrNotExist) {
		t.Fatalf("interface %q, %v", d.Interface(), d.restoreErr)
	}
}
