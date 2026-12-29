// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus"
	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus/bustest"
)

// resolvedService is a systemd-resolved on a test bus, for the messages the
// real calls exchange.
type resolvedService struct {
	mu sync.Mutex
	// properties of the Link object of each index, and the error of a method.
	links  map[int32]map[string]dbus.Variant
	errors map[string]string
	calls  []string
	// late is how many calls come before resolved knows the link they name.
	late int
	// gone makes a link disappear between GetLink and the read of its
	// properties.
	gone map[int32]bool
}

func (s *resolvedService) call(method string, args ...any) *dbus.Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, strings.TrimSpace(fmt.Sprintln(append([]any{method}, args...)...)))
	if s.late > 0 {
		s.late--
		return &dbus.Error{Name: "org.freedesktop.resolve1.NoSuchLink"}
	}
	if name := s.errors[method]; name != "" {
		return &dbus.Error{Name: name}
	}
	return nil
}

func (s *resolvedService) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	calls := s.calls
	s.calls = nil
	return calls
}

// startResolved puts the service on a test bus that stands for the system
// one.
func startResolved(t *testing.T) *resolvedService {
	t.Helper()
	address := bustest.Start(t)
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", address)
	sysbus.Close()
	t.Cleanup(sysbus.Close)
	if running, err := (resolvedBus{}).running(context.Background()); err != nil || running {
		t.Fatalf("resolved on an empty bus: %t, %v", running, err)
	}
	conn, err := dbus.Connect(address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	s := &resolvedService{links: map[int32]map[string]dbus.Variant{}, errors: map[string]string{}, gone: map[int32]bool{}}
	const manager = "org.freedesktop.resolve1.Manager"
	path := func(index int32) dbus.ObjectPath {
		return dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/resolve1/link/%d", index))
	}
	err = conn.ExportMethodTable(map[string]any{
		"GetLink": func(index int32) (dbus.ObjectPath, *dbus.Error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.links[index] == nil {
				return "", &dbus.Error{Name: "org.freedesktop.resolve1.NoSuchLink"}
			}
			return path(index), nil
		},
		"SetLinkDomains": func(index int32, domains []resolvedDomain) *dbus.Error {
			return s.call("SetLinkDomains", index, domains)
		},
		"SetLinkDefaultRoute": func(index int32, enabled bool) *dbus.Error {
			return s.call("SetLinkDefaultRoute", index, enabled)
		},
		"RevertLink":  func(index int32) *dbus.Error { return s.call("RevertLink", index) },
		"FlushCaches": func() *dbus.Error { return s.call("FlushCaches") },
	}, "/org/freedesktop/resolve1", manager)
	if err != nil {
		t.Fatal(err)
	}
	links, err := netlink.LinkList()
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range links {
		index := int32(link.Attrs().Index)
		err := conn.ExportMethodTable(map[string]any{
			"GetAll": func(name string) (map[string]dbus.Variant, *dbus.Error) {
				s.mu.Lock()
				defer s.mu.Unlock()
				if name != "org.freedesktop.resolve1.Link" || s.gone[index] {
					return nil, &dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownObject"}
				}
				return s.links[index], nil
			},
		}, path(index), "org.freedesktop.DBus.Properties")
		if err != nil {
			t.Fatal(err)
		}
	}
	if reply, err := conn.RequestName(resolvedName, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("name of resolved on the test bus: %v, %v", reply, err)
	}
	if running, err := (resolvedBus{}).running(context.Background()); err != nil || !running {
		t.Fatalf("resolved on the bus: %t, %v", running, err)
	}
	return s
}

// systemBusAt gives the service the system bus of address, or of its default
// place when empty.
func systemBusAt(t *testing.T, address string) {
	t.Helper()
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", address)
	sysbus.Close()
	t.Cleanup(sysbus.Close)
}

func TestNoSystemBusMeansNoResolved(t *testing.T) {
	// A bus that stopped without removing its socket.
	left := filepath.Join(t.TempDir(), "bus")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: left, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	listener.Close()
	for name, path := range map[string]string{"no socket": left + "-none", "nothing listens": left} {
		systemBusAt(t, "unix:path="+path)
		if running, err := (resolvedBus{}).running(context.Background()); err != nil || running {
			t.Errorf("%s: %t, %v", name, running, err)
		}
	}
}

// A server may be installed without D-Bus: the file is then all there is to
// restore.
func TestRootRestoreWithoutASystemBus(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	if err := unix.Mount("tmpfs", "/run", "tmpfs", 0, "mode=755"); err != nil {
		t.Skipf("cannot give the test a /run of its own: %v", err)
	}
	systemBusAt(t, "")
	for name, crash := range map[string]bool{"disconnection": false, "start after a crash": true} {
		d := testDNS(t, networkA, nil)
		d.resolved = nil // the one of the bus
		if err := d.Apply(testInterface, testServers); err != nil {
			t.Fatal(err)
		}
		if d.Mode() != "file" || !exists(d.backupPath()) {
			t.Fatalf("mode %q, backup %t", d.Mode(), exists(d.backupPath()))
		}
		var err error
		if crash {
			d = restarted(d, nil)
			d.resolved = nil
			err = d.RestoreAfterCrash(testInterface)
		} else {
			err = d.Revert()
		}
		if err != nil || d.RestorePending() || exists(d.backupPath()) || readFile(t, d.resolvPath) != networkA {
			t.Errorf("%s: %v, pending %t, backup left %t, resolv.conf %q", name, err, d.RestorePending(), exists(d.backupPath()), readFile(t, d.resolvPath))
		}
	}
}

func TestRootResolvedLinksOnTheBus(t *testing.T) {
	enterTestNetns(t)
	for _, name := range []string{"eth7", "eth8", "eth9"} {
		link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
		if err := netlink.LinkAdd(link); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
	}
	index := func(name string) int32 {
		t.Helper()
		i, err := resolvedBus{}.linkIndex(name)
		if err != nil {
			t.Fatal(err)
		}
		return int32(i)
	}
	if _, err := (resolvedBus{}).linkIndex("eth10"); err == nil {
		t.Fatal("index of a link that does not exist")
	}
	s := startResolved(t)
	eth7, eth8, eth9 := index("eth7"), index("eth8"), index("eth9")
	domains := []resolvedDomain{{Domain: "lan"}, {Domain: ".", RouteOnly: true}}
	s.mu.Lock()
	s.links[eth7] = map[string]dbus.Variant{
		"DNS": dbus.MakeVariant([]resolvedAddress{
			{Family: 2, Address: []byte{192, 168, 1, 1}},
			{Family: 10, Address: netip.MustParseAddr("fd00::1").AsSlice()},
		}),
		"Domains":      dbus.MakeVariant(domains),
		"DefaultRoute": dbus.MakeVariant(true),
	}
	// Before systemd 240.
	s.links[eth8] = map[string]dbus.Variant{
		"DNS":     dbus.MakeVariant([]resolvedAddress{}),
		"Domains": dbus.MakeVariant([]resolvedDomain{}),
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	read := func() []resolvedLink {
		t.Helper()
		links, err := resolvedBus{}.links(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return links
	}
	links := read()
	if len(links) != 2 {
		t.Fatalf("links = %+v, want eth7 and eth8 only: resolved does not know the others", links)
	}
	if got := links[0]; got.Index != int(eth7) || got.Name != "eth7" || !got.DefaultRoute || got.noDefaultRouteProperty ||
		!slices.Equal(got.Servers, []netip.Addr{lanServers[0], netip.MustParseAddr("fd00::1")}) || !slices.Equal(got.Domains, domains) {
		t.Errorf("eth7 = %+v", got)
	}
	if got := links[1]; got.Index != int(eth8) || got.DefaultRoute || !got.noDefaultRouteProperty || len(got.Servers)+len(got.Domains) != 0 {
		t.Errorf("eth8 = %+v", got)
	}

	// eth9 goes away while the links are read.
	s.mu.Lock()
	s.links[eth9], s.gone[eth9] = s.links[eth8], true
	s.mu.Unlock()
	if links := read(); len(links) != 2 {
		t.Errorf("links = %+v with one that went away", links)
	}
	s.mu.Lock()
	s.gone[eth9] = false
	s.links[eth9] = map[string]dbus.Variant{"Domains": dbus.MakeVariant("unexpected")}
	s.mu.Unlock()
	if _, err := (resolvedBus{}).links(ctx); err == nil {
		t.Error("domains of an unexpected type taken for no domain")
	}

	for _, c := range []struct {
		name    string
		errors  map[string]string
		domains []resolvedDomain
		calls   []string
		check   func(error) bool
	}{
		{"accepted", nil, domains, []string{"SetLinkDomains %d [{lan false} {. true}]", "SetLinkDefaultRoute %d true"},
			func(err error) bool { return err == nil }},
		{"no domain", nil, nil, []string{"SetLinkDomains %d []", "SetLinkDefaultRoute %d true"},
			func(err error) bool { return err == nil }},
		{"no default route before systemd 240", map[string]string{"SetLinkDefaultRoute": "org.freedesktop.DBus.Error.UnknownMethod"},
			nil, []string{"SetLinkDomains %d []", "SetLinkDefaultRoute %d true"}, func(err error) bool { return err == nil }},
		{"default route refused", map[string]string{"SetLinkDefaultRoute": "org.freedesktop.DBus.Error.AccessDenied"},
			nil, []string{"SetLinkDomains %d []", "SetLinkDefaultRoute %d true"}, func(err error) bool { return err != nil && !linkBusy(err) }},
		{"managed by systemd-networkd", map[string]string{"SetLinkDomains": "org.freedesktop.resolve1.LinkBusy"},
			nil, []string{"SetLinkDomains %d []"}, linkBusy},
	} {
		s.mu.Lock()
		s.errors = c.errors
		s.mu.Unlock()
		s.take()
		err := resolvedBus{}.setRouting(ctx, int(eth7), c.domains, true)
		var want []string
		for _, call := range c.calls {
			want = append(want, fmt.Sprintf(call, eth7))
		}
		if calls := s.take(); !c.check(err) || !slices.Equal(calls, want) {
			t.Errorf("%s: %v, calls %q, want %q", c.name, err, calls, want)
		}
	}
}

// The interface that makes resolved read its files again exists for the time
// of the call only, and resolved may hear of it late.
func TestRootTemporaryInterface(t *testing.T) {
	enterTestNetns(t)
	s := startResolved(t)
	s.mu.Lock()
	s.late = 2
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := (resolvedBus{}).reread(ctx); err != nil {
		t.Fatal(err)
	}
	var index int
	calls := s.take()
	if _, err := fmt.Sscanf(calls[0], "RevertLink %d", &index); err != nil {
		t.Fatalf("calls %q", calls)
	}
	revert := fmt.Sprintf("RevertLink %d", index)
	if !slices.Equal(calls, []string{revert, revert, revert, "FlushCaches"}) {
		t.Fatalf("calls %q", calls)
	}
	// RevertLink erases what the network manager gave a link.
	if link, err := netlink.LinkByIndex(index); index == 0 || err == nil {
		t.Fatalf("RevertLink for another interface: %d, %v", index, link)
	}
	if _, err := netlink.LinkByName(rereadInterface); err == nil {
		t.Fatal("temporary interface left")
	}
	// Refused: reported, and removed all the same.
	s.mu.Lock()
	s.errors = map[string]string{"RevertLink": "org.freedesktop.resolve1.LinkBusy"}
	s.mu.Unlock()
	if err := (resolvedBus{}).reread(ctx); !linkBusy(err) {
		t.Fatalf("refusal of resolved: %v", err)
	}
	if _, err := netlink.LinkByName(rereadInterface); err == nil {
		t.Fatal("temporary interface left after a refusal")
	}
}
