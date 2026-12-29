// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/hex"
	"net"
	"sync/atomic"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus"
	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus/bustest"
)

func TestPhysicalDefaultRoute(t *testing.T) {
	links := []netlink.Link{
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 1, Name: "wifi0", Flags: net.FlagUp, OperState: netlink.OperUp}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 2, Name: "wwan0", Flags: net.FlagUp}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 3, Name: "fuzevpn-0", Flags: net.FlagUp}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 4, Name: "eth0", Flags: net.FlagUp, OperState: netlink.OperDown}},
		&netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Index: 5, Name: "wg0", Flags: net.FlagUp}},
	}
	route := func(index, metric int) netlink.Route {
		return netlink.Route{LinkIndex: index, Family: unix.AF_INET, Priority: metric, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST}
	}
	wifi, mobile := route(1, 200), route(2, 500)
	wifi.Dst = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
	v6 := mobile
	v6.Family = unix.AF_INET6
	v6.Priority = 10
	otherTable, subnet, unusable := route(1, 5), route(1, 20), route(1, 10)
	otherTable.Table = 0x6675
	_, subnet.Dst, _ = net.ParseCIDR("192.0.2.0/24")
	unusable.Flags = unix.RTNH_F_LINKDOWN
	irrelevant := []netlink.Route{otherTable, subnet, unusable, route(3, 0), route(4, 0), route(5, 0)}
	if got, _ := physicalDefaultRoute(links, irrelevant); got != nil {
		t.Fatal("an unrelated or inactive route qualified")
	}
	for _, tc := range []struct {
		routes []netlink.Route
		name   string
		family int
	}{
		{[]netlink.Route{mobile, wifi, v6}, "wifi0", unix.AF_INET},
		{[]netlink.Route{wifi, mobile}, "wifi0", unix.AF_INET},
		{[]netlink.Route{wifi, route(2, 100)}, "wwan0", unix.AF_INET},
		{[]netlink.Route{mobile, v6}, "wwan0", unix.AF_INET},
		{[]netlink.Route{v6}, "wwan0", unix.AF_INET6},
	} {
		link, chosen := physicalDefaultRoute(links, append(irrelevant, tc.routes...))
		if link == nil || link.Name != tc.name || chosen.Family != tc.family {
			t.Errorf("want %s family %d, got %v family %d", tc.name, tc.family, link, chosen.Family)
		}
	}
}

// A server may have no system bus at all: its network is told by its routes.
func TestRootPhysicalNetworkWithoutASystemBus(t *testing.T) {
	if !leakNamespace(t, "-m") {
		return
	}
	if err := unix.Mount("tmpfs", "/run", "tmpfs", 0, "mode=755"); err != nil {
		t.Skipf("cannot give the test a /run of its own: %v", err)
	}
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "")
	sysbus.Close()
	t.Cleanup(sysbus.Close)
	if profile, unmanaged := networkManagerProfile(t.Context(), "eth0"); profile != "" || !unmanaged {
		t.Errorf("profile %q, unmanaged %t", profile, unmanaged)
	}
}

func TestPhysicalNetworkManagerProfile(t *testing.T) {
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", bustest.Start(t))
	sysbus.Close()
	t.Cleanup(sysbus.Close)
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.RequestName(nmName, dbus.NameFlagDoNotQueue); err != nil {
		t.Fatal(err)
	}
	const (
		device = dbus.ObjectPath("/test/Device")
		active = dbus.ObjectPath("/test/Active")
	)
	var mode atomic.Int32
	const (
		normal = iota
		noActive
		noReply
		unmanaged
		otherProfile
	)
	export := func(path dbus.ObjectPath, iface, method string, fn any) {
		t.Helper()
		if err := conn.ExportMethodTable(map[string]any{method: fn}, path, iface); err != nil {
			t.Fatal(err)
		}
	}
	export(nmPath, nmName, "GetDeviceByIpIface", func(name string) (dbus.ObjectPath, *dbus.Error) {
		if name == "wifi0" {
			return device, nil
		}
		return "/", nil
	})
	export(device, "org.freedesktop.DBus.Properties", "Get", func(iface, field string) (dbus.Variant, *dbus.Error) {
		if iface == nmName+".Device" && field == "Managed" {
			return dbus.MakeVariant(mode.Load() != unmanaged), nil
		}
		if iface == nmName+".Device" && field == "ActiveConnection" {
			if mode.Load() == noActive || mode.Load() == unmanaged {
				return dbus.MakeVariant(dbus.ObjectPath("/")), nil
			}
			return dbus.MakeVariant(active), nil
		}
		return dbus.MakeVariant(false), nil
	})
	export(active, "org.freedesktop.DBus.Properties", "Get", func(iface, field string) (dbus.Variant, *dbus.Error) {
		if iface == nmName+".Connection.Active" && field == "Uuid" {
			switch mode.Load() {
			case noReply:
				return dbus.Variant{}, dbus.NewError("org.freedesktop.DBus.Error.NoReply", nil)
			case otherProfile:
				return dbus.MakeVariant("profile-B"), nil
			}
			return dbus.MakeVariant("profile-A"), nil
		}
		return dbus.MakeVariant(false), nil
	})
	if got, unmanaged := networkManagerProfile(t.Context(), "wifi0"); got != "profile-A" || unmanaged {
		t.Errorf("active profile = %q", got)
	}
	if got, unmanaged := networkManagerProfile(t.Context(), "other"); got != "" || !unmanaged {
		t.Errorf("unknown interface got profile %q", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, unmanaged := networkManagerProfile(ctx, "wifi0"); got != "" || unmanaged {
		t.Errorf("cancelled lookup got profile %q", got)
	}

	// P08 -> P14: while the tunnel is up, the netlink watch can see the
	// same default route with a temporarily unreadable NM profile.
	e := apiTestEngine(t)
	link := &netlink.LinkAttrs{Name: "wifi0", HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
	route := netlink.Route{}
	e.automatic.identify = func(ctx context.Context) string { return routeNetworkID(ctx, link, route) }
	read := func() map[string]any { return automaticCall(t, e, "S1", "", "", false) }
	epoch := read()["generation"].(string)
	for _, step := range []string{"wireguard", "amneziawg"} {
		automaticCall(t, e, "S1", epoch, step, true)
	}
	for _, gap := range []int32{noActive, noReply} {
		mode.Store(gap)
		e.observeAutomaticNetwork(t.Context())
		e.bg.Wait()
		mode.Store(normal)
		if plan := read(); plan["generation"] != epoch || plan["wireguard"] != true || plan["amneziawg"] != true {
			t.Errorf("profile interruption %d erased the P08 hints: %v", gap, plan)
		}
	}
	mode.Store(otherProfile)
	if plan := read(); plan["generation"] == epoch || plan["wireguard"] != false || plan["amneziawg"] != false {
		t.Fatal("profile B inherited A's blocks on the same interface")
	}
	mode.Store(unmanaged)
	if got := routeNetworkID(t.Context(), link, route); got != unmanagedNetworkID(link, route, nil) {
		t.Error("unmanaged device lost its route identity")
	}
}

func TestPhysicalNetworkDigest(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if physicalNetworkID(ctx) != "" {
		t.Fatal("cancelled request supplied a network")
	}
	digest := networkDigest("profile", "profile-A")
	if raw, err := hex.DecodeString(digest); err != nil || len(raw) != 32 {
		t.Fatal("expected SHA-256")
	}
	if digest != networkDigest("profile", "profile-A") || digest == networkDigest("profile", "profile-B") {
		t.Fatal("unstable profile identity or two profiles treated as one")
	}
	link := &netlink.LinkAttrs{Name: "wifi0"}
	route := netlink.Route{Gw: net.ParseIP("192.0.2.1")}
	routers := []netlink.Neigh{{IP: route.Gw, HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}}
	first := unmanagedNetworkID(link, route, routers)
	route.Src = net.ParseIP("192.0.2.55")
	routers[0].State = unix.NUD_STALE
	if first == "" || first != unmanagedNetworkID(link, route, routers) {
		t.Fatal("new DHCP lease or neighbor lifetime changed the network")
	}
	routers[0].HardwareAddr[5] = 2
	if first == unmanagedNetworkID(link, route, routers) {
		t.Fatal("two routers with the same gateway address treated as one")
	}
	if unmanagedNetworkID(link, netlink.Route{}, nil) != "" {
		t.Fatal("interface name alone used to identify a network")
	}
	// A modem resolves no address: whatever the kernel notes for its next
	// hop, the network keeps one identity.
	modem := &netlink.LinkAttrs{Name: "wwan0", HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 9}, RawFlags: unix.IFF_NOARP}
	routers[0].State = unix.NUD_NOARP
	if id := unmanagedNetworkID(modem, route, nil); id == "" || id != unmanagedNetworkID(modem, route, routers) {
		t.Fatal("link without address resolution not identified, or in two ways")
	}
}

// On a link that no profile describes, a gateway whose hardware address is
// not known at the moment is an incomplete observation, not another network:
// the blocked transports noted on this network stay. Another gateway behind
// the same address is another network.
func TestUnresolvedGatewayKeepsTheNetwork(t *testing.T) {
	e := apiTestEngine(t)
	link := &netlink.LinkAttrs{Name: "eth0", HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 9}}
	route := netlink.Route{Gw: net.ParseIP("192.0.2.1")}
	entry := func(state int, last byte) []netlink.Neigh {
		neighbor := netlink.Neigh{IP: route.Gw, State: state}
		if state&(unix.NUD_FAILED|unix.NUD_INCOMPLETE) == 0 {
			neighbor.HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, last}
		}
		return []netlink.Neigh{neighbor}
	}
	neighbors := entry(unix.NUD_REACHABLE, 1)
	e.automatic.identify = func(context.Context) string { return unmanagedNetworkID(link, route, neighbors) }
	read := func() map[string]any { return automaticCall(t, e, "S1", "", "", false) }
	epoch := read()["generation"].(string)
	automaticCall(t, e, "S1", epoch, "wireguard", true)
	for name, gap := range map[string][]netlink.Neigh{
		"failed": entry(unix.NUD_FAILED, 0), "incomplete": entry(unix.NUD_INCOMPLETE, 0), "absent": nil,
	} {
		neighbors = gap
		e.observeAutomaticNetwork(t.Context())
		e.bg.Wait()
		neighbors = entry(unix.NUD_STALE, 1)
		if plan := read(); plan["generation"] != epoch || plan["wireguard"] != true {
			t.Errorf("%s neighbor entry erased the network: %v", name, plan)
		}
	}
	neighbors = entry(unix.NUD_REACHABLE, 2)
	if plan := read(); plan["generation"] == epoch || plan["wireguard"] != false {
		t.Fatalf("another gateway inherited the blocks: %v", plan)
	}
}
