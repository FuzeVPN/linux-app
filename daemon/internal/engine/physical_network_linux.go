// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus"
)

// physicalNetworkID follows the main routing table used by the VPN's outer
// sockets. Establishing a tunnel, even with a new default in its own routing
// table, must not look like the user changed networks. No packet is sent to
// identify a network. Neither interface names nor profile UUIDs are returned.
func physicalNetworkID(ctx context.Context) string {
	if ctx.Err() != nil {
		return ""
	}
	links, err := netlink.LinkList()
	if err != nil {
		return ""
	}
	routes, err := netlink.RouteListFiltered(unix.AF_UNSPEC,
		&netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return ""
	}
	link, route := physicalDefaultRoute(links, routes)
	if link == nil {
		return ""
	}
	return routeNetworkID(ctx, link, route)
}

func routeNetworkID(ctx context.Context, link *netlink.LinkAttrs, route netlink.Route) string {
	profile, unmanaged := networkManagerProfile(ctx, link.Name)
	if ctx.Err() != nil {
		return ""
	}
	if profile != "" {
		return networkDigest("profile", profile)
	}
	if !unmanaged {
		// NetworkManager can lose the active object briefly while a VPN
		// interface is being added or removed. An incomplete observation
		// must not look like a round trip from a profile to a route and back.
		return ""
	}

	// On unmanaged links, two routers can both use 192.168.1.1. Read the
	// next hop's existing ARP/NDP entry when available. Do not depend on
	// the local DHCP lease or the client's rotating IPv6 privacy address.
	var neighbors []netlink.Neigh
	if route.Gw != nil {
		neighbors, _ = netlink.NeighList(link.Index, route.Family)
	}
	return unmanagedNetworkID(link, route, neighbors)
}

func unmanagedNetworkID(link *netlink.LinkAttrs, route netlink.Route, neighbors []netlink.Neigh) string {
	if route.Gw == nil {
		// A point-to-point mobile link may have neither a next hop nor a
		// hardware address. Its interface name alone can be reused.
		if len(link.HardwareAddr) == 0 && route.Src == nil {
			return ""
		}
		return networkDigest("direct", link.Name, link.HardwareAddr.String(), route.Src.String())
	}
	var router net.HardwareAddr
	for _, neighbor := range neighbors {
		if neighbor.IP.Equal(route.Gw) && neighbor.State&(unix.NUD_FAILED|unix.NUD_INCOMPLETE) == 0 {
			router = neighbor.HardwareAddr
			break
		}
	}
	return networkDigest("route", link.Name, link.HardwareAddr.String(), route.Gw.String(), router.String())
}

func networkDigest(kind string, values ...string) string {
	h := sha256.New()
	h.Write([]byte(kind))
	for _, value := range values {
		h.Write([]byte{0})
		h.Write([]byte(value))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Prefer IPv4 (the node and entry endpoints), then IPv6. Within each family
// the lowest metric wins. Ignore routes on disconnected links.
func physicalDefaultRoute(links []netlink.Link, routes []netlink.Route) (*netlink.LinkAttrs, netlink.Route) {
	active := make(map[int]*netlink.LinkAttrs)
	for _, link := range links {
		if virtualLink(link) {
			continue
		}
		a := link.Attrs()
		if a.Flags&net.FlagUp != 0 && (a.OperState == netlink.OperUp || a.OperState == netlink.OperUnknown) {
			active[a.Index] = a
		}
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		var best netlink.Route
		var link *netlink.LinkAttrs
		for _, route := range routes {
			if route.Family != family || route.Table != unix.RT_TABLE_MAIN || route.Type != unix.RTN_UNICAST ||
				route.Flags&(unix.RTNH_F_LINKDOWN|unix.RTNH_F_DEAD) != 0 || active[route.LinkIndex] == nil {
				continue
			}
			if route.Dst != nil {
				if bits, _ := route.Dst.Mask.Size(); bits != 0 {
					continue
				}
			}
			if link == nil || route.Priority < best.Priority {
				link, best = active[route.LinkIndex], route
			}
		}
		if link != nil {
			return link, best
		}
	}
	return nil, netlink.Route{}
}

const (
	nmName = "org.freedesktop.NetworkManager"
	nmPath = dbus.ObjectPath("/org/freedesktop/NetworkManager")
)

// Look up the active profile of this specific interface, not the manager's
// primary connection, which can refer to a VPN. Never start NetworkManager
// on a computer that uses a different network manager. Only a confirmed
// unmanaged device or an absent manager permits the route fallback.
func networkManagerProfile(ctx context.Context, iface string) (profile string, unmanaged bool) {
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	conn, err := sysbus.Conn(ctx)
	if err != nil {
		return "", errors.Is(err, os.ErrNotExist)
	}
	var device dbus.ObjectPath
	if err := conn.Object(nmName, nmPath).CallWithContext(ctx, nmName+".GetDeviceByIpIface",
		dbus.FlagNoAutoStart, iface).Store(&device); err != nil {
		var failure dbus.Error
		if errors.As(err, &failure) {
			switch failure.Name {
			case "org.freedesktop.DBus.Error.ServiceUnknown", "org.freedesktop.DBus.Error.NameHasNoOwner",
				nmName + ".UnknownDevice":
				return "", true
			}
		}
		return "", false
	}
	if device == "/" || !device.IsValid() {
		return "", device == "/"
	}
	property := func(path dbus.ObjectPath, kind, key string) any {
		var value dbus.Variant
		if err := conn.Object(nmName, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get",
			dbus.FlagNoAutoStart, nmName+"."+kind, key).Store(&value); err != nil {
			return nil
		}
		return value.Value()
	}
	active, _ := property(device, "Device", "ActiveConnection").(dbus.ObjectPath)
	if active == "/" {
		managed, ok := property(device, "Device", "Managed").(bool)
		return "", ok && !managed
	}
	if !active.IsValid() {
		return "", false
	}
	uuid, _ := property(active, "Connection.Active", "Uuid").(string)
	return uuid, false
}
