// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// RunNetworkWatch publishes "networkAvailable" when a physical interface
// comes up or gets a new global address, and "systemResumed" after suspend,
// so the clients reconnect at once (the WindowBridge connectivity events).
// It also keeps the list of local container and VM bridges current.
func (e *Engine) RunNetworkWatch(ctx context.Context) {
	go e.watchSleep(ctx)
	for ctx.Err() == nil {
		e.watchNetlink(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// virtualLink reports links whose changes are not a change of network for
// this computer: FuzeVPN tunnels, loopback, containers and bridges.
func virtualLink(link netlink.Link) bool {
	attrs := link.Attrs()
	if attrs == nil {
		return true
	}
	name := attrs.Name
	if name == "lo" || strings.HasPrefix(name, "fuzevpn-") {
		return true
	}
	switch link.Type() {
	case "veth", "bridge", "dummy", "tun", "tuntap", "wireguard", "vxlan", "macvtap", "ipip", "gre", "sit":
		return true
	}
	return strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-") || strings.HasPrefix(name, "virbr") ||
		strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "vnet")
}

type addrKey struct {
	index int
	addr  netip.Addr
}

// networkState is the part of the network whose changes matter: which
// physical links are up and which global addresses they hold.
type networkState struct {
	up    map[int]bool
	addrs map[addrKey]bool
}

func readNetworkState() networkState {
	state := networkState{up: map[int]bool{}, addrs: map[addrKey]bool{}}
	links, err := netlink.LinkList()
	if err != nil {
		return state
	}
	for _, link := range links {
		if virtualLink(link) {
			continue
		}
		attrs := link.Attrs()
		if attrs.OperState == netlink.OperUp {
			state.up[attrs.Index] = true
		}
		addrs, err := netlink.AddrList(link, unix.AF_UNSPEC)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ip, ok := netip.AddrFromSlice(a.IP); ok && a.IP.IsGlobalUnicast() {
				state.addrs[addrKey{attrs.Index, ip.Unmap()}] = true
			}
		}
	}
	return state
}

// gained reports whether next has a physical link up or a global address
// that previous did not have. Refreshed lifetimes, Wi-Fi scans and virtual
// interfaces do not count.
func (previous networkState) gained(next networkState) bool {
	for index := range next.up {
		if !previous.up[index] {
			return true
		}
	}
	for key := range next.addrs {
		if !previous.addrs[key] {
			return true
		}
	}
	return false
}

func (e *Engine) watchNetlink(ctx context.Context) {
	done := make(chan struct{})
	defer close(done)
	links := make(chan netlink.LinkUpdate, 64)
	addrs := make(chan netlink.AddrUpdate, 64)
	if err := netlink.LinkSubscribe(links, done); err != nil {
		slog.Warn("link watch unavailable", "error", err)
		return
	}
	if err := netlink.AddrSubscribe(addrs, done); err != nil {
		slog.Warn("address watch unavailable", "error", err)
		return
	}
	known := readNetworkState()
	var debounce <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-links:
			if !ok {
				return
			}
			debounce = time.After(2 * time.Second)
		case _, ok := <-addrs:
			if !ok {
				return
			}
			debounce = time.After(2 * time.Second)
		case <-debounce:
			debounce = nil
			// Container and VM bridges may have appeared or gone.
			e.onLocalNetworksChanged(ctx)
			next := readNetworkState()
			if known.gained(next) {
				e.events.publish("networkAvailable")
			}
			known = next
		}
	}
}

func (e *Engine) watchSleep(ctx context.Context) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return
	}
	if err := conn.AddMatchSignal(
		dbus.WithMatchInterface("org.freedesktop.login1.Manager"),
		dbus.WithMatchMember("PrepareForSleep"),
	); err != nil {
		return
	}
	signals := make(chan *dbus.Signal, 8)
	conn.Signal(signals)
	defer conn.RemoveSignal(signals)
	for {
		select {
		case <-ctx.Done():
			return
		case signal := <-signals:
			if signal == nil || signal.Name != "org.freedesktop.login1.Manager.PrepareForSleep" || len(signal.Body) != 1 {
				continue
			}
			if sleeping, ok := signal.Body[0].(bool); ok && !sleeping {
				e.events.publish("systemResumed")
			}
		}
	}
}
