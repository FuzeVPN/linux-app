// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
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
		func() {
			defer logPanic("network watch")
			e.watchNetlink(ctx)
		}()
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
// physical links are up and which global addresses they hold. An address
// maps to true when it is preferred, false when it is deprecated.
type networkState struct {
	up    map[int]bool
	addrs map[addrKey]bool
}

// stableAddress returns the address of a global address that may signal a
// new network, and whether it is preferred. IPv6 privacy addresses
// (IFA_F_TEMPORARY) are left out: the kernel replaces them on its own,
// about once a day with use_tempaddr=2, on the same network, while the
// stable address of the same prefix stays. Addresses still running
// duplicate address detection, or that failed it, are left out too: one
// that passes counts when the kernel announces it again. For IPv4 the same
// flag bit means a secondary address, which does count.
func stableAddress(ip net.IP, flags int) (addr netip.Addr, preferred, ok bool) {
	addr, ok = netip.AddrFromSlice(ip)
	if !ok || !ip.IsGlobalUnicast() {
		return netip.Addr{}, false, false
	}
	addr = addr.Unmap()
	if addr.Is6() && flags&(unix.IFA_F_TEMPORARY|unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) != 0 {
		return netip.Addr{}, false, false
	}
	return addr, flags&unix.IFA_F_DEPRECATED == 0, true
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
			if a.IPNet == nil {
				continue
			}
			if ip, preferred, ok := stableAddress(a.IP, a.Flags); ok {
				state.addrs[addrKey{attrs.Index, ip}] = preferred
			}
		}
	}
	return state
}

// gained reports whether next has a physical link up or a preferred global
// address that previous did not have. Refreshed lifetimes, privacy
// addresses, an address that was deprecated and is preferred again, Wi-Fi
// scans and virtual interfaces do not count.
func (previous networkState) gained(next networkState) bool {
	for index := range next.up {
		if !previous.up[index] {
			return true
		}
	}
	for key, preferred := range next.addrs {
		if _, known := previous.addrs[key]; preferred && !known {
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
	// A route decides whether a bridge is local (netconf.LocalBridges), and
	// it may come without any link or address change. Without this watch,
	// the watchdog still reads the bridges again every minute.
	routes := make(chan netlink.RouteUpdate, 64)
	if err := netlink.RouteSubscribe(routes, done); err != nil {
		slog.Warn("route watch unavailable", "error", err)
		routes = nil
	}
	known := readNetworkState()
	// What changed between Restore and the subscriptions above raised no
	// event: read the bridges and local networks once more.
	e.onLocalNetworksChanged(ctx)
	e.observeAutomaticNetwork(ctx)
	var debounce <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-routes:
			if !ok {
				routes = nil
				continue
			}
			if debounce == nil {
				debounce = time.After(2 * time.Second)
			}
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
			e.observeAutomaticNetwork(ctx)
			next := readNetworkState()
			if known.gained(next) {
				e.events.publish("networkAvailable")
			}
			known = next
		}
	}
}

// Names of logind and of the bus itself on the system bus.
const (
	login1Name    = "org.freedesktop.login1"
	login1Path    = dbus.ObjectPath("/org/freedesktop/login1")
	login1Manager = "org.freedesktop.login1.Manager"
	busName       = "org.freedesktop.DBus"
	busPath       = dbus.ObjectPath("/org/freedesktop/DBus")
)

const (
	// The sleep watch retries after sleepRetryFirst, doubles the delay
	// after each failure up to sleepRetryMax, and starts over from
	// sleepRetryFirst once a connection has lasted sleepWatchLasted.
	sleepRetryFirst  = time.Second
	sleepRetryMax    = 30 * time.Second
	sleepWatchLasted = time.Minute
	// sleepSetupTimeout bounds the calls made to the bus to subscribe.
	sleepSetupTimeout = 10 * time.Second
)

var errSleepWatchClosed = errors.New("system bus connection closed")

// watchSleep publishes "systemResumed" when logind announces the end of a
// suspend, until ctx ends.
func (e *Engine) watchSleep(ctx context.Context) {
	runSleepWatch(ctx, e.events.publish)
}

// runSleepWatch follows logind on a system bus connection of its own, so a
// connection that the bus drops, or that godbus closes on a message it
// cannot decode, never takes down the shared connection used for polkit
// and resolved. It connects again whenever the connection is lost or
// cannot be made, waiting longer after each failure.
func runSleepWatch(ctx context.Context, publish func(event string)) {
	delay := sleepRetryFirst
	failures := 0
	for {
		started := time.Now()
		err := followSleepGuarded(ctx, publish)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) >= sleepWatchLasted {
			delay, failures = sleepRetryFirst, 0
		}
		failures++
		// One warning per run of failures: a bus that stays away or keeps
		// dropping the connection must not flood the journal.
		logf := slog.Debug
		if failures == 1 {
			logf = slog.Warn
		}
		logf("sleep watch interrupted", "error", err, "retry", delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(2*delay, sleepRetryMax)
	}
}

var errSleepWatchPanic = errors.New("internal error in the sleep watch")

// followSleepGuarded runs followSleepOnce. A panic ends that connection, not
// the service: it is reported as its error, and runSleepWatch connects
// again.
func followSleepGuarded(ctx context.Context, publish func(event string)) (err error) {
	// Kept when a panic interrupts the return below.
	err = errSleepWatchPanic
	defer logPanic("sleep watch")
	return followSleepOnce(ctx, publish)
}

// followSleepOnce subscribes on a new connection and follows logind until
// ctx ends or the connection is lost.
func followSleepOnce(ctx context.Context, publish func(event string)) error {
	watch, err := openSleepWatch(ctx)
	if err != nil {
		return err
	}
	defer watch.conn.Close()
	return followSleep(ctx, watch.signals, watch.owner, publish)
}

// sleepWatch is a private system bus connection subscribed to the sleep
// signals of logind and to the changes of owner of its name.
type sleepWatch struct {
	conn *dbus.Conn
	// signals is closed with conn.
	signals chan *dbus.Signal
	// owner is the unique name of logind when subscribing, "" when logind
	// was not running.
	owner string
}

func openSleepWatch(ctx context.Context) (*sleepWatch, error) {
	// The connection closes itself when ctx ends, which also ends an
	// attempt to connect that hangs.
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	watch := &sleepWatch{conn: conn, signals: make(chan *dbus.Signal, 32)}
	// Register before subscribing, so that no signal is missed.
	conn.Signal(watch.signals)
	setup, cancel := context.WithTimeout(ctx, sleepSetupTimeout)
	defer cancel()
	// These rules keep the broadcasts of other programs away; a signal sent
	// to this connection by name reaches it whatever the rules, which is
	// why followSleep checks the sender again.
	if err := conn.AddMatchSignalContext(setup,
		dbus.WithMatchSender(login1Name),
		dbus.WithMatchObjectPath(login1Path),
		dbus.WithMatchInterface(login1Manager),
		dbus.WithMatchMember("PrepareForSleep"),
	); err != nil {
		conn.Close()
		return nil, fmt.Errorf("subscribe to PrepareForSleep: %w", err)
	}
	if err := conn.AddMatchSignalContext(setup,
		dbus.WithMatchSender(busName),
		dbus.WithMatchObjectPath(busPath),
		dbus.WithMatchInterface(busName),
		dbus.WithMatchMember("NameOwnerChanged"),
		dbus.WithMatchArg(0, login1Name),
	); err != nil {
		conn.Close()
		return nil, fmt.Errorf("subscribe to NameOwnerChanged: %w", err)
	}
	// Resolve the owner only now: a change of owner from here on waits in
	// signals, and followSleep applies it.
	err = conn.BusObject().CallWithContext(setup, busName+".GetNameOwner", 0, login1Name).Store(&watch.owner)
	var dbusErr dbus.Error
	if errors.As(err, &dbusErr) && dbusErr.Name == busName+".Error.NameHasNoOwner" {
		// logind is not running; NameOwnerChanged tells when it starts.
		watch.owner, err = "", nil
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("resolve %s: %w", login1Name, err)
	}
	return watch, nil
}

// followSleep publishes "systemResumed" for each resume that logind
// announces on signals, and follows its name to the new owner when logind
// restarts. owner is the unique name of logind at the start, "" when it is
// not running. followSleep returns when ctx ends, or errSleepWatchClosed
// as soon as the connection closes signals.
func followSleep(ctx context.Context, signals <-chan *dbus.Signal, owner string, publish func(event string)) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case signal, ok := <-signals:
			if !ok {
				return errSleepWatchClosed
			}
			if next, changed := login1OwnerChange(signal); changed {
				owner = next
			} else if resumeSignal(signal, owner) {
				publish("systemResumed")
			}
		}
	}
}

// resumeSignal reports whether signal is logind announcing the end of a
// suspend: PrepareForSleep(false) on /org/freedesktop/login1 from owner,
// the unique name that holds org.freedesktop.login1. Any program on the
// system bus may broadcast a signal with these names, or send one straight
// to this connection past its match rules; the bus sets the sender, so
// checking it against owner is what makes the signal trustworthy.
func resumeSignal(signal *dbus.Signal, owner string) bool {
	if signal == nil || owner == "" || signal.Sender != owner || signal.Path != login1Path ||
		signal.Name != login1Manager+".PrepareForSleep" || len(signal.Body) != 1 {
		return false
	}
	sleeping, ok := signal.Body[0].(bool)
	return ok && !sleeping
}

// login1OwnerChange returns the new owner of org.freedesktop.login1, ""
// when logind went away, if signal is the bus announcing that this name
// changed hands. The bus alone can send as org.freedesktop.DBus.
func login1OwnerChange(signal *dbus.Signal) (owner string, changed bool) {
	if signal == nil || signal.Sender != busName || signal.Path != busPath ||
		signal.Name != busName+".NameOwnerChanged" || len(signal.Body) != 3 {
		return "", false
	}
	name, nameOK := signal.Body[0].(string)
	owner, ownerOK := signal.Body[2].(string)
	if !nameOK || !ownerOK || name != login1Name {
		return "", false
	}
	return owner, true
}
