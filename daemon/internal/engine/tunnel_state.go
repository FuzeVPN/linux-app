// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// State of the tunnel.
//
// "Connected" means that the traffic passes: the connection succeeded (for
// WireGuard, with its check of the first traffic), the protection lets this
// tunnel through, its interface is up with its addresses and routes, and the
// server still answers. A tunnel that exists without all of this is not
// connected, and has one reason, which the clients read in system.status.
const (
	// reasonReplaced: a client prepared a connection of the other protocol
	// (WireGuard, AmneziaWG and Stealth are one protocol here): the firewall
	// no longer lets the traffic of this tunnel through. It stays until that
	// connection starts or a disconnect. Preparing the same protocol again
	// leaves the tunnel connected.
	reasonReplaced = "replaced"
	// reasonConnecting: the connection has not succeeded yet.
	reasonConnecting = "connecting"
	// reasonInterfaceLost: something is missing on this computer
	// (interface, addresses, routes, process). The watchdog repairs it or
	// declares the tunnel lost. Or a rule of another program takes the
	// traffic (netconf.ErrDetour): the tunnel stays, and is connected again
	// once that rule is gone.
	reasonInterfaceLost = "interfaceLost"
	// reasonServerSilent: only the server is missing. The tunnel stays, and
	// is connected again as soon as the server answers.
	reasonServerSilent = "serverSilent"
)

// openVPNProcess is the running OpenVPN client (ovpn.Process) as the engine
// uses it.
type openVPNProcess interface {
	WaitConnected(ctx context.Context, timeout time.Duration) (ovpn.Status, error)
	Snapshot() ovpn.Status
	Connected() bool
	Alive() bool
	Done() <-chan struct{}
	State() string
	Counters() (received, sent uint64, ok bool)
	ConnectedAt() time.Time
	RecentLog() []string
	Stop(timeout time.Duration) error
}

// tunnelStats reads the counters and the last handshake of a WireGuard
// tunnel. A variable for the tests.
var tunnelStats = (*wg.Tunnel).Stats

// checkLink and verifyRoutes read what the tunnel needs on this computer.
// Variables for the tests.
var (
	checkLink    = netconf.CheckLink
	verifyRoutes = netconf.Routing.Verify
)

// tunnelState is the current tunnel as of one reading.
type tunnelState struct {
	// protocol is empty without a tunnel; wireGuard or openVPN is set
	// otherwise.
	protocol  Protocol
	wireGuard *wg.Tunnel
	openVPN   openVPNProcess
	// transport of a WireGuard tunnel, dco of an OpenVPN one.
	transport string
	dco       bool
	// reason tells why the tunnel is not connected; empty when it is.
	reason string
	// detoured completes reasonInterfaceLost: nothing is missing, so nothing
	// is being repaired, but a rule of another program takes the traffic.
	detoured bool
	// lost is tunnelLost at the same instant: no reading shows a tunnel
	// that went away without the loss.
	lost bool
}

func (s tunnelState) connected() bool { return s.protocol != "" && s.reason == "" }

// currentTunnel reads the tunnel of the engine. It alone decides whether that
// tunnel is connected: the answers to the clients and the watchdog all come
// from here.
//
// The interface, its addresses and its routes are not read here but by the
// watchdog, which leaves its result in localFaults and detoured: the clients
// poll this.
func (e *Engine) currentTunnel() tunnelState {
	for {
		e.state.RLock()
		s := tunnelState{lost: e.tunnelLost}
		confirmed, iface := false, ""
		switch {
		case e.wgTunnel != nil:
			s.protocol, s.wireGuard, s.transport = WireGuard, e.wgTunnel, "direct"
			if e.wgStealth != nil {
				s.transport = "stealth"
			} else if e.wgAmnezia {
				s.transport = "amneziawg"
			}
			confirmed, iface = e.wgConfirmed, wg.InterfaceName
		case e.ovpnProc != nil:
			s.protocol, s.openVPN, s.dco = OpenVPN, e.ovpnProc, e.ovpnDCO
			confirmed, iface = e.ovpnConfirmed, ovpn.InterfaceName
		}
		allowed := e.prot != nil && e.prot.Protocol == s.protocol && e.prot.Phase == firewall.PhaseTunnel
		inPlace, detoured := e.iface == iface && e.route != nil && e.localFaults == 0, e.detoured
		e.state.RUnlock()

		switch {
		case s.protocol == "":
		case confirmed && !allowed:
			s.reason = reasonReplaced
		case !confirmed:
			s.reason = reasonConnecting
		case !inPlace:
			s.reason = reasonInterfaceLost
		case detoured:
			s.reason, s.detoured = reasonInterfaceLost, true
		default:
			s.reason = s.answering()
			if s.reason == reasonInterfaceLost {
				e.state.RLock()
				stopped := !e.holdsTunnel(s)
				e.state.RUnlock()
				if stopped {
					// By a client in between, not broken: read again.
					continue
				}
			}
		}
		return s
	}
}

// answering returns the reason read from the engine of the tunnel itself.
//
// The age of the WireGuard handshake is measured on a monotonic clock that
// counts suspend (wg.Stats.HandshakeAge), so neither a change of the system
// clock nor a suspend keeps a dead tunnel connected, and no change of the
// system clock ages a healthy one.
func (s tunnelState) answering() string {
	if s.protocol == WireGuard {
		stats, err := tunnelStats(s.wireGuard)
		switch {
		case err != nil:
			return reasonInterfaceLost
		case !stats.HasHandshake || stats.HandshakeAge >= handshakeFreshness:
			return reasonServerSilent
		}
		return ""
	}
	switch {
	case !s.openVPN.Alive():
		return reasonInterfaceLost
	case !s.openVPN.Connected():
		return reasonServerSilent
	}
	return ""
}

// holdsTunnel reports whether s still is the tunnel of the engine. The state
// lock is held.
func (e *Engine) holdsTunnel(s tunnelState) bool {
	return e.wgTunnel == s.wireGuard && e.ovpnProc == s.openVPN
}

func (e *Engine) wireGuardConnected() bool {
	s := e.currentTunnel()
	return s.protocol == WireGuard && s.connected()
}

func (e *Engine) openVPNConnected() bool {
	s := e.currentTunnel()
	return s.protocol == OpenVPN && s.connected()
}

// announceTunnelChange tells the clients to read the status again when the
// tunnel stopped or started carrying the traffic by itself (server silent or
// answering again, interface broken or repaired, traffic taken by another
// program). A client that connects or prepares publishes its own event.
//
// The watchdog and the supervision of OpenVPN call it at the same time: one at
// a time reads the tunnel and announces it, or an older reading would replace
// a newer one.
func (e *Engine) announceTunnelChange() {
	e.announceMu.Lock()
	defer e.announceMu.Unlock()
	s := e.currentTunnel()
	if s.protocol == "" || s.reason == reasonReplaced || s.reason == reasonConnecting {
		return
	}
	reason := s.reason
	if s.detoured {
		// The reason is that of a fault being repaired, what the user has to
		// do is not: going from one to the other is a change.
		reason = "detoured"
	}
	e.state.Lock()
	changed := e.holdsTunnel(s) && e.announcedReason != reason
	if changed {
		e.announcedReason = reason
	}
	e.state.Unlock()
	if changed {
		slog.Info("tunnel state changed", "protocol", string(s.protocol), "connected", s.connected(), "reason", reason)
		e.events.publish("statusChanged")
	}
}

// localFaultLimit is the number of passes of the watchdog in a row that find
// something of the tunnel missing on this computer, and cannot put it back,
// after which the tunnel is lost. Not the first one: OpenVPN recreates its
// interface by itself when the server pushes other options.
const localFaultLimit = 2

// checkTunnelLinkLocked checks the process, the interface and the addresses of
// tunnel s, and puts back what can be. fault is what is still missing
// (netconf.ErrUnread: it could not be read), and gone means that nothing will
// bring it back. The caller, the watchdog, checks the routes, and holds the
// engine lock: no operation is changing the tunnel.
func (e *Engine) checkTunnelLinkLocked(ctx context.Context, s tunnelState, w *watchdogState) (gone bool, fault error) {
	iface := wg.InterfaceName
	switch s.protocol {
	case WireGuard:
		// The routes and the peer went with the interface.
		if tunnelLinkGone(iface) {
			return true, errLinkRemoved
		}
		if _, err := tunnelStats(s.wireGuard); err != nil {
			return false, err
		}
	case OpenVPN:
		iface = ovpn.InterfaceName
		if !s.openVPN.Alive() {
			return true, errors.New("OpenVPN exited")
		}
		if s.reason == reasonReplaced && tunnelLinkGone(iface) {
			return true, errLinkRemoved
		}
	default:
		return false, nil
	}
	e.state.RLock()
	addresses := e.tunnelAddrs
	e.state.RUnlock()
	fault = checkLink(iface, addresses)
	if fault == nil {
		w.linkFault = ""
		return false, nil
	}
	first := fault.Error() != w.linkFault
	w.linkFault = fault.Error()
	if errors.Is(fault, netconf.ErrUnread) {
		if first {
			slog.Warn("tunnel interface not checked", "error", fault)
		}
		return false, fault
	}
	if first {
		slog.Warn("tunnel interface incomplete; restoring it", "error", fault)
	}
	var err error
	if s.protocol == OpenVPN {
		err = ovpn.ConfigureInterface(addresses)
	} else {
		err = netconf.RestoreLink(iface, addresses)
	}
	if err == nil {
		err = checkLink(iface, addresses)
	}
	if err != nil {
		return false, fmt.Errorf("interface not restored: %w", err)
	}
	if first {
		slog.Info("tunnel interface restored")
	}
	return false, nil
}

var errLinkRemoved = errors.New("interface removed by another program")

// dropIPv6Locked goes on with IPv4 alone when IPv6 was turned off on the
// interface of a dual-stack tunnel (net.ipv6.conf.all.disable_ipv6 or its own
// setting): the kernel removed its IPv6 address and refuses it from then on,
// while IPv4 still passes. It is the tunnel a connection makes under this
// setting (wgPlan.withoutIPv6): the firewall keeps IPv6 out of the other
// interfaces, and dropIPv6RoutesLocked makes it unreachable. Turning IPv6 on
// again changes nothing before the next connection. A tunnel without an IPv4
// address is left as it is: nothing passes through it any more.
func (e *Engine) dropIPv6Locked(ctx context.Context) {
	e.state.RLock()
	iface, ipv4 := e.iface, ipv4Only(e.tunnelAddrs)
	dual := len(ipv4) > 0 && len(ipv4) < len(e.tunnelAddrs)
	e.state.RUnlock()
	if !dual || !netconf.IPv6Disabled(iface) {
		return
	}
	slog.Warn("IPv6 was turned off on this computer; the tunnel goes on with IPv4 alone", "interface", iface)
	e.state.Lock()
	e.tunnelAddrs, e.tunnelIPv6 = ipv4, false
	e.state.Unlock()
	_ = e.applyFirewall(ctx)
}

// dropIPv6RoutesLocked gives the routing the tunnel dropIPv6Locked left.
func (e *Engine) dropIPv6RoutesLocked() error {
	e.state.RLock()
	route, announced, carried := e.route, e.routeAnnounced, e.tunnelIPv6
	e.state.RUnlock()
	if route == nil || !route.TunnelIPv6 || carried {
		return nil
	}
	spec := *route
	spec.TunnelIPv6 = false
	spec.Networks = announced
	return e.applyRoutesLocked(spec)
}

func ipv4Only(addrs []netip.Addr) []netip.Addr {
	return slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool { return !a.Unmap().Is4() })
}

// recordTunnelCheckLocked keeps the result of a check of tunnel s by the
// watchdog, for the status, and removes a tunnel that stays broken. unread
// means that something could not be read: that is neither a fault nor a sign
// that an earlier one is over. detoured means that another program takes the
// traffic: removing the tunnel would gain nothing, and every new connection
// would be refused while that lasts.
func (e *Engine) recordTunnelCheckLocked(ctx context.Context, s tunnelState, fault error, unread, detoured bool) {
	if s.protocol == "" {
		return
	}
	e.state.Lock()
	switch {
	case fault != nil:
		e.localFaults++
	case !unread:
		e.localFaults = 0
	}
	if detoured || !unread {
		e.detoured = detoured
	}
	faults := e.localFaults
	e.state.Unlock()
	if fault != nil && faults >= localFaultLimit && s.reason != reasonReplaced {
		e.removeTunnelLocked(ctx, s, true, fault)
	}
}

// removeTunnelLocked removes tunnel s, which carries nothing any more, and
// keeps the protection in its prepared phase. The loss is recorded, and its
// recovery started when replay is set, before the tunnel goes: no status
// shows a tunnel gone with nothing announced, and the first attempt waits for
// the engine lock, held here.
//
// A tunnel already replaced by a preparation is not lost: it is only cleaned
// up, and the connection being prepared goes on.
//
// No tunnelDisconnected either way: the interface takes it for an explicit
// stop and would not reconnect.
func (e *Engine) removeTunnelLocked(ctx context.Context, s tunnelState, replay bool, cause error) {
	slog.Warn("tunnel removed, protection kept", "protocol", string(s.protocol), "error", cause)
	replaced := s.reason == reasonReplaced
	switch {
	case replaced:
	case replay:
		e.tunnelLostLocked(ctx, s.protocol)
	default:
		e.state.Lock()
		e.tunnelLost = true
		e.state.Unlock()
	}
	iface := wg.InterfaceName
	if s.protocol == OpenVPN {
		iface = ovpn.InterfaceName
		e.stopOpenVPNLocked()
	} else {
		e.stopWireGuardLocked()
	}
	e.state.RLock()
	own := e.iface == iface
	e.state.RUnlock()
	if own || !replaced {
		e.lowerToPreparedLocked(ctx)
	}
	e.events.publish("statusChanged")
}
