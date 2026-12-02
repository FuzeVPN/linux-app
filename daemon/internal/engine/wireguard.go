// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// Failure codes shared with the Windows client (wireguard_tunnel.cpp).
var (
	errKeyUnavailable = &ipc.Error{Code: "key_unavailable", Message: "The secure identity of this device cannot be used."}
	errStorage        = &ipc.Error{Code: "storage_failure", Message: "FuzeVPN cannot prepare the secure configuration."}
	errInvalidConfig  = &ipc.Error{Code: "invalid_configuration", Message: "The configuration received from the VPN service is invalid."}
	errTunnel         = &ipc.Error{Code: "tunnel_failure", Message: "The VPN tunnel could not be started."}
	errHandshake      = &ipc.Error{Code: "tunnel_handshake_timeout", Message: "The VPN server did not confirm the secure connection."}
	errEndpoint       = &ipc.Error{Code: "endpoint_resolution_failed", Message: "The WireGuard server name could not be resolved."}
)

const (
	handshakeTimeout = 15 * time.Second
	// A peer without a handshake for longer than WireGuard's reject time is
	// no longer considered connected.
	handshakeFreshness = 190 * time.Second
)

// wgConnectArgs is the configuration sent by the clients.
type wgConnectArgs struct {
	DeviceID        string   `json:"deviceId"`
	Address         string   `json:"address"`
	Addresses       []string `json:"addresses"`
	DNS             []string `json:"dns"`
	ServerPublicKey string   `json:"serverPublicKey"`
	Endpoint        string   `json:"endpoint"`
	AllowedIPs      []string `json:"allowedIps"`
}

type wgPlan struct {
	addresses  []netip.Prefix
	dns        []netip.Addr
	peer       wgtypes.Key
	host       string
	port       uint16
	allowed    []netip.Prefix
	tunnelIPv6 bool
}

func parsePrefixList(values []string, max int) ([]netip.Prefix, bool) {
	if len(values) == 0 || len(values) > max {
		return nil, false
	}
	result := make([]netip.Prefix, 0, len(values))
	for _, v := range values {
		p, err := netip.ParsePrefix(strings.TrimSpace(v))
		if err != nil {
			return nil, false
		}
		result = append(result, p)
	}
	return result, true
}

func parseAddrList(values []string, max int) ([]netip.Addr, bool) {
	if len(values) == 0 || len(values) > max {
		return nil, false
	}
	result := make([]netip.Addr, 0, len(values))
	for _, v := range values {
		a, err := netip.ParseAddr(strings.TrimSpace(v))
		if err != nil || a.Zone() != "" {
			return nil, false
		}
		result = append(result, a.Unmap())
	}
	return result, true
}

func (a wgConnectArgs) plan() (wgPlan, bool) {
	var p wgPlan
	addresses := a.Addresses
	if len(addresses) == 0 && a.Address != "" {
		addresses = []string{a.Address}
	}
	var ok bool
	if p.addresses, ok = parsePrefixList(addresses, 4); !ok {
		return p, false
	}
	if p.dns, ok = parseAddrList(a.DNS, 8); !ok {
		return p, false
	}
	key, err := wgtypes.ParseKey(a.ServerPublicKey)
	if err != nil {
		return p, false
	}
	p.peer = key
	host, portText, err := net.SplitHostPort(a.Endpoint)
	if err != nil || host == "" || len(host) > 253 || strings.ContainsAny(host, "% \t\r\n") {
		return p, false
	}
	if literal, err := netip.ParseAddr(host); err == nil && literal.Zone() != "" {
		return p, false
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return p, false
	}
	p.host, p.port = host, uint16(port)
	allowed := a.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0"}
	}
	if p.allowed, ok = parsePrefixList(allowed, 64); !ok {
		return p, false
	}
	hasV6Address := false
	for _, addr := range p.addresses {
		if addr.Addr().Is6() {
			hasV6Address = true
		}
	}
	hasV6Route := false
	for _, prefix := range p.allowed {
		if prefix.Addr().Is6() {
			hasV6Route = true
		}
	}
	p.tunnelIPv6 = hasV6Address && hasV6Route
	return p, true
}

type wgReconnectCache struct {
	uid       uint32
	account   string
	publicKey string
	args      wgConnectArgs
	opts      Options
}

type accountArgs struct {
	AccountID string `json:"accountId"`
}

func decode(raw json.RawMessage, out any) bool {
	if len(raw) == 0 {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}

func (e *Engine) handleWireGuard(ctx context.Context, caller ipc.Caller, req ipc.Request) (any, *ipc.Error) {
	switch req.Method {
	case "resolveApiAddresses":
		return e.resolveAPI(ctx)
	case "isConnected":
		return e.wireGuardConnected(), nil
	case "isNetworkProtectionActive":
		return e.statusFor(ctx, caller, WireGuard)["active"], nil
	case "networkProtectionStatus":
		return e.statusFor(ctx, caller, WireGuard), nil
	case "trafficStatistics":
		return e.wireGuardTraffic(caller), nil
	case "getOrCreatePublicKey", "prepareIdentityForAccount", "recreateIdentityForAccount":
		var args accountArgs
		if !decode(req.Args, &args) || !identity.ValidAccountID(args.AccountID) {
			return nil, errKeyUnavailable
		}
		return e.wireGuardIdentity(ctx, caller, req.Method, args.AccountID)
	case "resetIdentity":
		return nil, e.resetWireGuardIdentity(ctx, caller)
	case "prepareConnection":
		opts, err := parseOptions(req.Args)
		if err != nil {
			return nil, errInvalidConfig
		}
		if err := e.lockFor(caller); err != nil {
			return nil, err
		}
		defer e.mu.Unlock()
		return nil, e.prepareLocked(ctx, caller, WireGuard, opts)
	case "connect":
		var args wgConnectArgs
		opts, err := parseOptions(req.Args)
		if err != nil || !decode(req.Args, &args) {
			return nil, errInvalidConfig
		}
		return nil, e.connectWireGuard(ctx, caller, args, opts)
	case "reconnect":
		return e.reconnectWireGuard(ctx, caller)
	case "disconnect":
		return nil, e.disconnect(ctx, caller, WireGuard)
	case "suspendForMigration":
		return nil, e.suspend(ctx, caller, WireGuard)
	}
	return nil, ipc.Errorf("not_implemented", "unknown method")
}

func (e *Engine) wireGuardConnected() bool {
	e.state.RLock()
	tunnel := e.wgTunnel
	e.state.RUnlock()
	if tunnel == nil {
		return false
	}
	stats, err := tunnel.Stats()
	if err != nil || stats.LastHandshake.IsZero() {
		return false
	}
	return time.Since(stats.LastHandshake) < handshakeFreshness
}

func (e *Engine) wireGuardTraffic(caller ipc.Caller) any {
	e.state.RLock()
	tunnel, owner := e.wgTunnel, e.wgOwner
	e.state.RUnlock()
	if tunnel == nil || (owner != caller.UID && !caller.IsRoot()) {
		return nil
	}
	stats, err := tunnel.Stats()
	if err != nil {
		return nil
	}
	return map[string]any{"received": stats.Received, "sent": stats.Sent}
}

func (e *Engine) wireGuardIdentity(ctx context.Context, caller ipc.Caller, method, account string) (any, *ipc.Error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, err := e.wgIDs.Load(caller.UID)
	exists := err == nil
	damaged := err != nil && !errors.Is(err, vault.ErrNotFound)

	replace := func() (identity.WireGuardIdentity, *ipc.Error) {
		// A replaced identity can no longer carry the old tunnel.
		e.stopWireGuardOwnedLocked(ctx, caller.UID)
		e.state.Lock()
		e.wgReconnect = nil
		e.state.Unlock()
		created, err := e.wgIDs.Create(caller.UID, account)
		if err != nil {
			slog.Error("WireGuard identity not stored", "error", err)
			return identity.WireGuardIdentity{}, errStorage
		}
		return created, nil
	}

	switch method {
	case "recreateIdentityForAccount":
		if _, ipcErr := replace(); ipcErr != nil {
			return nil, ipcErr
		}
		return nil, nil
	case "prepareIdentityForAccount":
		if exists && current.AccountID == account {
			return nil, nil
		}
		if exists && current.AccountID != account {
			// Another account's OpenVPN identity is no longer usable either.
			e.stopOpenVPNOwnedLocked(ctx, caller.UID)
			_ = e.ovpnIDs.Delete(caller.UID)
		}
		if _, ipcErr := replace(); ipcErr != nil {
			return nil, ipcErr
		}
		return nil, nil
	default: // getOrCreatePublicKey
		if exists && current.AccountID != account {
			return nil, errKeyUnavailable
		}
		if !exists || damaged {
			created, ipcErr := replace()
			if ipcErr != nil {
				return nil, ipcErr
			}
			current = created
		}
		public, err := current.PublicKey()
		if err != nil {
			return nil, errKeyUnavailable
		}
		return public, nil
	}
}

func (e *Engine) resetWireGuardIdentity(ctx context.Context, caller ipc.Caller) *ipc.Error {
	e.cancelOperation(caller)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopWireGuardOwnedLocked(ctx, caller.UID)
	e.state.Lock()
	e.wgReconnect = nil
	e.state.Unlock()
	if err := e.wgIDs.Delete(caller.UID); err != nil {
		return errStorage
	}
	_ = e.vault.Delete(caller.UID, lastWireGuardRecord)
	return nil
}

// stopWireGuardLocked removes the WireGuard interface (routes and DNS are
// handled by the caller).
func (e *Engine) stopWireGuardLocked() {
	e.state.Lock()
	tunnel := e.wgTunnel
	e.wgTunnel = nil
	e.state.Unlock()
	if tunnel != nil {
		if err := tunnel.Close(); err != nil {
			slog.Warn("WireGuard interface removal failed", "error", err)
		}
	} else {
		_ = wg.RemoveStale()
	}
}

// stopWireGuardOwnedLocked stops a WireGuard tunnel of uid and lowers the
// protection to its prepared phase.
func (e *Engine) stopWireGuardOwnedLocked(ctx context.Context, uid uint32) {
	e.state.RLock()
	running := e.wgTunnel != nil && e.wgOwner == uid
	e.state.RUnlock()
	if running {
		e.stopWireGuardLocked()
		e.lowerToPreparedLocked(ctx)
	}
}

func (e *Engine) connectWireGuard(parent context.Context, caller ipc.Caller, args wgConnectArgs, opts Options) *ipc.Error {
	plan, ok := args.plan()
	if !ok {
		return errInvalidConfig
	}
	ctx, done, ipcErr := e.beginOperation(parent, caller)
	if ipcErr != nil {
		return ipcErr
	}
	defer done()

	id, err := e.wgIDs.Load(caller.UID)
	if err != nil {
		return errKeyUnavailable
	}
	key, err := id.Key()
	if err != nil {
		return errKeyUnavailable
	}
	// Leave OpenVPN completely (tunnel, routes, DNS) before using WireGuard.
	e.stopOpenVPNLocked()
	e.lowerToPreparedLocked(ctx)
	if ipcErr := e.prepareLocked(ctx, caller, WireGuard, opts); ipcErr != nil {
		return ipcErr
	}
	endpoints, err := netconf.Resolve(ctx, plan.host, e.cfg.Mark)
	if err != nil || len(endpoints) == 0 {
		if ctx.Err() != nil {
			return errTunnel
		}
		return errEndpoint
	}
	endpoint := endpoints[0]
	e.state.Lock()
	e.endpoints = []firewall.Endpoint{{Addr: endpoint, Port: plan.port, Protocol: "udp"}}
	e.state.Unlock()
	if err := e.applyFirewall(ctx); err != nil {
		return &ipc.Error{Code: "network_protection_failed", Message: "The network protection could not be enabled."}
	}

	// Replace any previous WireGuard tunnel.
	e.stopWireGuardLocked()
	e.lowerToPreparedLocked(ctx)

	tunnel, err := wg.Up(wg.Config{
		PrivateKey:          key,
		PeerPublicKey:       plan.peer,
		Endpoint:            netip.AddrPortFrom(endpoint, plan.port),
		Addresses:           plan.addresses,
		AllowedIPs:          plan.allowed,
		Mark:                e.cfg.Mark,
		PersistentKeepalive: 25 * time.Second,
	})
	if err != nil {
		slog.Error("WireGuard interface not created", "error", err)
		return errTunnel
	}
	e.state.Lock()
	e.wgTunnel = tunnel
	e.wgOwner = caller.UID
	e.state.Unlock()

	fail := func(ipcErr *ipc.Error) *ipc.Error {
		e.stopWireGuardLocked()
		e.lowerToPreparedLocked(ctx)
		return ipcErr
	}
	spec := netconf.RouteSpec{
		Interface:  wg.InterfaceName,
		TunnelIPv6: plan.tunnelIPv6,
		Endpoints:  []netip.AddrPort{netip.AddrPortFrom(endpoint, plan.port)},
		DNS:        plan.dns,
		Split:      opts.splitMode(),
		Ranges:     opts.prefixes(),
		AllowLAN:   opts.SplitLAN,
	}
	if err := e.applyRoutesLocked(spec); err != nil {
		slog.Error("WireGuard routing failed", "error", err)
		return fail(errTunnel)
	}
	if err := e.promoteLocked(ctx, wg.InterfaceName, plan.tunnelIPv6); err != nil {
		return fail(&ipc.Error{Code: "network_protection_failed", Message: "The network protection could not be enabled."})
	}
	if err := e.dns.Apply(wg.InterfaceName, plan.dns); err != nil {
		slog.Error("WireGuard DNS failed", "error", err)
		return fail(errTunnel)
	}
	if !e.waitHandshake(ctx, tunnel, plan.dns[0]) {
		if ctx.Err() != nil {
			return fail(errTunnel)
		}
		return fail(errHandshake)
	}
	public, _ := id.PublicKey()
	e.state.Lock()
	e.wgReconnect = &wgReconnectCache{uid: caller.UID, account: id.AccountID, publicKey: public, args: args, opts: opts}
	e.state.Unlock()
	if err := e.saveLastWireGuard(caller.UID, args, opts); err != nil {
		slog.Warn("last WireGuard configuration not saved", "error", err)
	}
	slog.Info("WireGuard connected", "kernel", tunnel.Kernel, "ipv6", plan.tunnelIPv6, "split", string(opts.splitMode()))
	e.events.publish("tunnelConnected")
	return nil
}

// waitHandshake sends traffic into the tunnel until the first handshake.
func (e *Engine) waitHandshake(ctx context.Context, tunnel *wg.Tunnel, probe netip.Addr) bool {
	deadline := time.Now().Add(handshakeTimeout)
	for time.Now().Before(deadline) {
		if stats, err := tunnel.Stats(); err == nil && !stats.LastHandshake.IsZero() {
			return true
		}
		// Any packet routed into the interface starts the handshake.
		if conn, err := net.DialTimeout("udp", net.JoinHostPort(probe.String(), "53"), time.Second); err == nil {
			_, _ = conn.Write([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1})
			conn.Close()
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(500 * time.Millisecond):
		}
	}
	return false
}

func (e *Engine) reconnectWireGuard(ctx context.Context, caller ipc.Caller) (any, *ipc.Error) {
	e.state.RLock()
	cache := e.wgReconnect
	e.state.RUnlock()
	if cache == nil || cache.uid != caller.UID {
		return false, nil
	}
	id, err := e.wgIDs.Load(caller.UID)
	if err != nil {
		return false, nil
	}
	public, err := id.PublicKey()
	if err != nil || id.AccountID != cache.account || public != cache.publicKey {
		e.state.Lock()
		e.wgReconnect = nil
		e.state.Unlock()
		return false, nil
	}
	if ipcErr := e.connectWireGuard(ctx, caller, cache.args, cache.opts); ipcErr != nil {
		return nil, ipcErr
	}
	return true, nil
}

// disconnect is the explicit user request to stop protocol.
//
// When the protection belongs to the other protocol (prepared for a switch
// to it, possibly before its tunnel exists), only the tunnel of protocol is
// stopped and the protection stays armed: as on Windows, once the owner has
// moved, stopping the previous protocol cannot lift it. If that tunnel
// carried the routes and DNS, the protection is lowered to its prepared
// phase.
//
// When protocol owns the protection, every tunnel is stopped and the
// protection is released. A tunnel of the other protocol can coexist with a
// protection owned by protocol only when a switch to protocol was prepared
// and never completed: the explicit disconnect of the owner still releases
// everything, so the order of the clients' requests does not matter.
//
// Without a protection, only the tunnel of protocol is stopped if the other
// one is up; otherwise everything is released.
func (e *Engine) disconnect(ctx context.Context, caller ipc.Caller, protocol Protocol) *ipc.Error {
	if !e.callerOwns(caller) {
		return errOwnedByAnotherUser
	}
	e.cancelOperation(caller)
	if err := e.lockFor(caller); err != nil {
		return err
	}
	defer e.mu.Unlock()
	iface := wg.InterfaceName
	if protocol == OpenVPN {
		iface = ovpn.InterfaceName
	}
	e.state.RLock()
	var owner Protocol
	if e.prot != nil {
		owner = e.prot.Protocol
	}
	running := (protocol == WireGuard && e.wgTunnel != nil) || (protocol == OpenVPN && e.ovpnProc != nil)
	otherUp := (protocol == WireGuard && e.ovpnProc != nil) || (protocol == OpenVPN && e.wgTunnel != nil)
	routed := e.iface == iface
	e.state.RUnlock()
	stop := func() {
		if protocol == WireGuard {
			e.stopWireGuardLocked()
		} else {
			e.stopOpenVPNLocked()
		}
	}
	if owner != "" && owner != protocol {
		// Always called, as before: without a tunnel it still removes a
		// leftover interface of protocol.
		stop()
		if routed {
			// Routes and DNS of the stopped tunnel are stale.
			e.lowerToPreparedLocked(ctx)
		}
		if running || routed {
			slog.Info("tunnel stopped, protection kept for the other protocol", "protocol", string(protocol), "owner", string(owner))
		}
		return nil
	}
	if owner == "" && otherUp {
		// Nothing to release: the other tunnel is left alone.
		stop()
		return nil
	}
	if ipcErr := e.releaseLocked(ctx); ipcErr != nil {
		return ipcErr
	}
	slog.Info("disconnected", "protocol", string(protocol))
	e.events.publish("tunnelDisconnected")
	return nil
}

// suspend stops the tunnel of protocol and keeps the protection prepared,
// for a server migration.
func (e *Engine) suspend(ctx context.Context, caller ipc.Caller, protocol Protocol) *ipc.Error {
	if !e.callerOwns(caller) {
		return errOwnedByAnotherUser
	}
	e.cancelOperation(caller)
	if err := e.lockFor(caller); err != nil {
		return err
	}
	defer e.mu.Unlock()
	if protocol == WireGuard {
		e.stopWireGuardLocked()
	} else {
		e.stopOpenVPNLocked()
	}
	e.lowerToPreparedLocked(ctx)
	return nil
}
