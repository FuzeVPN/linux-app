// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
)

// Options are the protection settings sent with prepare and connect calls.
type Options struct {
	KillSwitch       bool               `json:"killSwitch"`
	DNSProtection    bool               `json:"dnsProtection"`
	WebRTCProtection bool               `json:"webRtcProtection"`
	SplitMode        firewall.SplitMode `json:"splitTunnelMode,omitempty"`
	SplitRanges      []string           `json:"splitTunnelRoutes,omitempty"`
	SplitLAN         bool               `json:"splitTunnelLan,omitempty"`
}

// optionArgs is the wire form; booleans default to the secure value when
// absent, as on Windows.
type optionArgs struct {
	KillSwitch       *bool    `json:"killSwitch"`
	DNSProtection    *bool    `json:"dnsProtection"`
	WebRTCProtection *bool    `json:"webRtcProtection"`
	SplitMode        string   `json:"splitTunnelMode"`
	SplitRanges      []string `json:"splitTunnelRoutes"`
	SplitLAN         bool     `json:"splitTunnelLan"`
}

func boolOr(value *bool, fallback bool) bool {
	if value == nil {
		return fallback
	}
	return *value
}

// forbiddenRanges are refused at the privileged boundary, like the Windows
// split_tunnel_policy.h.
var forbiddenRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("ff00::/8"),
}

const maxSplitRanges = 16

func overlaps(a, b netip.Prefix) bool {
	if a.Addr().BitLen() != b.Addr().BitLen() {
		return false
	}
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

// parseOptions decodes and validates the protection options of raw.
func parseOptions(raw json.RawMessage) (Options, error) {
	var args optionArgs
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			return Options{}, err
		}
	}
	opts := Options{
		KillSwitch:       boolOr(args.KillSwitch, true),
		DNSProtection:    boolOr(args.DNSProtection, true),
		WebRTCProtection: boolOr(args.WebRTCProtection, true),
	}
	switch args.SplitMode {
	case "", "off":
		if len(args.SplitRanges) > 0 || args.SplitLAN {
			return Options{}, fmt.Errorf("split ranges without mode")
		}
		return opts, nil
	case "exclude", "include":
	default:
		return Options{}, fmt.Errorf("unknown split mode")
	}
	if len(args.SplitRanges) > maxSplitRanges {
		return Options{}, fmt.Errorf("too many split ranges")
	}
	if args.SplitMode == "include" && (args.SplitLAN || len(args.SplitRanges) == 0) {
		return Options{}, fmt.Errorf("invalid inclusion")
	}
	seen := map[netip.Prefix]bool{}
	for _, text := range args.SplitRanges {
		prefix, err := netip.ParsePrefix(text)
		if err != nil || prefix != prefix.Masked() || prefix.Bits() == 0 || seen[prefix] {
			return Options{}, fmt.Errorf("invalid split range")
		}
		for _, forbidden := range forbiddenRanges {
			if overlaps(prefix, forbidden) {
				return Options{}, fmt.Errorf("reserved split range")
			}
		}
		seen[prefix] = true
		opts.SplitRanges = append(opts.SplitRanges, prefix.String())
	}
	opts.SplitMode = firewall.SplitMode(args.SplitMode)
	opts.SplitLAN = args.SplitLAN
	return opts, nil
}

func (o Options) prefixes() []netip.Prefix {
	var result []netip.Prefix
	for _, text := range o.SplitRanges {
		if p, err := netip.ParsePrefix(text); err == nil {
			result = append(result, p)
		}
	}
	return result
}

func (o Options) splitMode() firewall.SplitMode {
	if o.SplitMode == "" {
		return firewall.SplitOff
	}
	return o.SplitMode
}

// applyFirewall renders the current protection. Applies are serialized and
// each one reads the latest state, so the last apply always wins.
//
// A cancelled operation must still leave nftables consistent with the
// engine state, so the apply ignores the caller's cancellation and only
// keeps its own time limit.
func (e *Engine) applyFirewall(parent context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 20*time.Second)
	defer cancel()
	e.fwMu.Lock()
	defer e.fwMu.Unlock()
	e.state.RLock()
	p := e.prot
	policy := firewall.Policy{Mark: e.cfg.Mark}
	for _, bridge := range e.bridges {
		policy.LocalBridges = append(policy.LocalBridges, bridge.Name)
	}
	if p != nil {
		policy.Phase = p.Phase
		policy.KillSwitch = p.Options.KillSwitch
		policy.DNSProtection = p.Options.DNSProtection
		policy.WebRTCProtection = p.Options.WebRTCProtection
		policy.Split = p.Options.splitMode()
		policy.SplitRanges = p.Options.prefixes()
		policy.AllowLAN = p.Options.SplitLAN
		policy.Interface = e.iface
		policy.TunnelIPv6 = e.tunnelIPv6 && p.Phase == firewall.PhaseTunnel
		policy.Endpoints = append([]firewall.Endpoint(nil), e.endpoints...)
		policy.APIAddresses = append([]netip.Addr(nil), e.apiAddrs...)
	}
	e.state.RUnlock()
	if p == nil {
		err := firewall.Remove(ctx)
		if err == nil {
			e.fwPresent.Store(false)
		}
		e.fwDirty.Store(err != nil)
		return err
	}
	if err := firewall.Apply(ctx, policy); err != nil {
		slog.Error("protection not applied", "error", err)
		if present, presentErr := firewall.Present(ctx); presentErr == nil {
			e.fwPresent.Store(present)
		}
		e.fwDirty.Store(true)
		return err
	}
	e.fwPresent.Store(true)
	e.fwDirty.Store(false)
	return nil
}

// prepareLocked installs (or updates) the protection for protocol, owned by
// caller, without changing an existing tunnel of that protocol.
func (e *Engine) prepareLocked(ctx context.Context, caller ipc.Caller, protocol Protocol, opts Options) *ipc.Error {
	// Arming from nothing: the clients may already hold connections to the
	// API opened with the system resolver. Allow those addresses (and the
	// service's own answer) before the firewall closes everything else.
	e.state.RLock()
	arming := e.prot == nil && len(e.apiAddrs) == 0
	e.state.RUnlock()
	var known []netip.Addr
	if arming {
		known = e.lookupAPI(ctx)
	}

	e.state.Lock()
	if len(known) > 0 {
		e.apiAddrs = mergeAddrs(e.apiAddrs, known)
	}
	previous := e.prot
	phase := firewall.PhasePrepared
	if previous != nil && previous.Protocol == protocol && previous.Phase == firewall.PhaseTunnel {
		phase = firewall.PhaseTunnel
	}
	owner := caller.UID
	if previous != nil && caller.IsRoot() {
		// Root acts on behalf of the current owner.
		owner = previous.Owner
	}
	e.prot = &protection{Owner: owner, Protocol: protocol, Options: opts, Phase: phase}
	if previous == nil || previous.Protocol != protocol {
		e.endpoints = nil
	}
	e.state.Unlock()
	if err := e.persistProtection(e.prot); err != nil {
		slog.Warn("protection intent not persisted", "error", err)
	}
	if err := e.applyFirewall(ctx); err != nil {
		return &ipc.Error{Code: "network_protection_failed", Message: "The network protection could not be enabled.",
			Details: map[string]any{"stage": "nftables"}}
	}
	return nil
}

// promoteLocked switches the protection to the tunnel phase for iface.
func (e *Engine) promoteLocked(ctx context.Context, iface string, tunnelIPv6 bool) error {
	e.state.Lock()
	if e.prot != nil {
		e.prot.Phase = firewall.PhaseTunnel
	}
	e.iface = iface
	e.tunnelIPv6 = tunnelIPv6
	e.state.Unlock()
	return e.applyFirewall(ctx)
}

// lowerToPreparedLocked removes tunnel routing and DNS and returns the
// protection to its prepared phase. The firewall keeps blocking.
func (e *Engine) lowerToPreparedLocked(ctx context.Context) {
	if err := e.dns.Revert(); err != nil {
		slog.Warn("resolver revert failed", "error", err)
	}
	if err := e.routing.Remove(); err != nil {
		slog.Warn("routing cleanup failed", "error", err)
	}
	e.state.Lock()
	if e.prot != nil {
		e.prot.Phase = firewall.PhasePrepared
	}
	e.iface = ""
	e.tunnelIPv6 = false
	e.route = nil
	active := e.prot != nil
	e.state.Unlock()
	if active {
		_ = e.applyFirewall(ctx)
	}
}

// releaseLocked stops every tunnel and removes the protection entirely.
func (e *Engine) releaseLocked(ctx context.Context) *ipc.Error {
	e.stopWireGuardLocked()
	e.stopOpenVPNLocked()
	if err := e.dns.Revert(); err != nil {
		slog.Warn("resolver revert failed", "error", err)
	}
	routeErr := e.routing.Remove()
	e.state.Lock()
	e.prot = nil
	e.iface = ""
	e.tunnelIPv6 = false
	e.endpoints = nil
	e.apiAddrs = nil
	e.route = nil
	e.state.Unlock()
	// Through applyFirewall (fwMu): an apply already in flight cannot
	// reinstall the table after this removal.
	fwErr := e.applyFirewall(ctx)
	if err := e.persistProtection(nil); err != nil {
		slog.Warn("protection intent not removed", "error", err)
	}
	if fwErr != nil || routeErr != nil {
		slog.Error("release incomplete", "firewall", fwErr, "routing", routeErr)
		return &ipc.Error{Code: "network_protection_failed", Message: "The network protection could not be removed."}
	}
	return nil
}

// statusFor returns the protection status as seen from protocol.
func (e *Engine) statusFor(ctx context.Context, caller ipc.Caller, protocol Protocol) map[string]any {
	e.state.RLock()
	p := e.prot
	var phase firewall.Phase
	var killSwitch bool
	var owner uint32
	var protocolOwner Protocol
	if p != nil {
		phase, killSwitch, owner, protocolOwner = p.Phase, p.Options.KillSwitch, p.Owner, p.Protocol
	}
	e.state.RUnlock()
	inactive := map[string]any{"active": false, "killSwitch": false, "phase": "inactive", "ownedByAnotherUser": false, "runtimeAbsent": false}
	if p == nil || protocolOwner != protocol || !e.fwPresent.Load() {
		return inactive
	}
	return map[string]any{
		"active":             true,
		"killSwitch":         killSwitch,
		"phase":              string(phase),
		"ownedByAnotherUser": owner != caller.UID && owner != ownerAnyone && !caller.IsRoot(),
		"runtimeAbsent":      false,
	}
}

// resolveAPI resolves the API host with the marked transport and lets those
// addresses through the protection (TCP 443 only).
func (e *Engine) resolveAPI(ctx context.Context) ([]string, *ipc.Error) {
	e.state.RLock()
	active := e.prot != nil
	tunnel := active && e.prot.Phase == firewall.PhaseTunnel
	e.state.RUnlock()
	if !active || tunnel {
		// Nothing blocks the network, or the system resolver already goes
		// through the tunnel: the client may use it.
		return []string{}, nil
	}
	addrs, err := netconf.Resolve(ctx, e.cfg.APIHost, e.cfg.Mark)
	if err != nil {
		return nil, &ipc.Error{Code: "api_bootstrap_unavailable", Message: "API bootstrap resolution failed."}
	}
	// Addresses already allowed stay allowed: a client may keep using a
	// connection to one of them.
	e.state.Lock()
	merged := mergeAddrs(e.apiAddrs, addrs)
	changed := !sameAddrs(e.apiAddrs, merged)
	e.apiAddrs = merged
	e.state.Unlock()
	if changed {
		_ = e.applyFirewall(ctx)
	}
	result := make([]string, len(addrs))
	for i, a := range addrs {
		result[i] = a.String()
	}
	return result, nil
}

// lookupAPI resolves the API host with the system resolver (what clients
// used before the protection) and with the service's marked transport.
func (e *Engine) lookupAPI(parent context.Context) []netip.Addr {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 4*time.Second)
	defer cancel()
	var found []netip.Addr
	if system, err := net.DefaultResolver.LookupNetIP(ctx, "ip", e.cfg.APIHost); err == nil {
		for _, a := range system {
			a = a.Unmap()
			if a.IsGlobalUnicast() && !a.IsPrivate() {
				found = append(found, a)
			}
		}
	}
	if marked, err := netconf.Resolve(ctx, e.cfg.APIHost, e.cfg.Mark); err == nil {
		found = append(found, marked...)
	}
	return mergeAddrs(nil, found)
}

// mergeAddrs returns the union of a and b without duplicates, at most 16
// addresses, keeping the order of first appearance.
func mergeAddrs(a, b []netip.Addr) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var result []netip.Addr
	for _, list := range [][]netip.Addr{a, b} {
		for _, addr := range list {
			if !addr.IsValid() || addr.Zone() != "" || seen[addr] || len(result) >= 16 {
				continue
			}
			seen[addr] = true
			result = append(result, addr)
		}
	}
	return result
}

func sameAddrs(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
