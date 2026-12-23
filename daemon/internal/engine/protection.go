// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/user"
	"strconv"
	"strings"
	"sync"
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

// forbiddenRanges are refused at the privileged boundary, like the split
// tunnel policy of the Windows client (in the Windows repository).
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
	p, policy := e.firewallPolicy()
	if policy.Phase == firewall.PhasePrepared {
		policy.TimeDaemonUIDs = timeDaemonUIDs(lookupUser)
	}
	policy.DHCPClientUIDs = accountUIDs(lookupUser, dhcpClientAccounts)
	if p == nil {
		return e.removeFirewallLocked(ctx)
	}
	e.fwLeftover.Store(false)
	if err := applyTable(ctx, policy); err != nil {
		slog.Error("protection not applied", "error", err)
		if present, presentErr := tablePresent(ctx); presentErr == nil {
			e.fwPresent.Store(present)
		}
		e.fwDirty.Store(true)
		return err
	}
	e.fwPresent.Store(true)
	e.fwDirty.Store(false)
	return nil
}

// removeFirewallLocked removes the table when no protection is armed. fwMu
// must be held.
//
// A failed removal only leaves the network blocked if the table is still
// there: nft is asked, and when it cannot answer either (no nf_tables in the
// kernel, no CAP_NET_ADMIN, nft hung), what this run installed or found at
// startup decides (fwPresent). An arming that nft refused installed nothing
// (nft -f is one transaction), so it never counts: neither releasePending
// nor a retry of the watchdog follows it.
func (e *Engine) removeFirewallLocked(ctx context.Context) error {
	err := removeTable(ctx)
	if err == nil {
		e.fwPresent.Store(false)
		e.fwDirty.Store(false)
		e.fwLeftover.Store(false)
		return nil
	}
	present, presentErr := tablePresent(ctx)
	if presentErr == nil {
		e.fwPresent.Store(present)
	} else {
		// Without nft nothing can be removed, and the watchdog does not retry.
		present = e.fwPresent.Load() && nftAvailable()
	}
	e.fwDirty.Store(present)
	e.fwLeftover.Store(present)
	if presentErr == nil && !present {
		// Nothing left to remove.
		return nil
	}
	return err
}

// firewallPolicy returns the armed protection (nil when none is) and the
// policy that renders it, read under the state lock. The lock is released
// with defer: a panic recovered further up (the watchdog, the request
// handler) must not leave it held, which would block every later apply and
// every state change.
func (e *Engine) firewallPolicy() (*protection, firewall.Policy) {
	e.state.RLock()
	defer e.state.RUnlock()
	p := e.prot
	policy := firewall.Policy{Mark: e.cfg.Mark, LocalBridges: safeBridges(e.bridges)}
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
		// e.endpoints always belong to the protocol of the protection
		// (prepareLocked clears them when it changes). Only WireGuard
		// marks every packet of its transport; OpenVPN with data channel
		// offload does not.
		policy.EndpointsMarked = p.Protocol == WireGuard
		if e.wgStealth != nil {
			policy.StealthPort = e.wgStealth.listen.Port()
		}
		policy.StealthReplies = append([]firewall.StealthReply(nil), e.stealthGuards...)
		policy.APIAddresses = e.apiAddrs.addresses()
		policy.APIUIDs = apiUIDs(p.Owner, e.apiAddrs)
		if p.Phase == firewall.PhaseTunnel && e.route != nil {
			policy.TunnelDNS = append([]netip.Addr(nil), e.route.DNS...)
		}
		if p.Phase == firewall.PhaseTunnel {
			// From the engine, not the interface: while OpenVPN recreates
			// its interface (persist-tun), an apply must still guard the
			// addresses ConfigureInterface puts back.
			policy.TunnelAddresses = append([]netip.Addr(nil), e.tunnelAddrs...)
		}
	}
	return p, policy
}

// releasePending is the releasePending flag of the status replies (contract
// C9 with the clients): no protection is armed, but the removal of its table
// failed while the table is still installed (removeFirewallLocked), and the
// watchdog keeps retrying it, so the network stays blocked. The next
// successful removal clears it; arming a protection hides it, and its apply
// clears it.
func (e *Engine) releasePending() bool {
	e.state.RLock()
	armed := e.prot != nil
	e.state.RUnlock()
	return !armed && e.fwLeftover.Load()
}

// skippedBridges remembers the bridges last left out of the policy, so the
// periodic re-application logs each change only once.
var skippedBridges struct {
	sync.Mutex
	names string
}

// safeBridges returns the local bridges the policy can name, with their
// subnets. Linux accepts names nft could not quote safely: such a bridge is
// left out, with a warning, instead of the whole protection failing. Its
// containers or virtual machines are then filtered like any other
// destination, and the strict reverse path check of the marking still
// refuses the requests they could forge.
func safeBridges(bridges []netconf.Bridge) []firewall.Bridge {
	var safe []firewall.Bridge
	var skipped []string
	for _, b := range bridges {
		if firewall.SafeBridgeName(b.Name) {
			safe = append(safe, firewall.Bridge{Name: b.Name, Prefixes: append([]netip.Prefix(nil), b.Prefixes...)})
		} else {
			skipped = append(skipped, strconv.Quote(b.Name))
		}
	}
	list := strings.Join(skipped, ", ")
	skippedBridges.Lock()
	changed := list != skippedBridges.names
	skippedBridges.names = list
	skippedBridges.Unlock()
	if changed && list != "" {
		slog.Warn("local bridges left out of the network protection: unsupported name", "bridges", list)
	}
	return safe
}

// timeDaemonAccounts are the accounts the time synchronization daemons of
// the supported distributions run as: systemd-timesyncd, chrony (Debian and
// Ubuntu, Fedora and EL), ntpd and NTPsec.
var timeDaemonAccounts = []string{"systemd-timesync", "_chrony", "chrony", "ntp", "ntpsec"}

// timeDaemonUIDs resolves the accounts of the time daemons present on this
// computer. Absent accounts are ignored, and root is never returned: the
// exception must not open NTP to every process running as root.
func timeDaemonUIDs(lookup func(string) (*user.User, error)) []uint32 {
	return accountUIDs(lookup, timeDaemonAccounts)
}

// dhcpClientAccounts are the accounts DHCP clients run as besides root
// (NetworkManager, dhclient, udhcpc): systemd-networkd, and dhcpcd with
// privilege separation (Debian and Ubuntu, then Fedora and EL).
var dhcpClientAccounts = []string{"systemd-network", "_dhcpcd", "dhcpcd"}

// accountUIDs resolves the accounts of names present on this computer.
// Absent accounts are ignored, and root is never returned.
func accountUIDs(lookup func(string) (*user.User, error), names []string) []uint32 {
	var uids []uint32
	for _, name := range names {
		u, err := lookup(name)
		if err != nil {
			continue
		}
		uid, err := strconv.ParseUint(u.Uid, 10, 32)
		if err != nil || uid == 0 {
			continue
		}
		uids = append(uids, uint32(uid))
	}
	return uids
}

// prepareLocked installs (or updates) the protection for protocol, owned by
// caller, without changing an existing tunnel of that protocol.
//
// When nftables refuses the new protection, the previous one (or none) is
// put back, in the engine and in protection.json: the owner and the state
// the clients read never describe a protection the kernel does not hold.
func (e *Engine) prepareLocked(ctx context.Context, caller ipc.Caller, protocol Protocol, opts Options) *ipc.Error {
	// Arming from nothing: the clients may already hold connections to the
	// API opened with the system resolver. Allow those addresses (and the
	// service's own answer) before the firewall closes everything else. Only
	// the protection decides: API addresses left by a resolution that ended
	// after a release must not skip this lookup.
	e.state.RLock()
	arming := e.prot == nil
	e.state.RUnlock()
	var known []netip.Addr
	if arming {
		known = e.lookupAPI(ctx)
	}

	e.state.Lock()
	previous := e.prot
	previousResume := e.wgResumeLast
	previousEndpoints := e.endpoints
	previousAPI := e.apiAddrs
	if arming {
		e.apiAddrs = (*apiExceptions)(nil).update(known)
	}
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
	// Clients prepare again before reconnecting, possibly with new options.
	// Only the same owner's existing WireGuard protection can carry the
	// permission to resume across this update.
	if previous != nil && previous.Protocol == WireGuard && protocol == WireGuard && previous.Owner == owner {
		e.prot.ResumeWireGuard = previous.ResumeWireGuard
		e.prot.ResumeBoot = previous.ResumeBoot
	} else {
		e.wgResumeLast = false
	}
	if previous == nil || previous.Protocol != protocol {
		e.endpoints = nil
	}
	e.state.Unlock()
	rollback := func() {
		e.state.Lock()
		e.prot = previous
		e.wgResumeLast = previousResume
		e.endpoints = previousEndpoints
		if arming {
			e.apiAddrs = previousAPI
		}
		e.state.Unlock()
	}
	if err := e.persistProtection(e.prot); err != nil {
		slog.Warn("protection intent not persisted", "error", err)
		if previous != nil && previous.ResumeWireGuard && !e.prot.ResumeWireGuard {
			// A protocol switch would still select the previous WireGuard
			// server when the service restarts.
			rollback()
			return errStorage
		}
	}
	if err := e.applyFirewall(ctx); err != nil {
		rollback()
		if err := e.persistProtection(previous); err != nil {
			slog.Warn("protection intent not restored", "error", err)
		}
		// nftables still holds the previous table (or none): one transaction
		// replaces it. Applying the previous state again clears the retry of
		// the watchdog, or keeps it on what the engine now describes.
		_ = e.applyFirewall(ctx)
		return &ipc.Error{Code: "network_protection_failed", Message: "The network protection could not be enabled.",
			Details: map[string]any{"stage": "nftables"}}
	}
	return nil
}

// promoteLocked switches the protection to the tunnel phase for iface, whose
// addresses the service configured.
func (e *Engine) promoteLocked(ctx context.Context, iface string, addrs []netip.Addr, tunnelIPv6 bool) error {
	e.state.Lock()
	if e.prot != nil {
		e.prot.Phase = firewall.PhaseTunnel
	}
	e.iface = iface
	e.tunnelAddrs = append([]netip.Addr(nil), addrs...)
	e.tunnelIPv6 = tunnelIPv6
	e.state.Unlock()
	// A connectivity probe in flight may be proving the API by a handshake
	// outside the tunnel: stopped, the tunnel carries that name from now on
	// (connectivityAnchor).
	anchorChanged()
	return e.applyFirewall(ctx)
}

// forgetRoutes stops the watchdog maintaining a dismantled tunnel, but
// leaves the firewall guarding any reverse rules that may still exist.
// The caller holds the state lock.
func (e *Engine) forgetRoutes(cleanupErr error) {
	e.route = nil
	if cleanupErr == nil {
		e.stealthGuards = nil
	}
}

// lowerToPreparedLocked removes tunnel routing and DNS and returns the
// protection to its prepared phase, without the exception of the server:
// that of OpenVPN (an address and a port open to every process) must not
// outlive its tunnel or a failed connection. The firewall keeps blocking.
func (e *Engine) lowerToPreparedLocked(ctx context.Context) {
	if err := e.dns.Revert(); err != nil {
		slog.Warn("resolver revert failed", "error", err)
	}
	routeErr := e.routing.Remove()
	if routeErr != nil {
		slog.Warn("routing cleanup failed", "error", routeErr)
	}
	e.state.Lock()
	if e.prot != nil {
		e.prot.Phase = firewall.PhasePrepared
	}
	e.iface = ""
	e.tunnelAddrs = nil
	e.tunnelIPv6 = false
	e.forgetRoutes(routeErr)
	e.endpoints = nil
	active := e.prot != nil
	e.state.Unlock()
	if active {
		_ = e.applyFirewall(ctx)
	}
}

// releaseLocked stops every tunnel and removes the protection entirely. The
// reconnection caches go with it, and so does the resumption of
// wireguard-last.json: after an explicit disconnect, a reconnect never
// brings back an older configuration or its options.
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
	e.tunnelAddrs = nil
	e.tunnelIPv6 = false
	e.endpoints = nil
	e.apiAddrs = nil
	e.forgetRoutes(routeErr)
	e.wgReconnect = nil
	e.ovpnReconnect = nil
	e.wgResumeLast = false
	e.tunnelLost = false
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

// protectionView is the protection as the clients see it. Every status read
// (networkProtectionStatus of both protocols, system.status and
// system.localDiagnostics) is built from it, so they all describe e.prot,
// the state the ownership checks use.
type protectionView struct {
	protocol           Protocol
	phase              firewall.Phase
	options            Options
	ownedByAnotherUser bool
	// ownerAway is true when the protection belongs to another account
	// that is away, so the caller may release it (disconnect).
	ownerAway bool
	// enforced is false while nftables does not hold the table the engine
	// last asked for (refused apply, table deleted by another program). The
	// watchdog keeps applying it, so the protection is still reported, and
	// it can still be released.
	enforced bool
}

// blocking returns the protections that hold now: none while the table is
// not enforced. Clients read killSwitch as "traffic is blocked" (the
// interface's blocksTraffic, the "traffic blocked" line of the command
// line client), so the reads never claim a block nftables does not hold;
// the protection stays reported, with its stop action.
func (v protectionView) blocking() Options {
	o := v.options
	if !v.enforced {
		o.KillSwitch = false
		o.DNSProtection = false
		o.WebRTCProtection = false
	}
	return o
}

// viewProtection returns the protection as seen by caller, if one exists.
func (e *Engine) viewProtection(caller ipc.Caller) (protectionView, bool) {
	e.state.RLock()
	p := e.prot
	var v protectionView
	var owner uint32
	if p != nil {
		owner = p.Owner
		v = protectionView{
			protocol:           p.Protocol,
			phase:              p.Phase,
			options:            p.Options,
			ownedByAnotherUser: ownedByAnother(caller, p.Owner),
		}
	}
	e.state.RUnlock()
	if p == nil {
		return protectionView{}, false
	}
	v.enforced = e.fwPresent.Load() && !e.fwDirty.Load()
	// ownerAway may ask logind: outside the state lock.
	v.ownerAway = e.ownerAwayFor(caller, owner)
	return v, true
}

// statusFor returns the protection status as seen from protocol.
func (e *Engine) statusFor(_ context.Context, caller ipc.Caller, protocol Protocol) map[string]any {
	v, ok := e.viewProtection(caller)
	if !ok || v.protocol != protocol {
		// releasePending is false while the other protocol holds a
		// protection.
		return map[string]any{"active": false, "killSwitch": false, "phase": "inactive", "ownedByAnotherUser": false, "ownerAway": false, "runtimeAbsent": false, "enforced": false,
			"releasePending": e.releasePending()}
	}
	return map[string]any{
		"active":             true,
		"killSwitch":         v.blocking().KillSwitch,
		"phase":              string(v.phase),
		"ownedByAnotherUser": v.ownedByAnotherUser,
		"ownerAway":          v.ownerAway,
		"runtimeAbsent":      false,
		"enforced":           v.enforced,
		"releasePending":     false,
	}
}

var (
	errAPIBootstrap = &ipc.Error{Code: "api_bootstrap_unavailable", Message: "API bootstrap resolution failed."}
	errAPIUpdate    = &ipc.Error{Code: "network_protection_failed", Message: "The network protection could not be updated."}
	// errCaptivePortal is contract C7 with the clients.
	errCaptivePortal = &ipc.Error{Code: "captive_portal_suspected",
		Message: "This network seems to require signing in on a web page. Disconnect to lift the protection, sign in, then connect again."}
	// errNetworkUnavailable: this computer has no Internet connection
	// (system.connectivity offline), which no other server, protocol or
	// API request can help.
	errNetworkUnavailable = &ipc.Error{Code: "network_unavailable", Message: "This computer is not connected to the Internet."}
)

// Indirections the tests replace.
var (
	resolveMarked     = netconf.Resolve
	portalSuspected   = netconf.CaptivePortalSuspected
	checkConnectivity = netconf.CheckConnectivity
	anchorChanged     = netconf.ConnectivityAnchorChanged
	removeTable       = firewall.Remove
	nftAvailable      = firewall.Available
	tablePresent      = firewall.Present
	applyTable        = firewall.Apply
	lookupUser        = user.Lookup
)

// leavesSystemResolverOpen reports whether a prepared protection with these
// options lets the system resolver and a direct connection to the API
// through for every account: no DNS block (kill switch and DNS protection
// off), and no block of IPv4 TCP, which the WebRTC protection adds outside
// the inclusion mode. Only IPv6 stays blocked, and the dialer falls back to
// IPv4.
func (o Options) leavesSystemResolverOpen() bool {
	return !o.KillSwitch && !o.DNSProtection && (!o.WebRTCProtection || o.splitMode() == firewall.SplitInclude)
}

// resolveAPIArgs are the optional arguments of resolveApiAddresses
// (contract C10): APIUnreachable tells that an API request of the client
// failed at the transport level (timeout, refused or reset connection, TLS
// failure) while a protection is retained.
type resolveAPIArgs struct {
	APIUnreachable bool `json:"apiUnreachable"`
}

// resolveAPI resolves the API host with the marked transport and lets those
// addresses through the protection (TCP 443 only, for the sockets of the
// protection owner and root). It returns only addresses the protection now
// lets through for caller, and an empty list only when nothing blocks the
// system resolver.
//
// Only the accounts the exception admits may change it: another account
// would get addresses its own sockets cannot reach, and each of its answers
// would push out addresses the owner's client may still use. When the
// options of the protection block neither its system resolver nor its
// connection (leavesSystemResolverOpen), another account gets the empty
// list instead of a refusal, and the exception is left alone.
//
// apiUnreachable (contract C10): a sign-in page may answer DNS and hold the
// connections, so the resolution succeeds while the API cannot be reached.
// While the protection blocks the network in its prepared phase, the portal
// probe then runs first, and captive_portal_suspected replaces the answer
// when it suggests a portal.
//
// A marked resolution that fails on a computer that is offline gives
// network_unavailable instead of api_bootstrap_unavailable: the clients
// then say there is no Internet connection, not that the API is blocked.
func (e *Engine) resolveAPI(ctx context.Context, caller ipc.Caller, apiUnreachable bool) ([]string, *ipc.Error) {
	e.state.RLock()
	prepared := e.prot != nil && e.prot.Phase == firewall.PhasePrepared
	refused := prepared && ownedByAnother(caller, e.prot.Owner)
	open := prepared && e.prot.Options.leavesSystemResolverOpen()
	e.state.RUnlock()
	if !prepared {
		// Nothing blocks the network, or the system resolver already goes
		// through the tunnel: the client may use it.
		return []string{}, nil
	}
	if refused {
		if open {
			return []string{}, nil
		}
		return nil, errOwnedByAnotherUser
	}
	if apiUnreachable {
		if portal := e.portalOr(ctx, nil); portal != nil {
			return nil, portal
		}
	}
	addrs, err := resolveMarked(ctx, e.cfg.APIHost, e.cfg.Mark)
	if err != nil {
		if portal := e.portalOr(ctx, nil); portal != nil {
			return nil, portal
		}
		return nil, e.offlineOr(ctx, errAPIBootstrap)
	}
	e.state.Lock()
	if e.prot == nil || e.prot.Phase != firewall.PhasePrepared {
		// Released or promoted to the tunnel during the resolution: no
		// exception is needed any more, and none may outlive a release.
		e.state.Unlock()
		return []string{}, nil
	}
	if ownedByAnother(caller, e.prot.Owner) {
		open := e.prot.Options.leavesSystemResolverOpen()
		e.state.Unlock()
		if open {
			return []string{}, nil
		}
		return nil, errOwnedByAnotherUser
	}
	before := e.apiAddrs
	after := before.update(addrs)
	if e.prot.Owner == ownerAnyone && !caller.IsRoot() {
		after = after.withGuest(caller.UID)
		if !after.admits(caller.UID) {
			// Every guest place is taken: this account's sockets would not
			// get through.
			e.state.Unlock()
			return nil, errAPIBootstrap
		}
	}
	e.apiAddrs = after
	e.state.Unlock()
	if !before.same(after) || e.fwDirty.Load() {
		if err := e.applyFirewall(ctx); err != nil {
			return nil, errAPIUpdate
		}
	}

	e.state.RLock()
	prepared = e.prot != nil && e.prot.Phase == firewall.PhasePrepared
	current := e.apiAddrs
	e.state.RUnlock()
	if !prepared {
		return []string{}, nil
	}
	if current != after {
		// Another resolution stored a newer set after this one, and its
		// apply may still wait behind ours: render it before answering from
		// it. Applies read the latest state, so this one renders it or a
		// newer set, which still holds its latest answer.
		if err := e.applyFirewall(ctx); err != nil {
			return nil, errAPIUpdate
		}
	}
	result := current.answer(addrs)
	if len(result) == 0 {
		return nil, errAPIBootstrap
	}
	return result, nil
}

// portalOr returns captive_portal_suspected instead of fallback when the
// protection blocks the network in its prepared phase and the connectivity
// probe suggests a sign-in page (netconf.CaptivePortalSuspected: a check
// answered like one, none as expected, and the API does not answer over
// TLS): neither the browser nor the connectivity check of the desktop can
// reach it until the protection is lifted.
func (e *Engine) portalOr(ctx context.Context, fallback *ipc.Error) *ipc.Error {
	e.state.RLock()
	blocking := e.prot != nil && e.prot.Phase == firewall.PhasePrepared &&
		(e.prot.Options.KillSwitch || e.prot.Options.DNSProtection)
	e.state.RUnlock()
	if !blocking || ctx.Err() != nil {
		return fallback
	}
	if portalSuspected(ctx, e.cfg.Mark) {
		slog.Warn("captive portal suspected")
		return errCaptivePortal
	}
	return fallback
}

// offlineOr returns network_unavailable instead of fallback when this
// computer is offline (system.connectivity): no link or no default route,
// which the kernel alone tells. A failure there is not the server's, the
// API's nor the protocol's. A network that answers nothing keeps fallback:
// its silence may be meant to stop the attempts, and the next protocol may
// still get through. A caller whose context ended keeps fallback too.
func (e *Engine) offlineOr(ctx context.Context, fallback *ipc.Error) *ipc.Error {
	if ctx.Err() != nil {
		return fallback
	}
	if checkConnectivity(ctx, e.cfg.Mark) == netconf.ConnectivityOffline {
		slog.Warn("this computer is offline")
		return errNetworkUnavailable
	}
	return fallback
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
	if marked, err := resolveMarked(ctx, e.cfg.APIHost, e.cfg.Mark); err == nil {
		found = append(found, marked...)
	}
	return mergeAddrs(nil, found)
}

// maxAPIAddresses bounds the API exception.
const maxAPIAddresses = 16

// maxAPIGuests bounds the accounts let through while the owner is unknown.
const maxAPIGuests = 8

// apiExceptions are the API addresses the protection lets through (TCP 443)
// and the accounts that may use them. A value is never changed once stored
// in the engine: every change stores a new one.
//
// Each resolution replaces the set instead of adding to it: the set keeps
// the latest answer and the one before, so a client still using an address
// of the previous answer keeps its connection, while an address only an
// older answer gave (a rotated CDN address, or one a lying DNS server
// slipped in) disappears. The latest answer always fits, so every address
// returned to a client is let through.
type apiExceptions struct {
	allowed []netip.Addr // latest answer first
	latest  []netip.Addr
	// guests are the authorized accounts that asked for the addresses while
	// the protection had no known owner (restored from an unreadable
	// record, releasable by any of them).
	guests []uint32
}

// update returns the exceptions after a new answer, or nil when nothing is
// let through.
func (x *apiExceptions) update(answer []netip.Addr) *apiExceptions {
	next := &apiExceptions{latest: mergeAddrs(answer, nil)}
	var previous []netip.Addr
	if x != nil {
		previous = x.latest
		next.guests = x.guests
	}
	next.allowed = mergeAddrs(next.latest, previous)
	if len(next.allowed) == 0 && len(next.guests) == 0 {
		return nil
	}
	return next
}

// withGuest returns the exceptions with uid among the guests.
func (x *apiExceptions) withGuest(uid uint32) *apiExceptions {
	next := &apiExceptions{}
	if x != nil {
		*next = *x
	}
	for _, guest := range next.guests {
		if guest == uid {
			return next
		}
	}
	if len(next.guests) >= maxAPIGuests {
		return next
	}
	next.guests = append(append([]uint32(nil), next.guests...), uid)
	return next
}

// answer returns the addresses of a resolution that x lets through. When
// newer answers pushed all of them out, it returns the latest answer, which
// x always lets through: an empty list would tell the client that nothing
// blocks the system resolver.
func (x *apiExceptions) answer(addrs []netip.Addr) []string {
	result := []string{}
	for _, a := range addrs {
		if x.allows(a) {
			result = append(result, a.String())
		}
	}
	if len(result) == 0 && x != nil {
		for _, a := range x.latest {
			result = append(result, a.String())
		}
	}
	return result
}

// allows reports whether a is let through.
func (x *apiExceptions) allows(a netip.Addr) bool {
	if x == nil {
		return false
	}
	for _, b := range x.allowed {
		if a == b {
			return true
		}
	}
	return false
}

// admits reports whether uid is among the guests.
func (x *apiExceptions) admits(uid uint32) bool {
	if x == nil {
		return false
	}
	for _, guest := range x.guests {
		if guest == uid {
			return true
		}
	}
	return false
}

// addresses returns a copy of the addresses let through.
func (x *apiExceptions) addresses() []netip.Addr {
	if x == nil {
		return nil
	}
	return append([]netip.Addr(nil), x.allowed...)
}

// same reports whether x and y render the same rules.
func (x *apiExceptions) same(y *apiExceptions) bool {
	var xa, ya []netip.Addr
	var xg, yg []uint32
	if x != nil {
		xa, xg = x.allowed, x.guests
	}
	if y != nil {
		ya, yg = y.allowed, y.guests
	}
	if len(xa) != len(ya) || len(xg) != len(yg) {
		return false
	}
	for i := range xa {
		if xa[i] != ya[i] {
			return false
		}
	}
	for i := range xg {
		if xg[i] != yg[i] {
			return false
		}
	}
	return true
}

// apiUIDs returns the accounts, besides root, whose sockets may reach the API
// addresses: the protection owner or, while it is unknown, the guests.
func apiUIDs(owner uint32, x *apiExceptions) []uint32 {
	if owner != ownerAnyone {
		return []uint32{owner}
	}
	if x == nil {
		return nil
	}
	return append([]uint32(nil), x.guests...)
}

// mergeAddrs returns the union of a and b without duplicates, at most
// maxAPIAddresses addresses, keeping the order of first appearance: the
// addresses of a come first.
func mergeAddrs(a, b []netip.Addr) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var result []netip.Addr
	for _, list := range [][]netip.Addr{a, b} {
		for _, addr := range list {
			if !addr.IsValid() || addr.Zone() != "" || seen[addr] || len(result) >= maxAPIAddresses {
				continue
			}
			seen[addr] = true
			result = append(result, addr)
		}
	}
	return result
}
