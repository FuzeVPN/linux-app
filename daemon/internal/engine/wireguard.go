// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/stealth"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// Failure codes shared with the Windows client (its native WireGuard
// tunnel, in the Windows repository).
var (
	errKeyUnavailable = &ipc.Error{Code: "key_unavailable", Message: "The secure identity of this device cannot be used."}
	errStorage        = &ipc.Error{Code: "storage_failure", Message: "FuzeVPN cannot prepare the secure configuration."}
	errInvalidConfig  = &ipc.Error{Code: "invalid_configuration", Message: "The configuration received from the VPN service is invalid."}
	// errNetworkConflict refuses a configuration that is valid by itself and
	// that the network of the moment makes unusable: a tunnel address inside
	// the subnet of an interface or of a local bridge, a DNS server at the
	// address the name of the server resolves to. The clients read the code
	// of errInvalidConfig; the boot connection tells the two apart (runBoot):
	// another network, or another answer, may lift this one.
	errNetworkConflict = &ipc.Error{Code: "invalid_configuration", Message: "The configuration received from the VPN service is invalid.",
		Details: map[string]any{"reason": "network_conflict"}}
	// errExcludedRange refuses a tunnel address inside a range that the split
	// tunnel in force excludes: the clients then name the setting.
	errExcludedRange = &ipc.Error{Code: "invalid_configuration", Message: "The configuration received from the VPN service is invalid.",
		Details: map[string]any{"reason": "excluded_range"}}
	errTunnel    = &ipc.Error{Code: "tunnel_failure", Message: "The VPN tunnel could not be started."}
	errHandshake = &ipc.Error{Code: "tunnel_handshake_timeout", Message: "The VPN server did not confirm the secure connection."}
	errEndpoint  = &ipc.Error{Code: "endpoint_resolution_failed", Message: "The WireGuard server name could not be resolved."}
)

// A peer without a handshake for longer than WireGuard's reject time is no
// longer considered connected.
const handshakeFreshness = 190 * time.Second

// handshakeTimeout is how long a new tunnel waits for its first handshake. A
// variable for the tests.
var handshakeTimeout = 8 * time.Second

// A peer may answer the handshake but carry no data afterwards. Stop
// checking as soon as IP traffic comes back, even on an otherwise idle
// computer. Variable so the isolated local peer tests need not wait 15 s.
var initialTrafficTimeout = 15 * time.Second

// wgConnectArgs is the configuration sent by the clients.
type wgConnectArgs struct {
	DeviceID        string   `json:"deviceId"`
	Address         string   `json:"address"`
	Addresses       []string `json:"addresses"`
	DNS             []string `json:"dns"`
	ServerPublicKey string   `json:"serverPublicKey"`
	Endpoint        string   `json:"endpoint"`
	AllowedIPs      []string `json:"allowedIps"`
	// Stealth, set only by wireguard.connectStealth, sends the tunnel
	// through the Stealth engine (stealth.go); Endpoint is then where the
	// entries deliver its packets.
	Stealth *stealthArgs `json:"stealth,omitempty"`
	// AmneziaWG, set only by wireguard.connectAmneziaWG, runs the tunnel on
	// the AmneziaWG engine with its own key pair (amneziawg.go).
	AmneziaWG *amneziaArgs `json:"amneziawg,omitempty"`
	// AutoReconnect is the automatic reconnection setting of the account
	// when it connected: false keeps the service from replaying this
	// connection by itself once the tunnel is lost (recovery.go). Absent
	// from a client that predates it, which means on.
	AutoReconnect *bool `json:"autoReconnect,omitempty"`
	// LocationID is the city of the configuration (placement.go). Absent
	// from a client that predates it.
	LocationID locationID `json:"locationId,omitempty"`
}

type wgPlan struct {
	addresses []netip.Prefix
	// networks are the networks announced with the addresses (10.10.0.0/24
	// for 10.10.0.2/24), routed into the tunnel (netconf.RouteSpec.Networks).
	networks   []netip.Prefix
	dns        []netip.Addr
	peer       wgtypes.Key
	host       string
	port       uint16
	allowed    []netip.Prefix
	tunnelIPv6 bool
}

// insideReserved reports whether p lies entirely in a range that is never
// valid in a tunnel configuration: unspecified, loopback, multicast,
// reserved or IPv4-mapped IPv6 space (forbiddenRanges).
func insideReserved(p netip.Prefix) bool {
	for _, reserved := range forbiddenRanges {
		if p.Addr().BitLen() == reserved.Addr().BitLen() && p.Bits() >= reserved.Bits() && reserved.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// parsePrefixList parses at most max prefixes. An IPv4-mapped IPv6 prefix is
// refused: the kernel and wireguard-go read it as different families, and its
// length does not fit an IPv4 mask.
func parsePrefixList(values []string, max int) ([]netip.Prefix, bool) {
	if len(values) == 0 || len(values) > max {
		return nil, false
	}
	result := make([]netip.Prefix, 0, len(values))
	for _, v := range values {
		p, err := netip.ParsePrefix(strings.TrimSpace(v))
		if err != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" || insideReserved(p) {
			return nil, false
		}
		result = append(result, p)
	}
	return result, true
}

// privateIPv4Blocks are the IPv4 ranges a tunnel address may come from: RFC
// 1918 and the carrier-grade NAT range (RFC 6598), which VPN services also
// use for tunnel addresses.
var privateIPv4Blocks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

// tunnelAddress validates an address of the tunnel interface and returns it
// as a host prefix, with the network it announces when it is shorter. As in
// the Dart model, the address is a private IPv4 address (any announced
// length within its private block; the OpenVPN activation takes any IPv4
// address, as the Windows client does, with the same conflict check:
// openVPNAddressConflict) or an IPv6 unique
// local address announced as /128. It is installed as /32 or /128 whatever
// the announced length: all the tunnel routing goes through the FuzeVPN
// table, and a prefix route of the interface in the main table would capture
// what must bypass the tunnel (transport, local network, excluded ranges).
// The announced network is routed through that table instead.
func tunnelAddress(p netip.Prefix) (host, network netip.Prefix, ok bool) {
	a := p.Addr()
	switch {
	case a.Is4():
		inside := false
		for _, block := range privateIPv4Blocks {
			if block.Contains(a) && p.Bits() >= block.Bits() {
				inside = true
			}
		}
		if !inside {
			return netip.Prefix{}, netip.Prefix{}, false
		}
	case a.Is6() && !a.Is4In6():
		if !a.IsPrivate() || p.Bits() != 128 {
			return netip.Prefix{}, netip.Prefix{}, false
		}
	default:
		return netip.Prefix{}, netip.Prefix{}, false
	}
	host = netip.PrefixFrom(a, a.BitLen())
	if p.Bits() < a.BitLen() {
		network = p.Masked()
	}
	return host, network, true
}

// usableHost reports whether a can be the address of a DNS server or of the
// endpoint: not unspecified, loopback, multicast, link-local or reserved.
func usableHost(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() && !a.IsUnspecified() && !a.IsLoopback() &&
		!a.IsMulticast() && !a.IsLinkLocalUnicast() && !insideReserved(netip.PrefixFrom(a, a.BitLen()))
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
		a = a.Unmap()
		if !usableHost(a) {
			return nil, false
		}
		result = append(result, a)
	}
	return result, true
}

// forbiddenEndpointPorts would let DNS leave the tunnel through the exception
// of the endpoint (routing rule and firewall), which precede the DNS ones.
var forbiddenEndpointPorts = map[uint64]bool{53: true, 853: true}

// publicEndpoint applies to an address literal the filter netconf.Resolve
// applies to resolved names: a public unicast address only.
func publicEndpoint(a netip.Addr) bool {
	return usableHost(a) && a.IsGlobalUnicast() && !a.IsPrivate()
}

func (a wgConnectArgs) plan() (wgPlan, bool) {
	var p wgPlan
	addresses := a.Addresses
	if len(addresses) == 0 && a.Address != "" {
		addresses = []string{a.Address}
	}
	announced, ok := parsePrefixList(addresses, 4)
	if !ok {
		return p, false
	}
	seen := map[netip.Addr]bool{}
	for _, prefix := range announced {
		host, network, ok := tunnelAddress(prefix)
		if !ok || seen[host.Addr()] {
			return p, false
		}
		seen[host.Addr()] = true
		p.addresses = append(p.addresses, host)
		if network.IsValid() && !slices.Contains(p.networks, network) {
			p.networks = append(p.networks, network)
		}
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
	if literal, err := netip.ParseAddr(host); err == nil {
		literal = literal.Unmap()
		if !publicEndpoint(literal) || p.servesDNS(literal) {
			return p, false
		}
		host = literal.String()
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || forbiddenEndpointPorts[port] {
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

// servesDNS reports whether addr is one of the DNS servers of the plan: DNS
// sent to the endpoint would leave the tunnel through its exception.
func (p wgPlan) servesDNS(addr netip.Addr) bool {
	for _, dns := range p.dns {
		if dns == addr {
			return true
		}
	}
	return false
}

// routableEndpoint returns the first of the addresses of an endpoint that
// packets carrying mark can reach from this network: a network with IPv6 alone
// has no route to the IPv4 address, which comes first. Without any route the
// first address stays, as the network may still be coming up.
func routableEndpoint(addresses []netip.Addr, port uint16, mark uint32) netip.Addr {
	for _, address := range addresses {
		if _, ok := stealthRouteSource(netip.AddrPortFrom(address, port), mark); ok {
			return address
		}
	}
	return addresses[0]
}

// wireGuardRoutes is the routing of a WireGuard, AmneziaWG or Stealth tunnel
// of plan under opts. endpoints are the servers its transport reaches
// directly.
func wireGuardRoutes(plan wgPlan, endpoints []netip.AddrPort, opts Options) netconf.RouteSpec {
	return netconf.RouteSpec{
		Interface:  wg.InterfaceName,
		TunnelIPv6: plan.tunnelIPv6,
		Endpoints:  endpoints,
		DNS:        plan.dns,
		Networks:   plan.networks, // filtered by applyRoutesLocked
		Split:      opts.splitMode(),
		Ranges:     opts.prefixes(),
		AllowLAN:   opts.SplitLAN,
	}
}

// withoutIPv6 is the plan for a computer where IPv6 is disabled by sysctl
// (net.ipv6.conf.{all,default}.disable_ipv6): the new interface inherits
// the setting and the kernel refuses its IPv6 addresses, so the tunnel
// carries IPv4 only. The routing then makes IPv6 unreachable and the
// protection keeps blocking it, as for an IPv4-only location; the peer's
// allowed IPs are left as they are, since they assign no address. ok is
// false when no IPv4 address remains.
func (p wgPlan) withoutIPv6() (wgPlan, bool) {
	keep := func(prefixes []netip.Prefix) []netip.Prefix {
		var kept []netip.Prefix
		for _, prefix := range prefixes {
			if prefix.Addr().Is4() {
				kept = append(kept, prefix)
			}
		}
		return kept
	}
	p.addresses = keep(p.addresses)
	p.networks = keep(p.networks)
	p.tunnelIPv6 = false
	return p, len(p.addresses) > 0
}

// hostAddresses are the tunnel addresses wg.Up assigns to the interface.
func (p wgPlan) hostAddresses() []netip.Addr {
	addrs := make([]netip.Addr, 0, len(p.addresses))
	for _, prefix := range p.addresses {
		addrs = append(addrs, prefix.Addr())
	}
	return addrs
}

// handshakeProbe is the address waitHandshake sends traffic to: the first
// DNS server that the tunnel carries. Without IPv6 in the tunnel, an IPv6
// server is unreachable and its probe would never start the handshake.
func (p wgPlan) handshakeProbe() netip.Addr {
	if !p.tunnelIPv6 {
		for _, dns := range p.dns {
			if dns.Is4() {
				return dns
			}
		}
	}
	return p.dns[0]
}

// addressConflict reports whether a tunnel address lies in a network of this
// computer (subnet of another interface, local container or VM bridge) or in
// a range the user excluded from the tunnel. Such an address would shadow the
// hosts of that network, or take over traffic that must stay outside the
// tunnel.
func addressConflict(addresses []netip.Prefix, local []netip.Prefix, opts Options) bool {
	for _, address := range addresses {
		for _, network := range keptOutside(local, opts) {
			if network.Addr().BitLen() == address.Addr().BitLen() && network.Contains(address.Addr()) {
				return true
			}
		}
	}
	return false
}

// keptOutside returns the networks that stay outside the tunnel: those of
// this computer and, in exclusion mode, the excluded ranges.
func keptOutside(local []netip.Prefix, opts Options) []netip.Prefix {
	networks := append([]netip.Prefix(nil), local...)
	if opts.splitMode() == firewall.SplitExclude {
		networks = append(networks, opts.prefixes()...)
	}
	return networks
}

// routedNetworks returns the announced networks the tunnel may carry: those
// that overlap no network kept outside the tunnel. An overlapping network is
// left out rather than refused: its tunnel address, checked by
// addressConflict, stays reachable through its host route.
func routedNetworks(announced []netip.Prefix, local []netip.Prefix, opts Options) []netip.Prefix {
	outside := keptOutside(local, opts)
	var result []netip.Prefix
	for _, network := range announced {
		if slices.ContainsFunc(outside, func(p netip.Prefix) bool { return overlaps(network, p.Masked()) }) {
			slog.Warn("announced tunnel network not routed: it overlaps a local network or an excluded range", "network", network)
			continue
		}
		result = append(result, network)
	}
	return result
}

// localSubnets returns the subnets of the addresses of every interface but
// loopback and the FuzeVPN tunnels, with those of the local bridges. When
// they cannot be read, it returns the last ones known: with an empty list, a
// tunnel address or an announced network could take a local network over.
func (e *Engine) localSubnets() []netip.Prefix {
	result := e.bridgePrefixes()
	subnets, err := readLocalSubnets()
	if err != nil {
		slog.Warn("local networks not read, the last known ones are kept", "error", err)
		e.state.RLock()
		defer e.state.RUnlock()
		return append(result, e.localNets...)
	}
	return append(result, subnets...)
}

func readLocalSubnets() ([]netip.Prefix, error) {
	links, err := netconf.Dump(listLinks)
	if err != nil {
		return nil, err
	}
	addrs, err := allAddresses()
	if err != nil {
		return nil, err
	}
	local := map[int]bool{}
	for _, link := range links {
		attrs := link.Attrs()
		local[attrs.Index] = attrs.Flags&net.FlagLoopback == 0 && attrs.Name != wg.InterfaceName && attrs.Name != ovpn.InterfaceName
	}
	var result []netip.Prefix
	for _, addr := range addrs {
		if !local[addr.LinkIndex] || addr.IPNet == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(addr.IPNet.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		ones, bits := addr.IPNet.Mask.Size()
		if bits != ip.BitLen() {
			ones = ip.BitLen()
		}
		result = append(result, netip.PrefixFrom(ip, ones).Masked())
	}
	return result, nil
}

// wgReconnectCache is a WireGuard connection the service can replay. It never
// changes once it is published: renewing its Stealth entries
// (updateStealthEntries) puts a copy in its place.
type wgReconnectCache struct {
	uid       uint32
	account   string
	publicKey string
	args      wgConnectArgs
	opts      Options
	// connection numbers the connection that made the cache
	// (wireGuardConnectedLocked). A copy with renewed entries keeps it: what
	// waits to replay this connection compares the number, not the pointer.
	connection uint64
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
		// The arguments are optional: older clients send none.
		var args resolveAPIArgs
		_ = decode(req.Args, &args)
		return e.resolveAPI(ctx, caller, args.APIUnreachable)
	case "isConnected":
		return e.wireGuardConnected(), nil
	case "isNetworkProtectionActive":
		return e.statusFor(ctx, caller, WireGuard)["active"], nil
	case "networkProtectionStatus":
		return e.statusFor(ctx, caller, WireGuard), nil
	case "trafficStatistics":
		return e.wireGuardTraffic(caller), nil
	case "getPublicKeyForPreparation":
		return e.publicKeyForPreparation(ctx, caller, req.Args)
	case "getOrCreateAmneziaWGPublicKey", "recreateAmneziaWGIdentity":
		var args accountArgs
		if !decode(req.Args, &args) || !identity.ValidAccountID(args.AccountID) {
			return nil, errKeyUnavailable
		}
		return e.amneziaWGIdentity(ctx, caller, req.Method, args.AccountID)
	case "resetAmneziaWGIdentity":
		return nil, e.resetAmneziaWGIdentity(ctx, caller)
	case "getOrCreatePublicKey", "prepareIdentityForAccount", "recreateIdentityForAccount":
		var args accountArgs
		if !decode(req.Args, &args) || !identity.ValidAccountID(args.AccountID) {
			return nil, errKeyUnavailable
		}
		return e.wireGuardIdentity(ctx, caller, req.Method, args.AccountID)
	case "resetIdentity":
		return nil, e.resetWireGuardIdentity(ctx, caller)
	case "prepareConnection":
		return e.prepareConnection(ctx, caller, WireGuard, req.Args)
	case "connect":
		// The plain method never uses the Stealth transport nor the
		// AmneziaWG engine: their fields are left undecoded, as by the
		// versions before them.
		var args struct {
			wgConnectArgs
			Stealth   json.RawMessage `json:"stealth"`
			AmneziaWG json.RawMessage `json:"amneziawg"`
		}
		opts, err := parseOptions(req.Args)
		if err != nil || !decode(req.Args, &args) {
			return nil, errInvalidConfig
		}
		return nil, e.connectWireGuard(ctx, caller, args.wgConnectArgs, opts)
	case "connectStealth":
		var args wgConnectArgs
		opts, err := parseOptions(req.Args)
		if err != nil || !decode(req.Args, &args) || args.Stealth == nil || args.AmneziaWG != nil {
			return nil, errInvalidConfig
		}
		result, ipcErr := e.connectWireGuardVia(ctx, caller, args, opts, nil)
		if ipcErr != nil {
			return nil, ipcErr
		}
		return result, nil
	case "connectAmneziaWG":
		var args struct {
			wgConnectArgs
			Stealth json.RawMessage `json:"stealth"`
		}
		opts, err := parseOptions(req.Args)
		if err != nil || !decode(req.Args, &args) || args.AmneziaWG == nil || args.Stealth != nil {
			return nil, errInvalidConfig
		}
		return nil, e.connectWireGuard(ctx, caller, args.wgConnectArgs, opts)
	case "tunnelTransport":
		return e.tunnelTransport(), nil
	case "updateStealthEntries":
		return e.updateStealthEntries(ctx, caller, req.Args)
	case "deviceMoved":
		return nil, e.deviceMoved(ctx, caller, req.Args)
	case "reconnect":
		return e.reconnectWireGuard(ctx, caller)
	case "disconnect":
		return e.handleDisconnect(ctx, caller, WireGuard, req.Args)
	case "disconnectAll":
		return e.handleDisconnect(ctx, caller, "", req.Args)
	case "suspendForMigration":
		return nil, e.suspend(ctx, caller, WireGuard)
	}
	return nil, ipc.Errorf("not_implemented", "unknown method")
}

// applyWireGuardDNS gives the DNS servers of the tunnel to the resolver of
// the system. A variable for the tests: their network namespace shares the
// resolver configuration of the host.
var applyWireGuardDNS = (*netconf.DNS).Apply

// sampleHandshake reads the counters of tunnel, which dates its last
// handshake (the watchdog calls it on every pass); the tests replace it.
var sampleHandshake = func(tunnel *wg.Tunnel) { _, _ = tunnel.Stats() }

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
	if err := e.checkContinuation(ctx); err != nil {
		return nil, err
	}
	current, err := e.wgIDs.Load(caller.UID)
	if errors.Is(err, vault.ErrAccountUnverified) {
		// The account cannot be checked now (directory service not
		// answering): the identity is not damaged, and replacing it would
		// cut the caller's tunnel for a passing name-service failure.
		slog.Warn("WireGuard identity unavailable", "error", err)
		return nil, errStorage
	}
	exists := err == nil
	damaged := err != nil && !errors.Is(err, vault.ErrNotFound)

	replace := func() (identity.WireGuardIdentity, *ipc.Error) {
		// A replaced identity can no longer carry the old tunnel, nor the
		// configurations bound to the old key: the reconnection cache and
		// the last configuration the boot connection would replay.
		e.forgetWireGuardLocked(ctx, caller.UID)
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
		// The AmneziaWG identity of another account is not usable, whichever
		// account the WireGuard one is bound to: the two records are replaced
		// separately (recreateIdentityForAccount, a damaged record), so the
		// WireGuard one may already be bound to account while this one is not.
		// Kept, it would refuse every AmneziaWG connection (key_unavailable).
		if bound := e.awgIDs.BoundAccount(caller.UID); bound != "" && bound != account {
			e.forgetAmneziaWGLocked(ctx, caller.UID)
			if err := e.awgIDs.Delete(caller.UID); err != nil {
				slog.Error("AmneziaWG identity of another account not removed", "error", err)
				return nil, errStorage
			}
		}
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

// resetWireGuardIdentity erases the WireGuard identity of caller: the device
// it registered is being removed. The AmneziaWG profile is attached to that
// device and goes with it on the server, so its key pair, its reconnection
// cache and its last configuration go here too, whether or not the client
// knows AmneziaWG: the boot connection must not replay a profile of a device
// that no longer exists.
func (e *Engine) resetWireGuardIdentity(ctx context.Context, caller ipc.Caller) *ipc.Error {
	e.cancelOwnOperations(caller.UID)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.forgetWireGuardLocked(ctx, caller.UID)
	e.forgetAmneziaWGLocked(ctx, caller.UID)
	awgErr := e.awgIDs.Delete(caller.UID)
	if err := e.wgIDs.Delete(caller.UID); err != nil || awgErr != nil {
		return errStorage
	}
	return nil
}

// forgetWireGuardLocked stops the WireGuard tunnel of uid and forgets the
// configurations bound to its identity: its reconnection cache and its last
// configuration. The tunnel and the cache of another account are left alone,
// and so are an AmneziaWG tunnel and its configurations, bound to the other
// key pair (forgetAmneziaWGLocked).
func (e *Engine) forgetWireGuardLocked(ctx context.Context, uid uint32) {
	e.state.RLock()
	running := e.wgTunnel != nil && !e.wgAmnezia && e.wgOwner == uid
	e.state.RUnlock()
	if running {
		e.stopWireGuardLocked()
		e.lowerToPreparedLocked(ctx)
	}
	e.state.Lock()
	if e.wgReconnect != nil && e.wgReconnect.uid == uid && e.wgReconnect.args.AmneziaWG == nil {
		e.wgReconnect = nil
	}
	e.state.Unlock()
	var last lastWireGuard
	if err := e.vault.ReadJSON(uid, lastWireGuardRecord, &last); err == nil && last.Args.AmneziaWG != nil {
		return
	}
	if err := e.vault.Delete(uid, lastWireGuardRecord); err != nil {
		slog.Warn("last WireGuard configuration not removed", "error", err)
	}
}

// stopWireGuardLocked restores the DNS, removes the WireGuard interface, then
// the Stealth engine it sent its packets to (the routes are handled by the
// caller).
func (e *Engine) stopWireGuardLocked() {
	e.revertDNSLocked(wg.InterfaceName)
	e.state.Lock()
	tunnel := e.wgTunnel
	e.wgTunnel = nil
	e.wgServer = nil
	e.wgAmnezia = false
	e.wgConfirmed = false
	e.state.Unlock()
	if tunnel != nil {
		if err := tunnel.Close(); err != nil {
			slog.Warn("WireGuard interface removal failed", "error", err)
		}
	} else {
		_ = wg.RemoveStale()
	}
	e.stopStealthLocked()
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
	return e.connectWireGuardWith(parent, caller, args, opts, nil)
}

// errNothingToResume is what a reconnection gets when the configuration it
// read went away, or was replaced, while it waited for the engine lock: a
// disconnect released it, or another connection came first. It answers
// false, as when there is nothing to reconnect, and never reaches a client.
var errNothingToResume = &ipc.Error{Code: "nothing_to_resume", Message: "Nothing to reconnect."}

// reconnected is the answer of a reconnection whose connection returned
// ipcErr.
func reconnected(ipcErr *ipc.Error) (any, *ipc.Error) {
	switch {
	case ipcErr == errNothingToResume:
		return false, nil
	case ipcErr != nil:
		return nil, ipcErr
	}
	return true, nil
}

// resumeOptions returns the options of the protection of protocol in place,
// or fallback without one. A reconnection uses them: the clients prepare the
// protection with the current settings before they ask for it, and the
// options cached with an older configuration must never replace them.
func (e *Engine) resumeOptions(protocol Protocol, fallback Options) Options {
	e.state.RLock()
	defer e.state.RUnlock()
	if e.prot != nil && e.prot.Protocol == protocol {
		return e.prot.Options
	}
	return fallback
}

// armedOptions returns the options of the protection in place, whatever its
// protocol, or fallback without one. The connections the service makes by
// itself use them: the protection in place is the kill switch restored
// from the previous run, the one of the tunnel that was lost, or the one an
// earlier attempt of the same run armed (a client that arms one stops the
// run), and it is at least as recent as the options recorded with the
// connection, which must never replace it (a kill switch removed by the
// service alone).
func (e *Engine) armedOptions(fallback Options) Options {
	e.state.RLock()
	defer e.state.RUnlock()
	if e.prot != nil {
		return e.prot.Options
	}
	return fallback
}

type armedOptionsKey struct{}

// withArmedOptions returns ctx telling a connection to keep the options of
// the protection in place (armedOptions), read once the engine lock is held.
func withArmedOptions(ctx context.Context) context.Context {
	return context.WithValue(ctx, armedOptionsKey{}, true)
}

func keepsArmedOptions(ctx context.Context) bool {
	kept, _ := ctx.Value(armedOptionsKey{}).(bool)
	return kept
}

// startingOptions returns the options of a connection of protocol, once the
// engine lock is held and before it changes anything: those of the protection
// in place for an attempt of the service (armedOptions). A client starts from
// those of the protection in place, if it has the same protocol, for a
// reconnection (resumeOptions), and from opts for a new connection, which
// ends the resumption of a restored one; it never lowers what is in force
// (keepInForce). current is that of connectWireGuardWith.
func (e *Engine) startingOptions(ctx context.Context, caller ipc.Caller, protocol Protocol, opts Options, current func() bool) (Options, *ipc.Error) {
	switch {
	case current != nil && !current():
		return opts, errNothingToResume
	case keepsArmedOptions(ctx):
		return e.armedOptions(opts), nil
	case current != nil:
		opts = e.resumeOptions(protocol, opts)
	default:
		if err := e.forgetRestoredResumeFor(caller); err != nil {
			return opts, err
		}
	}
	opts, _ = e.keepInForce(opts)
	return opts, nil
}

// claimProtectionLocked gives the protection to caller before a connection.
// The tunnel uses the identity of caller, so the protection, the tunnel and
// its reconnection cache belong to the same account: root connecting with
// its own FuzeVPN identity takes over the protection of another account,
// whereas a prepareConnection of root alone keeps the owner (prepareLocked).
func (e *Engine) claimProtectionLocked(caller ipc.Caller) {
	e.state.Lock()
	if e.prot != nil {
		e.prot.Owner = caller.UID
	}
	e.state.Unlock()
}

// connectKey returns the identity of uid in ids (WireGuard or AmneziaWG) and
// its private key for a connection. An account the vault cannot verify now
// (directory service not answering) gives storage_failure, as in
// wireGuardIdentity: the identity is not missing, and the boot connection
// retries this code instead of giving up for good, as it does on
// key_unavailable.
func (e *Engine) connectKey(ids identity.WireGuardStore, uid uint32) (identity.WireGuardIdentity, wgtypes.Key, *ipc.Error) {
	id, err := ids.Load(uid)
	if errors.Is(err, vault.ErrAccountUnverified) {
		slog.Warn("WireGuard identity unavailable: the account cannot be verified", "error", err)
		return identity.WireGuardIdentity{}, wgtypes.Key{}, errStorage
	}
	if err != nil {
		return identity.WireGuardIdentity{}, wgtypes.Key{}, errKeyUnavailable
	}
	key, err := id.Key()
	if err != nil {
		return identity.WireGuardIdentity{}, wgtypes.Key{}, errKeyUnavailable
	}
	return id, key, nil
}

// connectWireGuardWith connects with args. A reconnection passes current,
// which tells, once the engine lock is held, whether the configuration it
// read before is still the one to resume; when it is not, nothing changes
// and the result is errNothingToResume. The options of a WireGuard
// protection in place then win over opts.
func (e *Engine) connectWireGuardWith(parent context.Context, caller ipc.Caller, args wgConnectArgs, opts Options, current func() bool) *ipc.Error {
	_, ipcErr := e.connectWireGuardVia(parent, caller, args, opts, current)
	return ipcErr
}

// connectWireGuardVia is connectWireGuardWith, which also returns the entry
// and transport that carry the tunnel when args send it through the Stealth
// engine (nil for a direct tunnel).
func (e *Engine) connectWireGuardVia(parent context.Context, caller ipc.Caller, args wgConnectArgs, opts Options, current func() bool) (_ *stealthResult, ipcErr *ipc.Error) {
	plan, ok := args.plan()
	if !ok {
		return nil, errInvalidConfig
	}
	var stealthPlan *stealthPlan
	var awgPlan *amneziaPlan
	if args.AmneziaWG != nil {
		ap, ok := args.AmneziaWG.plan()
		if !ok || args.Stealth != nil || !amneziaTunnelPlan(plan) {
			return nil, errInvalidConfig
		}
		awgPlan = &ap
	}
	if args.Stealth != nil {
		sp, ok := args.Stealth.plan()
		if !ok {
			return nil, errInvalidConfig
		}
		// Checked at every connection: a reconnection, the boot connection
		// and a resume replay entries that may have expired since.
		if sp.expired(stealthNow()) {
			return nil, errStealthExpired
		}
		stealthPlan = &sp
	}
	if !ipv6Enabled() && slices.ContainsFunc(plan.addresses, func(p netip.Prefix) bool { return p.Addr().Is6() }) {
		slog.Warn("IPv6 is disabled on this computer; WireGuard connects over IPv4 only")
		if plan, ok = plan.withoutIPv6(); !ok {
			slog.Warn("WireGuard configuration refused: IPv6 is disabled and it has no IPv4 address")
			return nil, errInvalidConfig
		}
	}
	ctx, done, ipcErr := e.beginOperation(parent, caller)
	if ipcErr != nil {
		return nil, ipcErr
	}
	defer done()
	defer func() {
		ipcErr = e.interrupted(ctx, ipcErr)
		e.announceFailedAttempt(parent, caller, ipcErr)
	}()
	if opts, ipcErr = e.startingOptions(parent, caller, WireGuard, opts, current); ipcErr != nil {
		return nil, ipcErr
	}
	// The excluded ranges come with the options: that conflict stays
	// whatever the network. The local networks change with it.
	if addressConflict(plan.addresses, nil, opts) {
		slog.Warn("WireGuard configuration refused: a tunnel address lies in an excluded range")
		return nil, errExcludedRange
	}
	if addressConflict(plan.addresses, e.localSubnets(), Options{}) {
		// The boot connection reports its attempts itself, once per cause
		// (runBoot): this one may last as long as the local network does.
		report := slog.Warn
		if keepsArmedOptions(parent) {
			report = slog.Debug
		}
		report("WireGuard configuration refused: a tunnel address lies in a local network")
		return nil, errNetworkConflict
	}

	id, key, ipcErr := e.connectKey(e.idsFor(args), caller.UID)
	if ipcErr != nil {
		return nil, ipcErr
	}
	if ipcErr := e.replaceOptionsLocked(ctx, caller, opts); ipcErr != nil {
		return nil, ipcErr
	}
	// Leave OpenVPN and the previous WireGuard tunnel completely (tunnel,
	// routes, DNS, endpoint exception) before any step that can fail: a
	// failure must never leave a tunnel up without its routes, which would
	// keep reporting fresh handshakes while the traffic leaves outside it.
	e.stopOpenVPNLocked()
	e.stopWireGuardLocked()
	if recovering(parent) {
		// The recovery replays the WireGuard cache: it stays for the next
		// attempt, and for a reconnection asked by a client.
		e.forgetReconnectLocked(OpenVPN)
	} else if current == nil {
		e.forgetReconnectLocked(WireGuard, OpenVPN)
	}
	e.state.Lock()
	e.endpoints = nil
	e.state.Unlock()
	e.claimProtectionLocked(caller)
	e.lowerToPreparedLocked(ctx)
	if ipcErr := e.prepareLocked(ctx, caller, WireGuard, opts); ipcErr != nil {
		return nil, ipcErr
	}
	// fail stops what this connection started and keeps the protection in
	// its prepared phase, without the exception of the endpoint.
	fail := func(ipcErr *ipc.Error) *ipc.Error {
		e.stopWireGuardLocked()
		e.state.Lock()
		e.endpoints = nil
		e.state.Unlock()
		e.lowerToPreparedLocked(ctx)
		return ipcErr
	}
	endpoints, err := resolveMarked(ctx, plan.host, e.cfg.Mark)
	if err != nil || len(endpoints) == 0 {
		if ctx.Err() != nil {
			return nil, errTunnel
		}
		// In the prepared phase: a sign-in page may hold the network, and
		// the reconnections the service makes reach no API that could tell.
		// Then the name may not resolve because this computer is offline.
		if portal := e.portalOr(ctx, nil); portal != nil {
			return nil, portal
		}
		return nil, e.offlineOr(ctx, errEndpoint)
	}
	endpoint := endpoints[0]
	if stealthPlan == nil && awgPlan == nil {
		// The routing of the previous tunnel is gone: this is the network.
		endpoint = routableEndpoint(endpoints, plan.port, e.cfg.Mark)
	}
	if plan.servesDNS(endpoint) {
		if _, err := netip.ParseAddr(plan.host); err == nil {
			// Given by address: no other answer will come.
			slog.Warn("WireGuard configuration refused: a DNS server is the endpoint")
			return nil, errInvalidConfig
		}
		// As for a tunnel address in a local network: the boot connection
		// reports it once per cause (runBoot).
		report := slog.Warn
		if keepsArmedOptions(parent) {
			report = slog.Debug
		}
		report("WireGuard configuration refused: the name of the endpoint resolves to a DNS server of the VPN")
		return nil, errNetworkConflict
	}
	server := netip.AddrPortFrom(endpoint, plan.port)
	// peer is where WireGuard sends its packets: the server, or the Stealth
	// engine on the loopback, which carries them to the server.
	peer, routeEndpoints, keepalive := server, []netip.AddrPort{server}, 25*time.Second
	var stealthBase stealth.StartConfig
	var firstTry *stealthTry
	if stealthPlan == nil {
		e.state.Lock()
		e.endpoints = []firewall.Endpoint{{Addr: endpoint, Port: plan.port, Protocol: "udp"}}
		e.state.Unlock()
	} else {
		// From the first entry again, whichever carried the last tunnel.
		// The routes are looked up now that the previous tunnel and its
		// routing are gone: through its table, an address family this
		// network lacks would look routable.
		*stealthPlan = stealthPlan.usable(e.cfg.Mark)
		listen, reservation, err := stealthListen()
		if err != nil {
			slog.Error("no local port for the stealth engine", "error", err)
			return nil, fail(errTunnel)
		}
		// No endpoint exception or UDP rule for the server: the engine marks
		// every packet it sends.
		peer, routeEndpoints, keepalive = listen, nil, stealthPlan.keepalive
		stealthBase = stealth.StartConfig{Listen: listen, Destination: server, Mark: e.cfg.Mark, MaxConnections: stealthPlan.maxConnections}
		e.state.Lock()
		e.wgStealth = &stealthTunnel{listen: listen, reservation: reservation, entries: stealthPlan.entries()}
		e.state.Unlock()
	}
	// Guarded before the interface holds them.
	e.state.Lock()
	e.tunnelAddrs = plan.hostAddresses()
	e.state.Unlock()
	if err := e.applyFirewall(ctx); err != nil {
		return nil, fail(&ipc.Error{Code: "network_protection_failed", Message: "The network protection could not be enabled."})
	}
	if stealthPlan != nil {
		// The port reservation cannot relay packets. Start listening only
		// after nft has confirmed the guard against unmarked local senders.
		// The first engine is up before WireGuard: the first handshake
		// then goes through at once instead of after a retry.
		if firstTry, err = e.startStealthLocked(ctx, stealthBase, stealthPlan.attempts[0], time.Time{}); err != nil {
			if stealthPortLost(err) {
				slog.Error("stealth engine cannot listen on its local port", "error", err)
				return nil, fail(errTunnel)
			}
			slog.Warn("stealth attempt failed: engine not started", append(stealthAttemptAttrs(stealthPlan.attempts[0]), "error", err)...)
		}
	}

	tunnelCfg := wg.Config{
		PrivateKey:          key,
		PeerPublicKey:       plan.peer,
		Endpoint:            peer,
		Addresses:           plan.addresses,
		AllowedIPs:          plan.allowed,
		Mark:                e.cfg.Mark,
		PersistentKeepalive: keepalive,
	}
	if awgPlan != nil {
		params := awgPlan.params
		tunnelCfg.Amnezia, tunnelCfg.MTU, tunnelCfg.PersistentKeepalive = &params, awgPlan.mtu, awgPlan.keepalive
	}
	// A status sample may miss a failed transport entirely. Record the
	// actual start in order, without the node, entry ID or endpoint.
	if !keepsArmedOptions(parent) {
		switch {
		case stealthPlan != nil:
			slog.Info("WireGuard attempt", "mode", "stealth",
				"first_entry", stealthPlan.attempts[0].Entry.ID == args.Stealth.Entries[0].EntryID)
		case awgPlan != nil:
			slog.Info("WireGuard attempt", "mode", "amneziawg")
		default:
			slog.Info("WireGuard attempt", "mode", "wireguard")
		}
	}
	tunnel, err := wg.Up(tunnelCfg)
	if err != nil {
		slog.Error("WireGuard interface not created", "amneziawg", awgPlan != nil, "error", err)
		return nil, fail(errTunnel)
	}
	e.state.Lock()
	e.wgTunnel = tunnel
	e.wgConfirmed, e.localFaults, e.detoured = false, 0, false
	e.wgAmnezia = tunnel.Amnezia
	e.wgOwner = caller.UID
	e.state.Unlock()

	if err := e.applyRoutesLocked(wireGuardRoutes(plan, routeEndpoints, opts)); err != nil {
		slog.Error("WireGuard routing failed", "error", err)
		return nil, fail(errTunnel)
	}
	if err := e.promoteLocked(ctx, wg.InterfaceName, plan.hostAddresses(), plan.tunnelIPv6); err != nil {
		return nil, fail(&ipc.Error{Code: "network_protection_failed", Message: "The network protection could not be enabled."})
	}
	if err := applyWireGuardDNS(e.dns, wg.InterfaceName, plan.dns); err != nil {
		slog.Error("WireGuard DNS failed", "error", err)
		// Its own code: another server or protocol would fail the same way.
		return nil, fail(&ipc.Error{Code: "wireguard_dns_configuration_failed", Message: "The VPN DNS servers could not be configured."})
	}
	confirm := func(ctx context.Context) (bool, error) {
		return waitInitialTraffic(ctx, tunnel.Kernel, initialTrafficReader(tunnel), plan.probeDNS)
	}
	var result *stealthResult
	if stealthPlan == nil {
		ready := e.waitHandshake(ctx, tunnel, plan.handshakeProbe())
		if ready {
			ready, err = confirm(ctx)
			if err != nil {
				return nil, fail(errTunnel)
			}
		} else if _, err := tunnel.Stats(); err != nil {
			return nil, fail(errTunnel)
		}
		if !ready {
			if ctx.Err() != nil {
				return nil, fail(errTunnel)
			}
			// Back in the prepared phase: a sign-in page may hold the
			// network, or the clock may be wrong (contract C8).
			return nil, e.handshakeFailure(ctx, caller.UID, fail(errHandshake))
		}
	} else {
		probe := plan.handshakeProbe()
		watch := handshakeWatch{
			last: func() time.Time {
				stats, err := tunnel.Stats()
				if err != nil {
					return time.Time{}
				}
				return stats.LastHandshake
			},
			probe:   func() { sendHandshakeProbe(probe) },
			confirm: confirm,
			restart: func() error { return tunnel.RestartPeer(tunnelCfg) },
		}
		attempt, err := e.runStealthAttemptsLocked(ctx, *stealthPlan, stealthBase, firstTry, watch)
		if err != nil {
			// A lost local port stops the tunnel at once: its endpoint must
			// not stay on a socket the service does not own.
			if ctx.Err() != nil || !errors.Is(err, errStealthNoHandshake) {
				if err == errStealthExpired {
					return nil, fail(errStealthExpired)
				}
				return nil, fail(errTunnel)
			}
			// Back in the prepared phase, as after a handshake timeout.
			fail(nil)
			return nil, e.stealthFailure(ctx, caller.UID)
		}
		result = &stealthResult{EntryID: attempt.Entry.ID, Transport: attempt.Transport.Type}
	}
	public, _ := id.PublicKey()
	if current != nil || keepsArmedOptions(parent) {
		args = e.savedEntries(caller.UID, id.AccountID, args)
	}
	e.wireGuardConnectedLocked(&wgReconnectCache{uid: caller.UID, account: id.AccountID, publicKey: public, args: args, opts: opts})
	if current == nil && !keepsArmedOptions(parent) {
		e.deviceAtLocked(caller.UID, args.LocationID)
	}
	if !keepsArmedOptions(parent) {
		e.clientConnectedLocked()
	}
	if err := e.saveLastWireGuard(caller.UID, args, opts); err != nil {
		slog.Warn("WireGuard resumption state not saved", "error", err)
	}
	slog.Info("WireGuard connected", "kernel", tunnel.Kernel, "amneziawg", tunnel.Amnezia, "ipv6", plan.tunnelIPv6, "split", string(opts.splitMode()))
	if result != nil {
		slog.Info("WireGuard goes through the Stealth engine", "entry", result.EntryID, "transport", result.Transport)
	}
	e.announceConnected(ctx, caller)
	return result, nil
}

// waitHandshake sends traffic into the tunnel until the first handshake.
func (e *Engine) waitHandshake(ctx context.Context, tunnel *wg.Tunnel, probe netip.Addr) bool {
	deadline := time.Now().Add(handshakeTimeout)
	for ctx.Err() == nil {
		if stats, err := tunnel.Stats(); err == nil && !stats.LastHandshake.IsZero() {
			return true
		}
		if time.Until(deadline) <= 0 {
			return false
		}
		sendHandshakeProbe(probe)
		sleepContext(ctx, min(500*time.Millisecond, time.Until(deadline)))
	}
	return false
}

// sendHandshakeProbe sends a packet to probe, a DNS server the tunnel
// carries: any packet routed into the interface starts the handshake.
func sendHandshakeProbe(probe netip.Addr) bool {
	if conn, err := net.DialTimeout("udp", net.JoinHostPort(probe.String(), "53"), time.Second); err == nil {
		defer conn.Close()
		_, err = conn.Write([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1})
		return err == nil
	}
	return false
}

// Probe every resolver carried by the tunnel. A single silent resolver
// must not cause a working connection to switch protocols.
func (p wgPlan) probeDNS() bool {
	sent := false
	for _, dns := range p.dns {
		if dns.Is4() || p.tunnelIPv6 {
			if sendHandshakeProbe(dns) {
				sent = true
			}
		}
	}
	return sent
}

// tunnelTraffic is what a tunnel received. It is read from the interface, not
// from the peer. On a userspace tunnel the interface only counts IP packets.
// The interface of kernel WireGuard also counts what WireGuard receives for
// itself: keepalives (32 bytes) and handshake messages.
type tunnelTraffic struct {
	packets, bytes uint64
	// handshake is the time of the last handshake, for kernel WireGuard
	// only.
	handshake time.Time
}

// Sizes of the messages kernel WireGuard counts in the interface. A packet of
// data counts dataMessage bytes more than its content, which is padded to a
// multiple of 16 bytes: no single packet has the size of a handshake message.
const (
	dataMessage         = 32 // also the whole of a keepalive
	handshakeInitiation = 148
	handshakeResponse   = 92
)

// initialTrafficReader returns the reader of waitInitialTraffic for tunnel.
// The handshake is read after the counters: the kernel dates it before it
// counts the message that completed it, so counters that include the message
// always come with the new date.
func initialTrafficReader(tunnel *wg.Tunnel) func() (tunnelTraffic, error) {
	if !tunnel.Kernel {
		return tunnelRX
	}
	return func() (tunnelTraffic, error) {
		rx, err := tunnelRX()
		if err != nil {
			return tunnelTraffic{}, err
		}
		stats, err := tunnelStats(tunnel)
		rx.handshake = stats.LastHandshake
		return rx, err
	}
}

func tunnelRX() (tunnelTraffic, error) {
	link, err := netlink.LinkByName(wg.InterfaceName)
	if err != nil {
		return tunnelTraffic{}, err
	}
	stats := link.Attrs().Statistics
	if stats == nil {
		return tunnelTraffic{}, errors.New("tunnel counters unavailable")
	}
	return tunnelTraffic{packets: stats.RxPackets, bytes: stats.RxBytes}, nil
}

// waitInitialTraffic starts after the handshake. A received IP packet
// suffices, including a reply to the DNS probes. Only silence after a
// successful send is a network failure. A missing interface or inability
// to send or read the counters is a local error, not a blocked transport.
//
// Kernel WireGuard makes a new handshake after 15 s without an answer, about
// when this wait ends. On a network that passes handshakes and drops the
// data, which this wait is there to find, its message is the only thing that
// comes in: it is not traffic. What was received up to then becomes the new
// reference and the wait goes on, long enough for one more probe.
func waitInitialTraffic(ctx context.Context, kernel bool, read func() (tunnelTraffic, error), probe func() bool) (bool, error) {
	before, err := read()
	if err != nil {
		return false, err
	}
	deadline := time.Now().Add(initialTrafficTimeout)
	// However many handshakes the server makes, the engine lock is held.
	limit := deadline.Add(time.Second)
	var next, handshakeMessage time.Time
	sent := false
	for ctx.Err() == nil {
		if !time.Now().Before(next) {
			sent = probe() || sent
			next = time.Now().Add(time.Second)
		}
		if !sleepContext(ctx, min(200*time.Millisecond, time.Until(deadline))) {
			break
		}
		now, err := read()
		if err != nil {
			return false, err
		}
		if now.packets < before.packets || now.bytes < before.bytes {
			return false, errors.New("tunnel counters reset")
		}
		if now.packets > before.packets && !kernel {
			return true, nil
		}
		if keepalives := dataMessage * (now.packets - before.packets); now.packets > before.packets && now.bytes-before.bytes > keepalives {
			handshake := !now.handshake.Equal(before.handshake)
			// A handshake the server starts is only dated once its first
			// data arrives, which may never come: its message is told by
			// its size. WireGuard sends one every 5 s at most; more often,
			// it is a server that does not pad its packets.
			switch now.bytes - before.bytes - keepalives {
			case handshakeInitiation - dataMessage, handshakeResponse - dataMessage:
				if handshakeMessage.IsZero() || time.Since(handshakeMessage) >= 5*time.Second {
					handshake, handshakeMessage = true, time.Now()
				}
			}
			if !handshake {
				return true, nil
			}
			before, next = now, time.Time{}
			if last := time.Now().Add(time.Second); last.After(deadline) {
				deadline = last
				if deadline.After(limit) {
					deadline = limit
				}
			}
		}
		if !time.Now().Before(deadline) {
			if !sent {
				return false, errors.New("no tunnel probe could be sent")
			}
			return false, nil
		}
	}
	return false, ctx.Err()
}

// reconnectWireGuard reconnects caller with its cached configuration and the
// options of the protection in place. Without a cache of caller (after a
// restart of the service), it resumes the last configuration that connected
// when the restored WireGuard protection of caller waits for it
// (lastWireGuardFor).
//
// Both are read before the engine lock, which a disconnect or another
// connection may hold: the connection checks again under the lock that the
// same connection, or the same record still waiting, is to be resumed and
// that no connection of either protocol succeeded since (connections), so a
// reconnection queued behind an explicit disconnect never undoes it, and one
// queued behind a newer connection never brings back the older server.
//
// Stealth entries are only valid for a time, and only the window renews
// those the service keeps (updateStealthEntries): once they expired,
// replaying them would answer stealth_entries_expired at every attempt. The
// cache is forgotten and the answer is false, which tells the client to make
// a new connection, with the entries it renewed.
func (e *Engine) reconnectWireGuard(ctx context.Context, caller ipc.Caller) (any, *ipc.Error) {
	target, state := e.reconnectTarget(e.records(), caller, WireGuard)
	cache, seen := target.wireGuard, target.seen
	switch {
	case state == replayObsolete:
		e.state.Lock()
		// The very cache that was read: one renewed since can be replayed.
		if e.wgReconnect == cache {
			e.wgReconnect = nil
		}
		e.state.Unlock()
		return false, nil
	case state != replayReady:
		target.logFault()
		return false, nil
	case cache == nil:
		last := *target.last
		return reconnected(e.connectWireGuardWith(ctx, caller, last.Args, last.Options, func() bool {
			again, ok := e.lastWireGuardFor(caller)
			return ok && again.SavedAt.Equal(last.SavedAt) && !e.connectedSince(seen)
		}))
	}
	return reconnected(e.connectWireGuardWith(ctx, caller, cache.args, cache.opts, func() bool {
		return e.stillReconnects(cache.connection, seen) && e.stillPlaced(caller.UID, cache.args.placement())
	}))
}

// stillReconnects reports whether the WireGuard connection numbered
// connection is still the one to bring back: not forgotten nor replaced, and
// no connection of either protocol succeeded since seen of them were counted.
func (e *Engine) stillReconnects(connection, seen uint64) bool {
	e.state.RLock()
	defer e.state.RUnlock()
	return e.wgReconnect != nil && e.wgReconnect.connection == connection && e.connections == seen
}

// stealthReplayable reports whether the Stealth entries of args, if it has
// any, can still be used: readable and not expired.
func stealthReplayable(args wgConnectArgs) bool {
	if args.Stealth == nil {
		return true
	}
	plan, ok := args.Stealth.plan()
	return ok && !plan.expired(stealthNow())
}

// wireGuardConnectedLocked confirms the tunnel of a WireGuard connection that
// succeeded, records its reconnection cache, ends the resumption of
// wireguard-last.json and counts the connection.
func (e *Engine) wireGuardConnectedLocked(cache *wgReconnectCache) {
	e.state.Lock()
	e.wgConfirmed, e.localFaults, e.detoured, e.announcedReason = true, 0, false, ""
	e.connections++
	cache.connection = e.connections
	e.wgReconnect = cache
	e.wgResumeLast = false
	e.tunnelLost = false
	e.state.Unlock()
}

// clientConnectedLocked follows a connection of either protocol that a client
// asked for, not one the service made by itself: the earlier commands are
// superseded, and the last disconnect no longer holds.
func (e *Engine) clientConnectedLocked() {
	e.attempts.Add(1)
	e.forgetStopLocked()
}

// forgetReconnectLocked drops the reconnection caches of protocols once the
// tunnels they describe were stopped by a newer request: a new connection
// (not a reconnection, which replays the cache and keeps it for its next
// attempt) or a suspension for a migration. Until a connection succeeds, a
// reconnection then resumes nothing instead of the configuration that was
// left, on another server or without the disguise the newer request asked
// for (as setWireGuardResumeLocked does for wireguard-last.json). The engine
// lock is held.
func (e *Engine) forgetReconnectLocked(protocols ...Protocol) {
	e.state.Lock()
	defer e.state.Unlock()
	for _, protocol := range protocols {
		if protocol == WireGuard {
			e.wgReconnect = nil
		} else {
			e.ovpnReconnect = nil
		}
	}
}

// connectedSince reports whether a connection of either protocol succeeded
// since connections was seen. Only a connection holding the engine lock
// changes the count, so the answer given to a caller holding that lock does
// not change until it lets go.
func (e *Engine) connectedSince(seen uint64) bool {
	e.state.RLock()
	defer e.state.RUnlock()
	return e.connections != seen
}

// setWireGuardResumeLocked records whether a *subsequent* service may
// resume wireguard-last.json for this protection. The last configuration
// itself also serves the independent boot preference and must survive.
// The engine lock is held. Persist a revocation before stopping the
// previous tunnel, so a failed write cannot leave an abandoned target
// eligible after a restart.
func (e *Engine) setWireGuardResumeLocked(allow bool) *ipc.Error {
	p := e.prot
	// The boot goes with the permission: a service that starts during the
	// same boot without a Shutdown in between resumes this connection.
	boot := ""
	if allow {
		boot = currentBootID()
	}
	if p != nil && p.Protocol == WireGuard && (p.ResumeWireGuard != allow || p.ResumeBoot != boot) {
		updated := *p
		updated.ResumeWireGuard = allow
		updated.ResumeBoot = boot
		if err := e.persistProtection(&updated); err != nil {
			slog.Warn("WireGuard resumption state not saved", "error", err)
			return errStorage
		}
	}
	e.state.Lock()
	if p != nil && p.Protocol == WireGuard {
		p.ResumeWireGuard = allow
		p.ResumeBoot = boot
	}
	e.wgResumeLast = false
	e.state.Unlock()
	return nil
}

// An obsolete or refused request cannot revoke the newer tunnel's
// resumption. Call this only after beginOperation checked the guard.
func (e *Engine) forgetRestoredResumeFor(caller ipc.Caller) *ipc.Error {
	if e.callerOwns(caller) {
		return e.setWireGuardResumeLocked(false)
	}
	return nil
}

// lastWireGuardFor returns the last WireGuard configuration of caller that
// a reconnection may resume: only while the WireGuard protection restored at
// startup is in place and belongs to caller (wgResumeLast: not released,
// no connection since, no new configuration asked for), and under the checks
// of the boot connection (identity still bound to the account of the
// configuration, device and city unchanged). The record outlives an explicit
// disconnect, which must not let it come back later. A replaced or reset
// identity removes it, so it never carries a configuration of an older key.
func (e *Engine) lastWireGuardFor(caller ipc.Caller) (lastWireGuard, bool) {
	last, ok, err := e.readLastWireGuard(e.records(), caller)
	if err != nil {
		slog.Warn("last WireGuard connection unavailable", "error", err)
	}
	return last, ok
}

// readLastWireGuard is lastWireGuardFor through records. The error is that of
// a record that exists and cannot be used.
func (e *Engine) readLastWireGuard(records accountRecords, caller ipc.Caller) (lastWireGuard, bool, error) {
	e.state.RLock()
	waiting := e.wgResumeLast && e.prot != nil && e.prot.Protocol == WireGuard &&
		(e.prot.Owner == caller.UID || e.prot.Owner == ownerAnyone)
	e.state.RUnlock()
	var last lastWireGuard
	if !waiting {
		return last, false, nil
	}
	if ready, _, err := e.readBootConnection(records, caller.UID, &last); !ready {
		return last, false, err
	}
	fault, undecided := e.placementFault(records, caller.UID, last.Args.placement())
	return last, fault == nil && !undecided, nil
}

// disconnect is the explicit user request to stop protocol.
func (e *Engine) disconnect(ctx context.Context, caller ipc.Caller, protocol Protocol) *ipc.Error {
	_, err := e.handleDisconnect(ctx, caller, protocol, nil)
	return err
}

// handleDisconnect answers disconnect and, with an empty protocol,
// disconnectAll, which releases everything in a single critical section. A
// switch can also target one protocol conditionally and use the generation
// returned under the same lock to continue its own connection.
func (e *Engine) handleDisconnect(ctx context.Context, caller ipc.Caller, protocol Protocol, raw json.RawMessage) (any, *ipc.Error) {
	var args struct {
		TrackStop bool `json:"trackStop"`
	}
	if len(raw) != 0 && !decode(raw, &args) {
		return nil, errInvalidConfig
	}
	stop := explicitStop{caller: caller, conditional: operationGuard(ctx) != nil}
	if protocol == "" {
		var err *ipc.Error
		if stop.own, err = ownOnlyArg(raw); err != nil {
			return nil, err
		}
	}
	if !stop.conditional && !caller.IsRoot() && e.idle() {
		stop.own = true
	}
	if stop.own {
		if err := e.lockForOwnStop(ctx, caller); err != nil {
			return nil, err
		}
	} else {
		e.supersedeBoot(caller, "disconnect")
		if !e.callerMayRelease(caller) {
			return nil, errOwnedByAnotherUser
		}
		// Only an unconditional user stop interrupts a running activation.
		// A continuation must wait to see whether that activation supersedes it.
		if !stop.conditional {
			e.cancelOperation(caller)
		}
		if err := e.lockForRelease(ctx, caller); err != nil {
			return nil, err
		}
	}
	defer e.mu.Unlock()
	if stop.conditional {
		if err := e.checkContinuation(ctx); err != nil {
			return nil, err
		}
	}
	if err := e.disconnectLocked(ctx, stop, protocol); err != nil {
		return nil, err
	}
	if args.TrackStop {
		return map[string]any{"stopGeneration": e.stopGeneration(caller.UID)}, nil
	}
	return nil, nil
}

// disconnectLocked stops one protocol or, for disconnectAll, both.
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
func (e *Engine) disconnectLocked(ctx context.Context, stop explicitStop, protocol Protocol) *ipc.Error {
	if protocol == "" {
		return e.disconnectAllLocked(ctx, stop)
	}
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
	stopTunnel := func() {
		if protocol == WireGuard {
			e.stopWireGuardLocked()
		} else {
			e.stopOpenVPNLocked()
		}
	}
	if owner != "" && owner != protocol {
		// Always called, as before: without a tunnel it still removes a
		// leftover interface of protocol.
		stopTunnel()
		if routed {
			// Routes and DNS of the stopped tunnel are stale.
			e.lowerToPreparedLocked(ctx)
		}
		if running || routed {
			e.countStopLocked(stop, false)
			slog.Info("tunnel stopped, protection kept for the other protocol", "protocol", string(protocol), "owner", string(owner))
		}
		return nil
	}
	if owner == "" && otherUp {
		// Nothing to release: the other tunnel is left alone.
		stopTunnel()
		if running {
			e.countStopLocked(stop, false)
		}
		return nil
	}
	return e.disconnectAllLocked(ctx, stop)
}

func (e *Engine) disconnectAllLocked(ctx context.Context, stop explicitStop) *ipc.Error {
	e.state.RLock()
	released := e.prot != nil
	e.state.RUnlock()
	// Another account must not take a stop that ended nothing for its own.
	announce := e.events.publishFor
	if stop.own && e.idle() {
		announce = e.events.publishPrivate
	}
	if !stop.conditional {
		e.recordStopLocked(stop)
	}
	// A stop during enrollment is effective even without a live tunnel,
	// including when removing the released protection still needs a retry.
	e.countStopLocked(stop, released)
	if ipcErr := e.releaseLocked(ctx); ipcErr != nil {
		// The tunnels are stopped and the protection is gone even so: only
		// the removal of the table or of the routing failed (a table left
		// behind is reported as releasePending while the watchdog retries
		// its removal). Without the event, the interface would take the
		// explicit stop for an interruption and arm the protection again to
		// reconnect.
		slog.Info("disconnected, release incomplete")
		announce("tunnelDisconnected", stop.caller)
		return ipcErr
	}
	slog.Info("disconnected")
	announce("tunnelDisconnected", stop.caller)
	return nil
}

// suspend stops the tunnel of protocol and keeps the protection prepared,
// for a server migration. The server being left is not one to reconnect to:
// its reconnection cache goes with the tunnel.
func (e *Engine) suspend(ctx context.Context, caller ipc.Caller, protocol Protocol) *ipc.Error {
	if !e.callerMayRelease(caller) {
		return errOwnedByAnotherUser
	}
	// A migration must not cancel an in-flight replacement. Wait for it
	// to finish, then recheck the original source before taking it down.
	if err := e.lockForRelease(ctx, caller); err != nil {
		return err
	}
	defer e.mu.Unlock()
	if err := e.checkContinuation(ctx); err != nil {
		return err
	}
	// A preparation may have transferred ownership to another protocol
	// without moving the tunnel yet. Never tear down the other routes.
	e.state.RLock()
	wrongSource := protocol == WireGuard && (e.ovpnProc != nil || e.iface == ovpn.InterfaceName) ||
		protocol == OpenVPN && (e.wgTunnel != nil || e.iface == wg.InterfaceName)
	e.state.RUnlock()
	if wrongSource {
		return errCancelled
	}
	source := e.prepared.Load()
	if source != nil && source.uid == caller.UID {
		opts, _ := e.keepInForce(source.opts)
		if err := e.replaceOptionsLocked(ctx, caller, opts); err != nil {
			return err
		}
	}
	if protocol == WireGuard {
		if err := e.setWireGuardResumeLocked(false); err != nil {
			return err
		}
		e.stopWireGuardLocked()
	} else {
		e.stopOpenVPNLocked()
	}
	e.forgetReconnectLocked(protocol)
	e.lowerToPreparedLocked(ctx)
	if source != nil {
		// The command goes on with its connection, but does not suspend
		// again.
		suspended := *source
		suspended.suspended = true
		e.prepared.Store(&suspended)
	}
	e.events.publishFor("statusChanged", caller)
	return nil
}
