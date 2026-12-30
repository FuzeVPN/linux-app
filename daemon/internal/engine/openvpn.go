// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

const openVPNConnectTimeout = 45 * time.Second

type csrArgs struct {
	AccountID string `json:"accountId"`
	DeviceID  string `json:"deviceId"`
}

// ovpnActivationArgs is the activation received from the API, passed once.
type ovpnActivationArgs struct {
	CertificatePEM      string   `json:"certificatePem"`
	CACertificatePEM    string   `json:"caCertificatePem"`
	TLSCryptV2ClientKey string   `json:"tlsCryptV2ClientKey"`
	Endpoint            string   `json:"endpoint"`
	DNS                 []string `json:"dns"`
	Address             string   `json:"address"`
	Addresses           []string `json:"addresses"`
	AllowedIPs          []string `json:"allowedIps"`
	IPv6Enabled         bool     `json:"ipv6Enabled"`
	ServerName          string   `json:"serverName"`
	RemoteCertTLSServer bool     `json:"remoteCertTlsServer"`
	Ciphers             []string `json:"ciphers"`
	// AutoReconnect and LocationID: as for WireGuard (wgConnectArgs).
	AutoReconnect *bool      `json:"autoReconnect,omitempty"`
	LocationID    locationID `json:"locationId,omitempty"`
}

type ovpnReconnectCache struct {
	uid  uint32
	args ovpnActivationArgs
	opts Options
}

// Indirections the tests replace.
var (
	ovpnSupported = ovpn.Supported
	ovpnStart     = func(ctx context.Context, runDir, config, management string) (openVPNProcess, error) {
		proc, err := ovpn.Start(ctx, runDir, config, management)
		if err != nil {
			return nil, err
		}
		return proc, nil
	}
	ovpnLoadModule = ovpn.LoadDCOModule
	// The network namespace of the tests shares the resolver configuration
	// of the host.
	applyOpenVPNDNS = (*netconf.DNS).Apply
)

const errProfileRejected = "openvpn_profile_rejected"

func profileRejected() *ipc.Error {
	return &ipc.Error{Code: errProfileRejected, Message: "The OpenVPN profile is invalid."}
}

// errOpenVPNNetworkConflict refuses an activation because of a local network
// of this computer, as errNetworkConflict does for WireGuard: another network
// may accept it.
var errOpenVPNNetworkConflict = &ipc.Error{Code: errProfileRejected, Message: "The OpenVPN profile is invalid.",
	Details: map[string]any{"reason": "network_conflict"}}

// errOpenVPNExcludedRange is errExcludedRange for OpenVPN.
var errOpenVPNExcludedRange = &ipc.Error{Code: errProfileRejected, Message: "The OpenVPN profile is invalid.",
	Details: map[string]any{"reason": "excluded_range"}}

// validate mirrors ConnectLocked of the Windows client. A DNS server must
// also be an address a host can have (usableHost), as for WireGuard: not
// loopback, link-local, multicast or reserved.
func (a ovpnActivationArgs) validate() (endpoint netip.Addr, address netip.Prefix, dns []netip.Addr, ok bool) {
	endpoint, err := netip.ParseAddr(a.Endpoint)
	if err != nil || !endpoint.Is4() {
		return
	}
	address, err = netip.ParsePrefix(a.Address)
	if err != nil || !address.Addr().Is4() {
		return
	}
	if !a.RemoteCertTLSServer || len(a.Ciphers) == 0 || len(a.Ciphers) > 16 || a.ServerName == "" {
		return
	}
	if len(a.DNS) == 0 || len(a.DNS) > 8 {
		return
	}
	for _, text := range a.DNS {
		addr, err := netip.ParseAddr(text)
		if err != nil || !addr.Is4() || !usableHost(addr) {
			return
		}
		dns = append(dns, addr)
	}
	if len(a.Addresses) == 0 || a.Addresses[0] != a.Address {
		return
	}
	if a.IPv6Enabled {
		if len(a.Addresses) != 2 || len(a.AllowedIPs) != 2 || a.AllowedIPs[0] != "0.0.0.0/0" || a.AllowedIPs[1] != "::/0" {
			return
		}
		v6, err := netip.ParsePrefix(a.Addresses[1])
		if err != nil || !v6.Addr().Is6() || v6.Addr().Is4In6() || !v6.Addr().IsPrivate() || v6.Bits() != 128 {
			return
		}
	} else if len(a.Addresses) != 1 || len(a.AllowedIPs) > 1 || (len(a.AllowedIPs) == 1 && a.AllowedIPs[0] != "0.0.0.0/0") {
		return
	}
	return endpoint, address, dns, true
}

func (e *Engine) handleOpenVPN(ctx context.Context, caller ipc.Caller, req ipc.Request) (any, *ipc.Error) {
	switch req.Method {
	case "resolveApiAddresses":
		// The same as on the WireGuard channel: the API exception does not
		// depend on the protocol of the protection.
		var args resolveAPIArgs
		_ = decode(req.Args, &args)
		return e.resolveAPI(ctx, caller, args.APIUnreachable)
	case "isAvailable":
		return ovpn.Supported(), nil
	case "isConnected":
		return e.openVPNConnected(), nil
	case "isNetworkProtectionActive":
		return e.statusFor(ctx, caller, OpenVPN)["active"], nil
	case "networkProtectionStatus":
		return e.statusFor(ctx, caller, OpenVPN), nil
	case "trafficStatistics":
		return e.openVPNTraffic(caller), nil
	case "prepareConnection":
		return e.prepareConnection(ctx, caller, OpenVPN, req.Args)
	case "getOrCreateCsr", "renewCsr":
		var args csrArgs
		if !decode(req.Args, &args) || !identity.ValidAccountID(args.AccountID) || !identity.ValidDeviceID(args.DeviceID) {
			return nil, &ipc.Error{Code: "openvpn_local_identity_failed", Message: "The OpenVPN identity is unavailable."}
		}
		return e.openVPNCSR(ctx, caller, args, req.Method == "renewCsr")
	case "importAndConnect":
		var args ovpnActivationArgs
		opts, err := parseOptions(req.Args)
		if err != nil || !decode(req.Args, &args) {
			return nil, profileRejected()
		}
		return nil, e.connectOpenVPN(ctx, caller, args, opts)
	case "reconnect":
		target, state := e.reconnectTarget(e.records(), caller, OpenVPN)
		cache, seen := target.openVPN, target.seen
		if state == replayObsolete {
			e.state.Lock()
			if e.ovpnReconnect == cache {
				e.ovpnReconnect = nil
			}
			e.state.Unlock()
		}
		if state != replayReady {
			target.logFault()
			return false, nil
		}
		// Checked again under the engine lock, as for WireGuard
		// (reconnectWireGuard): the same cache, no connection of either
		// protocol since, and the device still there.
		return reconnected(e.connectOpenVPNWith(ctx, caller, cache.args, cache.opts, func() bool {
			e.state.RLock()
			same := e.ovpnReconnect == cache && e.connections == seen
			e.state.RUnlock()
			return same && e.stillPlaced(caller.UID, cache.args.placement())
		}))
	case "disconnect":
		return e.handleDisconnect(ctx, caller, OpenVPN, req.Args)
	case "suspendForMigration":
		return nil, e.suspend(ctx, caller, OpenVPN)
	case "deleteProfile":
		// A conditional cleanup follows enrollment. It must not abort a
		// newer operation while waiting to validate its device and generation.
		if operationGuard(ctx) == nil {
			e.cancelOwnOperations(caller.UID)
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if err := e.checkContinuation(ctx); err != nil {
			return nil, err
		}
		// During a switch the stored OpenVPN profile may still belong to
		// the previous device. A release for the new device cannot remove it.
		var release struct {
			Expected *string `json:"expectedDeviceId"`
		}
		if decode(req.Args, &release) && release.Expected != nil {
			id, err := e.ovpnIDs.Load(caller.UID)
			if err != nil && !errors.Is(err, vault.ErrNotFound) {
				return nil, errStorage
			}
			if err == nil && id.DeviceID != *release.Expected {
				return nil, errDeviceChanged
			}
		}
		e.stopOpenVPNOwnedLocked(ctx, caller.UID)
		e.state.Lock()
		if e.ovpnReconnect != nil && e.ovpnReconnect.uid == caller.UID {
			e.ovpnReconnect = nil
		}
		e.state.Unlock()
		if err := e.ovpnIDs.Delete(caller.UID); err != nil {
			return nil, &ipc.Error{Code: "openvpn_cleanup_failed", Message: "The OpenVPN profile could not be deleted."}
		}
		return nil, nil
	}
	return nil, ipc.Errorf("not_implemented", "unknown method")
}

func (e *Engine) openVPNTraffic(caller ipc.Caller) any {
	e.state.RLock()
	proc, owner := e.ovpnProc, e.ovpnOwner
	e.state.RUnlock()
	if proc == nil || !proc.Connected() || (owner != caller.UID && !caller.IsRoot()) {
		return nil
	}
	if received, sent, ok := proc.Counters(); ok {
		return map[string]any{"received": received, "sent": sent}
	}
	rx, tx, err := netconf.LinkCounters(ovpn.InterfaceName)
	if err != nil {
		return nil
	}
	return map[string]any{"received": rx, "sent": tx}
}

// openVPNCSR answers getOrCreateCsr and renewCsr, as the Windows client does.
//
// getOrCreateCsr returns the CSR of the active key. renewCsr returns the CSR
// of the pending renewal key, created on the first call, which replaces the
// active key only once a tunnel has connected with its certificate. Both
// start a new identity, whose key is active at once, when the account has
// none (never created, or discarded by deleteProfile), when it is damaged, or
// when it belongs to another account or device. The interface relies on this
// after a renewal whose certificate expired unused: it discards both keys
// with deleteProfile and asks renewCsr for a new one.
func (e *Engine) openVPNCSR(ctx context.Context, caller ipc.Caller, args csrArgs, renew bool) (any, *ipc.Error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkContinuation(ctx); err != nil {
		return nil, err
	}
	failed := &ipc.Error{Code: "openvpn_local_identity_failed", Message: "The OpenVPN identity is unavailable."}
	current, err := e.ovpnIDs.Load(caller.UID)
	if errors.Is(err, vault.ErrAccountUnverified) {
		// Not damaged: the account cannot be checked now. A new key would
		// lose the certificate of this one (wireGuardIdentity).
		slog.Warn("OpenVPN identity unavailable", "error", err)
		return nil, errStorage
	}
	exists := err == nil
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		slog.Warn("damaged OpenVPN identity replaced", "error", err)
	}
	matches := exists && current.AccountID == args.AccountID && current.DeviceID == args.DeviceID
	if !renew || !matches {
		if matches {
			return current.Active.CSRPEM, nil
		}
		if exists {
			// A new account or device: the old identity cannot be reused.
			e.stopOpenVPNOwnedLocked(ctx, caller.UID)
		}
		key, err := identity.NewOpenVPNKey()
		if err != nil {
			return nil, failed
		}
		id := identity.OpenVPNIdentity{AccountID: args.AccountID, DeviceID: args.DeviceID, Active: key}
		if err := e.ovpnIDs.Save(caller.UID, id); err != nil {
			return nil, failed
		}
		return key.CSRPEM, nil
	}
	if current.Pending != nil {
		return current.Pending.CSRPEM, nil
	}
	key, err := identity.NewOpenVPNKey()
	if err != nil {
		return nil, failed
	}
	current.Pending = &key
	if err := e.ovpnIDs.Save(caller.UID, current); err != nil {
		return nil, failed
	}
	return key.CSRPEM, nil
}

// stopOpenVPNLocked restores the DNS, then stops OpenVPN and its interface
// (the routes are handled by the caller).
func (e *Engine) stopOpenVPNLocked() {
	e.revertDNSLocked(ovpn.InterfaceName)
	e.state.Lock()
	proc := e.ovpnProc
	e.ovpnProc = nil
	e.ovpnServer = nil
	e.ovpnDCO = false
	e.ovpnConfirmed = false
	e.state.Unlock()
	if proc != nil {
		if err := proc.Stop(5 * time.Second); err != nil {
			slog.Warn("OpenVPN stop", "error", err)
		}
	} else {
		_ = netconf.DeleteLink(ovpn.InterfaceName)
	}
}

func (e *Engine) stopOpenVPNOwnedLocked(ctx context.Context, uid uint32) {
	e.state.RLock()
	running := e.ovpnProc != nil && e.ovpnOwner == uid
	e.state.RUnlock()
	if running {
		e.stopOpenVPNLocked()
		e.lowerToPreparedLocked(ctx)
	}
}

func (e *Engine) connectOpenVPN(parent context.Context, caller ipc.Caller, args ovpnActivationArgs, opts Options) *ipc.Error {
	return e.connectOpenVPNWith(parent, caller, args, opts, nil)
}

// openVPNConnectedLocked confirms the tunnel of an OpenVPN connection that
// succeeded, records its reconnection cache and DCO state, ends the
// resumption of wireguard-last.json and counts the connection, as
// wireGuardConnectedLocked does for WireGuard.
func (e *Engine) openVPNConnectedLocked(cache *ovpnReconnectCache, dco bool) {
	e.state.Lock()
	e.ovpnConfirmed, e.localFaults, e.detoured, e.announcedReason = true, 0, false, ""
	e.ovpnDCO = dco
	e.ovpnReconnect = cache
	e.wgResumeLast = false
	e.tunnelLost = false
	e.connections++
	e.state.Unlock()
}

// openVPNRunPaths returns the directory OpenVPN runs in, which ovpn.Start
// keeps for the account of OpenVPN only (for root where OpenVPN is not
// confined), and its management socket. The socket lives with the
// profile in that directory: in the runtime directory itself, which every
// account may traverse, any local process could connect to it while OpenVPN
// starts and take the place of the service in its listen queue.
// management-client-user root (ovpn.Profile) stays as the second barrier.
func openVPNRunPaths(runtimeDir string) (dir, management string) {
	dir = filepath.Join(runtimeDir, "openvpn")
	return dir, filepath.Join(dir, "management.sock")
}

// connectOpenVPNWith connects with args. A reconnection passes current, as
// for WireGuard (connectWireGuardWith): when it says, under the engine lock,
// that the cache it read is no longer the one to resume, nothing changes and
// the result is errNothingToResume. The options in place then win over opts
// (startingOptions).
func (e *Engine) connectOpenVPNWith(parent context.Context, caller ipc.Caller, args ovpnActivationArgs, opts Options, current func() bool) (ipcErr *ipc.Error) {
	endpoint, address, dns, ok := args.validate()
	if !ok {
		return profileRejected()
	}
	if !ovpnSupported() {
		return &ipc.Error{Code: "openvpn_adapter_failed", Message: "OpenVPN 2.5 or later is not installed."}
	}
	ctx, done, ipcErr := e.beginOperation(parent, caller)
	if ipcErr != nil {
		return ipcErr
	}
	defer done()
	defer func() {
		ipcErr = e.interrupted(ctx, ipcErr)
		e.announceFailedAttempt(parent, caller, ipcErr)
	}()
	if opts, ipcErr = e.startingOptions(parent, caller, OpenVPN, opts, current); ipcErr != nil {
		return ipcErr
	}

	// Check the local network while the previous tunnel is still intact.
	expected := args.expectedAddresses(address)
	ipv6 := expected.IPv6.IsValid()
	if ipcErr := e.openVPNAddressConflict(expected, opts, connectionReport(ctx)); ipcErr != nil {
		return ipcErr
	}

	runDir, management := openVPNRunPaths(e.cfg.RunDir)
	config, id, ipcErr := e.openVPNProfileLocked(caller.UID, args, endpoint, ipv6, management)
	if ipcErr != nil {
		return ipcErr
	}
	if ipcErr := e.replaceTunnelLocked(ctx, caller, OpenVPN, opts, current != nil); ipcErr != nil {
		return ipcErr
	}
	// fail stops what this connection started and returns the protection to
	// its prepared phase, without the exception of the server
	// (lowerToPreparedLocked): every failure from here on goes through it.
	fail := func(ipcErr *ipc.Error) *ipc.Error {
		e.stopOpenVPNLocked()
		e.lowerToPreparedLocked(ctx)
		return ipcErr
	}
	e.state.Lock()
	e.endpoints = []firewall.Endpoint{{Addr: endpoint, Port: ovpn.Port, Protocol: "udp"}}
	e.tunnelAddrs = expected.list() // guarded before the interface holds them
	e.state.Unlock()
	if err := e.applyFirewall(ctx); err != nil {
		return fail(errEnableProtection)
	}
	module := ovpnLoadModule(ctx)

	proc, ipcErr := e.startOpenVPNLocked(ctx, caller.UID, runDir, config, management)
	if ipcErr != nil {
		return fail(ipcErr)
	}
	connected, err := proc.WaitConnected(ctx, openVPNConnectTimeout)
	if err != nil {
		code := "openvpn_connection_timeout"
		var failure *ovpn.Failure
		if errors.As(err, &failure) {
			code = failure.Code
		}
		log := proc.RecentLog()
		// Explained once OpenVPN is stopped and the protection back in its
		// prepared phase: a sign-in page may hold the network, or the clock
		// may be wrong (openVPNFailure).
		fail(nil)
		return e.openVPNFailure(ctx, code, log)
	}
	routes := openVPNRoutes(endpoint, address, dns, ipv6, opts)
	kind, ipcErr := e.configureOpenVPNLocked(ctx, expected, connected.Addresses, routes)
	if ipcErr != nil {
		return fail(ipcErr)
	}
	dco := kind == "ovpn-dco" || kind == "ovpn"

	// Only a successful connection commits a pending renewal.
	if err := e.ovpnIDs.Save(caller.UID, id); err != nil {
		slog.Warn("OpenVPN identity not updated", "error", err)
	}
	e.openVPNConnectedLocked(&ovpnReconnectCache{uid: caller.UID, args: args, opts: opts}, dco)
	e.recordConnectionLocked(ctx, caller.UID, args.LocationID, current != nil)
	slog.Info("OpenVPN connected", "dco", dco, "dco_module", module, "interface_kind", kind, "ipv6", ipv6)
	e.announceConnected(ctx, caller)
	go e.superviseOpenVPN(ovpnSession{proc: proc, expected: expected, dns: dns}, connected.Connections)
	return nil
}

func (args ovpnActivationArgs) expectedAddresses(address netip.Prefix) ovpnExpected {
	// A dual-stack activation on a computer where IPv6 is disabled connects
	// over IPv4 only: OpenVPN ignores the pushed IPv6 configuration and the
	// protection keeps blocking IPv6, as for an IPv4-only location.
	ipv6 := args.IPv6Enabled
	if ipv6 && !ipv6Enabled() {
		slog.Warn("IPv6 is disabled on this computer; OpenVPN connects over IPv4 only")
		ipv6 = false
	}
	expected := ovpnExpected{IPv4: address.Addr().Unmap()}
	if ipv6 {
		// validate checked it is an IPv6 /128.
		expected.IPv6 = netip.MustParsePrefix(args.Addresses[1]).Addr()
	}
	return expected
}

func (e *Engine) startOpenVPNLocked(ctx context.Context, uid uint32, runDir, config, management string) (openVPNProcess, *ipc.Error) {
	proc, err := ovpnStart(ctx, runDir, config, management)
	if err != nil {
		var failure *ovpn.Failure
		if errors.As(err, &failure) {
			return nil, &ipc.Error{Code: failure.Code, Message: "OpenVPN could not start."}
		}
		slog.Error("OpenVPN start failed", "error", err)
		return nil, &ipc.Error{Code: "openvpn_adapter_failed", Message: "OpenVPN could not start."}
	}
	e.state.Lock()
	e.ovpnProc = proc
	e.ovpnConfirmed, e.localFaults, e.detoured = false, 0, false
	e.ovpnOwner = uid
	e.state.Unlock()
	return proc, nil
}

// openVPNProfileLocked checks the profile before replacing any tunnel.
// The identity it returns is a candidate for storage after confirmation.
func (e *Engine) openVPNProfileLocked(uid uint32, args ovpnActivationArgs, endpoint netip.Addr, ipv6 bool, management string) (string, identity.OpenVPNIdentity, *ipc.Error) {
	identityFailed := &ipc.Error{Code: "openvpn_local_identity_failed", Message: "The OpenVPN identity is unavailable."}
	id, err := e.ovpnIDs.Load(uid)
	if err != nil {
		return "", identity.OpenVPNIdentity{}, identityFailed
	}
	if bound := e.wgIDs.BoundAccount(uid); bound != "" && bound != id.AccountID {
		return "", identity.OpenVPNIdentity{}, identityFailed
	}
	id, ok := openVPNIdentityForCertificate(id, args.CertificatePEM)
	if !ok {
		return "", identity.OpenVPNIdentity{}, &ipc.Error{Code: "openvpn_local_identity_mismatch", Message: "The certificate does not match the local identity."}
	}
	profile := ovpn.Profile{
		Endpoint:         endpoint,
		ServerName:       args.ServerName,
		Ciphers:          args.Ciphers,
		CACertificates:   args.CACertificatePEM,
		Certificate:      args.CertificatePEM,
		PrivateKey:       id.Active.KeyPEM,
		TLSCryptV2Key:    args.TLSCryptV2ClientKey,
		IPv6:             ipv6,
		ManagementSocket: management,
		Mark:             e.cfg.Mark,
	}
	config, err := profile.Config()
	if err != nil {
		return "", identity.OpenVPNIdentity{}, profileRejected()
	}
	return config, id, nil
}

// openVPNIdentityForCertificate prefers the active key. Work on a copy so a
// replay check or a failed connection never consumes a pending renewal.
func openVPNIdentityForCertificate(id identity.OpenVPNIdentity, certificate string) (identity.OpenVPNIdentity, bool) {
	if !id.Active.MatchesCertificate(certificate) {
		if id.Pending == nil || !id.Pending.MatchesCertificate(certificate) {
			return identity.OpenVPNIdentity{}, false
		}
		id.Active, id.Pending = *id.Pending, nil
	}
	id.Active.CertificatePEM = certificate
	return id, true
}

// configureOpenVPNLocked checks the assigned addresses before configuring the
// interface. Install routes and promote protection before handing over DNS.
func (e *Engine) configureOpenVPNLocked(ctx context.Context, expected ovpnExpected, assigned ovpn.TunnelAddresses, routes netconf.RouteSpec) (string, *ipc.Error) {
	if !expected.matches(assigned) {
		slog.Error("OpenVPN server assigned unexpected addresses", "ipv4", assigned.IPv4, "ipv6", assigned.IPv6)
		return "", &ipc.Error{Code: "openvpn_network_configuration_failed", Message: "The server assigned an unexpected address."}
	}
	if err := ovpn.ConfigureInterface(expected.list()); err != nil {
		slog.Error("OpenVPN interface configuration failed", "error", err)
		return "", &ipc.Error{Code: "openvpn_network_configuration_failed", Message: "The tunnel interface could not be configured."}
	}
	kind := netconf.LinkKind(ovpn.InterfaceName)
	if err := e.applyRoutesLocked(routes); err != nil {
		slog.Error("OpenVPN routing failed", "error", err)
		return "", &ipc.Error{Code: "openvpn_network_configuration_failed", Message: "The tunnel routes could not be installed."}
	}
	if err := e.promoteLocked(ctx, ovpn.InterfaceName, expected.list(), routes.TunnelIPv6); err != nil {
		return "", errEnableProtection
	}
	if err := applyOpenVPNDNS(e.dns, ovpn.InterfaceName, routes.DNS); err != nil {
		slog.Error("OpenVPN DNS failed", "error", err)
		return "", &ipc.Error{Code: "openvpn_dns_configuration_failed", Message: "The VPN DNS servers could not be configured."}
	}
	return kind, nil
}

// openVPNReplayable checks that the identity of caller still is the one args
// was issued for: an identity of the account bound to the WireGuard one,
// holding the key of the certificate (the checks of connectOpenVPNWith). It
// returns errStorage when the account cannot be verified now, which tells
// nothing of the identity, and profileRejected when the activation can no
// longer be used.
func (e *Engine) openVPNReplayable(records vault.Reader, caller ipc.Caller, args ovpnActivationArgs) *ipc.Error {
	id, err := e.ovpnIDs.LoadFrom(records, caller.UID)
	if errors.Is(err, vault.ErrAccountUnverified) {
		return errStorage
	}
	if err != nil {
		return profileRejected()
	}
	if bound, err := e.wgIDs.LoadFrom(records, caller.UID); err == nil && bound.AccountID != id.AccountID {
		return profileRejected()
	}
	if _, ok := openVPNIdentityForCertificate(id, args.CertificatePEM); ok {
		return nil
	}
	return profileRejected()
}

// openVPNAddressConflict refuses an activation whose tunnel address lies in a
// range the user excluded from the tunnel (errOpenVPNExcludedRange) or in a network
// of this computer (errOpenVPNNetworkConflict, which report logs), as
// addressConflict for WireGuard. The service installs that address on the
// tunnel interface: there, it would hide the host of that network with the
// same address (its gateway, for instance) from every account, and this
// computer would answer ARP for it.
func (e *Engine) openVPNAddressConflict(expected ovpnExpected, opts Options, report func(string, ...any)) *ipc.Error {
	var hosts []netip.Prefix
	for _, a := range expected.list() {
		hosts = append(hosts, netip.PrefixFrom(a, a.BitLen()))
	}
	switch {
	case addressConflict(hosts, nil, opts):
		slog.Warn("OpenVPN activation refused: a tunnel address lies in an excluded range")
		return errOpenVPNExcludedRange
	case addressConflict(hosts, e.localSubnets(), Options{}):
		report("OpenVPN activation refused: a tunnel address lies in a local network")
		return errOpenVPNNetworkConflict
	}
	return nil
}

// openVPNRoutes is the routing of an OpenVPN tunnel to endpoint, whose
// activation gave address and dns, under opts.
func openVPNRoutes(endpoint netip.Addr, address netip.Prefix, dns []netip.Addr, ipv6 bool, opts Options) netconf.RouteSpec {
	return netconf.RouteSpec{
		Interface:  ovpn.InterfaceName,
		TunnelIPv6: ipv6,
		Endpoints:  []netip.AddrPort{netip.AddrPortFrom(endpoint, ovpn.Port)},
		DNS:        dns,
		Networks:   openVPNNetworks(address), // filtered by applyRoutesLocked
		Split:      opts.splitMode(),
		Ranges:     opts.prefixes(),
		AllowLAN:   opts.SplitLAN,
	}
}

// openVPNNetworks returns the network announced with the IPv4 address of an
// activation (10.8.0.0/24 for 10.8.0.2/24), under the rules of a WireGuard
// address (tunnelAddress). ConfigureInterface installs a host address only,
// so the kernel adds no route for the VPN subnet: like the network
// announced with a WireGuard address, it is routed through the FuzeVPN
// table, ahead of the local network and the excluded ranges, and stays
// inside the tunnel in inclusion mode too. A host prefix, or an address
// outside the private blocks (validate does not require one), announces
// nothing.
func openVPNNetworks(address netip.Prefix) []netip.Prefix {
	if _, network, ok := tunnelAddress(address); ok && network.IsValid() {
		return []netip.Prefix{network}
	}
	return nil
}

// ipv6Enabled reports whether a new interface can carry IPv6: the IPv6
// stack is present and neither net.ipv6.conf.all nor
// net.ipv6.conf.default.disable_ipv6 is set (a common hardening, under
// which no IPv6 address can be assigned to the tunnel).
func ipv6Enabled() bool { return ipv6EnabledAt("/proc") }

func ipv6EnabledAt(proc string) bool {
	if _, err := os.Stat(filepath.Join(proc, "net", "if_inet6")); err != nil {
		return false
	}
	for _, scope := range []string{"all", "default"} {
		data, err := os.ReadFile(filepath.Join(proc, "sys", "net", "ipv6", "conf", scope, "disable_ipv6"))
		if err != nil || strings.TrimSpace(string(data)) != "0" {
			return false
		}
	}
	return true
}

// ovpnExpected are the tunnel addresses of the activation, the only ones
// accepted from OpenVPN. IPv6 is the zero Addr for an IPv4-only tunnel.
type ovpnExpected struct {
	IPv4 netip.Addr
	IPv6 netip.Addr
}

// matches reports whether OpenVPN reported exactly the expected addresses.
// An IPv4-only tunnel must report no IPv6 address (its profile ignores the
// pushed one).
func (x ovpnExpected) matches(got ovpn.TunnelAddresses) bool {
	return got.IPv4 == x.IPv4 && got.IPv6 == x.IPv6
}

func (x ovpnExpected) list() []netip.Addr {
	if x.IPv6.IsValid() {
		return []netip.Addr{x.IPv4, x.IPv6}
	}
	return []netip.Addr{x.IPv4}
}

// ovpnAction is what the supervision of a connected tunnel must do.
type ovpnAction int

const (
	ovpnKeep        ovpnAction = iota
	ovpnReconfigure            // OpenVPN connected again: restore the interface, routes and DNS
	ovpnStop                   // remove the tunnel, keep the protection
)

// next decides from a status of the client, configured being the
// connection whose configuration is in place.
//
// OpenVPN reconnects by itself after an internal restart. When the pushed
// options changed, it recreates the interface: the addresses, the routes of
// the tunnel table and the resolver configuration of the link disappear with
// the old one, and the new addresses may differ from the activation. Each
// new connection is therefore checked again and configured again, or the
// tunnel is removed. A final failure (certificate refused, interface
// failure) never recovers by retrying: the tunnel is removed so that the
// clients see it down and reconnect, with a renewal when needed. A transport
// outage is left to OpenVPN, which keeps retrying with its connect-retry
// backoff; the firewall blocks the traffic meanwhile.
func (x ovpnExpected) next(status ovpn.Status, configured uint64) ovpnAction {
	switch {
	case status.Connected && status.Connections != configured:
		if !x.matches(status.Addresses) {
			return ovpnStop
		}
		return ovpnReconfigure
	case !status.Connected && ovpn.FinalFailure(status.Failure):
		return ovpnStop
	}
	return ovpnKeep
}

// ovpnSession is a connected OpenVPN tunnel under supervision.
type ovpnSession struct {
	proc     openVPNProcess
	expected ovpnExpected
	dns      []netip.Addr
}

// superviseOpenVPN follows a connected OpenVPN client until it exits or is
// replaced (see ovpnExpected.next), and tells the clients when it loses its
// server and when it is connected again. The watchdog removes the tunnel of a
// client that exited.
func (e *Engine) superviseOpenVPN(s ovpnSession, configured uint64) {
	defer logPanic("OpenVPN supervision")
	for {
		status := s.proc.Snapshot()
		if s.expected.next(status, configured) != ovpnKeep {
			var ok bool
			if configured, ok = e.reviseOpenVPN(s, configured); !ok {
				return
			}
			continue
		}
		e.announceTunnelChange()
		select {
		case <-status.Changed:
		case <-s.proc.Done():
			return
		}
	}
}

// reviseOpenVPN applies the decision of next under e.mu, if s is still the
// current tunnel. It returns the connection now configured, and false when
// the supervision ends.
func (e *Engine) reviseOpenVPN(s ovpnSession, configured uint64) (uint64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.state.RLock()
	current := e.ovpnProc == s.proc
	e.state.RUnlock()
	if !current || !s.proc.Alive() {
		return configured, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Decided again under the lock: OpenVPN may have moved on meanwhile.
	status := s.proc.Snapshot()
	action := s.expected.next(status, configured)
	switch action {
	case ovpnStop:
		cause := fmt.Errorf("OpenVPN cannot reconnect: %s", status.Failure)
		if status.Connected {
			cause = fmt.Errorf("the server assigned unexpected addresses on reconnection: %+v", status.Addresses)
		}
		// Replayed only when OpenVPN could not set up its interface, a
		// failure of this computer that may pass. A refusal of the server
		// is not: the same activation would end the same way, and the
		// status tells that the connection was lost.
		local := !status.Connected && (status.Failure == "openvpn_adapter_failed" || status.Failure == "openvpn_network_configuration_failed")
		e.removeTunnelLocked(ctx, e.currentTunnel(), local, cause)
		return configured, false
	case ovpnReconfigure:
		if err := e.reconfigureOpenVPNLocked(ctx, s); err != nil {
			// Something on this computer broke the interface: the activation
			// is still good.
			e.removeTunnelLocked(ctx, e.currentTunnel(), true, fmt.Errorf("the interface could not be configured again: %w", err))
			return configured, false
		}
		slog.Info("OpenVPN reconnected", "connection", status.Connections)
		return status.Connections, true
	}
	return configured, true
}

// reconfigureOpenVPNLocked gives the interface its addresses back after a
// reconnection of OpenVPN, then the routes and the DNS. IPv6 may have been
// disabled on the interface since the connection (dropIPv6Locked): the tunnel
// then goes on with IPv4 only, although the server still assigns both
// addresses.
func (e *Engine) reconfigureOpenVPNLocked(ctx context.Context, s ovpnSession) error {
	e.dropIPv6Locked(ctx)
	addrs := s.expected.list()
	e.state.RLock()
	if !e.tunnelIPv6 {
		addrs = ipv4Only(addrs)
	}
	// Only while this tunnel carries the traffic: routes and DNS belong to
	// the tunnel phase.
	carries := e.route != nil && e.route.Interface == ovpn.InterfaceName
	e.state.RUnlock()
	if err := ovpn.ConfigureInterface(addrs); err != nil || !carries {
		return err
	}
	err := e.dropIPv6RoutesLocked()
	if err == nil {
		e.state.RLock()
		route := e.route
		e.state.RUnlock()
		_, err = e.routing.Repair(*route)
	}
	if err != nil {
		slog.Error("OpenVPN routing not restored after reconnection", "error", err)
	} else {
		e.state.Lock()
		e.localFaults = 0
		e.state.Unlock()
	}
	if err := applyOpenVPNDNS(e.dns, ovpn.InterfaceName, s.dns); err != nil {
		slog.Error("OpenVPN DNS not restored after reconnection", "error", err)
	}
	return nil
}
