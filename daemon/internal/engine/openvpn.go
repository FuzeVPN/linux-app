// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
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
}

type ovpnReconnectCache struct {
	uid  uint32
	args ovpnActivationArgs
	opts Options
}

func profileRejected() *ipc.Error {
	return &ipc.Error{Code: "openvpn_profile_rejected", Message: "The OpenVPN profile is invalid."}
}

// validate mirrors ConnectLocked of the Windows client.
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
		if err != nil || !addr.Is4() {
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
		if err != nil || !v6.Addr().Is6() || !v6.Addr().IsPrivate() || v6.Bits() != 128 {
			return
		}
	} else if len(a.Addresses) != 1 || len(a.AllowedIPs) > 1 || (len(a.AllowedIPs) == 1 && a.AllowedIPs[0] != "0.0.0.0/0") {
		return
	}
	return endpoint, address, dns, true
}

func (e *Engine) handleOpenVPN(ctx context.Context, caller ipc.Caller, req ipc.Request) (any, *ipc.Error) {
	switch req.Method {
	case "isAvailable":
		return ovpn.Supported(), nil
	case "isConnected":
		e.state.RLock()
		proc := e.ovpnProc
		e.state.RUnlock()
		return proc != nil && proc.Connected(), nil
	case "isNetworkProtectionActive":
		return e.statusFor(ctx, caller, OpenVPN)["active"], nil
	case "networkProtectionStatus":
		return e.statusFor(ctx, caller, OpenVPN), nil
	case "trafficStatistics":
		return e.openVPNTraffic(caller), nil
	case "prepareConnection":
		opts, err := parseOptions(req.Args)
		if err != nil {
			return nil, errInvalidConfig
		}
		if err := e.lockFor(caller); err != nil {
			return nil, err
		}
		defer e.mu.Unlock()
		return nil, e.prepareLocked(ctx, caller, OpenVPN, opts)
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
		e.state.RLock()
		cache := e.ovpnReconnect
		e.state.RUnlock()
		if cache == nil || cache.uid != caller.UID {
			return false, nil
		}
		if ipcErr := e.connectOpenVPN(ctx, caller, cache.args, cache.opts); ipcErr != nil {
			return nil, ipcErr
		}
		return true, nil
	case "disconnect":
		return nil, e.disconnect(ctx, caller, OpenVPN)
	case "suspendForMigration":
		return nil, e.suspend(ctx, caller, OpenVPN)
	case "deleteProfile":
		e.cancelOperation(caller)
		e.mu.Lock()
		defer e.mu.Unlock()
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

func (e *Engine) openVPNCSR(ctx context.Context, caller ipc.Caller, args csrArgs, renew bool) (any, *ipc.Error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	failed := &ipc.Error{Code: "openvpn_local_identity_failed", Message: "The OpenVPN identity is unavailable."}
	current, err := e.ovpnIDs.Load(caller.UID)
	exists := err == nil
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		slog.Warn("damaged OpenVPN identity replaced", "error", err)
	}
	matches := exists && current.AccountID == args.AccountID && current.DeviceID == args.DeviceID
	if !renew {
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
	if !matches {
		return nil, failed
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

func (e *Engine) stopOpenVPNLocked() {
	e.state.Lock()
	proc := e.ovpnProc
	e.ovpnProc = nil
	e.ovpnDCO = false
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
	endpoint, address, dns, ok := args.validate()
	if !ok {
		return profileRejected()
	}
	if !ovpn.Supported() {
		return &ipc.Error{Code: "openvpn_adapter_failed", Message: "OpenVPN 2.5 or later is not installed."}
	}
	ctx, done, ipcErr := e.beginOperation(parent, caller)
	if ipcErr != nil {
		return ipcErr
	}
	defer done()

	identityFailed := &ipc.Error{Code: "openvpn_local_identity_failed", Message: "The OpenVPN identity is unavailable."}
	id, err := e.ovpnIDs.Load(caller.UID)
	if err != nil {
		return identityFailed
	}
	if bound := e.wgIDs.BoundAccount(caller.UID); bound != "" && bound != id.AccountID {
		return identityFailed
	}
	usingPending := false
	key := id.Active
	switch {
	case id.Active.MatchesCertificate(args.CertificatePEM):
	case id.Pending != nil && id.Pending.MatchesCertificate(args.CertificatePEM):
		key, usingPending = *id.Pending, true
	default:
		return &ipc.Error{Code: "openvpn_local_identity_mismatch", Message: "The certificate does not match the local identity."}
	}

	runDir := filepath.Join(e.cfg.RunDir, "openvpn")
	management := filepath.Join(e.cfg.RunDir, "openvpn-management.sock")
	profile := ovpn.Profile{
		Endpoint:         endpoint,
		ServerName:       args.ServerName,
		Ciphers:          args.Ciphers,
		CACertificates:   args.CACertificatePEM,
		Certificate:      args.CertificatePEM,
		PrivateKey:       key.KeyPEM,
		TLSCryptV2Key:    args.TLSCryptV2ClientKey,
		IPv6:             args.IPv6Enabled,
		ManagementSocket: management,
		Mark:             e.cfg.Mark,
	}
	config, err := profile.Config()
	if err != nil {
		return profileRejected()
	}

	// Leave WireGuard completely (tunnel, routes, DNS) before using OpenVPN.
	e.stopWireGuardLocked()
	e.lowerToPreparedLocked(ctx)
	if ipcErr := e.prepareLocked(ctx, caller, OpenVPN, opts); ipcErr != nil {
		return ipcErr
	}
	e.state.Lock()
	e.endpoints = []firewall.Endpoint{{Addr: endpoint, Port: ovpn.Port, Protocol: "udp"}}
	e.state.Unlock()
	if err := e.applyFirewall(ctx); err != nil {
		return &ipc.Error{Code: "network_protection_failed", Message: "The network protection could not be enabled."}
	}
	e.stopOpenVPNLocked()
	e.lowerToPreparedLocked(ctx)
	module := ovpn.LoadDCOModule()

	proc, err := ovpn.Start(ctx, runDir, config, management)
	if err != nil {
		var failure *ovpn.Failure
		if errors.As(err, &failure) {
			return &ipc.Error{Code: failure.Code, Message: "OpenVPN could not start."}
		}
		slog.Error("OpenVPN start failed", "error", err)
		return &ipc.Error{Code: "openvpn_adapter_failed", Message: "OpenVPN could not start."}
	}
	e.state.Lock()
	e.ovpnProc = proc
	e.ovpnOwner = caller.UID
	e.state.Unlock()

	fail := func(ipcErr *ipc.Error) *ipc.Error {
		e.stopOpenVPNLocked()
		e.lowerToPreparedLocked(ctx)
		return ipcErr
	}
	localIP, err := proc.WaitConnected(ctx, openVPNConnectTimeout)
	if err != nil {
		var failure *ovpn.Failure
		if errors.As(err, &failure) {
			return fail(&ipc.Error{Code: failure.Code, Message: "The OpenVPN connection failed."})
		}
		return fail(&ipc.Error{Code: "openvpn_connection_timeout", Message: "The OpenVPN connection failed."})
	}
	if assigned, err := netip.ParseAddr(strings.TrimSpace(localIP)); err != nil || assigned != address.Addr() {
		return fail(&ipc.Error{Code: "openvpn_network_configuration_failed", Message: "The server assigned an unexpected address."})
	}
	kind := netconf.LinkKind(ovpn.InterfaceName)
	dco := kind == "ovpn-dco" || kind == "ovpn"
	spec := netconf.RouteSpec{
		Interface:  ovpn.InterfaceName,
		TunnelIPv6: args.IPv6Enabled,
		Endpoints:  []netip.AddrPort{netip.AddrPortFrom(endpoint, ovpn.Port)},
		DNS:        dns,
		Split:      opts.splitMode(),
		Ranges:     opts.prefixes(),
		AllowLAN:   opts.SplitLAN,
	}
	if err := e.applyRoutesLocked(spec); err != nil {
		slog.Error("OpenVPN routing failed", "error", err)
		return fail(&ipc.Error{Code: "openvpn_network_configuration_failed", Message: "The tunnel routes could not be installed."})
	}
	if err := e.promoteLocked(ctx, ovpn.InterfaceName, args.IPv6Enabled); err != nil {
		return fail(&ipc.Error{Code: "network_protection_failed", Message: "The network protection could not be enabled."})
	}
	if err := e.dns.Apply(ovpn.InterfaceName, dns); err != nil {
		slog.Error("OpenVPN DNS failed", "error", err)
		return fail(&ipc.Error{Code: "openvpn_dns_configuration_failed", Message: "The VPN DNS servers could not be configured."})
	}

	// Keep the certificate with its key; a renewal key replaces the active
	// one only now that it has connected.
	if usingPending {
		key.CertificatePEM = args.CertificatePEM
		id.Active = key
		id.Pending = nil
	} else {
		id.Active.CertificatePEM = args.CertificatePEM
	}
	if err := e.ovpnIDs.Save(caller.UID, id); err != nil {
		slog.Warn("OpenVPN identity not updated", "error", err)
	}
	e.state.Lock()
	e.ovpnDCO = dco
	e.ovpnReconnect = &ovpnReconnectCache{uid: caller.UID, args: args, opts: opts}
	e.state.Unlock()
	slog.Info("OpenVPN connected", "dco", dco, "dco_module", module, "interface_kind", kind, "ipv6", args.IPv6Enabled)
	e.events.publish("tunnelConnected")
	return nil
}
