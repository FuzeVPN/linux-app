// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
)

func jsonMarshal(v any) (string, error) {
	data, err := json.Marshal(v)
	return string(data), err
}

func jsonIndent(v any) (string, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	return string(data), err
}

// parseSplitRange applies the interface rules: a valid address or CIDR,
// host bits cleared, no reserved range.
func parseSplitRange(text string) (string, error) {
	text = strings.TrimSpace(text)
	var prefix netip.Prefix
	if strings.Contains(text, "/") {
		p, err := netip.ParsePrefix(text)
		if err != nil {
			return "", fmt.Errorf("enter a valid IP address or CIDR range")
		}
		prefix = p.Masked()
	} else {
		a, err := netip.ParseAddr(text)
		if err != nil || a.Zone() != "" {
			return "", fmt.Errorf("enter a valid IP address or CIDR range")
		}
		prefix = netip.PrefixFrom(a, a.BitLen())
	}
	for _, reserved := range []string{"0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "::ffff:0:0/96", "ff00::/8"} {
		r := netip.MustParsePrefix(reserved)
		if prefix.Bits() == 0 || r.Addr().BitLen() == prefix.Addr().BitLen() && (r.Contains(prefix.Addr()) || prefix.Contains(r.Addr())) {
			return "", fmt.Errorf("this range is reserved (loopback, multicast or non-routable)")
		}
	}
	return prefix.String(), nil
}

func deviceName(version string) string {
	data, err := os.ReadFile("/etc/os-release")
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if value, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				value = strings.Trim(strings.TrimSpace(value), `"'`)
				if value != "" && len(value) <= 60 {
					return fmt.Sprintf("FuzeVPN %s -- %s", version, value)
				}
			}
		}
	}
	return fmt.Sprintf("FuzeVPN %s -- Linux", version)
}

func matchLocation(locations []api.Location, query string) (api.Location, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	for _, l := range locations {
		if strings.ToLower(l.ID) == q {
			return l, true
		}
	}
	for _, l := range locations {
		if strings.ToLower(l.City) == q || strings.ToLower(l.DisplayName) == q {
			return l, true
		}
	}
	for _, l := range locations {
		if strings.ToLower(l.CountryCode) == q {
			return l, true
		}
	}
	for _, l := range locations {
		if strings.Contains(strings.ToLower(l.ID+" "+l.City+" "+l.DisplayName), q) {
			return l, true
		}
	}
	return api.Location{}, false
}

func (a *App) connect(ctx context.Context, args []string) error {
	fs := newFlags("connect")
	protocolFlag := fs.String("protocol", "", "auto, wireguard or openvpn")
	var positional []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return fmt.Errorf("usage: fuzevpn connect [LOCATION] [--protocol auto|wireguard|openvpn]")
		}
		args = fs.Args()
		if len(args) > 0 {
			positional = append(positional, args[0])
			args = args[1:]
		}
	}
	client, err := a.apiClient(ctx, true)
	if err != nil {
		return err
	}
	me, err := client.Me(ctx)
	if err != nil {
		return err
	}
	locations, err := client.Locations(ctx)
	if err != nil {
		return err
	}
	var location api.Location
	if len(positional) > 0 {
		var ok bool
		if location, ok = matchLocation(locations, strings.Join(positional, " ")); !ok {
			return &api.Error{Status: 400, Code: "invalid_location"}
		}
	} else {
		saved, _, _ := a.readKey(ctx, "selected_location")
		var ok bool
		if location, ok = matchLocation(locations, saved); !ok || saved == "" {
			return fmt.Errorf("choose a location: fuzevpn connect LOCATION (list: fuzevpn locations)")
		}
	}
	protocol := *protocolFlag
	if protocol == "" {
		protocol = a.protocolPreference(ctx)
	}
	switch protocol {
	case "auto", "wireguard", "openvpn":
	default:
		return fmt.Errorf("protocol is auto, wireguard or openvpn")
	}
	sec, err := a.security(ctx)
	if err != nil {
		return err
	}
	split, err := a.splitTunnel(ctx)
	if err != nil {
		return err
	}
	opts := protectionArgs(sec, split)
	if err := a.writeKey(ctx, "selected_location", location.ID); err != nil {
		return err
	}

	fmt.Fprintf(a.Out, "Connecting to %s (%s)...\n", location.DisplayName, location.CountryCode)
	switch {
	case protocol == "openvpn":
		if !location.Supports("openvpn") {
			return fmt.Errorf("OpenVPN is not available at %s", location.DisplayName)
		}
		err = a.connectOpenVPN(ctx, client, me, location, opts)
	case protocol == "auto":
		err = a.connectWireGuard(ctx, client, me, location, opts)
		if err != nil && location.Supports("openvpn") && !isAccountError(err) {
			fmt.Fprintf(a.Err, "WireGuard failed (%s); trying OpenVPN once.\n", describe(err))
			err = a.connectOpenVPN(ctx, client, me, location, opts)
		}
	default:
		err = a.connectWireGuard(ctx, client, me, location, opts)
	}
	if err != nil {
		if sec.KillSwitch {
			fmt.Fprintln(a.Err, "The kill switch keeps blocking traffic outside the VPN. `fuzevpn disconnect` restores the normal connection.")
		}
		return err
	}
	fmt.Fprintf(a.Out, "Connected to %s.\n", location.DisplayName)
	return nil
}

// isAccountError reports a failure another protocol cannot fix.
func isAccountError(err error) bool {
	var apiErr *api.Error
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.Code {
	case "unauthorized", "subscription_required", "email_verification_required", "device_limit", "invalid_location":
		return true
	}
	return false
}

// enroll registers the WireGuard identity of this computer for location and
// returns its configuration, recovering from a revoked identity or an OpenVPN
// profile that locks the location.
func (a *App) enroll(ctx context.Context, client *api.Client, me api.Profile, location api.Location) (api.DeviceConfiguration, error) {
	account := map[string]string{"accountId": me.UserID}
	if err := a.daemon.Call(ctx, "wireguard", "prepareIdentityForAccount", account, nil); err != nil {
		return api.DeviceConfiguration{}, err
	}
	var families []string
	if location.SupportsIPv6() {
		families = []string{"ipv4", "ipv6"}
	}
	name := deviceName(a.Version)
	for attempt := 0; attempt < 3; attempt++ {
		var publicKey string
		if err := a.daemon.Call(ctx, "wireguard", "getOrCreatePublicKey", account, &publicKey); err != nil {
			return api.DeviceConfiguration{}, err
		}
		cfg, err := client.RegisterDevice(ctx, name, publicKey, location.ID, families)
		switch {
		case err == nil:
			_ = a.writeKey(ctx, "current_device_id", cfg.DeviceID)
			return cfg, nil
		case api.IsCode(err, "device_identity_revoked"):
			// The key was revoked from another device: a new identity.
			if err := a.daemon.Call(ctx, "wireguard", "recreateIdentityForAccount", account, nil); err != nil {
				return api.DeviceConfiguration{}, err
			}
		case api.IsCode(err, "device_location_locked"):
			// An OpenVPN profile pins the old location: release it once.
			current, _, _ := a.readKey(ctx, "current_device_id")
			if current == "" {
				return api.DeviceConfiguration{}, err
			}
			if err := client.RevokeOpenVPNProfile(ctx, current); err != nil {
				return api.DeviceConfiguration{}, err
			}
			_ = a.daemon.Call(ctx, "openvpn", "deleteProfile", nil, nil)
		default:
			return api.DeviceConfiguration{}, err
		}
	}
	return api.DeviceConfiguration{}, fmt.Errorf("the device could not be enrolled")
}

// armed reopens the API connections after the protection is armed: a
// connection opened before may lead to an address the firewall now blocks.
func (a *App) armed(ctx context.Context, client *api.Client) {
	client.DropConnections()
	var addrs []string
	_ = a.daemon.Call(ctx, "wireguard", "resolveApiAddresses", nil, &addrs)
}

func (a *App) connectWireGuard(ctx context.Context, client *api.Client, me api.Profile, location api.Location, opts map[string]any) error {
	if err := a.daemon.Call(ctx, "wireguard", "prepareConnection", opts, nil); err != nil {
		return err
	}
	a.armed(ctx, client)
	cfg, err := a.enroll(ctx, client, me, location)
	if err != nil {
		return err
	}
	args := map[string]any{
		"deviceId":        cfg.DeviceID,
		"address":         cfg.Address,
		"addresses":       cfg.Addresses,
		"dns":             cfg.DNS,
		"serverPublicKey": cfg.ServerPublicKey,
		"endpoint":        cfg.Endpoint,
		"allowedIps":      cfg.AllowedIPs,
	}
	if len(cfg.Addresses) == 0 {
		args["addresses"] = []string{cfg.Address}
	}
	for k, v := range opts {
		args[k] = v
	}
	return a.daemon.Call(ctx, "wireguard", "connect", args, nil)
}

func (a *App) connectOpenVPN(ctx context.Context, client *api.Client, me api.Profile, location api.Location, opts map[string]any) error {
	if err := a.daemon.Call(ctx, "openvpn", "prepareConnection", opts, nil); err != nil {
		return err
	}
	a.armed(ctx, client)
	cfg, err := a.enroll(ctx, client, me, location)
	if err != nil {
		return err
	}
	var families []string
	if location.SupportsIPv6() {
		families = []string{"ipv4", "ipv6"}
	}
	csrArgs := map[string]string{"accountId": me.UserID, "deviceId": cfg.DeviceID}
	activation, err := a.openVPNActivation(ctx, client, csrArgs, families, false)
	if api.IsCode(err, "openvpn_profile_exists") || api.IsCode(err, "openvpn_renewal_expired") || api.IsCode(err, "openvpn_profile_revoked") {
		activation, err = a.openVPNActivation(ctx, client, csrArgs, families, true)
	}
	if err != nil {
		return err
	}
	if notAfter, perr := time.Parse(time.RFC3339, activation.NotAfter); perr == nil && time.Until(notAfter) < 7*24*time.Hour {
		if renewed, rerr := a.openVPNActivation(ctx, client, csrArgs, families, true); rerr == nil {
			activation = renewed
		}
	}
	addresses := activation.Addresses
	if len(addresses) == 0 {
		addresses = []string{activation.Address}
	}
	ipv6 := len(activation.IPFamilies) == 2 && activation.IPFamilies[1] == "ipv6"
	args := map[string]any{
		"certificatePem":      activation.CertificatePEM,
		"caCertificatePem":    activation.CACertificatePEM,
		"tlsCryptV2ClientKey": activation.TLSCryptV2ClientKey,
		"endpoint":            activation.Endpoint,
		"dns":                 activation.DNS,
		"address":             activation.Address,
		"addresses":           addresses,
		"allowedIps":          activation.AllowedIPs,
		"ipv6Enabled":         ipv6,
		"serverName":          activation.ServerName,
		"remoteCertTlsServer": activation.RemoteCertTLSServer,
		"ciphers":             activation.Ciphers,
	}
	if args["allowedIps"] == nil {
		args["allowedIps"] = []string{"0.0.0.0/0"}
	}
	for k, v := range opts {
		args[k] = v
	}
	return a.daemon.Call(ctx, "openvpn", "importAndConnect", args, nil)
}

// openVPNActivation requests the profile with the active (or a renewal) key,
// waiting while the server node applies an earlier change.
func (a *App) openVPNActivation(ctx context.Context, client *api.Client, csrArgs map[string]string, families []string, renew bool) (api.OpenVPNActivation, error) {
	method := "getOrCreateCsr"
	if renew {
		method = "renewCsr"
	}
	var csr string
	if err := a.daemon.Call(ctx, "openvpn", method, csrArgs, &csr); err != nil {
		return api.OpenVPNActivation{}, err
	}
	for attempt := 0; ; attempt++ {
		activation, err := client.OpenVPNProfile(ctx, csrArgs["deviceId"], csr, families, renew)
		var apiErr *api.Error
		if attempt < 5 && errors.As(err, &apiErr) && apiErr.Code == "openvpn_operation_pending" {
			wait := apiErr.RetryAfter
			if wait <= 0 || wait > 30*time.Second {
				wait = 3 * time.Second
			}
			select {
			case <-ctx.Done():
				return api.OpenVPNActivation{}, ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		return activation, err
	}
}

func (a *App) disconnect(ctx context.Context) error {
	errWG := a.daemon.Call(ctx, "wireguard", "disconnect", nil, nil)
	errOVPN := a.daemon.Call(ctx, "openvpn", "disconnect", nil, nil)
	if errWG != nil {
		return errWG
	}
	if errOVPN != nil {
		return errOVPN
	}
	fmt.Fprintln(a.Out, "Disconnected. The normal Internet connection is restored.")
	return nil
}
