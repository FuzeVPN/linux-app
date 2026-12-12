// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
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

// matchLocation finds the location a query names. The tiers keep their order
// (identifier, then city or name, then country code, then a substring);
// within the first tier that matches, a location usable with the requested
// protocol is preferred, so "us" picks a US location that offers it. When no
// location of that tier is usable, its first match is returned and the
// protocol check says why it cannot be used.
func matchLocation(locations []api.Location, query string, usable func(api.Location) bool) (api.Location, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	tiers := []func(api.Location) bool{
		func(l api.Location) bool { return strings.ToLower(l.ID) == q },
		func(l api.Location) bool { return strings.ToLower(l.City) == q || strings.ToLower(l.DisplayName) == q },
		func(l api.Location) bool { return strings.ToLower(l.CountryCode) == q },
		func(l api.Location) bool {
			return strings.Contains(strings.ToLower(l.ID+" "+l.City+" "+l.DisplayName), q)
		},
	}
	for _, matches := range tiers {
		first := -1
		for i, l := range locations {
			if !matches(l) {
				continue
			}
			if usable == nil || usable(l) {
				return l, true
			}
			if first < 0 {
				first = i
			}
		}
		if first >= 0 {
			return locations[first], true
		}
	}
	return api.Location{}, false
}

// chooseProtocol applies the rules of the interface: in auto, WireGuard when
// the location offers it, otherwise OpenVPN when the location offers it and
// an OpenVPN runtime is installed; an explicit protocol must be offered by the
// location (and installed, for OpenVPN). The choice is made before anything
// is armed or registered on the server.
func chooseProtocol(preference string, location api.Location, openVPNReady bool) (string, error) {
	name := location.DisplayName
	if name == "" {
		name = location.ID
	}
	switch preference {
	case "wireguard":
		if !location.Supports("wireguard") {
			return "", fmt.Errorf("WireGuard is not available at %s (it offers %s)", name, offered(location))
		}
		return "wireguard", nil
	case "openvpn":
		if !location.Supports("openvpn") {
			return "", fmt.Errorf("OpenVPN is not available at %s (it offers %s)", name, offered(location))
		}
		if !openVPNReady {
			return "", errOpenVPNMissing
		}
		return "openvpn", nil
	}
	if location.Supports("wireguard") {
		return "wireguard", nil
	}
	if location.Supports("openvpn") {
		if !openVPNReady {
			return "", fmt.Errorf("%s offers only OpenVPN, which is not installed: install OpenVPN 2.5 or later (2.6+ for DCO)", name)
		}
		return "openvpn", nil
	}
	return "", fmt.Errorf("%s offers no protocol this version supports (%s)", name, offered(location))
}

var errOpenVPNMissing = errors.New("OpenVPN is not installed: install OpenVPN 2.5 or later (2.6+ for DCO), or use --protocol wireguard")

// errStealthUnsupported refuses the Stealth protocol, chosen with --protocol
// or in the interface: the command line does not ask the API for stealth
// entries yet, and a direct WireGuard connection instead would defeat the
// choice on a network that blocks it.
var errStealthUnsupported = errors.New("Stealth mode is available in the FuzeVPN app; the command line does not support it yet.")

// errAmneziaWGUnsupported refuses the AmneziaWG protocol in the same way:
// the command line does not ask the API for AmneziaWG profiles yet, and a
// plain WireGuard connection instead would defeat the choice.
var errAmneziaWGUnsupported = errors.New("AmneziaWG is available in the FuzeVPN app; the command line does not support it yet.")

func offered(location api.Location) string {
	if len(location.SupportedProtocols) == 0 {
		return "wireguard"
	}
	return strings.Join(location.SupportedProtocols, ", ")
}

// openVPNAvailable asks the service whether it can start OpenVPN (a
// read-only method, open to every account).
func (a *App) openVPNAvailable(ctx context.Context) (bool, error) {
	var available bool
	if err := a.daemon.Call(ctx, "openvpn", "isAvailable", nil, &available); err != nil {
		return false, err
	}
	return available, nil
}

func (a *App) connect(ctx context.Context, args []string) error {
	fs := newFlags("connect")
	protocolFlag := fs.String("protocol", "", "auto, wireguard, openvpn, stealth or amneziawg")
	var positional []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return fmt.Errorf("usage: fuzevpn connect [LOCATION] [--protocol auto|wireguard|openvpn|stealth|amneziawg]")
		}
		args = fs.Args()
		if len(args) > 0 {
			positional = append(positional, args[0])
			args = args[1:]
		}
	}
	protocol := *protocolFlag
	if protocol == "" {
		protocol = a.protocolPreference(ctx)
	}
	switch protocol {
	case "auto", "wireguard", "openvpn":
	case "stealth":
		// Refused before anything is armed or asked of the API.
		return errStealthUnsupported
	case "amneziawg":
		return errAmneziaWGUnsupported
	default:
		return fmt.Errorf("protocol is auto, wireguard, openvpn, stealth or amneziawg")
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
	openVPNReady := false
	if protocol != "wireguard" {
		ready, err := a.openVPNAvailable(ctx)
		if err != nil && protocol == "openvpn" {
			return err
		}
		openVPNReady = ready
	}
	usable := func(l api.Location) bool {
		_, err := chooseProtocol(protocol, l, openVPNReady)
		return err == nil
	}
	var location api.Location
	if len(positional) > 0 {
		var ok bool
		if location, ok = matchLocation(locations, strings.Join(positional, " "), usable); !ok {
			return &api.Error{Status: 400, Code: "invalid_location"}
		}
	} else {
		saved, _, _ := a.readKey(ctx, "selected_location")
		var ok bool
		if location, ok = matchLocation(locations, saved, usable); !ok || saved == "" {
			return fmt.Errorf("choose a location: fuzevpn connect LOCATION (list: fuzevpn locations)")
		}
	}
	chosen, err := chooseProtocol(protocol, location, openVPNReady)
	if err != nil {
		return err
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
	// Each attempt that loses the API asks the service once whether a
	// captive portal explains it, before the other protocol is tried.
	if chosen == "openvpn" {
		err = a.diagnoseAPIFailure(ctx, a.connectOpenVPN(ctx, client, me, location, opts))
	} else {
		err = a.diagnoseAPIFailure(ctx, a.connectWireGuard(ctx, client, me, location, opts))
		if err != nil && protocol == "auto" && location.Supports("openvpn") && openVPNReady && ctx.Err() == nil && !otherProtocolCannotHelp(err) {
			fmt.Fprintf(a.Err, "WireGuard failed (%s); trying OpenVPN once.\n", describe(err))
			err = a.diagnoseAPIFailure(ctx, a.connectOpenVPN(ctx, client, me, location, opts))
		}
	}
	if err != nil {
		a.explainRemainingProtection(ctx, err)
		return err
	}
	fmt.Fprintf(a.Out, "Connected to %s.\n", location.DisplayName)
	return nil
}

// otherProtocolCannotHelp reports a failure that trying the other protocol
// would only repeat: the account, the location, this account's right to
// control the VPN, the network itself, the clock of this computer, the
// service, or a cancellation.
func otherProtocolCannotHelp(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var apiErr *api.Error
	if errors.As(err, &apiErr) {
		switch apiErr.Code {
		case "unauthorized", "subscription_required", "email_verification_required", "device_limit", "invalid_location":
			return true
		}
		return false
	}
	return hasServiceCode(err, "runtime_owned_by_another_user", "permission_denied", "not_logged_in",
		"captive_portal_suspected", "clock_unsynchronized", "network_protection_failed", "broker_unavailable",
		"network_unavailable")
}

// hasServiceCode reports whether err is a service error with one of codes.
func hasServiceCode(err error, codes ...string) bool {
	var ipcErr *ipc.Error
	if !errors.As(err, &ipcErr) {
		return false
	}
	for _, code := range codes {
		if ipcErr.Code == code {
			return true
		}
	}
	return false
}

// apiUnreachable is an API request that failed before any answer, once the
// service has been asked whether a captive portal explains it
// (diagnoseAPIFailure): it is not asked again for the same failure.
// connectivity is what system.connectivity answered then ("online",
// "captivePortal", "noAnswer" or "unknown"; empty from a service that
// predates it).
type apiUnreachable struct {
	err          error
	connectivity string
}

func (e *apiUnreachable) Error() string { return e.err.Error() }
func (e *apiUnreachable) Unwrap() error { return e.err }

// apiTransportFailure reports an API request that failed at the transport
// level: the connection timed out, was refused or reset, or TLS failed (the
// HTTP client reports these as a *url.Error; a response cut while it is read
// comes as a read error or an unexpected end). An answer of the API, a
// refusal of the service (its resolver included), a cancellation, a failure
// already diagnosed and a local socket that could not listen (the sign-in
// receiver) are not.
func apiTransportFailure(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var unreachable *apiUnreachable
	var apiErr *api.Error
	var ipcErr *ipc.Error
	if errors.As(err, &unreachable) || errors.As(err, &apiErr) || errors.As(err, &ipcErr) {
		return false
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return opErr.Op == "dial" || opErr.Op == "read" || opErr.Op == "write"
	}
	return errors.Is(err, io.ErrUnexpectedEOF)
}

// diagnoseAPIFailure is the command line side of the portal probe after an
// API transport failure. A network that answers DNS but intercepts the API
// connection (a captive portal behind a retained protection) makes the
// request fail with no other clue, so the service is asked once, with
// resolveApiAddresses and apiUnreachable, whether a portal explains it. The
// service probes only when a protection in phase prepared blocks traffic,
// and otherwise answers as without the flag (so does a service that predates
// it). It returns captive_portal_suspected when the probe suggests a portal,
// otherwise the failure marked as diagnosed; any other error unchanged.
//
// The service is then asked whether this computer reaches the Internet at
// all (system.connectivity): offline (no link or no route) gives
// network_unavailable, which no other protocol can help; otherwise the
// answer tells describe whether the API seems blocked on a working
// connection, or whether nothing answered at all. That last state ends
// nothing: the network may drop the checks on purpose.
func (a *App) diagnoseAPIFailure(ctx context.Context, err error) error {
	if !apiTransportFailure(err) {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var addrs []string
	probe := a.daemon.Call(ctx, "wireguard", "resolveApiAddresses", map[string]bool{"apiUnreachable": true}, &addrs)
	if hasServiceCode(probe, "captive_portal_suspected", "network_unavailable") {
		return probe
	}
	connectivity := a.connectivity(ctx)
	if connectivity == "offline" {
		return errNetworkUnavailable
	}
	return &apiUnreachable{err: err, connectivity: connectivity}
}

// errNetworkUnavailable is the error of the service for an offline
// computer, used when system.connectivity says so.
var errNetworkUnavailable = &ipc.Error{Code: "network_unavailable", Message: "This computer is not connected to the Internet."}

// connectivity asks the service whether this computer reaches the Internet:
// "online", "offline", "captivePortal", "noAnswer" or "unknown". A service
// that predates system.connectivity (not_implemented), or that fails, gives
// "": the messages stay those of before.
func (a *App) connectivity(ctx context.Context) string {
	var answer struct {
		State string `json:"state"`
	}
	if err := a.daemon.Call(ctx, "system", "connectivity", nil, &answer); err != nil {
		return ""
	}
	switch answer.State {
	case "online", "offline", "captivePortal", "noAnswer", "unknown":
		return answer.State
	}
	return ""
}

// explainRemainingProtection says, after a failed connection, what the
// protection the service keeps in place still blocks and how to lift it. It
// asks the service rather than trusting the settings: only the account that
// owns a protection is told to disconnect. A refusal for ownership gets its
// remedy from Run (a plain disconnect when the owner has no active session
// left), one for permission leaves nothing this account can release, and the
// captive portal and clock messages already say what to do.
func (a *App) explainRemainingProtection(ctx context.Context, cause error) {
	if hasServiceCode(cause, "runtime_owned_by_another_user", "permission_denied", "captive_portal_suspected", "clock_unsynchronized", "broker_unavailable") {
		return
	}
	// The connection may have failed because ctx ended (Ctrl+C); the state
	// left behind is still worth reporting.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	status, err := a.daemonStatus(ctx)
	if err != nil || status.Protection == nil || status.Protection.OwnedByAnotherUser {
		return
	}
	if status.Tunnel != nil && status.Tunnel.Connected {
		return
	}
	fmt.Fprintln(a.Err, status.Protection.afterFailure())
}

// dualStack is the ip_families value that asks for IPv4 and IPv6.
var dualStack = []string{"ipv4", "ipv6"}

// ipv6Unavailable reports the API answer to a dual-stack request when the
// location has no IPv6 address left: the request is repeated in IPv4 only,
// as the interface does.
func ipv6Unavailable(err error) bool {
	var apiErr *api.Error
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusServiceUnavailable && apiErr.Code == "ipv6_unavailable"
}

// enroll registers the WireGuard identity of this computer for location and
// returns its configuration and the IP families it obtained (dual stack, or
// nil for the server's default), recovering from a revoked identity, an
// AmneziaWG or OpenVPN profile that locks the location and a location
// without IPv6 addresses left.
func (a *App) enroll(ctx context.Context, client *api.Client, me api.Profile, location api.Location) (api.DeviceConfiguration, []string, error) {
	account := map[string]string{"accountId": me.UserID}
	if err := a.daemon.Call(ctx, "wireguard", "prepareIdentityForAccount", account, nil); err != nil {
		return api.DeviceConfiguration{}, nil, err
	}
	// Like the interface, dual stack is requested only when this computer
	// registers for the first time: the server keeps the families of the
	// device afterwards.
	var families []string
	if current, _, _ := a.readKey(ctx, "current_device_id"); current == "" && location.SupportsIPv6() {
		families = dualStack
	}
	name := deviceName(a.Version)
	// One attempt, and one more for each recovery: a new identity, then each
	// of the two profiles that can hold the device.
	releasedAmneziaWG, releasedOpenVPN := false, false
	for attempt := 0; attempt < 4; attempt++ {
		var publicKey string
		if err := a.daemon.Call(ctx, "wireguard", "getOrCreatePublicKey", account, &publicKey); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
		cfg, err := client.RegisterDevice(ctx, name, publicKey, location.ID, families)
		if len(families) > 0 && ipv6Unavailable(err) {
			families = nil
			cfg, err = client.RegisterDevice(ctx, name, publicKey, location.ID, nil)
		}
		switch {
		case err == nil:
			_ = a.writeKey(ctx, "current_device_id", cfg.DeviceID)
			return cfg, families, nil
		case api.IsCode(err, "device_identity_revoked"):
			// The key was revoked from another device: a new identity.
			if err := a.daemon.Call(ctx, "wireguard", "recreateIdentityForAccount", account, nil); err != nil {
				return api.DeviceConfiguration{}, nil, err
			}
		case api.IsCode(err, "device_location_locked"):
			// A profile attached to the device pins its old location: the
			// AmneziaWG one, which the interface attaches to the device the
			// command line shares with it, then the OpenVPN one. Each is
			// released once, in that order, so the OpenVPN profile and its
			// local identity are kept when they did not hold the device; a
			// device still held after both returns the refusal of the API.
			current, _, _ := a.readKey(ctx, "current_device_id")
			if current == "" {
				return api.DeviceConfiguration{}, nil, err
			}
			if !releasedAmneziaWG {
				releasedAmneziaWG = true
				// An API without the route answers an error: OpenVPN is
				// then released at once, as before AmneziaWG existed.
				if client.RevokeAmneziaWGProfile(ctx, current) == nil {
					// The profile kept for a blocked API, the key pair and
					// the configuration the service would replay went with
					// it (a service older than AmneziaWG has none).
					_ = a.deleteKey(ctx, "amneziawg_profile")
					_ = a.daemon.Call(ctx, "wireguard", "resetAmneziaWGIdentity", nil, nil)
					continue
				}
			}
			if releasedOpenVPN {
				return api.DeviceConfiguration{}, nil, err
			}
			releasedOpenVPN = true
			if err := client.RevokeOpenVPNProfile(ctx, current); err != nil {
				return api.DeviceConfiguration{}, nil, err
			}
			_ = a.daemon.Call(ctx, "openvpn", "deleteProfile", nil, nil)
		default:
			return api.DeviceConfiguration{}, nil, err
		}
	}
	return api.DeviceConfiguration{}, nil, fmt.Errorf("the device could not be enrolled")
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
	cfg, _, err := a.enroll(ctx, client, me, location)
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
	// The profile asks for the families the registration obtained, as the
	// interface does.
	cfg, families, err := a.enroll(ctx, client, me, location)
	if err != nil {
		return err
	}
	csrArgs := map[string]string{"accountId": me.UserID, "deviceId": cfg.DeviceID}
	activation, err := a.openVPNEnrollment(ctx, client, csrArgs, families)
	if err != nil {
		return err
	}
	ipv6 := len(activation.IPFamilies) == 2 && activation.IPFamilies[1] == "ipv6"
	if !ipv6 {
		// IPv4 only (possibly after the fallback): a renewal asks the same.
		families = nil
	}
	if notAfter, perr := time.Parse(time.RFC3339, activation.NotAfter); perr == nil && time.Until(notAfter) < 7*24*time.Hour {
		renewed, replaced, rerr := a.openVPNRenewal(ctx, client, csrArgs, families)
		switch {
		case rerr == nil:
			activation = renewed
			ipv6 = len(activation.IPFamilies) == 2 && activation.IPFamilies[1] == "ipv6"
		case replaced:
			// The key of the current certificate was discarded with the
			// local identity: that certificate can no longer be used.
			return rerr
		}
	}
	return a.daemon.Call(ctx, "openvpn", "importAndConnect", openVPNConnectArgs(activation, ipv6, opts), nil)
}

// openVPNEnrollment returns the activation of this connection. Creating the
// profile with the active key replays its certificate; a profile the server
// keeps for another key, or whose certificate expired or was revoked, needs
// a renewal. The server refuses to renew a revoked profile: as the
// interface does when the user replaces it, the local identity is then
// deleted and a new one enrolls, once.
func (a *App) openVPNEnrollment(ctx context.Context, client *api.Client, csrArgs map[string]string, families []string) (api.OpenVPNActivation, error) {
	for replaced := false; ; replaced = true {
		activation, err := a.openVPNActivation(ctx, client, csrArgs, families, false)
		if !api.IsCode(err, "openvpn_profile_exists") && !api.IsCode(err, "openvpn_renewal_expired") && !api.IsCode(err, "openvpn_profile_revoked") {
			return activation, err
		}
		activation, _, err = a.openVPNRenewal(ctx, client, csrArgs, families)
		if replaced || !api.IsCode(err, "openvpn_profile_revoked") {
			return activation, err
		}
		if err := a.daemon.Call(ctx, "openvpn", "deleteProfile", nil, nil); err != nil {
			return api.OpenVPNActivation{}, err
		}
	}
}

// openVPNRenewal requests a certificate for the pending key. When the server
// answers that the certificate it issued for that key expired before any
// tunnel used it (openvpn_renewal_expired), it would only sign that same key
// again: as the interface does, both local keys are discarded with
// deleteProfile, and a single renewal follows with the new key renewCsr then
// creates. replaced reports that the local identity was discarded, so the
// certificate of the previous active key can no longer be used.
func (a *App) openVPNRenewal(ctx context.Context, client *api.Client, csrArgs map[string]string, families []string) (activation api.OpenVPNActivation, replaced bool, err error) {
	activation, err = a.openVPNActivation(ctx, client, csrArgs, families, true)
	if !api.IsCode(err, "openvpn_renewal_expired") {
		return activation, false, err
	}
	if err := a.daemon.Call(ctx, "openvpn", "deleteProfile", nil, nil); err != nil {
		return api.OpenVPNActivation{}, false, err
	}
	activation, err = a.openVPNActivation(ctx, client, csrArgs, families, true)
	return activation, true, err
}

// openVPNConnectArgs builds the importAndConnect request. Without allowed_ips
// in the activation, the tunnel carries every address of its families, which
// is the only value the service accepts.
func openVPNConnectArgs(activation api.OpenVPNActivation, ipv6 bool, opts map[string]any) map[string]any {
	addresses := activation.Addresses
	if len(addresses) == 0 {
		addresses = []string{activation.Address}
	}
	allowed := activation.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0"}
		if ipv6 {
			allowed = []string{"0.0.0.0/0", "::/0"}
		}
	}
	args := map[string]any{
		"certificatePem":      activation.CertificatePEM,
		"caCertificatePem":    activation.CACertificatePEM,
		"tlsCryptV2ClientKey": activation.TLSCryptV2ClientKey,
		"endpoint":            activation.Endpoint,
		"dns":                 activation.DNS,
		"address":             activation.Address,
		"addresses":           addresses,
		"allowedIps":          allowed,
		"ipv6Enabled":         ipv6,
		"serverName":          activation.ServerName,
		"remoteCertTlsServer": activation.RemoteCertTLSServer,
		"ciphers":             activation.Ciphers,
	}
	for k, v := range opts {
		args[k] = v
	}
	return args
}

// openVPNActivation requests the profile with the active (or a renewal) key,
// waiting while the server node applies an earlier change, and in IPv4 only
// when the location has no IPv6 address left.
func (a *App) openVPNActivation(ctx context.Context, client *api.Client, csrArgs map[string]string, families []string, renew bool) (api.OpenVPNActivation, error) {
	method := "getOrCreateCsr"
	if renew {
		method = "renewCsr"
	}
	var csr string
	if err := a.daemon.Call(ctx, "openvpn", method, csrArgs, &csr); err != nil {
		return api.OpenVPNActivation{}, err
	}
	activation, err := a.openVPNProfile(ctx, client, csrArgs["deviceId"], csr, families, renew)
	if len(families) > 0 && ipv6Unavailable(err) {
		activation, err = a.openVPNProfile(ctx, client, csrArgs["deviceId"], csr, nil, renew)
	}
	return activation, err
}

func (a *App) openVPNProfile(ctx context.Context, client *api.Client, deviceID, csr string, families []string, renew bool) (api.OpenVPNActivation, error) {
	for attempt := 0; ; attempt++ {
		activation, err := client.OpenVPNProfile(ctx, deviceID, csr, families, renew)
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
