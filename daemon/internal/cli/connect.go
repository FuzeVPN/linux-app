// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

func jsonIndent(v any) (string, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	return string(data), err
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
// (identifier, then city or name, then country code, then the start of one of
// their words); within the first tier that matches, a location usable with
// the requested protocol is preferred, so "us" picks a US location that
// offers it. When no location of that tier is usable, its first match is
// returned and the protocol check says why it cannot be used.
//
// The last tier must leave no doubt. Two letters are a country code, never
// part of a name: a country without a location is refused instead of being
// found inside the name of a city elsewhere. A longer start of a name must
// lead to a single city.
func matchLocation(locations []api.Location, query string, usable func(api.Location) bool) (api.Location, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return api.Location{}, false
	}
	exact := []func(*api.Location) bool{
		func(l *api.Location) bool { return strings.ToLower(l.ID) == q },
		func(l *api.Location) bool { return strings.ToLower(l.City) == q || strings.ToLower(l.DisplayName) == q },
		func(l *api.Location) bool { return strings.ToLower(l.CountryCode) == q },
	}
	for _, matches := range exact {
		var first *api.Location
		for i := range locations {
			l := &locations[i]
			if !matches(l) {
				continue
			}
			if usable == nil || usable(*l) {
				return *l, true
			}
			if first == nil {
				first = l
			}
		}
		if first != nil {
			return *first, true
		}
	}
	if utf8.RuneCountInString(q) <= 2 {
		return api.Location{}, false
	}

	// Prefixes must be unambiguous even after finding a usable match.
	prefix := words(q)
	var first, preferred *api.Location
	for i := range locations {
		l := &locations[i]
		if !strings.Contains(words(l.ID+" "+l.City+" "+l.DisplayName), prefix) {
			continue
		}
		if first == nil {
			first = l
		} else if !sameCity(*l, *first) {
			return api.Location{}, false
		}
		if preferred == nil && (usable == nil || usable(*l)) {
			preferred = l
		}
	}
	if preferred != nil {
		return *preferred, true
	}
	if first != nil {
		return *first, true
	}
	return api.Location{}, false
}

// words writes text in lower case with a space before each of its words.
func words(text string) string {
	return " " + strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return ' '
	}, strings.ToLower(text))
}

func sameCity(a, b api.Location) bool {
	if a.City == "" && b.City == "" {
		return a.ID == b.ID
	}
	return strings.EqualFold(a.City, b.City) && strings.EqualFold(a.CountryCode, b.CountryCode)
}

// Auto only uses direct WireGuard in the CLI. The desktop app can also
// enroll AmneziaWG and request Stealth entries. OpenVPN always requires
// an explicit choice, even when it is the only protocol at a location.
func chooseProtocol(preference string, location api.Location, openVPNReady bool) (string, error) {
	name := location.DisplayName
	if name == "" {
		name = location.ID
	}
	switch preference {
	case "auto", "wireguard":
		if location.Supports("wireguard") {
			return "wireguard", nil
		}
		if preference == "auto" {
			if location.Supports("openvpn") {
				return "", fmt.Errorf("automatic mode in the CLI requires WireGuard at %s. To select OpenVPN manually, use --protocol openvpn", name)
			}
			if location.Supports("amneziawg") {
				return "", errAmneziaWGUnsupported
			}
		}
		return "", fmt.Errorf("WireGuard is not available at %s (it offers %s)", name, offered(location))
	case "openvpn":
		if !location.Supports("openvpn") {
			return "", fmt.Errorf("OpenVPN is not available at %s (it offers %s)", name, offered(location))
		}
		if !openVPNReady {
			return "", errOpenVPNMissing
		}
		return "openvpn", nil
	default:
		return "", validateConnectProtocol(preference)
	}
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

var errUnknownProtocol = errors.New("protocol is auto, wireguard, openvpn, stealth or amneziawg")

// otherProtocol tells how to connect in spite of a saved protocol that the
// command line does not support.
const otherProtocol = "Use fuzevpn connect --protocol wireguard, or change the saved protocol with: fuzevpn set protocol auto"

// A shared preference can also name a protocol reserved for the GUI.
func knownProtocol(protocol string) bool {
	switch validateConnectProtocol(protocol) {
	case nil, errStealthUnsupported, errAmneziaWGUnsupported:
		return true
	}
	return false
}

func validateConnectProtocol(protocol string) error {
	switch protocol {
	case "auto", "wireguard", "openvpn":
		return nil
	case "stealth":
		return errStealthUnsupported
	case "amneziawg":
		return errAmneziaWGUnsupported
	default:
		return errUnknownProtocol
	}
}

func (a *App) connect(ctx context.Context, args []string) error {
	a.enrollment = enrollmentRecovery{}
	fs := newFlags("connect")
	protocolFlag := fs.String("protocol", "", "auto, wireguard, openvpn, stealth or amneziawg")
	var positional []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return &usageError{synopsis: "connect [LOCATION] [--protocol auto|wireguard|openvpn|stealth|amneziawg]"}
		}
		args = fs.Args()
		if len(args) > 0 {
			if strings.TrimSpace(args[0]) == "" {
				return &usageError{message: "the location is empty. List the locations with: fuzevpn locations"}
			}
			positional = append(positional, args[0])
			args = args[1:]
		}
	}
	protocol := *protocolFlag
	// Report invalid explicit arguments without needing a running service.
	if fs.NFlag() != 0 {
		if err := validateConnectProtocol(protocol); err != nil {
			return &usageError{message: err.Error()}
		}
	}
	// Even a preference read can wait behind a concurrent stop.
	if err := a.startAttempt(ctx); err != nil {
		return err
	}
	err := a.attemptConnection(ctx, protocol, strings.Join(positional, " "))
	if err == nil {
		return nil
	}
	// Whatever the attempt failed on, the user reads what stays blocked,
	// then the cause.
	err = a.diagnoseAPIFailure(ctx, err)
	a.releaseAfterRefusal(ctx, err)
	a.explainRemainingProtection(ctx, err)
	return err
}

// attemptConnection is connect once the attempt has started, with the
// protocol and the location of the command, or the saved ones when empty.
// Everything this computer can refuse by itself comes before the status of
// the service, or before a tunnel is taken down: such a refusal leaves a
// tunnel in place as it is.
func (a *App) attemptConnection(ctx context.Context, protocol, wanted string) error {
	if protocol == "" {
		var err error
		protocol, err = a.protocolPreference(ctx)
		if err != nil {
			return err
		}
		if err := validateConnectProtocol(protocol); err != nil {
			return fmt.Errorf("%w This is the saved protocol. %s", err, otherProtocol)
		}
	}
	var saved string
	if wanted == "" {
		var err error
		saved, _, err = a.readKey(ctx, "selected_location")
		if err != nil {
			return err
		}
		if strings.TrimSpace(saved) == "" {
			return fmt.Errorf("choose a location: fuzevpn connect LOCATION (list: fuzevpn locations)")
		}
	}
	sec, err := a.security(ctx)
	if err != nil {
		return err
	}
	split, err := a.splitTunnel(ctx)
	if err != nil {
		return err
	}
	if err := a.requireSession(ctx); err != nil {
		return err
	}
	opts := protectionArgs(sec, split)
	status, err := a.daemonStatus(ctx)
	if err != nil && !hasServiceCode(err, "not_implemented") {
		return err
	}
	if p := status.Protection; p != nil && p.OwnedByAnotherUser {
		return &ipc.Error{Code: "runtime_owned_by_another_user"}
	}
	status.keepInForce(opts)
	if err := a.checkAttempt(ctx); err != nil {
		return err
	}
	var openVPNReady bool
	leave := func() error {
		if protocol == "openvpn" {
			ready, err := a.openVPNAvailable(ctx)
			if err != nil {
				return err
			}
			if !ready {
				return errOpenVPNMissing
			}
			openVPNReady = true
		}
		return a.leaveTunnel(ctx, status.Tunnel, opts)
	}
	if status.tunnelReason() == reasonServerSilent || status.attempting() {
		// The API requests would only time out in this tunnel.
		if err := leave(); err != nil {
			return err
		}
	}
	// again is asked about the failure of each request that precedes the
	// preparation, and tells whether to send it once more: something of the
	// service may have taken its route, which this clears.
	repeated := false
	again := func(failure error) (bool, error) {
		if repeated || status.preparing() || !apiTransportFailure(failure) {
			return false, nil
		}
		switch {
		case status.tunnelReason() == reasonReplaced:
		case status.Reconnecting && status.Tunnel == nil:
			// The service was between two attempts, and may have begun one
			// since. One that is over already is no longer in the way.
			current, err := a.daemonStatus(ctx)
			if err != nil {
				return false, nil
			}
			if !current.attempting() {
				repeated = true
				return true, nil
			}
			status = current
		default:
			return false, nil
		}
		repeated = true
		return true, leave()
	}
	client, me, err := a.openAccount(ctx, again)
	if err != nil {
		return err
	}
	if err := a.checkAttempt(ctx); err != nil {
		return err
	}
	locations, err := client.Locations(ctx)
	if repeat, leaveErr := again(err); leaveErr != nil {
		return leaveErr
	} else if repeat {
		locations, err = client.Locations(ctx)
	}
	if err != nil {
		return err
	}
	if protocol == "openvpn" && !openVPNReady {
		openVPNReady, err = a.openVPNAvailable(ctx)
		if err != nil {
			return err
		}
	}
	usable := func(l api.Location) bool {
		_, err := chooseProtocol(protocol, l, openVPNReady)
		return err == nil
	}
	var location api.Location
	if wanted != "" {
		var ok bool
		if location, ok = matchLocation(locations, wanted, usable); !ok {
			return &api.Error{Status: 400, Code: "invalid_location"}
		}
	} else {
		// The saved ID is an exact reference, never a search query.
		for _, candidate := range locations {
			if candidate.ID == saved {
				location = candidate
				break
			}
		}
		if location.ID == "" {
			return fmt.Errorf("the saved location is no longer available. Choose a location: fuzevpn connect LOCATION (list: fuzevpn locations)")
		}
	}
	chosen, err := chooseProtocol(protocol, location, openVPNReady)
	if err != nil {
		return err
	}
	if err := a.checkAttempt(ctx); err != nil {
		return err
	}
	// The selection the attempt replaces, to put back if the API answers
	// that the device cannot use the new one.
	previous, hadPrevious, err := a.readKey(ctx, "selected_location")
	if err != nil {
		return err
	}
	if err := a.writeKey(ctx, "selected_location", location.ID); err != nil {
		return err
	}

	fmt.Fprintf(a.Out, "Connecting to %s (%s)...\n", location.DisplayName, location.CountryCode)
	if chosen == "openvpn" {
		err = a.connectOpenVPN(ctx, client, me, location, opts)
	} else {
		err = a.connectWireGuard(ctx, client, me, location, opts)
		if protocol == "auto" && hasServiceCode(err, "tunnel_handshake_timeout") {
			fmt.Fprintln(a.Err, "Automatic mode in the CLI uses WireGuard only. Use the FuzeVPN app to try AmneziaWG and Stealth.")
		}
	}
	if err != nil {
		if a.enrollment.refused && ctx.Err() == nil && !hasServiceCode(err, "operation_cancelled") {
			a.restoreSelection(ctx, location.ID, previous, hadPrevious)
		}
		return a.nameTiedLocation(err, location.ID)
	}
	fmt.Fprintf(a.Out, "Connected to %s.\n", location.DisplayName)
	for _, option := range a.enrollment.kept {
		if line, ok := keptOptions[option]; ok {
			fmt.Fprintln(a.Out, line+" until you run fuzevpn disconnect.")
		}
	}
	return nil
}

// openAccount sends the first API requests of an attempt: the renewal of the
// session when it is due, then the read of the account. again tells whether to
// send one that failed once more.
func (a *App) openAccount(ctx context.Context, again func(error) (bool, error)) (*api.Client, api.Profile, error) {
	client, err := a.apiClient(ctx, true)
	if err != nil {
		return nil, api.Profile{}, err
	}
	if repeat, err := again(a.renewal().unavailable); err != nil {
		return nil, api.Profile{}, err
	} else if repeat {
		a.renewal().unavailable = nil
		if client, err = a.apiClient(ctx, true); err != nil {
			return nil, api.Profile{}, err
		}
	}
	a.enrollment.client = client
	// Recheck both the stop generation and the device binding before
	// replaying any request after a transient failure or session renewal.
	client.BeforeRetry = a.checkAttempt
	client.Renew = func(ctx context.Context, rejected string) (string, error) {
		token, err := a.renewAfterUnauthorized(ctx, rejected)
		if err != nil || token == "" {
			return token, err
		}
		return token, a.checkAttempt(ctx)
	}
	me, err := a.profile(ctx, client)
	if repeat, leaveErr := again(err); leaveErr != nil {
		return nil, api.Profile{}, leaveErr
	} else if repeat {
		me, err = a.profile(ctx, client)
	}
	return client, me, err
}

// leaveTunnel takes down tunnel, which carries no traffic, and keeps the
// protection in force: the API requests then go out beside it, through the
// exception of the firewall. The preparation alone ends an attempt of the
// service, with its tunnel. A tunnel whose state changed since it was read
// stays: it may carry the traffic again. So does the tunnel of a computer that
// is offline: no request can go out beside it either, and the service brings
// it back by itself once the network is back.
func (a *App) leaveTunnel(ctx context.Context, tunnel *daemonTunnel, opts map[string]any) error {
	if tunnel.Protocol != "wireguard" && tunnel.Protocol != "openvpn" {
		return nil
	}
	if a.offline(ctx) {
		return errNetworkUnavailable
	}
	if err := a.prepareConnection(ctx, tunnel.Protocol, opts); err != nil {
		return err
	}
	status, err := a.daemonStatus(ctx)
	if err != nil {
		return err
	}
	if status.tunnelReason() != tunnel.Reason || status.Tunnel.Protocol != tunnel.Protocol {
		return nil
	}
	return a.tunnelCall(ctx, tunnel.Protocol, "suspendForMigration", map[string]string{"stopGeneration": a.enrollment.generation}, nil)
}

// tunnelCall calls a method that may change the tunnel, the routes or the
// firewall. A connection to the API opened before it may lead nowhere
// afterwards, whether the method succeeded or not: the next request opens
// its own.
func (a *App) tunnelCall(ctx context.Context, protocol, method string, args, result any) error {
	err := a.daemon.Call(ctx, protocol, method, args, result)
	if client := a.enrollment.client; client != nil {
		client.DropConnections()
	}
	return err
}

// tryTunnel asks the service for the tunnel itself. The protection is no
// longer one that releaseAfterRefusal may lift: a request to the API can
// follow a tunnel that failed, and its refusal must not open the network.
func (a *App) tryTunnel(ctx context.Context, protocol, method string, args map[string]any) error {
	a.enrollment.armed = false
	return a.tunnelCall(ctx, protocol, method, args, nil)
}

// keptOptions names what the service kept in force although the options of
// the new connection no longer ask for it.
var keptOptions = map[string]string{
	"killSwitch":       "Kill switch stays on",
	"dnsProtection":    "DNS protection stays on",
	"webRtcProtection": "WebRTC protection stays on",
	"splitTunnel":      "The previous split tunneling stays in force",
}

// keepInForce adds to the options of a connection what the protection in
// force holds: a setting turned off since then never lowers it before a
// stop. A service that sends preparing does it itself.
func (s *daemonState) keepInForce(opts map[string]any) {
	p := s.Protection
	if s.Preparing != nil || p == nil {
		return
	}
	for option, flag := range map[string]bool{
		"killSwitch": p.KillSwitch, "dnsProtection": p.DNSProtection, "webRtcProtection": p.WebRTCProtection,
	} {
		if p.inForce(flag) {
			opts[option] = true
		}
	}
	if p.SplitTunnel == "off" {
		for _, option := range []string{"splitTunnelMode", "splitTunnelRoutes", "splitTunnelLan"} {
			delete(opts, option)
		}
	}
}

// restoreSelection puts back the location selected before an attempt whose
// location the API refused. The refused one would otherwise stay as the next
// selection, of `fuzevpn connect` without a location and of the window,
// although the device is not there.
// Only the selection this attempt wrote is replaced: one made elsewhere
// meanwhile is newer and stays.
func (a *App) restoreSelection(ctx context.Context, refused, previous string, hadPrevious bool) {
	if hadPrevious && previous == refused {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	var value *string
	if hadPrevious {
		value = &previous
	}
	if _, err := a.compareAndSet(ctx, "selected_location", &refused, value); err != nil {
		fmt.Fprintf(a.Err, "The selected location could not be put back: %s is still the next selection.\n", api.Printable(refused))
	}
}

// accountRefusal reports an API refusal of the account itself: the same
// command would be refused again, whatever the network or the location.
func accountRefusal(err error) bool {
	var apiErr *api.Error
	if !errors.As(err, &apiErr) || apiErr.Incomplete {
		return false
	}
	switch apiErr.Code {
	case "device_limit", "subscription_required", "email_verification_required":
		return true
	}
	return false
}

// releaseAfterRefusal lifts the protection this command armed when the
// account refused the device: no tunnel was tried, and the kill switch
// would only cut the network until `fuzevpn disconnect`. A protection found
// in place stays, and so does one after any other failure, such as a
// tunnel that did not come up. The stop is conditional: it is refused if
// another client prepared, connected or stopped since this preparation.
func (a *App) releaseAfterRefusal(ctx context.Context, cause error) {
	attempt := &a.enrollment
	if !attempt.armed || attempt.generation == "" || !accountRefusal(cause) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = a.tunnelCall(ctx, "wireguard", "disconnectAll", map[string]string{"stopGeneration": attempt.generation}, nil)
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

// apiUnreachable is an API request that got no complete answer, once the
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
// HTTP client reports these as a *url.Error), or a successful answer was cut
// while it was read (api.Error.Interrupted). Any other answer of the API, a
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
	if errors.As(err, &unreachable) || errors.As(err, &ipcErr) {
		return false
	}
	if errors.As(err, &apiErr) {
		return apiErr.Interrupted()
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

// offline reports that this computer has no link or no route. The service
// reads that from the kernel and answers at once; any other state takes it a
// probe of the network, which is not worth waiting for here.
func (a *App) offline(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return a.connectivity(ctx) == "offline"
}

// explainRemainingProtection says, after a failed connection, what the
// protection the service keeps in place still blocks and how to lift it. It
// asks the service rather than trusting the settings: only the account that
// owns a protection is told to disconnect. A refusal for ownership gets its
// remedy from Run (a plain disconnect when the owner has no active session
// left), one for permission leaves nothing this account can release, and the
// captive portal and clock messages already say what to do.
func (a *App) explainRemainingProtection(ctx context.Context, cause error) {
	if hasServiceCode(cause, "runtime_owned_by_another_user", "permission_denied", "captive_portal_suspected", "clock_unsynchronized") ||
		(ctx.Err() == nil && hasServiceCode(cause, "broker_unavailable")) {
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
	return errors.As(err, &apiErr) && !apiErr.Incomplete && apiErr.Code == "ipv6_unavailable" && apiErr.RetryAfter == 0 &&
		(apiErr.Status == http.StatusServiceUnavailable || apiErr.Status == http.StatusConflict)
}

// Attempt each enrollment recovery at most once.
type enrollmentRecovery struct {
	connectionAttempt
	recreated, releasedOpenVPN bool
}

// Keep the underlying error available for the API and service messages.
var errDeviceUpdate = errors.New("could not update the current device")

func deviceUpdateError(err error) error {
	// A device changed by another client is no failure of the update: the
	// error says what happened and what to do.
	if errors.Is(err, errDeviceUpdate) || hasServiceCode(err, "device_changed") {
		return err
	}
	return fmt.Errorf("%w: %w", errDeviceUpdate, err)
}

// enroll resolves the device shared by the interface and both CLI protocols.
// The legacy registration can recover a revoked WireGuard key, an OpenVPN
// location lock and a location without IPv6 addresses left.
func (a *App) enroll(ctx context.Context, client *api.Client, me api.Profile, location api.Location, protocol string) (api.DeviceConfiguration, []string, error) {
	if !a.enrollment.deviceKnown {
		if err := a.readInitialDevice(ctx); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
	}
	if err := a.checkAttempt(ctx); err != nil {
		return api.DeviceConfiguration{}, nil, err
	}
	// The interface can have created this device with AmneziaWG alone.
	// POST /v1/devices would identify it by a WireGuard key it never had.
	device, err := a.currentDevice(ctx, client, me.UserID)
	if err != nil {
		return api.DeviceConfiguration{}, nil, deviceUpdateError(err)
	}
	a.enrollment.listed = device
	if device.DeviceID != "" {
		a.clearDeviceRemoved(ctx, me.UserID)
	}
	// Empty as well when the list no longer has the device recorded here.
	current := a.enrollment.deviceID
	shared := device.HasActiveProfile("amneziawg")
	if shared && device.Location != nil && strings.TrimSpace(device.Location.ID) != "" && device.Location.ID != location.ID {
		// The API keeps the device at its location while it has this profile,
		// and the user asks for another one.
		device, err = a.releaseAmneziaWG(ctx, client, me, device)
		if err != nil {
			return api.DeviceConfiguration{}, nil, deviceUpdateError(err)
		}
		a.enrollment.listed = device
		current = a.enrollment.deviceID
		shared = device.DeviceID != ""
	}
	if shared {
		cfg, families, err := a.enrollSharedDevice(ctx, client, me, device, location, protocol)
		if err != nil {
			return api.DeviceConfiguration{}, nil, deviceUpdateError(err)
		}
		return cfg, families, nil
	}
	canReleaseOpenVPN := device.DeviceID != "" &&
		(device.Location == nil || device.Location.ID != location.ID) &&
		(device.Profiles == nil || device.HasActiveProfile("wireguard") && device.HasActiveProfile("openvpn"))
	account := a.profileArgs()
	account["accountId"] = me.UserID
	if err := a.tunnelCall(ctx, "wireguard", "prepareIdentityForAccount", account, nil); err != nil {
		return api.DeviceConfiguration{}, nil, err
	}
	// Like the interface, dual stack is requested only when this computer
	// registers for the first time: the server keeps the families of the
	// device afterwards.
	var families []string
	if current == "" && location.SupportsIPv6() {
		families = dualStack
	}
	name := deviceName(a.Version)
	register := func(publicKey string) (cfg api.DeviceConfiguration, err error) {
		err = a.moving(ctx, device, location.ID, func() (err error) {
			cfg, err = client.RegisterDevice(ctx, name, publicKey, location.ID, families)
			return err
		})
		return cfg, err
	}
	// Each pass that repeats consumes one recovery step.
	recovery := &a.enrollment
	for {
		var publicKey string
		account["expectedDeviceId"] = recovery.deviceID
		if err := a.tunnelCall(ctx, "wireguard", "getOrCreatePublicKey", account, &publicKey); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
		if err := a.checkAttempt(ctx); err != nil {
			return api.DeviceConfiguration{}, nil, err
		}
		cfg, err := register(publicKey)
		if len(families) > 0 && ipv6Unavailable(err) {
			if err := a.checkAttempt(ctx); err != nil {
				return api.DeviceConfiguration{}, nil, err
			}
			families = nil
			cfg, err = register(publicKey)
		}
		if guardErr := a.checkAttempt(ctx); guardErr != nil {
			return api.DeviceConfiguration{}, nil, guardErr
		}
		if err == nil {
			if !api.ValidDeviceID(cfg.DeviceID) {
				return api.DeviceConfiguration{}, nil, deviceUpdateError(api.ErrInvalidDeviceID)
			}
			if err := a.replaceDevice(ctx, cfg.DeviceID); err != nil {
				return api.DeviceConfiguration{}, nil, deviceUpdateError(err)
			}
			a.clearDeviceRemoved(ctx, me.UserID)
			return cfg, families, nil
		}
		var refusal *api.Error
		if !errors.As(err, &refusal) || refusal.Status >= http.StatusInternalServerError {
			return api.DeviceConfiguration{}, nil, err
		}
		if refusal.Status != http.StatusConflict || refusal.RetryAfter > 0 || refusal.Incomplete {
			return api.DeviceConfiguration{}, nil, deviceUpdateError(err)
		}
		switch refusal.Code {
		case "device_identity_revoked":
			if recovery.recreated {
				return api.DeviceConfiguration{}, nil, err
			}
			recovery.recreated = true
			if err := a.tunnelCall(ctx, "wireguard", "recreateIdentityForAccount", account, nil); err != nil {
				return api.DeviceConfiguration{}, nil, deviceUpdateError(err)
			}
			if current != "" {
				if err := a.replaceDevice(ctx, ""); err != nil {
					return api.DeviceConfiguration{}, nil, deviceUpdateError(err)
				}
				current = ""
			}
			// This is now a first registration, independent of the address
			// families obtained by the revoked device.
			if location.SupportsIPv6() {
				families = dualStack
			}
		case "device_location_locked":
			// The legacy flow may release OpenVPN once. The list showed no
			// AmneziaWG profile to give back.
			if current == "" || !canReleaseOpenVPN || recovery.releasedOpenVPN {
				return api.DeviceConfiguration{}, nil, err
			}
			recovery.releasedOpenVPN = true
			if err := client.RevokeOpenVPNProfile(ctx, current); err != nil {
				return api.DeviceConfiguration{}, nil, deviceUpdateError(err)
			}
			if err := a.deleteOpenVPNProfile(ctx); err != nil {
				fmt.Fprintln(a.Err, "The server removed the OpenVPN profile. Local cleanup was not confirmed. Check your devices before reconnecting.")
				return api.DeviceConfiguration{}, nil, deviceUpdateError(err)
			}
		default:
			return api.DeviceConfiguration{}, nil, deviceUpdateError(err)
		}
	}
}

// Preparation claims the generation observed before API work.
func (a *App) prepareConnection(ctx context.Context, protocol string, opts map[string]any) error {
	args := maps.Clone(opts)
	args["trackStop"] = true
	attempt := &a.enrollment
	if attempt.generation != "" {
		args["stopGeneration"] = attempt.generation
		args["newAttempt"] = true
	}
	var prepared struct {
		StopGeneration string   `json:"stopGeneration"`
		Armed          bool     `json:"armed"`
		Kept           []string `json:"kept"`
	}
	if err := a.tunnelCall(ctx, protocol, "prepareConnection", args, &prepared); err != nil {
		return err
	}
	if attempt.generation != "" && prepared.StopGeneration == "" {
		return &ipc.Error{Code: "operation_cancelled"}
	}
	attempt.generation = prepared.StopGeneration
	attempt.armed = prepared.Armed
	attempt.kept = prepared.Kept
	if prepared.StopGeneration != "" {
		opts["stopGeneration"] = prepared.StopGeneration
	}
	var addrs []string
	_ = a.daemon.Call(ctx, "wireguard", "resolveApiAddresses", nil, &addrs)
	return nil
}

func (a *App) connectWireGuard(ctx context.Context, client *api.Client, me api.Profile, location api.Location, opts map[string]any) error {
	if err := a.prepareConnection(ctx, "wireguard", opts); err != nil {
		return err
	}
	cfg, _, err := a.enroll(ctx, client, me, location, "wireguard")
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
	if err := a.checkAttempt(ctx); err != nil {
		return err
	}
	args["expectedDeviceId"] = cfg.DeviceID
	args["locationId"] = location.ID
	return a.tryTunnel(ctx, "wireguard", "connect", args)
}

func (a *App) connectOpenVPN(ctx context.Context, client *api.Client, me api.Profile, location api.Location, opts map[string]any) error {
	if err := a.prepareConnection(ctx, "openvpn", opts); err != nil {
		return err
	}
	// The profile asks for the families the registration obtained, as the
	// interface does.
	cfg, families, err := a.enroll(ctx, client, me, location, "openvpn")
	if err != nil {
		return err
	}
	csrArgs := a.profileArgs()
	csrArgs["accountId"], csrArgs["deviceId"] = me.UserID, cfg.DeviceID
	activation, renewed, err := a.openVPNEnrollment(ctx, client, csrArgs, families)
	if err != nil {
		return err
	}
	dualStacked := func() bool { return len(activation.IPFamilies) == 2 && activation.IPFamilies[1] == "ipv6" }
	if !dualStacked() {
		// IPv4 only (possibly after the fallback): a renewal asks the same.
		families = nil
	}
	if notAfter, perr := time.Parse(time.RFC3339, activation.NotAfter); perr == nil && time.Until(notAfter) < 7*24*time.Hour {
		renewal, replaced, rerr := a.openVPNRenewal(ctx, client, csrArgs, families)
		switch {
		case rerr == nil:
			activation = renewal
		case replaced || ctx.Err() != nil || !time.Now().Before(notAfter) || !canKeepOpenVPNActivation(rerr):
			return rerr
		}
		renewed = true
	}
	importAndConnect := func() error {
		if err := a.checkAttempt(ctx); err != nil {
			return err
		}
		args := openVPNConnectArgs(activation, dualStacked(), opts)
		args["expectedDeviceId"] = cfg.DeviceID
		args["locationId"] = location.ID
		return a.tryTunnel(ctx, "openvpn", "importAndConnect", args)
	}
	err = importAndConnect()
	if renewed || !hasServiceCode(err, refusedOpenVPNCertificate...) {
		return err
	}
	// The API replays a certificate as long as it is valid: only a renewal
	// replaces one the server refuses, once per command.
	renewal, _, rerr := a.openVPNRenewal(ctx, client, csrArgs, families)
	switch {
	case rerr == nil:
		activation = renewal
		return importAndConnect()
	case canKeepOpenVPNActivation(rerr) && !apiTransportFailure(rerr):
		return err
	}
	return rerr
}

// refusedOpenVPNCertificate are the failures of a tunnel that a new
// certificate may clear. The last one is no proof of a refusal: the server
// stopped answering once it had the certificate.
var refusedOpenVPNCertificate = []string{
	"openvpn_client_certificate_rejected", "openvpn_certificate_expired", "openvpn_client_certificate_unconfirmed",
}

// Once the API has stored the renewal, the previous certificate cannot be
// reused. Keep that fact even if the last poll fails with a transient error.
var errRenewalStored = errors.New("the server accepted the pending OpenVPN renewal")

// Recovery may replace the local profile or submit another request.
// Only a complete conflict authorizes that action without a further wait.
func recoverableOpenVPNConflict(err error, codes ...string) bool {
	var response *api.Error
	return errors.As(err, &response) && response.Status == http.StatusConflict &&
		!response.Incomplete && response.RetryAfter == 0 && slices.Contains(codes, response.Code)
}

func canKeepOpenVPNActivation(err error) bool {
	if errors.Is(err, errRenewalStored) || errors.Is(err, context.Canceled) {
		return false
	}
	var response *api.Error
	if !errors.As(err, &response) {
		return apiTransportFailure(err)
	}
	if response.Incomplete {
		return false
	}
	return response.Status >= http.StatusInternalServerError ||
		response.Status == http.StatusTooManyRequests ||
		(response.Status == http.StatusConflict && response.Code == "openvpn_operation_pending" &&
			!response.HasRetryAfter && response.RetryAfter == 0)
}

// openVPNEnrollment returns the activation of this connection. Creating the
// profile with the active key replays its certificate; a profile the server
// keeps for another key, or whose certificate expired or was revoked, needs
// a renewal. The server refuses to renew a revoked profile: as the
// interface does when the user replaces it, the local identity is then
// deleted and a new one enrolls, once. renewed reports that the certificate
// is not a replay of an earlier one.
func (a *App) openVPNEnrollment(ctx context.Context, client *api.Client, csrArgs map[string]string, families []string) (activation api.OpenVPNActivation, renewed bool, err error) {
	for replaced := false; ; replaced = true {
		activation, err := a.openVPNActivation(ctx, client, csrArgs, families, false)
		if !recoverableOpenVPNConflict(err, "openvpn_profile_exists", "openvpn_renewal_expired", "openvpn_profile_revoked") {
			return activation, replaced, err
		}
		activation, _, err = a.openVPNRenewal(ctx, client, csrArgs, families)
		if replaced || !recoverableOpenVPNConflict(err, "openvpn_profile_revoked") {
			return activation, true, err
		}
		if err := a.deleteOpenVPNProfile(ctx); err != nil {
			return api.OpenVPNActivation{}, true, err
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
	if !recoverableOpenVPNConflict(err, "openvpn_renewal_expired") {
		return activation, false, err
	}
	if err := a.deleteOpenVPNProfile(ctx); err != nil {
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
	if err := a.checkAttempt(ctx); err != nil {
		return api.OpenVPNActivation{}, err
	}
	method := "getOrCreateCsr"
	if renew {
		method = "renewCsr"
	}
	var csr string
	if err := a.tunnelCall(ctx, "openvpn", method, csrArgs, &csr); err != nil {
		return api.OpenVPNActivation{}, err
	}
	activation, err := a.openVPNProfile(ctx, client, csrArgs["deviceId"], csr, families, renew)
	if len(families) > 0 && ipv6Unavailable(err) && !errors.Is(err, errRenewalStored) {
		activation, err = a.openVPNProfile(ctx, client, csrArgs["deviceId"], csr, nil, renew)
	}
	return activation, err
}

func (a *App) openVPNProfile(ctx context.Context, client *api.Client, deviceID, csr string, families []string, renew bool) (api.OpenVPNActivation, error) {
	// Each request may itself wait for the node. Bound the total polling
	// window as well as the number of requests and each individual wait.
	deadline := time.Now().Add(45 * time.Second)
	stored := false
	for attempt := 1; ; attempt++ {
		if err := a.checkAttempt(ctx); err != nil {
			return api.OpenVPNActivation{}, err
		}
		activation, err := client.OpenVPNProfile(ctx, deviceID, csr, families, renew)
		var apiErr *api.Error
		if !errors.As(err, &apiErr) || apiErr.Incomplete || apiErr.Status != http.StatusConflict || apiErr.Code != "openvpn_operation_pending" {
			if stored && err != nil {
				err = fmt.Errorf("%w: %w", errRenewalStored, err)
			}
			return activation, err
		}
		wait := apiErr.RetryAfter
		if apiErr.HasRetryAfter || wait > 0 {
			stored = renew
		} else if !renew && len(families) > 0 {
			// A creation may still be allocating IPv6 before being counted.
			wait = 3 * time.Second
		} else {
			// The API has already counted this request. A retry is only
			// free while waiting for the node, which sends Retry-After.
			if stored {
				err = fmt.Errorf("%w: %w", errRenewalStored, err)
			}
			return activation, err
		}
		// If the requested interval exceeds our budget, let the caller try
		// later rather than sending another POST ahead of the server's hint.
		if attempt >= 6 || wait > 10*time.Second || time.Until(deadline) < wait {
			return activation, err
		}
		select {
		case <-ctx.Done():
			return api.OpenVPNActivation{}, ctx.Err()
		case <-time.After(wait):
		}
		if time.Now().After(deadline) {
			return activation, err
		}
	}
}

func (a *App) disconnect(ctx context.Context) error {
	wgErr, ovpnErr := a.stopVPN(ctx)
	if err := a.confirmDisconnect(ctx, wgErr, ovpnErr, false); err != nil {
		return err
	}
	fmt.Fprintln(a.Out, "Disconnected. The normal Internet connection is restored.")
	return nil
}
