// SPDX-License-Identifier: MPL-2.0

// Package cli implements the fuzevpn command: sign-in, connection, status,
// locations, devices and settings, for terminals and headless machines.
package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/prefs"
)

// App holds the dependencies of one command run.
type App struct {
	Version string
	Out     io.Writer
	Err     io.Writer
	daemon  ipc.Client
	// root: the command runs as root, to whom the service never reports
	// that the VPN belongs to another account.
	root bool

	// sessions is the session renewal state of this run (session.go).
	sessions *sessionRenewal

	// Connection and enrollment state for one connect command.
	enrollment enrollmentRecovery
}

// New returns an App writing to the standard streams.
func New(version string) *App {
	return &App{Version: version, Out: os.Stdout, Err: os.Stderr, root: os.Geteuid() == 0}
}

const usage = `FuzeVPN for Linux

Usage:
  fuzevpn login [--email ADDRESS] [--no-browser]
                                      Sign in (browser of this computer by default)
  fuzevpn logout                      Sign out and disconnect
  fuzevpn connect [LOCATION] [--protocol auto|wireguard|openvpn|stealth|amneziawg]
                                      Auto uses WireGuard only in the CLI.
                                      Choose OpenVPN explicitly to use it.
                                      AmneziaWG and Stealth require the graphical app.
  fuzevpn disconnect                  Disconnect and remove the kill switch
  fuzevpn status                      Connection and protection state
  fuzevpn locations [FILTER]          List the VPN locations
  fuzevpn account                     Account and subscription
  fuzevpn devices                     List the devices of the account
  fuzevpn devices remove DEVICE_ID    Remove a device from the account
  fuzevpn settings                    Show the settings
  fuzevpn set SETTING VALUE           Change a setting:
      killswitch on|off               Block traffic outside the VPN
      dns-protection on|off           Block DNS outside the VPN
      webrtc-protection on|off        Block UDP outside the VPN (kill switch off)
      auto-reconnect on|off           Bring a lost connection back automatically
      protocol auto|wireguard|openvpn|stealth|amneziawg
                                      (Stealth, AmneziaWG: FuzeVPN app only for now)
      autoconnect on|off              Connect when the computer starts
      lan on|off                      Allow the local network in active exclusion mode
      split-tunnel on|off
      split-mode exclude|include
  fuzevpn split add|remove RANGE      Edit the split-tunnel list of the mode
  fuzevpn split reset --confirm       Clear both lists and disable split tunneling
  fuzevpn diagnostics                 Local facts for support (no secret)
  fuzevpn version

LOCATION is a location identifier, a city or a two-letter country code.
`

// usageError refuses what was typed, whatever the state of this computer:
// nothing was done, and the exit status is 2. Its text is the line to print.
type usageError struct {
	synopsis string // the correct form of the command, or
	message  string // what is wrong with one of its arguments
}

func (e *usageError) Error() string {
	if e.synopsis != "" {
		return "Usage: fuzevpn " + e.synopsis
	}
	return "Error: " + e.message
}

// Run executes args and returns the process exit status.
func (a *App) Run(args []string) int {
	if len(args) == 0 || slices.Contains(args, "--help") || slices.Contains(args, "-h") {
		fmt.Fprint(a.Out, usage)
		return 0
	}
	command, rest := args[0], args[1:]
	// Refuse stray arguments before opening a session or calling the service.
	switch command {
	case "logout", "disconnect", "d", "status", "s", "account", "settings", "diagnostics", "version", "--version", "-v":
		if len(rest) != 0 {
			fmt.Fprintf(a.Err, "Usage: fuzevpn %s\n", command)
			return 2
		}
	}
	ctx := context.Background()
	var err error
	switch command {
	case "login":
		err = a.login(ctx, rest)
	case "logout":
		err = a.logout(ctx)
	case "connect", "c":
		var interrupted int
		interrupted, err = a.connectWithSignals(ctx, rest)
		if interrupted != 0 {
			return interrupted
		}
	case "disconnect", "d":
		err = a.disconnect(ctx)
	case "status", "s":
		err = a.status(ctx)
	case "locations", "countries", "servers":
		err = a.locations(ctx, rest)
	case "account":
		err = a.account(ctx)
	case "devices":
		err = a.devices(ctx, rest)
	case "settings":
		err = a.settings(ctx)
	case "set":
		err = a.set(ctx, rest)
	case "split":
		err = a.split(ctx, rest)
	case "diagnostics":
		err = a.diagnostics(ctx)
	case "version", "--version", "-v":
		fmt.Fprintf(a.Out, "fuzevpn %s\n", a.Version)
		var hello map[string]any
		if a.daemon.Call(ctx, "system", "hello", nil, &hello) == nil {
			fmt.Fprintf(a.Out, "fuzevpnd %v\n", hello["version"])
		}
	case "help":
		fmt.Fprint(a.Out, usage)
	default:
		fmt.Fprintf(a.Err, "Unknown command %q.\n\n%s", command, usage)
		return 2
	}
	if err == nil {
		return 0
	}
	// Several failures of one command can have the same message.
	var said []string
	for _, cause := range causes(err) {
		cause = a.diagnoseAPIFailure(ctx, cause)
		message := describe(cause)
		if hasServiceCode(cause, "runtime_owned_by_another_user") && a.protectionLeftByAbsentOwner(ctx) {
			message = ownerAwayMessage
		}
		if !slices.Contains(said, message) {
			said = append(said, message)
			fmt.Fprintln(a.Err, message)
		}
	}
	var misuse *usageError
	if errors.As(err, &misuse) {
		return 2
	}
	return 1
}

// causes returns the errors that errors.Join put together in err, or err
// alone. An error that wraps several others in a sentence of its own stays
// whole: only the text of a join is made of theirs, one per line.
func causes(err error) []error {
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return []error{err}
	}
	var texts []string
	var all []error
	for _, part := range joined.Unwrap() {
		texts = append(texts, part.Error())
		all = append(all, causes(part)...)
	}
	if strings.Join(texts, "\n") != err.Error() {
		return []error{err}
	}
	return all
}

// Cancel only the connect command here. The password prompt has its own
// signal handler to restore terminal echo. Let connect finish its bounded
// status check after cancellation, with a second interrupt back to normal.
func (a *App) connectWithSignals(ctx context.Context, args []string) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	signals := make(chan os.Signal, 1)
	// nohup, or a script that starts the command in the background, has it
	// ignore a signal. Notify would undo that.
	followed := slices.DeleteFunc([]os.Signal{os.Interrupt, syscall.SIGHUP}, signal.Ignored)
	signal.Notify(signals, append(followed, syscall.SIGTERM)...)
	defer signal.Stop(signals)
	done := make(chan error, 1)
	go func() { done <- a.connect(ctx, args) }()
	select {
	case err := <-done:
		return 0, err
	case sig := <-signals:
		signal.Stop(signals)
		cancel()
		<-done
		fmt.Fprintln(a.Err, "Connection interrupted. Check the VPN state with: fuzevpn status")
		return 128 + int(sig.(syscall.Signal)), nil
	}
}

// ownerAwayMessage replaces the ownership refusal when the account holding
// the protection has no active session left: the service then lets any
// authorized account release it with a plain disconnect.
const ownerAwayMessage = "The VPN is held by another account of this computer that has no active session left. Release it with: fuzevpn disconnect"

// protectionLeftByAbsentOwner reports a protection that belongs to another
// account with no active session left (ownerAway), which this account may
// release.
func (a *App) protectionLeftByAbsentOwner(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	status, err := a.daemonStatus(ctx)
	return err == nil && status.Protection != nil && status.Protection.OwnedByAnotherUser && status.Protection.OwnerAway
}

// describe turns an error into a readable sentence without secrets, safe to
// print on a terminal. Part of it may come from the network: the text of a
// transport error quotes what the peer sent, and whoever intercepts the
// connection to the API chooses the names of the certificate it presents.
// Everything therefore leaves through api.Printable, bounded in length.
func describe(err error) string {
	message := api.Printable(sentence(err))
	if utf8.RuneCountInString(message) > describeLimit {
		message = string([]rune(message)[:describeLimit]) + "..."
	}
	return message
}

// describeLimit bounds the sentence of describe, in characters: a text
// chosen by the network must not fill the screen.
const describeLimit = 400

// The causes of a certificate refusal. They are fixed sentences: the text
// of these errors quotes the names and the issuer of the certificate
// presented, and a printable name is enough to write a false "Connected to"
// on the line.
const (
	certificateHostCause      = "the server that answered presented a certificate issued for another name: the connection to the API is intercepted or redirected on this network."
	certificateAuthorityCause = "the certificate of the server that answered is not signed by an authority this computer trusts: the connection to the API is intercepted on this network, or a sign-in page answers in its place."
	certificateExpiredCause   = "the certificate of the server is expired or not yet valid: check the date and time of this computer."
	certificateInvalidCause   = "the certificate of the server that answered could not be verified."
)

// transportCause returns the text of a transport error, or a fixed sentence
// when a certificate was refused.
func transportCause(err error) string {
	var (
		invalid      x509.CertificateInvalidError
		hostname     x509.HostnameError
		authority    x509.UnknownAuthorityError
		roots        x509.SystemRootsError
		constraint   x509.ConstraintViolationError
		extension    x509.UnhandledCriticalExtension
		algorithm    x509.InsecureAlgorithmError
		verification *tls.CertificateVerificationError
	)
	switch {
	case errors.As(err, &invalid):
		if invalid.Reason == x509.Expired {
			return certificateExpiredCause
		}
		return certificateInvalidCause
	case errors.As(err, &hostname):
		return certificateHostCause
	case errors.As(err, &authority):
		return certificateAuthorityCause
	case errors.As(err, &roots), errors.As(err, &constraint), errors.As(err, &extension),
		errors.As(err, &algorithm), errors.As(err, &verification):
		return certificateInvalidCause
	}
	return err.Error()
}

// sentence is describe before its filter.
func sentence(err error) string {
	var misuse *usageError
	if errors.As(err, &misuse) {
		return misuse.Error()
	}
	var unreachable *apiUnreachable
	if errors.As(err, &unreachable) {
		if unreachable.connectivity == "online" {
			// The cause stays: a wrong clock or a TLS-intercepting proxy
			// fails the same way while the network is not to blame.
			return apiBlockedMessage + " Cause: " + transportCause(unreachable.err)
		}
		if unreachable.connectivity == "noAnswer" {
			return apiSilentMessage + " Cause: " + transportCause(unreachable.err)
		}
		return "The FuzeVPN API cannot be reached: " + transportCause(unreachable.err)
	}
	var ipcErr *ipc.Error
	if errors.As(err, &ipcErr) {
		if ipcErr.Code == "invalid_configuration" || ipcErr.Code == "openvpn_profile_rejected" {
			reason, _ := ipcErr.Details["reason"].(string)
			if message, ok := refusedConfigurations[reason]; ok {
				return message
			}
		}
		if message, ok := serviceMessages[ipcErr.Code]; ok {
			return message
		}
		if ipcErr.Message != "" {
			return ipcErr.Message + " (" + ipcErr.Code + ")"
		}
		return "Error: " + ipcErr.Code
	}
	var apiErr *api.Error
	if errors.As(err, &apiErr) {
		message, known := apiMessages[apiErr.Code]
		var tied *tiedDevice
		if errors.As(err, &tied) {
			message = "This device is tied to its current location: " + tied.city + ". Connect to it with: fuzevpn connect " + tied.id +
				". If trying again later gives the same answer, remove this device in the FuzeVPN app to use another location."
		}
		if !known && apiErr.Status == http.StatusTooManyRequests {
			message, known = apiMessages["rate_limited"]
		}
		if !known {
			message = "FuzeVPN API error: " + apiErr.Error()
		}
		if apiErr.RetryAfter > 0 {
			return fmt.Sprintf("%s Retry in %d s.", message, int(apiErr.RetryAfter.Seconds()))
		}
		return message
	}
	return "Error: " + transportCause(err)
}

// apiBlockedMessage describes an API request that failed at the transport
// level while the service finds the Internet connection working.
const apiBlockedMessage = "The FuzeVPN API cannot be reached although the Internet connection works (it may be blocked on this network)."

// apiSilentMessage describes an API request that failed while this computer
// has a link and a route, and no connectivity check answered either.
const apiSilentMessage = "Neither the FuzeVPN API nor the connectivity checks answered on this network: it may be down further away, or it may block them."

// refusedCertificateMessage ends a command that already asked the API for
// another certificate, or could not get one.
const refusedCertificateMessage = "The OpenVPN server refused the certificate of this device. Try again later, or use: fuzevpn connect --protocol wireguard"

// dnsNotSetMessage describes a connection the service gave up because it
// could not replace /etc/resolv.conf.
const dnsNotSetMessage = "The DNS servers of the VPN could not be written to /etc/resolv.conf. Check that this file is not locked (lsattr /etc/resolv.conf) and that the disk is not full, then connect again."

var serviceMessages = map[string]string{
	"broker_unavailable":            "The FuzeVPN service is not running. Start it with: sudo systemctl enable --now fuzevpnd (if it does not start and the network stays blocked, run the recovery: " + recoveryCommands + ")",
	"broker_response_timeout":       "The FuzeVPN service did not answer in time.",
	"operation_cancelled":           "The VPN operation was cancelled.",
	"runtime_owned_by_another_user": "The VPN is controlled by another account of this computer. That account can disconnect it, or an administrator can release it with: sudo fuzevpn disconnect",
	"not_logged_in":                 "Not signed in. Run: fuzevpn login",
	"tunnel_handshake_timeout":      "The VPN server did not confirm the connection. Try another location; if this network requires a sign-in page, run `fuzevpn disconnect` and sign in first.",
	"captive_portal_suspected":      "This network seems to require a sign-in page (captive portal), which the protection blocks. Run `fuzevpn disconnect`, sign in to the network in a browser, then connect again.",
	"clock_unsynchronized":          "The VPN server did not confirm the connection, and the clock of this computer seems wrong. Run `fuzevpn disconnect` to let the clock synchronize (or set the date and time), then connect again.",
	"endpoint_resolution_failed":    "The VPN server name could not be resolved. Check the network.",
	"network_protection_failed":     "The network protection (nftables) could not be configured.",
	"api_bootstrap_unavailable":     "The FuzeVPN API cannot be reached.",
	"network_unavailable":           "This computer is not connected to the Internet.",
	"openvpn_adapter_failed":        "OpenVPN is installed but could not start or open its network interface. The cause is in the log of the service: sudo journalctl -u fuzevpnd",
	"autoconnect_unavailable":       "Connect once with WireGuard before enabling the connection at startup.",
	"permission_denied":             "This account may not control FuzeVPN. Use the account signed in at the computer, or ask an administrator: sudo usermod -aG fuzevpn $USER (then sign in again).",
	"broker_busy":                   "The FuzeVPN service is busy. Try again.",
	"device_changed":                "The device of this computer changed during the connection. Run the command again.",

	"openvpn_client_certificate_rejected":    refusedCertificateMessage,
	"openvpn_certificate_expired":            refusedCertificateMessage,
	"openvpn_client_certificate_unconfirmed": "The OpenVPN server stopped answering once it received the certificate of this device, which it may have refused. Try again, or use: fuzevpn connect --protocol wireguard",

	"wireguard_dns_configuration_failed": dnsNotSetMessage,
	"openvpn_dns_configuration_failed":   dnsNotSetMessage,

	"autoconnect_owned_by_another_user": "The connection at startup is set by another account of this computer. That account can turn it off, or an administrator can: sudo fuzevpn set autoconnect off",
}

// refusedConfigurations explains, by the reason in the details of the error,
// a configuration that the settings or the network of this computer make
// impossible.
var refusedConfigurations = map[string]string{
	"excluded_range":   "The VPN address is inside a range you excluded. Remove it with fuzevpn split remove RANGE, run fuzevpn disconnect, then connect again.",
	"network_conflict": "The local network of this computer uses the address of the VPN. Use another network, then connect again.",
}

var apiMessages = map[string]string{
	"unauthorized":                 "Your session has expired. Run: fuzevpn login",
	"invalid_credentials":          "Incorrect e-mail address or password.",
	"email_verification_required":  "Verify your e-mail address before using the VPN.",
	"subscription_required":        "An active subscription is required. See https://app.fuzevpn.com",
	"device_limit":                 "The device limit of the account is reached. Remove one with: fuzevpn devices remove ID",
	"wireguard_profile_exists":     "This device already uses a different WireGuard key. Use its original identity.",
	"device_exists":                "This key already belongs to another device or profile.",
	"device_location_locked":       "This device is tied to its current location (see fuzevpn devices). If trying again later gives the same answer, remove this device in the FuzeVPN app to use another location.",
	"location_migration_pending":   "A location change is in progress. Try again later.",
	"location_migration_blocked":   "The location change is blocked. Try again later or contact support.",
	"manual_configuration_managed": "This device is managed by a manual configuration.",
	"node_unavailable":             "This location is unavailable. Choose another one.",
	"server_full":                  "This location is full. Choose another one.",
	"capacity_unavailable":         "This location has no capacity right now. Choose another one.",
	"invalid_location":             "Unknown location. List them with: fuzevpn locations",
	"rate_limited":                 "Too many attempts.",
	"openvpn_operation_pending":    "The OpenVPN profile is still being prepared.",
	"account_login_required":       "Use a registered account to sign in.",
	"desktop_auth_unavailable":     "Browser sign-in is unavailable. Use: fuzevpn login --email ADDRESS",
}

func (a *App) apiClient(ctx context.Context, withSession bool) (*api.Client, error) {
	token := ""
	if withSession {
		t, err := a.sessionToken(ctx)
		if err != nil {
			return nil, err
		}
		token = t
	}
	resolve := func(ctx context.Context) ([]string, error) {
		var addrs []string
		err := a.daemon.Call(ctx, "wireguard", "resolveApiAddresses", nil, &addrs)
		// Without the service, or for an account it does not let control
		// the VPN (the public catalogue needs neither), the system resolver
		// is used. Nothing leaks: while a protection blocks DNS outside the
		// VPN, nftables drops those queries whoever sends them.
		if hasServiceCode(err, "broker_unavailable", "permission_denied") {
			return nil, nil
		}
		return addrs, err
	}
	client := api.New(token, "FuzeVPN-Linux-CLI/"+a.Version, resolve)
	client.BaseURL = apiBaseURL
	if withSession {
		client.Renew = a.renewAfterUnauthorized
	}
	return client, nil
}

func onOff(value string) (bool, error) {
	switch strings.ToLower(value) {
	case "on", "true", "yes", "1", "enable", "enabled":
		return true, nil
	case "off", "false", "no", "0", "disable", "disabled":
		return false, nil
	}
	return false, &usageError{message: fmt.Sprintf("expected on or off, got %q", value)}
}

func yesNo(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

// protectionState is the protection reported by system.status.
type protectionState struct {
	Protocol           string `json:"protocol"`
	Phase              string `json:"phase"`
	KillSwitch         bool   `json:"killSwitch"`
	DNSProtection      bool   `json:"dnsProtection"`
	WebRTCProtection   bool   `json:"webRtcProtection"`
	SplitTunnel        string `json:"splitTunnel"`
	OwnedByAnotherUser bool   `json:"ownedByAnotherUser"`
	// OwnerAway: the account holding the protection has no active session
	// left, so any authorized account may release it (disconnect).
	OwnerAway bool `json:"ownerAway"`
	// Enforced is false while nftables does not hold the table of the
	// protection (the service keeps applying it); the service then reports
	// the blocking flags as false. A service that omits it enforces.
	Enforced *bool `json:"enforced"`
}

// applied reports whether nftables holds the protection now.
func (p *protectionState) applied() bool {
	return p.Enforced == nil || *p.Enforced
}

// inForce reports whether the protection holds what flag tells: the flags
// read false while nftables does not hold the table, whatever was asked.
func (p *protectionState) inForce(flag bool) bool { return flag || !p.applied() }

type daemonTunnel struct {
	Protocol  string `json:"protocol"`
	Interface string `json:"interface"`
	Connected bool   `json:"connected"`
	// Reason tells why the tunnel is not connected. An earlier service
	// omits it: such a tunnel may be connecting as well as broken.
	Reason string `json:"reason"`
	// Detoured comes with the reason interfaceLost: the tunnel is whole, but
	// a rule of another program takes the traffic, which nothing repairs.
	Detoured       bool   `json:"detoured"`
	DCO            bool   `json:"dco"`
	ConnectedSince string `json:"connectedSince"`
	Traffic        *struct {
		Received uint64 `json:"received"`
		Sent     uint64 `json:"sent"`
	} `json:"traffic"`
	// Transport of a WireGuard tunnel: "stealth", "amneziawg" or
	// "direct" (absent from a service that predates the Stealth engine).
	Transport string `json:"transport"`
}

// daemonState is the answer of system.status.
type daemonState struct {
	Protection       *protectionState `json:"protection"`
	Tunnel           *daemonTunnel    `json:"tunnel"`
	AutoConnect      bool             `json:"autoConnect"`
	connectionKnown  bool
	autoConnectKnown bool
	// ReleasePending: no protection is armed, but the service could not
	// remove its table yet, so the network stays blocked while it retries.
	ReleasePending bool `json:"releasePending"`
	// ResolverPending: the tunnel is gone, but the service could not put the
	// DNS settings of this computer back yet.
	ResolverPending bool `json:"resolverPending"`
	// KillSwitchGapAtStart: the kill switch restored at this start of the
	// service was not in place when it started, so the traffic was not
	// blocked between the start of the network and that of the service.
	KillSwitchGapAtStart bool `json:"killSwitchGapAtStart"`
	// Reconnecting: the service is bringing the connection of this account
	// back by itself. ConnectionLost: the tunnel went away without a
	// request and nothing replaced it yet. Absent from an earlier service.
	Reconnecting   bool `json:"reconnecting"`
	ConnectionLost bool `json:"connectionLost"`
	// AutoConnectReady is false when the next start of the computer would
	// connect nothing although AutoConnect is on.
	AutoConnectReady *bool `json:"autoConnectReady"`
	// Preparing is absent from a service that applies the options of a
	// connection as they are sent, even those that lower the protection in
	// force (keepInForce).
	Preparing *bool `json:"preparing"`
}

// Explicit nulls mean there is no tunnel or protection. Missing fields
// leave their status unknown. Likewise, only an explicit false means off.
func (s *daemonState) UnmarshalJSON(data []byte) error {
	type wire daemonState
	var fields struct {
		Tunnel      json.RawMessage `json:"tunnel"`
		Protection  json.RawMessage `json:"protection"`
		AutoConnect *bool           `json:"autoConnect"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	var decoded wire
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*s = daemonState(decoded)
	s.connectionKnown = fields.Tunnel != nil && fields.Protection != nil
	s.autoConnectKnown = fields.AutoConnect != nil
	return nil
}

func (a *App) daemonStatus(ctx context.Context) (daemonState, error) {
	var status daemonState
	err := a.readDaemonStatus(ctx, &status)
	return status, err
}

func (a *App) readDaemonStatus(ctx context.Context, status *daemonState) error {
	err := a.daemon.Call(ctx, "system", "status", nil, status)
	if p := status.Protection; err == nil && p != nil {
		if p.OwnedByAnotherUser {
			p.OwnedByAnotherUser, p.OwnerAway = a.protectionOwnedByAnotherUser(ctx, p.Protocol, p.OwnerAway)
		} else {
			p.OwnerAway = false
		}
	}
	return err
}

// protectionOwnedByAnotherUser confirms an ownership reported by
// system.status with the networkProtectionStatus of the protocol holding the
// protection, and returns it with the ownerAway flag of that answer. That
// answer also leaves out a protection restored from an unreadable record,
// which any authorized account may release with a plain `fuzevpn
// disconnect`, so such an account is not sent to an administrator. Without a
// usable answer, the report of system.status (ownership, and away as it
// gave it) stands.
func (a *App) protectionOwnedByAnotherUser(ctx context.Context, protocol string, away bool) (owned, ownerAway bool) {
	if protocol != "wireguard" && protocol != "openvpn" {
		return true, away
	}
	var detail struct {
		Active             bool `json:"active"`
		OwnedByAnotherUser bool `json:"ownedByAnotherUser"`
		OwnerAway          bool `json:"ownerAway"`
	}
	if a.daemon.Call(ctx, protocol, "networkProtectionStatus", nil, &detail) != nil || !detail.Active {
		return true, away
	}
	return detail.OwnedByAnotherUser, detail.OwnedByAnotherUser && detail.OwnerAway
}

// blocked lists what a protection without tunnel still drops outside the VPN
// when the kill switch is off, following the rules of the firewall package:
// DNS with DNS protection; IPv6, which a tunnel being prepared never
// carries, and UDP with WebRTC protection, except in inclusion mode where
// only the listed ranges concern the VPN. A protection nftables does not
// hold right now drops nothing.
func (p *protectionState) blocked() []string {
	if !p.applied() {
		return nil
	}
	var blocked []string
	if p.DNSProtection {
		blocked = append(blocked, "DNS")
	}
	if p.SplitTunnel != "include" {
		blocked = append(blocked, "IPv6")
		if p.WebRTCProtection {
			blocked = append(blocked, "UDP")
		}
	}
	return blocked
}

// blocksListOnly reports a kill switch that only concerns the addresses of
// the split-tunnel list: in inclusion mode the rest of the traffic is not
// meant for the VPN. It blocks DNS too, whatever the DNS protection.
func (p *protectionState) blocksListOnly() bool {
	return p.KillSwitch && p.SplitTunnel == "include"
}

func joinAnd(items []string) string {
	if len(items) <= 1 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// disconnectedStatus describes a protection without a tunnel, with the
// remedy that works for the account asking.
func (p *protectionState) disconnectedStatus() string {
	switch {
	case p.OwnedByAnotherUser && p.OwnerAway:
		return "Disconnected, network protection left by another account that has no active session (fuzevpn disconnect releases it)"
	case p.OwnedByAnotherUser:
		return "Disconnected, network protection kept by another account of this computer (an administrator can release it: sudo fuzevpn disconnect)"
	case !p.applied():
		return "Disconnected, network protection not applied right now (the service keeps retrying; fuzevpn disconnect releases it)"
	case p.blocksListOnly():
		return "Disconnected, DNS and the addresses of the split-tunnel list blocked by the kill switch, the rest uses the normal connection (fuzevpn disconnect releases it)"
	case p.KillSwitch:
		return "Disconnected, traffic blocked by the kill switch (fuzevpn disconnect releases it)"
	}
	if blocked := p.blocked(); len(blocked) > 0 {
		return "Disconnected, partial protection active (" + joinAnd(blocked) + " blocked; fuzevpn disconnect releases it)"
	}
	return "Disconnected, protection armed (fuzevpn disconnect releases it)"
}

// afterFailure tells the owner of the protection what stays blocked after a
// failed connection.
func (p *protectionState) afterFailure() string {
	if !p.applied() {
		return "The network protection is not applied right now; the service keeps retrying. `fuzevpn disconnect` releases it."
	}
	if p.blocksListOnly() {
		return "The kill switch keeps blocking DNS and the addresses of the split-tunnel list outside the VPN. The rest uses the normal connection. `fuzevpn disconnect` lifts the blocking."
	}
	if p.KillSwitch {
		return "The kill switch keeps blocking traffic outside the VPN. `fuzevpn disconnect` restores the normal connection."
	}
	if blocked := p.blocked(); len(blocked) > 0 {
		verb := "stay"
		if len(blocked) == 1 {
			verb = "stays"
		}
		return "A partial protection stays active: " + joinAnd(blocked) + " outside the VPN " + verb + " blocked. `fuzevpn disconnect` restores the normal connection."
	}
	return "The protection stays armed. `fuzevpn disconnect` restores the normal connection."
}

// interruption tells, while no tunnel is connected, that the service is
// bringing the connection back by itself, or that the connection was lost
// and what to do: nothing else says so when no window is open. While another
// client brings a new connection up, a second one would only cancel it.
func (s *daemonState) interruption() string {
	if s.Tunnel != nil && s.Tunnel.Connected {
		return ""
	}
	switch {
	case s.Reconnecting && s.ConnectionLost:
		return "lost; the service is reconnecting by itself (fuzevpn connect starts a new connection now, fuzevpn disconnect gives up)"
	case s.Reconnecting:
		return "the service is reconnecting by itself (fuzevpn connect starts a new connection now, fuzevpn disconnect gives up)"
	case s.ConnectionLost && s.Tunnel == nil && !s.preparing():
		return "lost and not reconnected by the service: run fuzevpn connect to reconnect, or fuzevpn disconnect to restore the normal connection"
	}
	return ""
}

// Reasons of a tunnel that is not connected.
const (
	reasonReplaced      = "replaced"
	reasonConnecting    = "connecting"
	reasonInterfaceLost = "interfaceLost"
	reasonServerSilent  = "serverSilent"
)

// tunnelReason returns why the tunnel of the service is not connected: empty
// without a tunnel, with a connected one, and from an earlier service.
func (s *daemonState) tunnelReason() string {
	if s.Tunnel == nil || s.Tunnel.Connected {
		return ""
	}
	return s.Tunnel.Reason
}

// preparing reports that another client is preparing a connection.
func (s *daemonState) preparing() bool { return s.Preparing != nil && *s.Preparing }

// attempting reports that the service is making one of its own attempts, whose
// tunnel takes the traffic before its server has answered.
func (s *daemonState) attempting() bool {
	return s.Reconnecting && s.tunnelReason() == reasonConnecting && !s.preparing()
}

// tunnelStatus describes the tunnel, with the remedy that works for the
// account asking.
func (s *daemonState) tunnelStatus() string {
	if s.Tunnel.Connected {
		return "Connected"
	}
	var text, remedy string
	switch reason := s.tunnelReason(); {
	case reason == reasonServerSilent:
		text, remedy = "the VPN server no longer answers", "run fuzevpn connect to connect again"
	case reason == reasonInterfaceLost && s.Tunnel.Detoured:
		text, remedy = "another VPN or program takes the traffic of this computer", "stop it: the tunnel then resumes by itself"
	case reason == reasonInterfaceLost:
		text = "the service is repairing the VPN interface"
	case reason == reasonReplaced && !s.preparing():
		text, remedy = "another connection was prepared and the current tunnel is blocked", "run fuzevpn connect, or fuzevpn disconnect"
	default:
		return "Connecting"
	}
	if p := s.Protection; p != nil && p.OwnedByAnotherUser && remedy != "" {
		remedy = ""
		if p.OwnerAway {
			remedy = "fuzevpn disconnect releases it"
		}
	}
	if remedy != "" {
		text += " (" + remedy + ")"
	}
	return "Not connected, " + text
}

// recoveryCommands remove every rule of the protection. The recovery refuses
// to run beside the service, which holds the instance lock: the service is
// stopped first.
const recoveryCommands = "sudo systemctl stop fuzevpnd, then sudo fuzevpnd --recover-network"

// releasePendingAdvice completes "the protection": what a removal that
// failed leaves, and what to do.
const releasePendingAdvice = "could not be removed yet: the network stays blocked. The service keeps retrying; if this lasts, stop the service and run the recovery: " + recoveryCommands

// resolverPendingAdvice completes "the DNS settings of this computer".
const resolverPendingAdvice = "could not be restored yet: names may not resolve. The service keeps retrying; if this lasts, restart it: sudo systemctl restart fuzevpnd"

// errResolverPending ends a stop that removed the tunnel and the protection.
var errResolverPending = errors.New("the VPN is stopped, but the DNS settings of this computer " + resolverPendingAdvice)

func (a *App) status(ctx context.Context) error {
	status, err := a.daemonStatus(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(a.Out, 0, 4, 2, ' ', 0)
	defer w.Flush()
	var statusErr error
	switch {
	case !status.connectionKnown:
		fmt.Fprintln(w, "Status:\tunknown")
		statusErr = errors.New("the service did not report the tunnel and protection state")
	case status.Tunnel != nil:
		fmt.Fprintf(w, "Status:\t%s\n", status.tunnelStatus())
	case status.preparing():
		fmt.Fprintln(w, "Status:\tConnecting")
	case status.Protection != nil:
		fmt.Fprintf(w, "Status:\t%s\n", status.Protection.disconnectedStatus())
	case status.ReleasePending:
		fmt.Fprintln(w, "Status:\tDisconnected, network still blocked")
	default:
		fmt.Fprintln(w, "Status:\tDisconnected")
	}
	if status.ReleasePending {
		fmt.Fprintln(w, "Protection:\t"+releasePendingAdvice)
	}
	if t, p := status.Tunnel, status.Protection; t != nil && !t.Connected && p != nil && p.KillSwitch && !p.OwnedByAnotherUser {
		fmt.Fprintf(w, "Protection:\t%s\n", p.afterFailure())
	}
	if status.ResolverPending {
		fmt.Fprintln(w, "DNS settings:\t"+resolverPendingAdvice)
	}
	if status.KillSwitchGapAtStart {
		fmt.Fprintln(w, "Boot:\tthe kill switch was not in place when the service started: the traffic was not blocked until then. Check: systemctl status fuzevpnd-early-boot")
	}
	if line := status.interruption(); line != "" {
		fmt.Fprintf(w, "Connection:\t%s\n", line)
	}
	// system.status does not identify the active location. Both clients
	// can change the preference before a switch succeeds.
	if p := status.Protection; p == nil || !p.OwnedByAnotherUser {
		if status.Tunnel != nil {
			fmt.Fprintln(w, "Location:\tunknown")
		}
		if location, ok, _ := a.readKey(ctx, "selected_location"); ok {
			if location = api.Printable(location); location != "" {
				fmt.Fprintf(w, "Next selection:\t%s\n", location)
			}
		}
	}
	if t := status.Tunnel; t != nil {
		protocol := t.Protocol
		if t.Protocol == "wireguard" && (t.Transport == "stealth" || t.Transport == "amneziawg") {
			protocol += " (" + t.Transport + ")"
		}
		if t.Protocol == "openvpn" {
			if t.DCO {
				protocol += " (DCO)"
			} else {
				protocol += " (TUN)"
			}
		}
		fmt.Fprintf(w, "Protocol:\t%s\n", protocol)
		fmt.Fprintf(w, "Interface:\t%s\n", t.Interface)
		if t.Traffic != nil {
			fmt.Fprintf(w, "Traffic:\t%s received, %s sent\n", bytes(t.Traffic.Received), bytes(t.Traffic.Sent))
		}
	}
	if p := status.Protection; p != nil {
		// Without the table, the service reports every blocking flag as
		// false: they are not applied, whatever the settings say.
		state := yesNo
		if !p.applied() {
			state = func(bool) string { return "not applied" }
		}
		fmt.Fprintf(w, "Kill switch:\t%s\n", state(p.KillSwitch))
		fmt.Fprintf(w, "DNS protection:\t%s\n", state(p.DNSProtection))
		if !p.KillSwitch {
			webRTC := state(p.WebRTCProtection)
			if p.WebRTCProtection && p.applied() && p.SplitTunnel == "include" {
				// UDP to an address outside the list leaves with the rest.
				webRTC = "not applied in include mode"
			}
			fmt.Fprintf(w, "WebRTC protection:\t%s\n", webRTC)
		}
		if p.SplitTunnel != "" && p.SplitTunnel != "off" {
			fmt.Fprintf(w, "Split tunnel:\t%s\n", p.SplitTunnel)
		}
		switch {
		case p.OwnedByAnotherUser && p.OwnerAway:
			fmt.Fprintln(w, "Owner:\tanother account of this computer (no active session)")
		case p.OwnedByAnotherUser:
			fmt.Fprintln(w, "Owner:\tanother account of this computer")
		}
	}
	if !status.autoConnectKnown {
		fmt.Fprintln(w, "Connect at startup:\tunknown")
		return errors.Join(statusErr, errors.New("the service did not report the connection at startup"))
	}
	startup := "on"
	switch {
	case !status.AutoConnect:
		// The service does not say when another account has it on.
		startup = "off for this account"
		if a.root {
			startup = "off for the root account"
		}
	case status.AutoConnectReady != nil && !*status.AutoConnectReady:
		startup = "on, after a new WireGuard connection (fuzevpn connect --protocol wireguard)"
	}
	fmt.Fprintf(w, "Connect at startup:\t%s\n", startup)
	return statusErr
}

func bytes(n uint64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	value := float64(n)
	unit := 0
	for value >= 1024 && unit < len(units)-1 {
		value /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d %s", n, units[0])
	}
	return fmt.Sprintf("%.1f %s", value, units[unit])
}

func (a *App) locations(ctx context.Context, args []string) error {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			return &usageError{synopsis: "locations [FILTER]"}
		}
	}
	client, err := a.apiClient(ctx, false)
	if err != nil {
		return err
	}
	locations, err := client.Locations(ctx)
	if err != nil {
		return err
	}
	filter := strings.ToLower(strings.Join(args, " "))
	sort.Slice(locations, func(i, j int) bool {
		if locations[i].CountryCode != locations[j].CountryCode {
			return locations[i].CountryCode < locations[j].CountryCode
		}
		return locations[i].City < locations[j].City
	})
	w := tabwriter.NewWriter(a.Out, 0, 4, 2, ' ', 0)
	defer w.Flush()
	fmt.Fprintln(w, "ID\tCOUNTRY\tCITY\tPROTOCOLS\tIPV6\tP2P")
	for _, l := range locations {
		if filter != "" && !strings.Contains(strings.ToLower(l.ID+" "+l.City+" "+l.CountryCode+" "+l.DisplayName), filter) {
			continue
		}
		protocols := l.SupportedProtocols
		if len(protocols) == 0 {
			protocols = []string{"wireguard"}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", l.ID, l.CountryCode, l.City, strings.Join(protocols, ","), yesNo(l.SupportsIPv6()), yesNo(l.P2PAllowed))
	}
	return nil
}

func (a *App) account(ctx context.Context) error {
	client, err := a.apiClient(ctx, true)
	if err != nil {
		return err
	}
	me, err := a.profile(ctx, client)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(a.Out, 0, 4, 2, ' ', 0)
	defer w.Flush()
	fmt.Fprintf(w, "E-mail:\t%s\n", me.Email)
	if !me.EmailVerified {
		fmt.Fprintln(w, "E-mail verified:\tno")
	}
	sub, err := client.Subscription(ctx)
	if err != nil {
		fmt.Fprintf(w, "Subscription:\tunavailable (%s)\n", describe(err))
		return nil
	}
	fmt.Fprintf(w, "Subscription:\t%s\n", sub.Status)
	fmt.Fprintf(w, "VPN access:\t%s\n", yesNo(sub.HasAccess))
	if sub.ExpiresAt != "" {
		fmt.Fprintf(w, "Expires:\t%s\n", sub.ExpiresAt)
	}
	if sub.NextChargeAt != "" && sub.RenewsAutomatically && !sub.CancelAtPeriodEnd {
		fmt.Fprintf(w, "Next renewal:\t%s\n", sub.NextChargeAt)
	}
	fmt.Fprintln(w, "Manage:\thttps://app.fuzevpn.com/dashboard")
	return nil
}

func (a *App) devices(ctx context.Context, args []string) error {
	if len(args) != 0 && (len(args) != 2 || args[0] != "remove" || strings.HasPrefix(args[1], "--")) {
		return &usageError{synopsis: "devices [remove DEVICE_ID]"}
	}
	if len(args) == 2 && !api.ValidDeviceID(args[1]) {
		return &usageError{message: api.ErrInvalidDeviceID.Error()}
	}
	current, _, err := a.readKey(ctx, "current_device_id")
	if err != nil {
		return err
	}
	initial := current
	var hint string
	if current == "" {
		hint, err = a.optionalDeviceKey(ctx, "amneziawg_device_id")
		if err != nil {
			return err
		}
	}
	client, err := a.apiClient(ctx, true)
	if err != nil {
		return err
	}
	var list api.DeviceList
	if len(args) == 0 || args[1] == hint {
		list, err = client.Devices(ctx)
		if err != nil {
			return err
		}
		if d := list.Find(hint); d.Kind == "vpn" && d.HasActiveProfile("amneziawg") {
			current = d.DeviceID
		}
	}
	if len(args) == 2 {
		if args[1] == current {
			return errors.New("this is the current device. Remove it from another device")
		}
		if err := a.confirmRemovalBinding(ctx, initial, hint); err != nil {
			return err
		}
		// The API can replay a refused request once. Revalidate after
		// renewal too, immediately before sending that second request.
		if renew := client.Renew; renew != nil {
			client.Renew = func(ctx context.Context, rejected string) (string, error) {
				next, err := renew(ctx, rejected)
				if err != nil || next == "" || next == rejected {
					return next, err
				}
				return next, a.confirmRemovalBinding(ctx, initial, hint)
			}
		}
		if err := client.RevokeDevice(ctx, args[1]); err != nil {
			return err
		}
		fmt.Fprintln(a.Out, "Device removed. The revocation reaches the server within a few moments.")
		return nil
	}
	w := tabwriter.NewWriter(a.Out, 0, 4, 2, ' ', 0)
	defer w.Flush()
	fmt.Fprintf(w, "Devices: %d of %d\n", len(list.Devices), list.Limit)
	fmt.Fprintln(w, "ID\tNAME\tLOCATION\tCREATED")
	for _, d := range list.Devices {
		location := "-"
		if d.Location != nil {
			location = d.Location.DisplayName
		}
		name := d.Name
		if d.DeviceID == current {
			name += " (this computer)"
		}
		created := d.CreatedAt
		if t, err := time.Parse(time.RFC3339, d.CreatedAt); err == nil {
			created = t.Local().Format("2006-01-02")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", d.DeviceID, name, location, created)
	}
	return nil
}

// A second client may have bound this computer while we were looking up
// the hint, the session or the device list. Read the primary binding last.
func (a *App) confirmRemovalBinding(ctx context.Context, initial, hint string) error {
	if initial == "" {
		latest, err := a.optionalDeviceKey(ctx, "amneziawg_device_id")
		if err != nil {
			return err
		}
		if latest != hint {
			return errors.New("the device binding changed. Check fuzevpn devices before retrying")
		}
	}
	latest, _, err := a.readKey(ctx, "current_device_id")
	if err != nil {
		return err
	}
	if latest != initial {
		return errors.New("the current device changed. Check fuzevpn devices before retrying")
	}
	return nil
}

// noteRootSettings follows a command that shows or changes settings: under
// sudo, they are not those of the user who typed it.
func (a *App) noteRootSettings() {
	if a.root {
		fmt.Fprintln(a.Err, "These are the settings of the root account. Every other account keeps its own.")
	}
}

func (a *App) settings(ctx context.Context) error {
	sec, err := a.security(ctx)
	if err != nil {
		return err
	}
	split, err := a.splitTunnel(ctx)
	if err != nil {
		return err
	}
	var status struct {
		AutoConnect *bool `json:"autoConnect"`
	}
	statusErr := a.daemon.Call(ctx, "system", "status", nil, &status)
	autoConnect := "unknown"
	if statusErr == nil {
		if status.AutoConnect == nil {
			statusErr = errors.New("the service did not report the connection at startup")
		} else {
			autoConnect = yesNo(*status.AutoConnect)
		}
	}
	protocol, protocolErr := a.protocolPreference(ctx)
	if protocolErr != nil {
		protocol = "unknown"
	}
	w := tabwriter.NewWriter(a.Out, 0, 4, 2, ' ', 0)
	defer w.Flush()
	fmt.Fprintf(w, "killswitch\t%s\n", yesNo(sec.KillSwitch))
	fmt.Fprintf(w, "dns-protection\t%s\n", yesNo(sec.DNSProtection))
	fmt.Fprintf(w, "webrtc-protection\t%s\n", yesNo(sec.WebRTCProtection))
	fmt.Fprintf(w, "auto-reconnect\t%s\n", yesNo(sec.AutoReconnect))
	fmt.Fprintf(w, "protocol\t%s\n", protocol)
	fmt.Fprintf(w, "autoconnect\t%s\n", autoConnect)
	fmt.Fprintf(w, "split-tunnel\t%s\n", yesNo(split.Enabled))
	fmt.Fprintf(w, "split-mode\t%s\n", split.Mode)
	fmt.Fprintf(w, "lan\t%s\n", yesNo(split.LAN))
	fmt.Fprintf(w, "excluded\t%s\n", strings.Join(split.Exclude, ", "))
	fmt.Fprintf(w, "included\t%s\n", strings.Join(split.Include, ", "))
	a.noteRootSettings()
	return errors.Join(statusErr, protocolErr)
}

func (a *App) set(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return &usageError{synopsis: "set SETTING VALUE (see fuzevpn help)"}
	}
	name, value := args[0], args[1]
	effect := nextConnection
	// kept reports whether a protection in force goes on without this change.
	var kept func(*protectionState) bool
	switch name {
	case "killswitch", "kill-switch", "dns-protection", "webrtc-protection", "auto-reconnect":
		enabled, err := onOff(value)
		if err != nil {
			return err
		}
		err = a.updateSecurity(ctx, func(sec *prefs.Security) {
			switch name {
			case "killswitch", "kill-switch":
				sec.KillSwitch = enabled
			case "dns-protection":
				sec.DNSProtection = enabled
			case "webrtc-protection":
				sec.WebRTCProtection = enabled
			case "auto-reconnect":
				sec.AutoReconnect = enabled
			}
		})
		if err != nil {
			return err
		}
		if !enabled {
			kept = func(p *protectionState) bool {
				switch name {
				case "killswitch", "kill-switch":
					return p.inForce(p.KillSwitch)
				case "dns-protection":
					return p.inForce(p.DNSProtection)
				case "webrtc-protection":
					return p.inForce(p.WebRTCProtection)
				}
				return false
			}
		}
	case "protocol":
		// stealth and amneziawg are choices of the interface too: stored,
		// and refused by connect until the command line supports them.
		switch value {
		case "auto", "wireguard", "openvpn", "stealth", "amneziawg":
		default:
			return &usageError{message: errUnknownProtocol.Error()}
		}
		if err := a.writeKey(ctx, "vpn_protocol", value); err != nil {
			return err
		}
		if validateConnectProtocol(value) != nil {
			effect = "Only the FuzeVPN app can use it: fuzevpn connect will refuse it. " + otherProtocol
		}
	case "autoconnect":
		enabled, err := onOff(value)
		if err != nil {
			return err
		}
		if err := a.daemon.Call(ctx, "system", "setAutoConnect", map[string]bool{"enabled": enabled}, nil); err != nil {
			return err
		}
		// One account at a time has it. The service lets root alone replace
		// or remove the choice of another account, without saying so.
		state := yesNo(enabled)
		switch {
		case a.root && enabled:
			state = "on for the root account, and no longer for any other account"
		case a.root:
			state = "off, whichever account had turned it on"
		}
		fmt.Fprintf(a.Out, "Connect at computer startup: %s. Setting saved.\n", state)
		return nil
	case "lan", "split-tunnel", "split-mode":
		var enabled bool
		if name == "split-mode" {
			if value != "exclude" && value != "include" {
				return &usageError{message: "split-mode is exclude or include"}
			}
		} else {
			var err error
			enabled, err = onOff(value)
			if err != nil {
				return err
			}
		}
		split, changed, err := a.updateSplit(ctx, func(split *prefs.Split) error {
			switch name {
			case "lan":
				split.LAN = enabled
			case "split-tunnel":
				split.Enabled = enabled
			case "split-mode":
				split.Mode = value
			}
			return nil
		})
		if err != nil {
			return err
		}
		if name == "lan" && (!split.Enabled || split.Mode != "exclude") {
			fmt.Fprintf(a.Out, "lan saved as %s. Split tunneling remains %s (mode %s). LAN access only applies with split tunneling on in exclude mode.\n", yesNo(split.LAN), yesNo(split.Enabled), split.Mode)
			a.noteRootSettings()
			return nil
		}
		if changed {
			kept = splitKept(split)
		}
	default:
		return &usageError{message: fmt.Sprintf("unknown setting %q (see fuzevpn help)", name)}
	}
	if a.keptInForce(ctx, kept) {
		effect = afterDisconnect
	}
	fmt.Fprintf(a.Out, "%s set to %s. %s\n", name, value, effect)
	a.noteRootSettings()
	return nil
}

// A change of the settings never reaches the tunnel in place. The next
// connection applies it, unless it lowers a protection in force: the service
// then waits for a stop.
const (
	nextConnection  = "It applies to the next connection."
	afterDisconnect = "It applies after fuzevpn disconnect."
)

// keptInForce reports whether a protection this account holds goes on
// without the change of a setting, as kept tells (nil: it never does).
func (a *App) keptInForce(ctx context.Context, kept func(*protectionState) bool) bool {
	if kept == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	status, err := a.daemonStatus(ctx)
	return err == nil && status.Protection != nil && !status.Protection.OwnedByAnotherUser && kept(status.Protection)
}

// splitKept is the test of keptInForce for a split tunnel that has just
// changed: only turning it off changes the one in force.
func splitKept(split prefs.Split) func(*protectionState) bool {
	if mode, _, _ := split.Effective(); mode == "off" {
		return nil
	}
	return func(*protectionState) bool { return true }
}

func (a *App) split(ctx context.Context, args []string) error {
	if len(args) == 2 && args[0] == "reset" && args[1] == "--confirm" {
		raw, exists, err := a.readKey(ctx, prefs.SplitKey)
		if err != nil {
			return err
		}
		if exists {
			saved, err := a.saveSplit(ctx, &raw, prefs.DefaultSplit())
			if err != nil {
				return err
			}
			if !saved {
				return errSplitConflict
			}
		}
		fmt.Fprintln(a.Out, "Split tunneling disabled and both lists cleared for the next connection.")
		a.noteRootSettings()
		return nil
	}
	if len(args) != 2 || (args[0] != "add" && args[0] != "remove") {
		return &usageError{synopsis: "split add|remove RANGE or fuzevpn split reset --confirm"}
	}
	prefix, err := prefs.ParseRange(args[1])
	if err != nil {
		return &usageError{message: err.Error()}
	}
	var mode string
	var list *[]string
	split, changed, err := a.updateSplit(ctx, func(split *prefs.Split) error {
		// A concurrent mode change would redirect the edit to the
		// opposite list. Ask the user to confirm the new choice.
		if mode != "" && mode != split.Mode {
			return errSplitConflict
		}
		mode = split.Mode
		list = &split.Exclude
		if mode == "include" {
			list = &split.Include
		}
		switch args[0] {
		case "add":
			if slices.Contains(*list, prefix) {
				return fmt.Errorf("%s is already in the list", prefix)
			}
			if len(*list) >= prefs.MaxRanges {
				return fmt.Errorf("the list is limited to %d ranges", prefs.MaxRanges)
			}
			*list = append(*list, prefix)
		case "remove":
			*list = slices.DeleteFunc(*list, func(item string) bool { return item == prefix })
		}
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Split-tunnel %s list: %s\n", split.Mode, strings.Join(*list, ", "))
	switch {
	case !split.Enabled:
		fmt.Fprintln(a.Out, "Split tunneling is off; enable it with: fuzevpn set split-tunnel on")
	case changed && a.keptInForce(ctx, splitKept(split)):
		fmt.Fprintln(a.Out, afterDisconnect)
	default:
		fmt.Fprintln(a.Out, nextConnection)
	}
	a.noteRootSettings()
	return nil
}

func (a *App) diagnostics(ctx context.Context) error {
	var facts map[string]any
	if err := a.daemon.Call(ctx, "system", "localDiagnostics", nil, &facts); err != nil {
		return err
	}
	encoded, err := jsonIndent(facts)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.Out, encoded)
	return nil
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}
