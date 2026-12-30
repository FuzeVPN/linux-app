// SPDX-License-Identifier: MPL-2.0

// Package cli implements the fuzevpn command: sign-in, connection, status,
// locations, devices and settings, for terminals and headless machines.
package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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

func yesNo(v bool) string {
	if v {
		return "on"
	}
	return "off"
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
