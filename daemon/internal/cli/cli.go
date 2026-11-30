// SPDX-License-Identifier: MPL-2.0

// Package cli implements the fuzevpn command: sign-in, connection, status,
// locations, devices and settings, for terminals and headless machines.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// App holds the dependencies of one command run.
type App struct {
	Version string
	Out     io.Writer
	Err     io.Writer
	daemon  ipc.Client
}

// New returns an App writing to the standard streams.
func New(version string) *App {
	return &App{Version: version, Out: os.Stdout, Err: os.Stderr}
}

const usage = `FuzeVPN for Linux

Usage:
  fuzevpn login [--email ADDRESS]     Sign in (browser by default)
  fuzevpn logout                      Sign out and disconnect
  fuzevpn connect [LOCATION] [--protocol auto|wireguard|openvpn]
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
      auto-reconnect on|off           Reconnect after network changes (app)
      protocol auto|wireguard|openvpn
      autoconnect on|off              Connect when the computer starts
      lan on|off                      Allow the local network (split tunnel)
      split-tunnel on|off
      split-mode exclude|include
  fuzevpn split add|remove RANGE      Edit the split-tunnel list of the mode
  fuzevpn diagnostics                 Local facts for support (no secret)
  fuzevpn version

LOCATION is a location identifier, a city or a two-letter country code.
`

// Run executes args and returns the process exit status.
func (a *App) Run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Out, usage)
		return 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	command, rest := args[0], args[1:]
	var err error
	switch command {
	case "login":
		err = a.login(ctx, rest)
	case "logout":
		err = a.logout(ctx)
	case "connect", "c":
		err = a.connect(ctx, rest)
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
	case "help", "--help", "-h":
		fmt.Fprint(a.Out, usage)
	default:
		fmt.Fprintf(a.Err, "Unknown command %q.\n\n%s", command, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(a.Err, describe(err))
		return 1
	}
	return 0
}

// describe turns an error into a readable sentence without secrets.
func describe(err error) string {
	var ipcErr *ipc.Error
	if errors.As(err, &ipcErr) {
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
		if message, ok := apiMessages[apiErr.Code]; ok {
			if apiErr.RetryAfter > 0 {
				return fmt.Sprintf("%s Retry in %d s.", message, int(apiErr.RetryAfter.Seconds()))
			}
			return message
		}
		return "FuzeVPN API error: " + apiErr.Error()
	}
	return "Error: " + err.Error()
}

var serviceMessages = map[string]string{
	"broker_unavailable":            "The FuzeVPN service is not running. Start it with: sudo systemctl enable --now fuzevpnd",
	"broker_response_timeout":       "The FuzeVPN service did not answer in time.",
	"runtime_owned_by_another_user": "The VPN is controlled by another account of this computer.",
	"not_logged_in":                 "Not signed in. Run: fuzevpn login",
	"tunnel_handshake_timeout":      "The VPN server did not confirm the connection. Try another location.",
	"endpoint_resolution_failed":    "The VPN server name could not be resolved. Check the network.",
	"network_protection_failed":     "The network protection (nftables) could not be configured.",
	"api_bootstrap_unavailable":     "The FuzeVPN API cannot be reached.",
	"openvpn_adapter_failed":        "OpenVPN could not start. Install OpenVPN 2.5 or later (2.6+ for DCO).",
	"autoconnect_unavailable":       "Connect once with WireGuard before enabling the connection at startup.",
	"permission_denied":             "This account may not control FuzeVPN. Use the account signed in at the computer, or ask an administrator: sudo usermod -aG fuzevpn $USER (then sign in again).",
	"broker_busy":                   "The FuzeVPN service is busy. Try again.",
}

var apiMessages = map[string]string{
	"unauthorized":                "Your session has expired. Run: fuzevpn login",
	"invalid_credentials":         "Incorrect e-mail address or password.",
	"email_verification_required": "Verify your e-mail address before using the VPN.",
	"subscription_required":       "An active subscription is required. See https://app.fuzevpn.com",
	"device_limit":                "The device limit of the account is reached. Remove one with: fuzevpn devices remove ID",
	"node_unavailable":            "This location is unavailable. Choose another one.",
	"server_full":                 "This location is full. Choose another one.",
	"capacity_unavailable":        "This location has no capacity right now. Choose another one.",
	"invalid_location":            "Unknown location. List them with: fuzevpn locations",
	"rate_limited":                "Too many attempts.",
	"account_login_required":      "Use a registered account to sign in.",
	"desktop_auth_unavailable":    "Browser sign-in is unavailable. Use: fuzevpn login --email ADDRESS",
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
		var ipcErr *ipc.Error
		if errors.As(err, &ipcErr) && ipcErr.Code == "broker_unavailable" {
			return nil, nil
		}
		return addrs, err
	}
	return api.New(token, "FuzeVPN-Linux-CLI/"+a.Version, resolve), nil
}

func onOff(value string) (bool, error) {
	switch strings.ToLower(value) {
	case "on", "true", "yes", "1", "enable", "enabled":
		return true, nil
	case "off", "false", "no", "0", "disable", "disabled":
		return false, nil
	}
	return false, fmt.Errorf("expected on or off, got %q", value)
}

func yesNo(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

func (a *App) status(ctx context.Context) error {
	var status struct {
		Protection *struct {
			Protocol           string `json:"protocol"`
			Phase              string `json:"phase"`
			KillSwitch         bool   `json:"killSwitch"`
			DNSProtection      bool   `json:"dnsProtection"`
			SplitTunnel        string `json:"splitTunnel"`
			OwnedByAnotherUser bool   `json:"ownedByAnotherUser"`
		} `json:"protection"`
		Tunnel *struct {
			Protocol       string `json:"protocol"`
			Interface      string `json:"interface"`
			Connected      bool   `json:"connected"`
			DCO            bool   `json:"dco"`
			ConnectedSince string `json:"connectedSince"`
			Traffic        *struct {
				Received uint64 `json:"received"`
				Sent     uint64 `json:"sent"`
			} `json:"traffic"`
		} `json:"tunnel"`
		AutoConnect bool `json:"autoConnect"`
	}
	if err := a.daemon.Call(ctx, "system", "status", nil, &status); err != nil {
		return err
	}
	w := tabwriter.NewWriter(a.Out, 0, 4, 2, ' ', 0)
	defer w.Flush()
	switch {
	case status.Tunnel != nil && status.Tunnel.Connected:
		fmt.Fprintln(w, "Status:\tConnected")
	case status.Tunnel != nil:
		fmt.Fprintln(w, "Status:\tConnecting")
	case status.Protection != nil && status.Protection.KillSwitch:
		fmt.Fprintln(w, "Status:\tDisconnected, traffic blocked by the kill switch (fuzevpn disconnect releases it)")
	default:
		fmt.Fprintln(w, "Status:\tDisconnected")
	}
	if location, ok, _ := a.readKey(ctx, "selected_location"); ok {
		fmt.Fprintf(w, "Location:\t%s\n", location)
	}
	if t := status.Tunnel; t != nil {
		protocol := t.Protocol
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
		fmt.Fprintf(w, "Kill switch:\t%s\n", yesNo(p.KillSwitch))
		fmt.Fprintf(w, "DNS protection:\t%s\n", yesNo(p.DNSProtection))
		if p.SplitTunnel != "" && p.SplitTunnel != "off" {
			fmt.Fprintf(w, "Split tunnel:\t%s\n", p.SplitTunnel)
		}
		if p.OwnedByAnotherUser {
			fmt.Fprintln(w, "Owner:\tanother account of this computer")
		}
	}
	fmt.Fprintf(w, "Connect at startup:\t%s\n", yesNo(status.AutoConnect))
	return nil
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
	me, err := client.Me(ctx)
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
	client, err := a.apiClient(ctx, true)
	if err != nil {
		return err
	}
	if len(args) == 2 && args[0] == "remove" {
		current, _, _ := a.readKey(ctx, "current_device_id")
		if args[1] == current {
			return fmt.Errorf("this is the current device; use `fuzevpn logout` or remove it from another device")
		}
		if err := client.RevokeDevice(ctx, args[1]); err != nil {
			return err
		}
		fmt.Fprintln(a.Out, "Device removed. The revocation reaches the server within a few moments.")
		return nil
	}
	if len(args) != 0 {
		return fmt.Errorf("usage: fuzevpn devices [remove DEVICE_ID]")
	}
	list, err := client.Devices(ctx)
	if err != nil {
		return err
	}
	current, _, _ := a.readKey(ctx, "current_device_id")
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
		AutoConnect bool `json:"autoConnect"`
	}
	_ = a.daemon.Call(ctx, "system", "status", nil, &status)
	w := tabwriter.NewWriter(a.Out, 0, 4, 2, ' ', 0)
	defer w.Flush()
	fmt.Fprintf(w, "killswitch\t%s\n", yesNo(sec.KillSwitch))
	fmt.Fprintf(w, "dns-protection\t%s\n", yesNo(sec.DNSProtection))
	fmt.Fprintf(w, "webrtc-protection\t%s\n", yesNo(sec.WebRTCProtection))
	fmt.Fprintf(w, "auto-reconnect\t%s\n", yesNo(sec.AutoReconnect))
	fmt.Fprintf(w, "protocol\t%s\n", a.protocolPreference(ctx))
	fmt.Fprintf(w, "autoconnect\t%s\n", yesNo(status.AutoConnect))
	fmt.Fprintf(w, "split-tunnel\t%s\n", yesNo(split.Enabled))
	fmt.Fprintf(w, "split-mode\t%s\n", split.Mode)
	fmt.Fprintf(w, "lan\t%s\n", yesNo(split.LAN))
	fmt.Fprintf(w, "excluded\t%s\n", strings.Join(split.Exclude, ", "))
	fmt.Fprintf(w, "included\t%s\n", strings.Join(split.Include, ", "))
	return nil
}

func (a *App) set(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: fuzevpn set SETTING VALUE (see fuzevpn help)")
	}
	name, value := args[0], args[1]
	switch name {
	case "killswitch", "kill-switch", "dns-protection", "webrtc-protection", "auto-reconnect":
		enabled, err := onOff(value)
		if err != nil {
			return err
		}
		sec, err := a.security(ctx)
		if err != nil {
			return err
		}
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
		if err := a.writeKey(ctx, "security_settings", sec.encode()); err != nil {
			return err
		}
	case "protocol":
		if value != "auto" && value != "wireguard" && value != "openvpn" {
			return fmt.Errorf("protocol is auto, wireguard or openvpn")
		}
		if err := a.writeKey(ctx, "vpn_protocol", value); err != nil {
			return err
		}
	case "autoconnect":
		enabled, err := onOff(value)
		if err != nil {
			return err
		}
		if err := a.daemon.Call(ctx, "system", "setAutoConnect", map[string]bool{"enabled": enabled}, nil); err != nil {
			return err
		}
	case "lan", "split-tunnel", "split-mode":
		split, err := a.splitTunnel(ctx)
		if err != nil {
			return err
		}
		switch name {
		case "lan":
			if split.LAN, err = onOff(value); err != nil {
				return err
			}
			if split.LAN {
				split.Enabled = true
				split.Mode = "exclude"
			}
		case "split-tunnel":
			if split.Enabled, err = onOff(value); err != nil {
				return err
			}
		case "split-mode":
			if value != "exclude" && value != "include" {
				return fmt.Errorf("split-mode is exclude or include")
			}
			split.Mode = value
		}
		if err := a.saveSplit(ctx, split); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown setting %q (see fuzevpn help)", name)
	}
	fmt.Fprintf(a.Out, "%s set to %s. It applies to the next connection.\n", name, value)
	return nil
}

func (a *App) saveSplit(ctx context.Context, split splitTunnel) error {
	encoded, err := jsonMarshal(split)
	if err != nil {
		return err
	}
	return a.writeKey(ctx, "split_tunnel_settings", encoded)
}

func (a *App) split(ctx context.Context, args []string) error {
	if len(args) != 2 || (args[0] != "add" && args[0] != "remove") {
		return fmt.Errorf("usage: fuzevpn split add|remove RANGE")
	}
	prefix, err := parseSplitRange(args[1])
	if err != nil {
		return err
	}
	split, err := a.splitTunnel(ctx)
	if err != nil {
		return err
	}
	list := &split.Exclude
	if split.Mode == "include" {
		list = &split.Include
	}
	switch args[0] {
	case "add":
		for _, existing := range *list {
			if existing == prefix {
				return fmt.Errorf("%s is already in the list", prefix)
			}
		}
		if len(*list) >= 16 {
			return fmt.Errorf("the list is limited to 16 ranges")
		}
		*list = append(*list, prefix)
	case "remove":
		kept := []string{}
		for _, existing := range *list {
			if existing != prefix {
				kept = append(kept, existing)
			}
		}
		*list = kept
	}
	if err := a.saveSplit(ctx, split); err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Split-tunnel %s list: %s\n", split.Mode, strings.Join(*list, ", "))
	if !split.Enabled {
		fmt.Fprintln(a.Out, "Split tunneling is off; enable it with: fuzevpn set split-tunnel on")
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
