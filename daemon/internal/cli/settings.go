// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/prefs"
)

func onOff(value string) (bool, error) {
	switch strings.ToLower(value) {
	case "on", "true", "yes", "1", "enable", "enabled":
		return true, nil
	case "off", "false", "no", "0", "disable", "disabled":
		return false, nil
	}
	return false, &usageError{message: fmt.Sprintf("expected on or off, got %q", value)}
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
	var kept func(*protectionState) bool
	switch name {
	case "autoconnect":
		return a.setAutoConnect(ctx, value)
	case "protocol":
		// The shared preference may name a protocol only the app supports.
		if !knownProtocol(value) {
			return &usageError{message: errUnknownProtocol.Error()}
		}
		if err := a.writeKey(ctx, "vpn_protocol", value); err != nil {
			return err
		}
		if validateConnectProtocol(value) != nil {
			effect = "Only the FuzeVPN app can use it: fuzevpn connect will refuse it. " + otherProtocol
		}
	case "lan", "split-tunnel", "split-mode":
		split, changed, err := a.setSplitOption(ctx, name, value)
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
		var err error
		kept, err = a.setSecurityOption(ctx, name, value)
		if err != nil {
			return err
		}
	}
	if a.keptInForce(ctx, kept) {
		effect = afterDisconnect
	}
	fmt.Fprintf(a.Out, "%s set to %s. %s\n", name, value, effect)
	a.noteRootSettings()
	return nil
}

// Pair each saved flag with the live protection that can delay turning it
// off. Auto-reconnect never needs a status request.
func (a *App) setSecurityOption(ctx context.Context, name, value string) (func(*protectionState) bool, error) {
	var edit func(*prefs.Security)
	var kept func(*protectionState) bool
	enabled, err := onOff(value)
	switch name {
	case "killswitch", "kill-switch":
		edit = func(s *prefs.Security) { s.KillSwitch = enabled }
		kept = func(p *protectionState) bool { return p.inForce(p.KillSwitch) }
	case "dns-protection":
		edit = func(s *prefs.Security) { s.DNSProtection = enabled }
		kept = func(p *protectionState) bool { return p.inForce(p.DNSProtection) }
	case "webrtc-protection":
		edit = func(s *prefs.Security) { s.WebRTCProtection = enabled }
		kept = func(p *protectionState) bool { return p.inForce(p.WebRTCProtection) }
	case "auto-reconnect":
		edit = func(s *prefs.Security) { s.AutoReconnect = enabled }
	default:
		return nil, &usageError{message: fmt.Sprintf("unknown setting %q (see fuzevpn help)", name)}
	}
	if err != nil {
		return nil, err
	}
	if enabled {
		kept = nil
	}
	return kept, a.updateSecurity(ctx, edit)
}

func (a *App) setAutoConnect(ctx context.Context, value string) error {
	enabled, err := onOff(value)
	if err != nil {
		return err
	}
	if err := a.daemon.Call(ctx, "system", "setAutoConnect", map[string]bool{"enabled": enabled}, nil); err != nil {
		return err
	}
	// One account at a time has it. Only root can replace or remove
	// another account's choice.
	state := yesNo(enabled)
	switch {
	case a.root && enabled:
		state = "on for the root account, and no longer for any other account"
	case a.root:
		state = "off, whichever account had turned it on"
	}
	fmt.Fprintf(a.Out, "Connect at computer startup: %s. Setting saved.\n", state)
	return nil
}

func (a *App) setSplitOption(ctx context.Context, name, value string) (prefs.Split, bool, error) {
	if name == "split-mode" {
		if value != "exclude" && value != "include" {
			return prefs.Split{}, false, &usageError{message: "split-mode is exclude or include"}
		}
		return a.updateSplit(ctx, func(split *prefs.Split) error {
			split.Mode = value
			return nil
		})
	}
	enabled, err := onOff(value)
	if err != nil {
		return prefs.Split{}, false, err
	}
	return a.updateSplit(ctx, func(split *prefs.Split) error {
		if name == "lan" {
			split.LAN = enabled
		} else {
			split.Enabled = enabled
		}
		return nil
	})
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
