// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/prefs"
)

// The command line tool and the graphical interface share the per-account
// store of the service, with the same keys and formats, so a session or a
// setting chosen in one is used by the other.

func (a *App) readKey(ctx context.Context, key string) (string, bool, error) {
	var value *string
	if err := a.daemon.Call(ctx, "store", "read", map[string]string{"key": key}, &value); err != nil {
		return "", false, err
	}
	if value == nil {
		return "", false, nil
	}
	return *value, true, nil
}

func (a *App) writeKey(ctx context.Context, key, value string) error {
	return a.daemon.Call(ctx, "store", "write", map[string]string{"key": key, "value": value}, nil)
}

// A nil expected value means the key must still be absent. A nil next
// value removes the device binding. Never fall back to a blind write when
// talking to an older daemon.
func (a *App) compareAndSet(ctx context.Context, key string, expected, value *string) (bool, error) {
	var saved *bool
	args := map[string]any{
		"key": key, "expected": expected, "value": value,
	}
	if key == "current_device_id" && a.enrollment.generation != "" {
		args["stopGeneration"] = a.enrollment.generation
	}
	err := a.daemon.Call(ctx, "store", "compareAndSet", args, &saved)
	// Older services know the conditional write, but not for this record.
	if hasServiceCode(err, "not_implemented") || key == prefs.SecurityKey && hasServiceCode(err, "invalid_argument") {
		return false, fmt.Errorf("update and restart the FuzeVPN service before changing this setting")
	}
	if err != nil {
		return false, err
	}
	if saved == nil {
		return false, ipc.Errorf("broker_protocol_error", "the service did not confirm the change")
	}
	return *saved, nil
}

func (a *App) deleteKey(ctx context.Context, key string) error {
	return a.daemon.Call(ctx, "store", "delete", map[string]string{"key": key}, nil)
}

// sessionToken returns the stored access token: the renewable session of the
// interface when present, renewed first when it is due or a request is
// pending (see session.go), otherwise the classic session. A temporary
// renewal failure keeps the token in use; a session that was ended or
// replaced during the renewal does not.
func (a *App) sessionToken(ctx context.Context) (string, error) {
	session, ok, err := a.readRenewable(ctx)
	if err != nil {
		return "", err
	}
	if !ok {
		return a.classicToken(ctx)
	}
	token := session.accessToken()
	if isAPIToken(token) {
		current, err := a.settleSession(ctx, "")
		switch {
		case errors.Is(err, errSessionReplaced), errors.Is(err, errNotLoggedIn):
			return "", err
		case current != "":
			token = current
		}
	}
	return token, nil
}

// requireSession fails when no session is stored. It sends nothing.
func (a *App) requireSession(ctx context.Context) error {
	if _, ok, err := a.readRenewable(ctx); ok || err != nil {
		return err
	}
	_, err := a.classicToken(ctx)
	return err
}

// readSecurity returns the saved security settings with the text they were
// read from (nil when there is none). Of an unreadable record nothing is
// used: every protection counts as on, and readable is false.
func (a *App) readSecurity(ctx context.Context) (sec prefs.Security, raw *string, readable bool, err error) {
	text, ok, err := a.readKey(ctx, prefs.SecurityKey)
	if err != nil || !ok {
		return prefs.SecureDefaults, nil, err == nil, err
	}
	sec, readable = prefs.ParseSecurity(text)
	if !readable {
		sec = prefs.SecureDefaults
	}
	return sec, &text, readable, nil
}

// security is readSecurity for a command that shows or applies the settings:
// it says when they are not the ones the user saved.
func (a *App) security(ctx context.Context) (prefs.Security, error) {
	sec, _, readable, err := a.readSecurity(ctx)
	if err == nil && !readable {
		fmt.Fprintln(a.Err, "The saved security settings are unreadable. All protections stay on until you change one of them.")
	}
	return sec, err
}

var errSecurityConflict = errors.New("security settings changed concurrently. Check fuzevpn settings and try again")

// updateSecurity changes only what edit changes, in the record as it is at
// that moment: a change another client makes meanwhile is kept. The first
// change of an unreadable record replaces it.
func (a *App) updateSecurity(ctx context.Context, edit func(*prefs.Security)) error {
	for range 4 {
		sec, expected, _, err := a.readSecurity(ctx)
		if err != nil {
			return err
		}
		edit(&sec)
		encoded := sec.Encode()
		if saved, err := a.compareAndSet(ctx, prefs.SecurityKey, expected, &encoded); saved || err != nil {
			return err
		}
	}
	return errSecurityConflict
}

func (a *App) splitTunnel(ctx context.Context) (prefs.Split, error) {
	split, _, err := a.readSplit(ctx)
	return split, err
}

// Only an absent key means the defaults. An older client must not replace a
// newer or unreadable record when the user changes just one setting.
func (a *App) readSplit(ctx context.Context) (prefs.Split, *string, error) {
	raw, ok, err := a.readKey(ctx, prefs.SplitKey)
	if err != nil || !ok {
		return prefs.DefaultSplit(), nil, err
	}
	split, readable := prefs.ParseSplit(raw)
	if !readable {
		return prefs.Split{}, nil, errors.New("unreadable split-tunnel settings. Update FuzeVPN or explicitly clear both lists with fuzevpn split reset --confirm")
	}
	return split, &raw, nil
}

var errSplitConflict = errors.New("split-tunnel settings changed concurrently. Check fuzevpn settings and try again")

func (a *App) saveSplit(ctx context.Context, expected *string, split prefs.Split) (bool, error) {
	encoded, err := split.Encode()
	if err != nil {
		return false, err
	}
	return a.compareAndSet(ctx, prefs.SplitKey, expected, &encoded)
}

// On contention, replay the user's edit against the newly saved record.
// Bound retries so a busy writer cannot keep the command running forever.
// changed reports whether the edit changes what a tunnel does.
func (a *App) updateSplit(ctx context.Context, edit func(*prefs.Split) error) (split prefs.Split, changed bool, err error) {
	for range 4 {
		split, expected, err := a.readSplit(ctx)
		if err != nil {
			return prefs.Split{}, false, err
		}
		mode, ranges, lan := split.Effective()
		// An edit can remove a range in place, reusing the backing array.
		ranges = slices.Clone(ranges)
		if err := edit(&split); err != nil {
			return prefs.Split{}, false, err
		}
		if saved, err := a.saveSplit(ctx, expected, split); saved || err != nil {
			nextMode, nextRanges, nextLAN := split.Effective()
			changed = mode != nextMode || lan != nextLAN || !slices.Equal(ranges, nextRanges)
			return split, changed, err
		}
	}
	return prefs.Split{}, false, errSplitConflict
}

// protectionArgs are the options sent with prepare and connect calls, in the
// same form as the interface's channel arguments.
func protectionArgs(sec prefs.Security, split prefs.Split) map[string]any {
	args := map[string]any{
		"killSwitch":       sec.KillSwitch,
		"dnsProtection":    sec.DNSProtection,
		"webRtcProtection": sec.WebRTCProtection,
		// Read by the service with a connection: whether it brings the
		// tunnel back by itself once it is lost.
		"autoReconnect": sec.AutoReconnect,
	}
	if mode, ranges, lan := split.Effective(); mode != "off" {
		args["splitTunnelMode"] = mode
		args["splitTunnelRoutes"] = ranges
		args["splitTunnelLan"] = lan
	}
	return args
}

// Only a missing preference selects the default. With an unavailable store
// or an unrecognized preference, the user's choice is unknown.
func (a *App) protocolPreference(ctx context.Context) (string, error) {
	raw, found, err := a.readKey(ctx, "vpn_protocol")
	if err != nil {
		return "", err
	}
	if !found {
		return "auto", nil
	}
	if knownProtocol(raw) {
		return raw, nil
	}
	return "", fmt.Errorf("unknown saved protocol. Choose one with fuzevpn set protocol")
}

var errNotLoggedIn = &ipc.Error{Code: "not_logged_in", Message: "Not signed in. Run: fuzevpn login"}
