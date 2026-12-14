// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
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
	if hasServiceCode(err, "not_implemented") {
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
// renewal failure keeps the token in use.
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
		if current, _ := a.settleSession(ctx, ""); current != "" {
			token = current
		}
	}
	return token, nil
}

// security mirrors SecuritySettings of the interface ("v3|ks|dns|webrtc|ar").
type security struct {
	KillSwitch       bool
	DNSProtection    bool
	WebRTCProtection bool
	AutoReconnect    bool
}

var secureDefaults = security{true, true, true, true}

func parseSecurity(value string) (security, bool) {
	parts := strings.Split(value, "|")
	flag := func(s string) (bool, bool) {
		switch s {
		case "1":
			return true, true
		case "0":
			return false, true
		}
		return false, false
	}
	read := func(indexes ...int) ([]bool, bool) {
		var values []bool
		for _, i := range indexes {
			v, ok := flag(parts[i])
			if !ok {
				return nil, false
			}
			values = append(values, v)
		}
		return values, true
	}
	switch {
	case len(parts) == 5 && parts[0] == "v3":
		v, ok := read(1, 2, 3, 4)
		if !ok {
			return security{}, false
		}
		return security{v[0], v[1], v[2], v[3]}, true
	case len(parts) == 6 && parts[0] == "v2":
		v, ok := read(1, 2, 4, 5)
		if !ok {
			return security{}, false
		}
		return security{v[0], v[1], v[2], v[3]}, true
	case len(parts) == 5 && parts[0] == "v1":
		v, ok := read(1, 2, 4)
		if !ok {
			return security{}, false
		}
		return security{v[0], v[1], true, v[2]}, true
	}
	return security{}, false
}

func (s security) encode() string {
	b := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	return fmt.Sprintf("v3|%s|%s|%s|%s", b(s.KillSwitch), b(s.DNSProtection), b(s.WebRTCProtection), b(s.AutoReconnect))
}

func (a *App) security(ctx context.Context) (security, error) {
	raw, ok, err := a.readKey(ctx, "security_settings")
	if err != nil {
		return security{}, err
	}
	if !ok {
		return secureDefaults, nil
	}
	s, valid := parseSecurity(raw)
	if !valid {
		// Never weaken an unreadable record.
		return secureDefaults, nil
	}
	return s, nil
}

// splitTunnel mirrors SplitTunnelSettings of the interface.
type splitTunnel struct {
	Version int      `json:"v"`
	Enabled bool     `json:"enabled"`
	Mode    string   `json:"mode"`
	Exclude []string `json:"exclude"`
	Include []string `json:"include"`
	LAN     bool     `json:"lan"`
}

const splitKey = "split_tunnel_settings"

func defaultSplit() splitTunnel {
	return splitTunnel{Version: 1, Mode: "exclude", Exclude: []string{}, Include: []string{}}
}

func (a *App) splitTunnel(ctx context.Context) (splitTunnel, error) {
	split, _, err := a.readSplit(ctx)
	return split, err
}

// Only an absent key means the defaults. An older client must not replace a
// newer or unreadable record when the user changes just one setting.
func (a *App) readSplit(ctx context.Context) (splitTunnel, *string, error) {
	raw, ok, err := a.readKey(ctx, splitKey)
	if err != nil || !ok {
		return defaultSplit(), nil, err
	}
	var saved struct {
		Version int      `json:"v"`
		Enabled *bool    `json:"enabled"`
		Mode    string   `json:"mode"`
		Exclude []string `json:"exclude"`
		Include []string `json:"include"`
		LAN     *bool    `json:"lan"`
	}
	invalid := errors.New("unreadable split-tunnel settings. Update FuzeVPN or explicitly clear both lists with fuzevpn split reset --confirm")
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if !json.Valid([]byte(raw)) || decoder.Decode(&saved) != nil || saved.Version != 1 ||
		saved.Enabled == nil || saved.LAN == nil || (saved.Mode != "exclude" && saved.Mode != "include") {
		return splitTunnel{}, nil, invalid
	}
	for _, list := range [][]string{saved.Exclude, saved.Include} {
		if list == nil || len(list) > 16 {
			return splitTunnel{}, nil, invalid
		}
		seen := make(map[string]bool)
		for i, entry := range list {
			prefix, err := parseSplitRange(entry)
			if err != nil || seen[prefix] {
				return splitTunnel{}, nil, invalid
			}
			seen[prefix] = true
			list[i] = prefix
		}
	}
	return splitTunnel{
		Version: saved.Version, Enabled: *saved.Enabled, Mode: saved.Mode,
		Exclude: saved.Exclude, Include: saved.Include, LAN: *saved.LAN,
	}, &raw, nil
}

var errSplitConflict = errors.New("split-tunnel settings changed concurrently. Check fuzevpn settings and try again")

func (a *App) saveSplit(ctx context.Context, expected *string, split splitTunnel) (bool, error) {
	encoded, err := jsonMarshal(split)
	if err != nil {
		return false, err
	}
	return a.compareAndSet(ctx, splitKey, expected, &encoded)
}

// On contention, replay the user's edit against the newly saved record.
// Bound retries so a busy writer cannot keep the command running forever.
func (a *App) updateSplit(ctx context.Context, edit func(*splitTunnel) error) (splitTunnel, error) {
	for range 4 {
		split, expected, err := a.readSplit(ctx)
		if err != nil {
			return splitTunnel{}, err
		}
		if err := edit(&split); err != nil {
			return splitTunnel{}, err
		}
		if saved, err := a.saveSplit(ctx, expected, split); saved || err != nil {
			return split, err
		}
	}
	return splitTunnel{}, errSplitConflict
}

func (s splitTunnel) effectiveMode() string {
	if !s.Enabled {
		return "off"
	}
	if s.Mode == "include" {
		if len(s.Include) > 0 {
			return "include"
		}
		return "off"
	}
	if len(s.Exclude) > 0 || s.LAN {
		return "exclude"
	}
	return "off"
}

// protectionArgs are the options sent with prepare and connect calls, in the
// same form as the interface's channel arguments.
func protectionArgs(sec security, split splitTunnel) map[string]any {
	args := map[string]any{
		"killSwitch":       sec.KillSwitch,
		"dnsProtection":    sec.DNSProtection,
		"webRtcProtection": sec.WebRTCProtection,
		// Read by the service with a connection: whether it brings the
		// tunnel back by itself once it is lost.
		"autoReconnect": sec.AutoReconnect,
	}
	switch mode := split.effectiveMode(); mode {
	case "exclude":
		args["splitTunnelMode"] = mode
		args["splitTunnelRoutes"] = split.Exclude
		args["splitTunnelLan"] = split.LAN
	case "include":
		args["splitTunnelMode"] = mode
		args["splitTunnelRoutes"] = split.Include
		args["splitTunnelLan"] = false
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
	switch raw {
	case "wireguard", "openvpn", "auto", "stealth", "amneziawg":
		return raw, nil
	}
	return "", fmt.Errorf("unknown saved protocol. Choose one with fuzevpn set protocol")
}

var errNotLoggedIn = &ipc.Error{Code: "not_logged_in", Message: "Not signed in. Run: fuzevpn login"}
