// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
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

func (a *App) splitTunnel(ctx context.Context) (splitTunnel, error) {
	s := splitTunnel{Version: 1, Mode: "exclude", Exclude: []string{}, Include: []string{}}
	raw, ok, err := a.readKey(ctx, "split_tunnel_settings")
	if err != nil || !ok {
		return s, err
	}
	if json.Unmarshal([]byte(raw), &s) != nil || s.Version != 1 {
		return splitTunnel{Version: 1, Mode: "exclude", Exclude: []string{}, Include: []string{}}, nil
	}
	if s.Exclude == nil {
		s.Exclude = []string{}
	}
	if s.Include == nil {
		s.Include = []string{}
	}
	return s, nil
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

// protocolPreference returns "auto", "wireguard", "openvpn", "stealth" or
// "amneziawg". Like the interface, anything else means WireGuard.
// "stealth" and "amneziawg" are kept, so a choice made in the interface is
// never turned into a plain WireGuard connection here (the command line
// refuses them, see errStealthUnsupported and errAmneziaWGUnsupported).
func (a *App) protocolPreference(ctx context.Context) string {
	raw, _, _ := a.readKey(ctx, "vpn_protocol")
	switch raw {
	case "openvpn", "auto", "stealth", "amneziawg":
		return raw
	}
	return "wireguard"
}

var errNotLoggedIn = &ipc.Error{Code: "not_logged_in", Message: "Not signed in. Run: fuzevpn login"}
