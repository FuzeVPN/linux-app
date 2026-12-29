// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/prefs"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

type storeArgs struct {
	Key      string          `json:"key"`
	Value    json.RawMessage `json:"value"`
	Expected json.RawMessage `json:"expected"`
}

func (e *Engine) handleStore(ctx context.Context, caller ipc.Caller, req ipc.Request) (any, *ipc.Error) {
	var args storeArgs
	if !decode(req.Args, &args) {
		return nil, ipc.Errorf("invalid_argument", "missing key")
	}
	// Identity operations check the binding under mu. A newer binding must
	// not slip between that check and the operation, even from an older
	// client using unconditional write or delete. Other keys stay independent.
	if args.Key == "current_device_id" && (req.Method == "write" || req.Method == "delete" || req.Method == "compareAndSet") {
		if req.Method == "compareAndSet" {
			guarded, err := e.guardContinuation(ctx, caller, req.Args)
			if err != nil {
				return nil, err
			}
			ctx = guarded
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if err := e.checkContinuation(ctx); err != nil {
			return nil, err
		}
	}
	failure := func(err error) *ipc.Error {
		switch {
		case errors.Is(err, vault.ErrProfileBinding):
			return errCancelled
		case errors.Is(err, vault.ErrKeyNotAllowed):
			return ipc.Errorf("invalid_argument", "key not allowed")
		case errors.Is(err, vault.ErrValueTooLarge):
			return ipc.Errorf("invalid_argument", "invalid value")
		}
		return &ipc.Error{Code: "storage_failure", Message: "The protected store is unavailable."}
	}
	switch req.Method {
	case "read":
		value, ok, err := e.store.Read(caller.UID, args.Key)
		if err != nil {
			return nil, failure(err)
		}
		if !ok {
			return nil, nil
		}
		return value, nil
	case "write":
		var value *string
		if !decode(args.Value, &value) || value == nil {
			return nil, ipc.Errorf("invalid_argument", "missing value")
		}
		if err := e.store.Write(caller.UID, args.Key, *value); err != nil {
			return nil, failure(err)
		}
		e.preferenceChanged(caller, args.Key)
		return nil, nil
	case "compareAndSet":
		switch args.Key {
		case prefs.SecurityKey, prefs.SplitKey, "current_device_id", "selected_location":
		default:
			return nil, ipc.Errorf("invalid_argument", "key not supported for conditional writes")
		}
		// Both fields are mandatory. JSON null means absence and is distinct
		// from a missing argument or a stored empty string. Only the device
		// binding can be removed this way, and a selected location that is
		// still the expected one: a client takes back the location it wrote
		// for an attempt the API refused, when there was none before.
		var expected, value *string
		if !decode(args.Expected, &expected) || !decode(args.Value, &value) {
			return nil, ipc.Errorf("invalid_argument", "invalid expected value or replacement")
		}
		if value == nil && args.Key != "current_device_id" && (args.Key != "selected_location" || expected == nil) {
			return nil, ipc.Errorf("invalid_argument", "invalid expected value or replacement")
		}
		saved, err := e.store.CompareAndSet(caller.UID, args.Key, expected, value)
		if err != nil {
			return nil, failure(err)
		}
		if saved {
			e.preferenceChanged(caller, args.Key)
		}
		return saved, nil
	case "delete":
		if err := e.store.Delete(caller.UID, args.Key); err != nil {
			return nil, failure(err)
		}
		e.preferenceChanged(caller, args.Key)
		return nil, nil
	}
	return nil, ipc.Errorf("not_implemented", "unknown method")
}

// sharedPreferences are the keys of the per-account store that hold a choice
// both clients show and either may change: the settings and the selected
// location. Sessions, device bindings, cached profiles and the state of a
// migration are not preferences, nor is what only the window uses (theme,
// language).
var sharedPreferences = map[string]bool{
	"selected_location":      true,
	"vpn_protocol":           true,
	"kill_switch":            true,
	"dns_protection":         true,
	"ipv6_protection":        true,
	"automatic_reconnect":    true,
	"security_settings":      true,
	"split_tunnel_settings":  true,
	"auto_connect_on_launch": true,
	"favorite_locations":     true,
	"recent_locations":       true,
}

// preferenceChanged tells the other clients of the account of caller that it
// wrote or removed a shared preference (preferencesChanged): the window
// shows a setting changed from the command line at once, not at its next
// action. The clients of another account never receive it.
func (e *Engine) preferenceChanged(caller ipc.Caller, key string) {
	if sharedPreferences[key] {
		e.events.publishPrivate("preferencesChanged", caller)
	}
}

type autoConnectArgs struct {
	Enabled *bool `json:"enabled"`
}

func (e *Engine) handleSystem(ctx context.Context, caller ipc.Caller, req ipc.Request) (any, *ipc.Error) {
	switch req.Method {
	case "hello":
		return e.hello(), nil
	case "status":
		var args struct {
			TrackStop      bool `json:"trackStop"`
			GenerationOnly bool `json:"generationOnly"`
		}
		// A client that does not arm a protection can still follow stops
		// during enrollment. Capture the generation before reading status.
		if !decode(req.Args, &args) || !args.TrackStop {
			return e.status(ctx, caller), nil
		}
		generation := e.stopGeneration(caller.UID)
		if args.GenerationOnly {
			// A continuation check between API requests needs neither
			// a new traffic sample nor a settings read.
			e.attemptRequest(caller)()
			return map[string]any{"stopGeneration": generation}, nil
		}
		result := e.status(ctx, caller)
		result["stopGeneration"] = generation
		result["trackedDisconnect"] = true
		return result, nil
	case "waitEvent":
		// The arguments are optional: without them, or when they do not
		// decode, the call waits for the next event as before.
		var args waitEventArgs
		if !decode(req.Args, &args) {
			args = waitEventArgs{}
		}
		return e.events.waitEvent(ctx, caller, args, 55*time.Second), nil
	case "setAutoConnect":
		var args autoConnectArgs
		if !decode(req.Args, &args) || args.Enabled == nil {
			return nil, ipc.Errorf("invalid_argument", "enabled must be a boolean")
		}
		return nil, e.setAutoConnect(ctx, caller, *args.Enabled)
	case "forgetAccount":
		return nil, e.forgetAccount(caller)
	case "automaticNetwork":
		return e.handleAutomaticNetwork(ctx, caller, req)
	case "localDiagnostics":
		return e.localDiagnostics(ctx, caller), nil
	case "connectivity":
		// Any account may ask, without the engine lock: the clients tell
		// "no Internet connection" from "the FuzeVPN API is blocked" when
		// an API request fails. The probe is shared and cached, and its
		// packets are marked, so it answers under any protection.
		return map[string]any{"state": string(checkConnectivity(ctx, e.cfg.Mark))}, nil
	}
	return nil, ipc.Errorf("not_implemented", "unknown method")
}

func osRelease() map[string]string {
	result := map[string]string{}
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return result
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		switch key {
		case "ID", "VERSION_ID", "PRETTY_NAME":
			result[strings.ToLower(key)] = strings.Trim(value, `"'`)
		}
	}
	return result
}

func kernelRelease() string {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func moduleLoaded(names ...string) bool {
	for _, name := range names {
		if _, err := os.Stat("/sys/module/" + strings.ReplaceAll(name, "-", "_")); err == nil {
			return true
		}
	}
	return false
}

// hello describes the daemon and the capabilities of this system.
func (e *Engine) hello() map[string]any {
	major, minor, patch, dcoBuild, err := ovpn.CachedVersion()
	openvpn := map[string]any{"installed": err == nil}
	if err == nil {
		openvpn["version"] = strings.Join([]string{strconv.Itoa(major), strconv.Itoa(minor), strconv.Itoa(patch)}, ".")
		openvpn["supported"] = major > 2 || major == 2 && minor >= 5
		openvpn["dcoBuild"] = dcoBuild
	}
	openvpn["dcoModuleLoaded"] = moduleLoaded("ovpn", "ovpn-dco-v2", "ovpn-dco")
	return map[string]any{
		"version": e.cfg.Version,
		// What a client must know before it relies on it, because an earlier
		// version would ignore the argument.
		"features": []string{"disconnectOwnOnly"},
		"protocol": ipc.ProtocolVersion,
		"kernel":   kernelRelease(),
		"os":       osRelease(),
		"wireguard": map[string]any{
			"kernelModule": moduleLoaded("wireguard"),
		},
		"openvpn":   openvpn,
		"firewall":  map[string]any{"nftables": firewall.Available()},
		"stealth":   stealthHello(),
		"amneziawg": amneziaHello(),
	}
}

// status summarizes the engine for the command line client. The protection
// part comes from the same view as networkProtectionStatus.
func (e *Engine) status(ctx context.Context, caller ipc.Caller) map[string]any {
	view, protected := e.viewProtection(caller)
	current := e.currentTunnel()
	result := map[string]any{
		"protection": nil,
		"tunnel":     nil,
		// null is distinct from an explicitly disabled boot connection.
		"autoConnect": nil,
		// Whether the connection at startup the caller enabled still has a
		// configuration it can use; null when it is not enabled.
		"autoConnectReady": nil,
		// No protection, but its table is still installed (contract C9).
		"releasePending": e.releasePending(),
		// The resolver configuration of the system could not be put back
		// after a tunnel: names may not resolve. The watchdog tries again.
		"resolverPending": e.dns.RestorePending(),
		// The kill switch restored at this start of the service was not in
		// place when it started (Restore): the traffic was not blocked
		// between the start of the network and that of the service.
		"killSwitchGapAtStart": e.killSwitchGap.Load(),
		// The service is bringing the connection of the caller back by
		// itself (connection at startup, resumption after a restart,
		// recovery of a lost tunnel).
		"reconnecting": e.reconnecting(caller),
		// A tunnel went away without a request and no connection replaced
		// it yet. Told to the account that holds the protection only.
		"connectionLost": false,
		// The caller was disconnected on purpose since the computer started,
		// and no client connected since.
		"stopped": e.stopped.Load().concerns(caller.UID),
		// Another process is preparing a connection under the protection in
		// force. False for a protection a command left behind, or one whose
		// attempt failed.
		"preparing": false,
		// Without a connected tunnel, reconnect would replay the connection
		// the caller still wants under the protection in force.
		"resumable": false,
	}
	if s, err := e.readSettings(); err == nil {
		enabled := s.autoConnectEnabledFor(caller.UID)
		result["autoConnect"] = enabled
		if enabled {
			result["autoConnectReady"] = e.autoConnectReady(caller.UID)
		}
	}
	if protected {
		result["protection"] = map[string]any{
			"protocol":           string(view.protocol),
			"phase":              string(view.phase),
			"killSwitch":         view.blocking().KillSwitch,
			"dnsProtection":      view.blocking().DNSProtection,
			"webRtcProtection":   view.blocking().WebRTCProtection,
			"splitTunnel":        string(view.options.splitMode()),
			"ownedByAnotherUser": view.ownedByAnotherUser,
			"ownerAway":          view.ownerAway,
			"enforced":           view.enforced,
		}
		if !view.ownedByAnotherUser {
			result["connectionLost"] = current.lost
			result["preparing"] = e.preparing(caller)
			result["resumable"] = !current.connected() && e.resumable(caller, view.protocol)
		}
	}
	if current.protocol == "" {
		return result
	}
	tunnel := map[string]any{"protocol": string(current.protocol), "connected": current.connected()}
	if current.reason != "" {
		// Why the tunnel is not connected (tunnel_state.go).
		tunnel["reason"] = current.reason
	}
	if current.detoured {
		// Another program takes the traffic: only the user can stop it.
		tunnel["detoured"] = true
	}
	if current.protocol == WireGuard {
		tunnel["interface"], tunnel["transport"] = wg.InterfaceName, current.transport
		if traffic := e.wireGuardTraffic(caller); traffic != nil {
			tunnel["traffic"] = traffic
		}
	} else {
		tunnel["interface"], tunnel["dco"], tunnel["state"] = ovpn.InterfaceName, current.dco, current.openVPN.State()
		if traffic := e.openVPNTraffic(caller); traffic != nil {
			tunnel["traffic"] = traffic
		}
		if at := current.openVPN.ConnectedAt(); !at.IsZero() {
			tunnel["connectedSince"] = at.UTC().Format(time.RFC3339)
		}
	}
	result["tunnel"] = tunnel
	return result
}

// localDiagnostics returns non-sensitive facts for a support report: no key,
// address, certificate or account identifier. Any account may call it, so it
// reads the cached table state (kept by every apply and by the watchdog)
// instead of running nft as root on each request.
func (e *Engine) localDiagnostics(ctx context.Context, caller ipc.Caller) map[string]any {
	result := e.hello()
	result["status"] = e.status(ctx, caller)
	result["firewallTablePresent"] = e.fwPresent.Load()
	result["dnsMode"] = e.dns.Mode()
	result["wireguardInterface"] = netconf.LinkExists(wg.InterfaceName)
	result["openvpnInterfaceKind"] = netconf.LinkKind(ovpn.InterfaceName)
	return result
}
