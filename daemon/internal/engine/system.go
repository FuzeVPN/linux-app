// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bufio"
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

type storeArgs struct {
	Key   string  `json:"key"`
	Value *string `json:"value"`
}

func (e *Engine) handleStore(caller ipc.Caller, req ipc.Request) (any, *ipc.Error) {
	var args storeArgs
	if !decode(req.Args, &args) {
		return nil, ipc.Errorf("invalid_argument", "missing key")
	}
	failure := func(err error) *ipc.Error {
		switch {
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
		if args.Value == nil {
			return nil, ipc.Errorf("invalid_argument", "missing value")
		}
		if err := e.store.Write(caller.UID, args.Key, *args.Value); err != nil {
			return nil, failure(err)
		}
		return nil, nil
	case "delete":
		if err := e.store.Delete(caller.UID, args.Key); err != nil {
			return nil, failure(err)
		}
		return nil, nil
	}
	return nil, ipc.Errorf("not_implemented", "unknown method")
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
			TrackStop bool `json:"trackStop"`
		}
		// A client that does not arm a protection can still follow stops
		// during enrollment. Capture the generation before reading status.
		if !decode(req.Args, &args) || !args.TrackStop {
			return e.status(ctx, caller), nil
		}
		generation := e.stopGeneration()
		result := e.status(ctx, caller)
		result["stopGeneration"] = generation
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
		"version":  e.cfg.Version,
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
	e.state.RLock()
	wgUp := e.wgTunnel != nil
	transport := "direct"
	if e.wgStealth != nil {
		transport = "stealth"
	} else if e.wgAmnezia {
		transport = "amneziawg"
	}
	ovpnProc := e.ovpnProc
	dco := e.ovpnDCO
	e.state.RUnlock()
	result := map[string]any{
		"protection":  nil,
		"tunnel":      nil,
		"autoConnect": e.autoConnectEnabledFor(caller.UID),
		// No protection, but its table is still installed (contract C9).
		"releasePending": e.releasePending(),
		// The kill switch restored at this start of the service was not in
		// place when it started (Restore): the traffic was not blocked
		// between the start of the network and that of the service.
		"killSwitchGapAtStart": e.killSwitchGap.Load(),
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
	}
	switch {
	case wgUp:
		tunnel := map[string]any{"protocol": "wireguard", "interface": wg.InterfaceName, "connected": e.wireGuardConnected(), "transport": transport}
		if traffic := e.wireGuardTraffic(caller); traffic != nil {
			tunnel["traffic"] = traffic
		}
		result["tunnel"] = tunnel
	case ovpnProc != nil:
		tunnel := map[string]any{"protocol": "openvpn", "interface": ovpn.InterfaceName, "connected": ovpnProc.Connected(), "dco": dco, "state": ovpnProc.State()}
		if traffic := e.openVPNTraffic(caller); traffic != nil {
			tunnel["traffic"] = traffic
		}
		if at := ovpnProc.ConnectedAt(); !at.IsZero() {
			tunnel["connectedSince"] = at.UTC().Format(time.RFC3339)
		}
		result["tunnel"] = tunnel
	}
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
