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
	Enabled bool `json:"enabled"`
}

func (e *Engine) handleSystem(ctx context.Context, caller ipc.Caller, req ipc.Request) (any, *ipc.Error) {
	switch req.Method {
	case "hello":
		return e.hello(), nil
	case "status":
		return e.status(ctx, caller), nil
	case "waitEvent":
		wait, cancel := context.WithTimeout(ctx, 55*time.Second)
		defer cancel()
		return map[string]any{"event": e.events.wait(wait)}, nil
	case "setAutoConnect":
		var args autoConnectArgs
		if !decode(req.Args, &args) {
			return nil, ipc.Errorf("invalid_argument", "missing value")
		}
		return nil, e.setAutoConnect(caller, args.Enabled)
	case "localDiagnostics":
		return e.localDiagnostics(ctx, caller), nil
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
		"openvpn":  openvpn,
		"firewall": map[string]any{"nftables": firewall.Available()},
	}
}

// status summarizes the engine for the command line client.
func (e *Engine) status(ctx context.Context, caller ipc.Caller) map[string]any {
	e.state.RLock()
	var p *protection
	if e.prot != nil {
		copied := *e.prot
		p = &copied
	}
	wgUp := e.wgTunnel != nil
	ovpnProc := e.ovpnProc
	dco := e.ovpnDCO
	e.state.RUnlock()
	result := map[string]any{
		"protection":  nil,
		"tunnel":      nil,
		"autoConnect": e.autoConnectEnabledFor(caller.UID),
	}
	if p != nil {
		result["protection"] = map[string]any{
			"protocol":           string(p.Protocol),
			"phase":              string(p.Phase),
			"killSwitch":         p.Options.KillSwitch,
			"dnsProtection":      p.Options.DNSProtection,
			"webRtcProtection":   p.Options.WebRTCProtection,
			"splitTunnel":        string(p.Options.splitMode()),
			"ownedByAnotherUser": p.Owner != caller.UID && !caller.IsRoot(),
		}
	}
	switch {
	case wgUp:
		tunnel := map[string]any{"protocol": "wireguard", "interface": wg.InterfaceName, "connected": e.wireGuardConnected()}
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
// address, certificate or account identifier.
func (e *Engine) localDiagnostics(ctx context.Context, caller ipc.Caller) map[string]any {
	present, fwErr := firewall.Present(ctx)
	result := e.hello()
	result["status"] = e.status(ctx, caller)
	result["firewallTablePresent"] = present && fwErr == nil
	result["dnsMode"] = e.dns.Mode()
	result["wireguardInterface"] = netconf.LinkExists(wg.InterfaceName)
	result["openvpnInterfaceKind"] = netconf.LinkKind(ovpn.InterfaceName)
	return result
}
