// SPDX-License-Identifier: MPL-2.0

// Package engine is the privileged core of fuzevpnd. It owns the tunnels,
// the network protection, the per-account identities and the per-account
// store, and answers the requests of the local clients.
//
// The methods and error codes mirror the native channels of the Windows
// client (com.fuzevpn/windows_wireguard, windows_openvpn and
// windows_secure_store), so the shared Flutter interface behaves the same on
// both systems.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// Config holds the fixed parameters of the daemon.
type Config struct {
	StateDir     string // /var/lib/fuzevpn
	RunDir       string // /run/fuzevpn
	APIHost      string // api.fuzevpn.com
	Version      string
	Mark         uint32
	Table        int
	RulePriority int
}

// DefaultConfig returns the production parameters.
func DefaultConfig(version string) Config {
	return Config{
		StateDir:     "/var/lib/fuzevpn",
		RunDir:       "/run/fuzevpn",
		APIHost:      "api.fuzevpn.com",
		Version:      version,
		Mark:         0x6675,
		Table:        0x6675,
		RulePriority: 5260,
	}
}

// Protocol identifies a tunnel engine.
type Protocol string

const (
	WireGuard Protocol = "wireguard"
	OpenVPN   Protocol = "openvpn"
)

// ownerAnyone marks a protection restored from an unreadable record: any
// authorized account may release it.
const ownerAnyone = ^uint32(0)

// protection is the network protection currently installed.
type protection struct {
	Owner    uint32   `json:"owner"`
	Protocol Protocol `json:"protocol"`
	Options  Options  `json:"options"`
	// Phase is not persisted as "tunnel": after a restart only the prepared
	// baseline exists.
	Phase firewall.Phase `json:"-"`
}

// Engine is the daemon core.
type Engine struct {
	cfg     Config
	vault   *vault.Vault
	store   *vault.Store
	wgIDs   identity.WireGuardStore
	ovpnIDs identity.OpenVPNStore
	dns     *netconf.DNS
	routing netconf.Routing
	events  *eventHub
	access  *accessControl

	// mu serializes every operation that changes tunnels or protection.
	mu sync.Mutex

	// fwMu serializes firewall applies.
	fwMu sync.Mutex
	// fwPresent caches whether the FuzeVPN table is installed, refreshed by
	// every apply and by the watchdog, so status polls do not run nft.
	fwPresent atomic.Bool
	// fwDirty is set when the last apply failed; the watchdog retries.
	fwDirty atomic.Bool

	// opMu guards the cancellation of the operation holding mu and the
	// account that started it.
	opMu     sync.Mutex
	opCancel context.CancelFunc
	opOwner  uint32

	// userActions counts the tunnel operations requested by clients, so a
	// boot connection never overrides what a user did meanwhile.
	userActions atomic.Uint64

	// state guards the fields below for concurrent status reads.
	state      sync.RWMutex
	prot       *protection
	apiAddrs   []netip.Addr
	endpoints  []firewall.Endpoint
	tunnelIPv6 bool
	iface      string
	bridges    []netconf.Bridge
	route      *netconf.RouteSpec // routes of the current tunnel

	wgTunnel      *wg.Tunnel
	wgOwner       uint32
	wgReconnect   *wgReconnectCache
	ovpnProc      *ovpn.Process
	ovpnOwner     uint32
	ovpnReconnect *ovpnReconnectCache
	ovpnDCO       bool
}

// New creates the engine and its state directories.
func New(cfg Config) (*Engine, error) {
	for _, dir := range []string{cfg.StateDir, cfg.RunDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	v, err := vault.New(filepath.Join(cfg.StateDir, "users"))
	if err != nil {
		return nil, err
	}
	e := &Engine{
		cfg:     cfg,
		vault:   v,
		store:   vault.NewStore(v),
		wgIDs:   identity.WireGuardStore{Vault: v},
		ovpnIDs: identity.OpenVPNStore{Vault: v},
		dns:     &netconf.DNS{StateDir: cfg.StateDir},
		routing: netconf.Routing{Table: cfg.Table, Mark: cfg.Mark, PriorityBase: cfg.RulePriority},
		events:  newEventHub(),
		access:  newAccessControl(),
	}
	return e, nil
}

func (e *Engine) protectionPath() string { return filepath.Join(e.cfg.StateDir, "protection.json") }

func (e *Engine) persistProtection(p *protection) error {
	if p == nil {
		err := os.Remove(e.protectionPath())
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return vault.WriteFileAtomic(e.protectionPath(), data, 0o600)
}

// savedProtection reads the persisted intent. An unreadable record fails
// closed: it is treated as an armed kill switch any authorized account may
// release.
func (e *Engine) savedProtection() (*protection, error) {
	data, err := os.ReadFile(e.protectionPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var saved protection
	if err != nil || json.Unmarshal(data, &saved) != nil || (saved.Protocol != WireGuard && saved.Protocol != OpenVPN) {
		slog.Error("unreadable protection record: keeping the network blocked")
		return &protection{
			Owner:    ownerAnyone,
			Protocol: WireGuard,
			Options:  Options{KillSwitch: true, DNSProtection: true, WebRTCProtection: true},
			Phase:    firewall.PhasePrepared,
		}, nil
	}
	if !saved.Options.KillSwitch {
		return nil, nil
	}
	saved.Phase = firewall.PhasePrepared
	return &saved, nil
}

// Restore runs once at startup, before the socket accepts requests. It
// removes leftovers of a previous run and, when the kill switch was armed,
// restores the blocking baseline until an explicit connection or disconnect.
func (e *Engine) Restore(ctx context.Context) {
	if err := e.dns.RestoreAfterCrash(); err != nil {
		slog.Warn("resolver restore failed", "error", err)
	}
	_ = wg.RemoveStale()
	_ = netconf.DeleteLink(ovpn.InterfaceName)
	if err := e.routing.Remove(); err != nil {
		slog.Warn("routing cleanup failed", "error", err)
	}
	e.refreshBridges()
	saved, _ := e.savedProtection()
	if saved != nil {
		e.state.Lock()
		e.prot = saved
		e.state.Unlock()
		if err := e.applyFirewall(ctx); err != nil {
			slog.Error("kill switch restore failed", "error", err)
		} else {
			slog.Info("kill switch restored", "protocol", saved.Protocol)
		}
		e.autoConnect(ctx, saved.Owner)
		return
	}
	_ = e.persistProtection(nil)
	if err := e.applyFirewall(ctx); err != nil {
		slog.Warn("firewall cleanup failed", "error", err)
	}
	e.autoConnect(ctx, 0)
}

// RestoreEarlyBoot applies the blocking baseline of an armed kill switch,
// without any exception, before the network comes up at boot. The service
// started later takes over the same table.
func (e *Engine) RestoreEarlyBoot(ctx context.Context) error {
	saved, err := e.savedProtection()
	if err != nil || saved == nil {
		return err
	}
	e.state.Lock()
	e.prot = saved
	e.state.Unlock()
	return e.applyFirewall(ctx)
}

// Shutdown stops the tunnels and removes their routes and resolver changes.
// An armed kill switch is reduced to its prepared baseline and kept, as on
// Windows: only an explicit disconnect releases it.
func (e *Engine) Shutdown() {
	e.cancelOperation(ipc.Caller{UID: 0})
	e.mu.Lock()
	defer e.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	e.stopWireGuardLocked()
	e.stopOpenVPNLocked()
	if err := e.dns.Revert(); err != nil {
		slog.Warn("resolver revert failed", "error", err)
	}
	if err := e.routing.Remove(); err != nil {
		slog.Warn("routing cleanup failed", "error", err)
	}
	e.state.Lock()
	p := e.prot
	e.apiAddrs = nil
	e.endpoints = nil
	e.iface = ""
	e.tunnelIPv6 = false
	e.route = nil
	if p != nil {
		p.Phase = firewall.PhasePrepared
	}
	if p != nil && !p.Options.KillSwitch {
		e.prot = nil
	}
	e.state.Unlock()
	if p != nil && !p.Options.KillSwitch {
		_ = e.persistProtection(nil)
	}
	_ = e.applyFirewall(ctx)
}

// lockFor takes the engine lock for caller, checking ownership once the lock
// is held so no other account's operation can slip in between.
func (e *Engine) lockFor(caller ipc.Caller) *ipc.Error {
	e.mu.Lock()
	if !e.callerOwns(caller) {
		e.mu.Unlock()
		return errOwnedByAnotherUser
	}
	return nil
}

// beginOperation takes the engine lock for a long operation of caller that
// an explicit disconnect of the same account may cancel.
func (e *Engine) beginOperation(parent context.Context, caller ipc.Caller) (context.Context, func(), *ipc.Error) {
	if err := e.lockFor(caller); err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	e.opMu.Lock()
	e.opCancel = cancel
	e.opOwner = caller.UID
	e.opMu.Unlock()
	return ctx, func() {
		e.opMu.Lock()
		e.opCancel = nil
		e.opMu.Unlock()
		cancel()
		e.mu.Unlock()
	}, nil
}

// cancelOperation cancels the running operation if caller started it (or is
// root).
func (e *Engine) cancelOperation(caller ipc.Caller) {
	e.opMu.Lock()
	if e.opCancel != nil && (e.opOwner == caller.UID || caller.IsRoot()) {
		e.opCancel()
	}
	e.opMu.Unlock()
}

// readOnlyMethods answer without authorization: status only.
var readOnlyMethods = map[string]map[string]bool{
	"system":    {"hello": true, "status": true, "waitEvent": true, "localDiagnostics": true},
	"wireguard": {"isConnected": true, "isNetworkProtectionActive": true, "networkProtectionStatus": true, "trafficStatistics": true},
	"openvpn":   {"isAvailable": true, "isConnected": true, "isNetworkProtectionActive": true, "networkProtectionStatus": true, "trafficStatistics": true},
}

// userActionMethods change the tunnels on behalf of a user.
var userActionMethods = map[string]bool{
	"prepareConnection": true, "connect": true, "importAndConnect": true, "reconnect": true,
	"disconnect": true, "suspendForMigration": true, "resetIdentity": true, "deleteProfile": true,
}

// Handle dispatches one request.
func (e *Engine) Handle(ctx context.Context, caller ipc.Caller, req ipc.Request) (any, *ipc.Error) {
	if !readOnlyMethods[req.Channel][req.Method] {
		if err := e.access.authorize(caller); err != nil {
			return nil, err
		}
	}
	if (req.Channel == "wireguard" || req.Channel == "openvpn") && userActionMethods[req.Method] {
		e.userActions.Add(1)
	}
	switch req.Channel {
	case "system":
		return e.handleSystem(ctx, caller, req)
	case "store":
		return e.handleStore(caller, req)
	case "wireguard":
		return e.handleWireGuard(ctx, caller, req)
	case "openvpn":
		return e.handleOpenVPN(ctx, caller, req)
	}
	return nil, ipc.Errorf("not_implemented", "unknown channel")
}

// RunWatchdog keeps the protection, the tunnel routing and the resolver
// configuration in place and cleans up after an OpenVPN process that exited by
// itself. The whole table is re-applied every minute, which also repairs a
// flushed chain. Missing tunnel routes and policy rules (another network
// manager such as systemd-networkd deletes foreign rules when it reloads) are
// put back without removing the others first.
func (e *Engine) RunWatchdog(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	tick := 0
	// routingFault is the last failure to check or repair the tunnel routing
	// and routingGap the last list of missing objects, each logged once while
	// it persists.
	routingFault, routingGap := "", ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		tick++
		if !e.mu.TryLock() {
			continue
		}
		e.state.RLock()
		active := e.prot != nil
		proc := e.ovpnProc
		e.state.RUnlock()
		if proc != nil && !proc.Alive() {
			slog.Warn("OpenVPN exited; tunnel removed, protection kept")
			e.stopOpenVPNLocked()
			e.lowerToPreparedLocked(ctx)
		}
		if active {
			present, err := firewall.Present(ctx)
			if err == nil {
				e.fwPresent.Store(present)
			}
			if (err == nil && !present) || e.fwDirty.Load() || tick%12 == 0 {
				if err == nil && !present {
					slog.Warn("protection table missing; reinstalling")
				}
				_ = e.applyFirewall(ctx)
			}
			if e.dns.Maintain() {
				slog.Info("resolver configuration restored")
			}
		}
		// Read after the OpenVPN cleanup above, which drops the routes. Every
		// writer of e.route holds e.mu, so it cannot change before Unlock.
		e.state.RLock()
		route := e.route
		e.state.RUnlock()
		fault, gap := "", ""
		if route != nil {
			missing, err := e.routing.Verify(*route)
			if err == nil && len(missing) > 0 {
				gap = strings.Join(missing, ", ")
				if gap != routingGap {
					slog.Warn("tunnel routing incomplete; reinstalling", "missing", missing)
				}
				if _, err = e.routing.Repair(*route); err == nil && gap != routingGap {
					slog.Info("tunnel routing reinstalled")
				}
			}
			if err != nil {
				fault = err.Error()
				if fault != routingFault {
					slog.Error("tunnel routing not verified or repaired", "error", err)
				}
			}
		}
		routingFault, routingGap = fault, gap
		e.mu.Unlock()
	}
}

// refreshBridges records the local container and VM bridges and reports
// whether they changed.
func (e *Engine) refreshBridges() bool {
	bridges, err := netconf.LocalBridges()
	if err != nil {
		return false
	}
	e.state.Lock()
	defer e.state.Unlock()
	if sameBridges(e.bridges, bridges) {
		return false
	}
	e.bridges = bridges
	return true
}

func sameBridges(a, b []netconf.Bridge) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || len(a[i].Prefixes) != len(b[i].Prefixes) {
			return false
		}
		for j := range a[i].Prefixes {
			if a[i].Prefixes[j] != b[i].Prefixes[j] {
				return false
			}
		}
	}
	return true
}

func (e *Engine) bridgePrefixes() []netip.Prefix {
	e.state.RLock()
	defer e.state.RUnlock()
	var prefixes []netip.Prefix
	for _, b := range e.bridges {
		prefixes = append(prefixes, b.Prefixes...)
	}
	return prefixes
}

// applyRoutesLocked installs spec with the current local bridges and keeps
// it for later refreshes.
func (e *Engine) applyRoutesLocked(spec netconf.RouteSpec) error {
	spec.LocalPrefixes = e.bridgePrefixes()
	if err := e.routing.Apply(spec); err != nil {
		return err
	}
	e.state.Lock()
	e.route = &spec
	e.state.Unlock()
	return nil
}

// onLocalNetworksChanged re-applies the firewall and the tunnel routes when a
// container or VM bridge appears or disappears.
func (e *Engine) onLocalNetworksChanged(ctx context.Context) {
	if !e.refreshBridges() {
		return
	}
	// Never block the network watcher behind a connection in progress.
	go e.reapplyLocalNetworks(ctx)
}

func (e *Engine) reapplyLocalNetworks(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.state.RLock()
	active := e.prot != nil
	route := e.route
	e.state.RUnlock()
	if !active {
		return
	}
	_ = e.applyFirewall(ctx)
	if route != nil {
		if err := e.applyRoutesLocked(*route); err != nil {
			slog.Warn("routes not refreshed", "error", err)
		}
	}
}

func (e *Engine) callerOwns(caller ipc.Caller) bool {
	e.state.RLock()
	defer e.state.RUnlock()
	return e.prot == nil || e.prot.Owner == caller.UID || e.prot.Owner == ownerAnyone || caller.IsRoot()
}

var errOwnedByAnotherUser = &ipc.Error{
	Code:    "runtime_owned_by_another_user",
	Message: "Another account of this computer controls the VPN.",
}
