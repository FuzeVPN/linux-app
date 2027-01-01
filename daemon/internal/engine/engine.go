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
	"slices"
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
	// ResumeWireGuard is granted only after this protection's owner
	// connected and saved the configuration. Preparing WireGuard alone
	// (including a record from an older service) never grants it.
	ResumeWireGuard bool `json:"resume_wireguard,omitempty"`
	// ResumeBoot is the boot during which ResumeWireGuard was granted, and
	// is cleared by Shutdown. A service that starts and still finds it for
	// the current boot knows that the previous run ended without Shutdown
	// (killed, crashed) while that connection was wanted, and resumes it
	// (resumeInterrupted).
	ResumeBoot string `json:"resume_boot,omitempty"`
	// Phase is not persisted as "tunnel": after a restart only the prepared
	// baseline exists.
	Phase firewall.Phase `json:"-"`
	// armedBy is the run of the service that armed this protection, nil when
	// a client did, or prepared it since, and for a restored one: the run may
	// lift what it armed, nothing else (releaseArmedLocked).
	armedBy *bootRun
}

// Engine is the daemon core.
type Engine struct {
	cfg     Config
	vault   *vault.Vault
	store   *vault.Store
	wgIDs   identity.WireGuardStore
	awgIDs  identity.WireGuardStore // AmneziaWG key pairs (amneziawg.go)
	ovpnIDs identity.OpenVPNStore
	dns     *netconf.DNS
	routing netconf.Routing
	events  *eventHub
	access  *accessControl

	// Physical network of the current automatic protocol hints.
	automatic automaticNetwork

	// mu serializes every operation that changes tunnels or protection.
	mu sync.Mutex
	// stops advances under mu on an explicit stop, and ownStops, for one
	// account, on a stop limited to it (stop.go). A client continuing a
	// preparation can also check them before superseding a boot connection.
	stops      atomic.Uint64
	ownStopsMu sync.Mutex
	ownStops   map[uint32]uint64
	// stopped is the marker of the explicit stops of this boot, nil without
	// one, as in stopped.json. It changes under mu.
	stopped atomic.Pointer[stopMarker]
	// Each independent preparation and successful activation of a client
	// supersedes earlier commands. The issuing process may suspend its source
	// tunnel only until this preparation is superseded or consumed.
	attempts atomic.Uint64
	prepared atomic.Pointer[preparedCommand]

	// fwMu serializes firewall applies.
	fwMu sync.Mutex
	// fwPresent caches whether the FuzeVPN table is installed, refreshed by
	// Restore, every apply and the watchdog, so status polls do not run
	// nft. It is never true for a table this run neither installed nor saw.
	fwPresent atomic.Bool
	// fwDirty is set when the last apply failed; the watchdog retries.
	fwDirty atomic.Bool
	// flows are the open connections given to the table: the TCP ones read at
	// every apply, the UDP ones around the first; guarded by fwMu. flowsFault
	// is the last failure to read them, logged once.
	flows      firewall.OpenFlows
	flowsFault string
	// flowsDue asks the next apply to read them all again: other connections
	// may have been opened outside the tunnel since (options that let them, a
	// failed apply). A missing table asks for it too (applyFirewall).
	flowsDue atomic.Bool
	// fwLeftover is set when the last apply was the removal of the table
	// and it failed while the table is still installed, or may be when nft
	// cannot tell (removeFirewallLocked): the table of a released
	// protection blocks the network, and the watchdog retries the
	// removal (maintainFirewall). The status replies read it
	// (releasePending).
	fwLeftover atomic.Bool
	// fwFault is the failure to apply the table last written to the journal,
	// empty once an apply succeeded or the protection was released: the
	// watchdog tries again every few seconds. It changes under fwMu.
	fwFault string
	// fwUnread is set by Restore when nft could not tell whether the table is
	// installed while a protection was recorded, which the previous run or
	// fuzevpnd-early-boot may have applied: a removal that fails is then an
	// error, and the watchdog retries it. It changes under fwMu.
	fwUnread bool
	// recordLeftover is set while the record of a released protection could
	// not be removed (persistProtection): the next start would arm it again,
	// so the watchdog retries. It changes under mu.
	recordLeftover bool
	// killSwitchGap is set by Restore when the kill switch it restores was
	// not installed at the start of the service: fuzevpnd-early-boot did not
	// arm it before the network. system.status reports it until the service
	// stops.
	killSwitchGap atomic.Bool
	// localMu serializes the readings of the local bridges and networks
	// (onLocalNetworksChanged).
	localMu sync.Mutex

	// opMu guards the cancellation of the operation holding mu, the account
	// that started it, and the operations waiting for mu.
	opMu     sync.Mutex
	opCancel context.CancelFunc
	opOwner  uint32
	// opQueue are the long operations waiting for mu: a cancellation
	// reaches them too (beginOperation, cancelOperation).
	opQueue map[*queuedOperation]struct{}
	// closing is set when Shutdown begins; it is checked under mu, so no
	// operation that waited for the lock runs after Shutdown, and again
	// under opMu once an operation registered its cancellation, so one that
	// passed the first check stops too, including a detached one, whose
	// request context no longer carries the server's cancellation.
	closing atomic.Bool

	// bootMu guards boot, the boot connection in progress (autoconnect.go),
	// and the boot connection beginShutdown found (shutdownRun, once
	// shutdownBegun), which Shutdown records even after runBoot cleared boot.
	bootMu        sync.Mutex
	boot          *bootRun
	shutdownBegun bool
	shutdownRun   *bootRun
	// resumeMu guards resume.json (autoconnect.go): a run a client stopped
	// never writes it again once stopBoot removed it.
	resumeMu sync.Mutex

	// bg tracks the background goroutines Shutdown waits for; bgClosed
	// (under bgMu) refuses new ones once Shutdown has begun.
	bgMu     sync.Mutex
	bgClosed bool
	bg       sync.WaitGroup

	// state guards the fields below for concurrent status reads.
	state     sync.RWMutex
	prot      *protection
	apiAddrs  *apiExceptions
	endpoints []firewall.Endpoint
	// ovpnServer is the server of an OpenVPN tunnel that still runs and
	// routes while the protection was prepared for another protocol
	// (prepareLocked): the requests of the client to the API go through that
	// tunnel until its connection replaces it. It goes with OpenVPN
	// (stopOpenVPNLocked), and everything that stops a routed tunnel applies
	// the table afterwards.
	ovpnServer []firewall.Endpoint
	// wgServer is the same for a WireGuard tunnel, whose transport is marked:
	// it only needs the answers of its server. It goes with that tunnel
	// (stopWireGuardLocked).
	wgServer   []firewall.Endpoint
	tunnelIPv6 bool
	iface      string
	// tunnelAddrs are the addresses of the tunnel interface, from before the
	// service configures them until the tunnel is gone. The policy is
	// rendered from them, not from the interface, which OpenVPN recreates
	// (persist-tun) when the pushed options change.
	tunnelAddrs []netip.Addr
	bridges     []netconf.Bridge
	// uplinkBridges are the bridges left out of bridges: the physical
	// network, or a route outside, is behind them.
	uplinkBridges []firewall.UplinkBridge
	// localNets is the last snapshot of the local networks (localSubnets),
	// compared at each change of the links and addresses.
	localNets []netip.Prefix
	route     *netconf.RouteSpec // routes of the current tunnel
	// routesDirty is set when the last refresh of the routes failed; the
	// watchdog retries (retryRoutesLocked).
	routesDirty bool
	// routesFault is the last failure of that refresh, logged once.
	routesFault string
	// path is the last reading of the physical interfaces, refreshed with
	// localNets.
	path netconf.PhysicalPath
	// returnGuard covers the rules of route.ReturnSources from before their
	// installation until cleanup succeeds, including a partially installed
	// routing policy.
	returnGuard firewall.ReturnGuard
	// routeAnnounced are the networks announced with the addresses of the
	// current tunnel, before routedNetworks left out those kept outside it
	// (applyRoutesLocked). They mean something only while route is set.
	routeAnnounced []netip.Prefix

	wgTunnel      *wg.Tunnel
	wgOwner       uint32
	wgReconnect   *wgReconnectCache
	ovpnProc      openVPNProcess
	ovpnOwner     uint32
	ovpnReconnect *ovpnReconnectCache
	ovpnDCO       bool
	// wgStealth is the Stealth transport of wgTunnel (stealth.go), nil for
	// a direct tunnel.
	wgStealth *stealthTunnel
	// wgAmnezia tells that wgTunnel runs on the AmneziaWG engine
	// (amneziawg.go).
	wgAmnezia bool
	// wgConfirmed and ovpnConfirmed tell that the connection of wgTunnel or
	// ovpnProc succeeded. Until then the tunnel exists, its protection in
	// the tunnel phase included, without being connected (tunnel_state.go).
	wgConfirmed, ovpnConfirmed bool
	// localFaults counts the last passes of the watchdog, in a row, that
	// left something of the current tunnel missing on this computer.
	localFaults int
	// detoured is set while the last pass found a rule of another program that
	// takes the traffic of the tunnel (netconf.ErrDetour).
	detoured bool
	// announcedReason is the reason of the current tunnel last announced to
	// the clients (announceTunnelChange, which tells detoured apart), empty
	// while it is connected.
	announcedReason string
	// announceMu is held by announceTunnelChange from the reading of the
	// tunnel to the event. It is taken before state, never after.
	announceMu sync.Mutex

	// wgResumeLast allows a reconnection to resume wireguard-last.json: set
	// only for a WireGuard protection restored at startup, until it is
	// released, a connection succeeds or a client asks for a new one
	// (lastWireGuardFor).
	wgResumeLast bool
	// knownCities holds, per account, the city its device is known to be in
	// (placement.go).
	knownCities map[uint32]locationID
	// tunnelLost is set when a tunnel went away without a request (the
	// watchdog found its interface or its process gone) and until a
	// connection succeeds or the protection is released. The status
	// reports it (connectionLost).
	tunnelLost bool
	// connections counts the connections that succeeded, of either
	// protocol. A reconnection reads it with its cache and compares it again
	// under the engine lock: a connection of the other protocol leaves that
	// cache in place, and must not be undone by a reconnection queued
	// behind it.
	connections uint64
}

// vaultOptions configures the vault of New: the tests replace the accounts of
// the system.
var vaultOptions []vault.Option

// New creates the engine and its state directories.
func New(cfg Config) (*Engine, error) {
	for _, dir := range []string{cfg.StateDir, cfg.RunDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	// The records written beside those of the accounts, resume.json first,
	// hold secrets too.
	vault.RemoveTemporaries(cfg.StateDir)
	v, err := vault.New(filepath.Join(cfg.StateDir, "users"), vaultOptions...)
	if err != nil {
		return nil, err
	}
	e := &Engine{
		cfg:     cfg,
		vault:   v,
		store:   vault.NewStore(v),
		wgIDs:   identity.WireGuardStore{Vault: v},
		awgIDs:  identity.WireGuardStore{Vault: v, Record: identity.AmneziaWGRecord},
		ovpnIDs: identity.OpenVPNStore{Vault: v},
		dns:     &netconf.DNS{StateDir: cfg.StateDir},
		routing: netconf.Routing{Table: cfg.Table, Mark: cfg.Mark, PriorityBase: cfg.RulePriority},
		events:  newEventHub(),
		access:  newAccessControl(),

		automatic: automaticNetwork{identify: physicalNetworkID, now: time.Now},
	}
	e.stopped.Store(readStopMarker(cfg.StateDir))
	netconf.SetConnectivityAnchor(e.connectivityAnchor)
	return e, nil
}

// connectivityAnchor names the host the connectivity probe authenticates
// now (netconf.SetConnectivityAnchor). The API of the service: the answers
// of the plain HTTP checks alone are the network's to choose. And none
// while a tunnel is up, from the tunnel phase of the protection to the
// return to its prepared phase or its release: the probe leaves by the
// physical interface, where the DNS query and the SNI of that handshake
// would name FuzeVPN to the local network, Stealth included, while the
// requests of the clients to the API travel inside the tunnel. Read from
// the state at each probe, so no change of phase can leave it behind.
func (e *Engine) connectivityAnchor() string {
	e.state.RLock()
	defer e.state.RUnlock()
	if e.iface != "" || (e.prot != nil && e.prot.Phase == firewall.PhaseTunnel) {
		return ""
	}
	return e.cfg.APIHost
}

func (e *Engine) protectionPath() string { return filepath.Join(e.cfg.StateDir, "protection.json") }

func (e *Engine) persistProtection(p *protection) error {
	if p == nil {
		err := os.Remove(e.protectionPath())
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		e.recordLeftover = err != nil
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

func (e *Engine) restoreProtection(saved *protection) {
	e.state.Lock()
	e.prot = saved
	e.wgResumeLast = saved.Protocol == WireGuard && saved.ResumeWireGuard && saved.Owner != ownerAnyone
	e.state.Unlock()
}

// Restore runs once at startup, before the socket accepts requests. It
// removes leftovers of a previous run and, when the kill switch was armed,
// restores the blocking baseline until an explicit connection or disconnect.
func (e *Engine) Restore(ctx context.Context) {
	// A table left by a run that crashed still blocks the network: if the
	// removal below fails, it counts as left over (releasePending).
	present, presentErr := tablePresent(ctx)
	if presentErr == nil {
		e.fwPresent.Store(present)
	} else if _, err := os.Lstat(e.protectionPath()); !errors.Is(err, os.ErrNotExist) {
		e.fwMu.Lock()
		e.fwUnread = true
		e.fwMu.Unlock()
	}
	// Read before anything below rewrites or removes the record.
	interrupted := e.interruptedProtection()
	saved, _ := e.savedProtection()
	if saved != nil {
		// The kill switch first, before the cleanup and the lookups below,
		// which may take seconds: fuzevpnd-early-boot installs it before the
		// network at boot, and when it did not, the network is already up.
		// With the local bridges and shared networks (netlink reads): the
		// table of a restart must not cut the containers, virtual machines and
		// clients of a shared connection off meanwhile.
		e.refreshBridges()
		e.refreshLocalNetworks()
		e.adoptTunnelAddresses()
		if presentErr == nil && !present {
			e.killSwitchGap.Store(true)
			slog.Warn("the kill switch to restore was not in place when the service started: " +
				"fuzevpnd-early-boot.service did not run or failed, or another program removed the table; " +
				"the traffic was not blocked until now")
		}
		e.restoreProtection(saved)
		if err := e.applyFirewall(ctx); err != nil {
			slog.Error("kill switch restore failed", "error", err)
		} else {
			slog.Info("kill switch restored", "protocol", saved.Protocol)
		}
	}
	e.vault.PurgeRemovedAccounts()
	// Before the interfaces go, as for any end of a tunnel (revertDNSLocked).
	if err := e.dns.RestoreAfterCrash(wg.InterfaceName, ovpn.InterfaceName); err != nil {
		slog.Warn("resolver configuration not restored; trying again", "error", err)
	}
	_ = wg.RemoveStale()
	_ = netconf.DeleteLink(ovpn.InterfaceName)
	if err := e.routing.Remove(); err != nil {
		slog.Warn("routing cleanup failed", "error", err)
	}
	// A bridge or a network may have come, gone or become a way out during the
	// cleanup (a container engine that starts beside the service): the table
	// follows at once. The network watch, which starts after Restore, would
	// find them already read and apply nothing.
	bridges := e.refreshBridges()
	e.state.Lock()
	leftover := len(e.tunnelAddrs) > 0
	e.tunnelAddrs = nil
	e.state.Unlock()
	if (e.refreshLocalNetworks() || bridges || leftover) && saved != nil {
		if err := e.applyFirewall(ctx); err != nil {
			slog.Error("kill switch restore failed", "error", err)
		}
	}
	if saved != nil {
		// The owner changes nothing in the table restored above: it only
		// names the account of the API exception, which has no address yet.
		e.adoptOrphanProtection(ctx, saved)
		e.startBootConnection(ctx, interrupted)
		return
	}
	_ = e.persistProtection(nil)
	if err := e.applyFirewall(ctx); err != nil {
		slog.Warn("firewall cleanup failed", "error", err)
	}
	e.startBootConnection(ctx, interrupted)
}

// RestoreEarlyBoot applies the blocking baseline of an armed kill switch,
// without any exception, before the network comes up at boot. The service
// started later takes over the same table.
func (e *Engine) RestoreEarlyBoot(ctx context.Context) error {
	saved, err := e.savedProtection()
	if err != nil || saved == nil {
		return err
	}
	e.restoreProtection(saved)
	// fuzevpnd.service wants this unit, which therefore also runs when the
	// service restarts (upgrade, crash): with the bridges and networks that
	// exist then, so the containers, virtual machines and clients of a shared
	// connection are not cut off until the service has started.
	e.refreshBridges()
	e.refreshLocalNetworks()
	e.adoptTunnelAddresses()
	return e.applyFirewall(ctx)
}

// adoptTunnelAddresses keeps the addresses of a tunnel guarded after a crash,
// which leaves its interface until Restore removes it.
func (e *Engine) adoptTunnelAddresses() {
	addrs := append(netconf.LinkAddresses(wg.InterfaceName), netconf.LinkAddresses(ovpn.InterfaceName)...)
	e.state.Lock()
	e.tunnelAddrs = addrs
	e.state.Unlock()
}

// Shutdown stops the tunnels and removes their routes and resolver changes.
// An armed kill switch is reduced to its prepared baseline and kept, as on
// Windows: only an explicit disconnect releases it. A WireGuard connection
// that was up is recorded so the next start of this boot resumes it.
//
// No operation starts after Shutdown: the boot connection and the other
// background goroutines that waited for the engine lock give up once they
// get it, and Shutdown waits for them before returning.
func (e *Engine) Shutdown() {
	run := e.beginShutdown()
	e.shutdownLocked(run)
	if !e.waitBackground(3 * time.Second) {
		slog.Warn("background operations still running at shutdown")
	}
}

func (e *Engine) shutdownLocked(run *bootRun) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	e.saveResumeLocked(ctx, run)
	e.endResumeBootLocked()
	e.revertDNSLocked("")
	e.stopWireGuardLocked()
	e.stopOpenVPNLocked()
	routeErr := e.routing.Remove()
	if routeErr != nil {
		slog.Warn("routing cleanup failed", "error", routeErr)
	}
	e.state.Lock()
	p := e.prot
	e.apiAddrs = nil
	e.endpoints, e.ovpnServer, e.wgServer = nil, nil, nil
	e.iface = ""
	e.tunnelAddrs = nil
	e.tunnelIPv6 = false
	e.forgetRoutes(routeErr)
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
	if err := e.applyFirewall(ctx); err != nil && (p == nil || !p.Options.KillSwitch) {
		// Nothing retries after this, the service is stopping: the table
		// left is the last one applied and it filters the network until
		// the next start of the service removes it (Restore).
		slog.Error("protection table not removed at shutdown: the network stays filtered until the service starts again, or until `fuzevpnd --recover-network` is run as root",
			"error", err)
	}
}

// lockFor takes the engine lock for caller, checking ownership once the lock
// is held so no other account's operation can slip in between.
func (e *Engine) lockFor(ctx context.Context, caller ipc.Caller) *ipc.Error {
	return e.lockOwned(ctx, caller, false)
}

// lockForRelease is lockFor for an explicit release (disconnect, suspend),
// which may also take over from an owner who is away (see ownership).
func (e *Engine) lockForRelease(ctx context.Context, caller ipc.Caller) *ipc.Error {
	return e.lockOwned(ctx, caller, true)
}

// ownScopeOnlyKey marks the context of a request that only PolkitOwnAction
// allowed (Handle).
type ownScopeOnlyKey struct{}

func (e *Engine) lockOwned(ctx context.Context, caller ipc.Caller, release bool) *ipc.Error {
	e.mu.Lock()
	// Unlocked by defer unless the lock goes to the caller: ownership may
	// ask logind, and a panic there, which the request handler recovers,
	// must not leave the engine locked.
	keep := false
	defer func() {
		if !keep {
			e.mu.Unlock()
		}
	}()
	if only, _ := ctx.Value(ownScopeOnlyKey{}).(bool); only && !e.holds(caller) {
		// Authorized for what caller held when the request arrived; another
		// account released it while the request waited for the lock. Arming
		// a new protection, or acting on another one, needs PolkitAction.
		return errPermissionDenied
	}
	owns, owner, takeover := e.ownership(caller, release)
	if !owns {
		return errOwnedByAnotherUser
	}
	if takeover {
		slog.Info("protection owner away: another authorized account releases it", "owner", owner, "uid", caller.UID)
	}
	keep = true
	return nil
}

// queuedOperation is a long operation waiting for the engine lock.
type queuedOperation struct {
	uid uint32
	// cancelled is set under opMu by a cancellation that reached the
	// operation before it took the lock.
	cancelled bool
}

// errCancelled answers an operation that was cancelled, or whose client went
// away, while it waited for the engine lock. It stopped and changed nothing.
var errCancelled = &ipc.Error{Code: "operation_cancelled", Message: "The operation was cancelled before it started."}

// errInterrupted answers a connection cancelled while it was in progress: what
// it had started was stopped again (interrupted).
var errInterrupted = &ipc.Error{Code: "operation_cancelled", Message: "The operation was cancelled while it was in progress."}

// interrupted returns the failure to report for a connection that ended with
// failure. Once its context has ended, the failure only tells where the
// cancellation caught it: a disconnect, or the stop of the service, must not
// be reported as a server or an interface that does not work.
func (e *Engine) interrupted(ctx context.Context, failure *ipc.Error) *ipc.Error {
	switch {
	case failure == nil || ctx.Err() == nil:
		return failure
	case e.closing.Load():
		return errShuttingDown
	}
	return errInterrupted
}

// beginOperation takes the engine lock for a long operation of caller that
// an explicit disconnect of the same account may cancel.
//
// The cancellation also reaches the operation while it waits for the lock:
// a disconnect that arrives meanwhile, or a client that went away, refuses
// it with errCancelled once the lock is taken, before anything is stopped.
// Otherwise it would run whole (a connection stops the tunnels first, and
// may last more than a minute) before the turn of the disconnect.
func (e *Engine) beginOperation(parent context.Context, caller ipc.Caller) (context.Context, func(), *ipc.Error) {
	waiting := &queuedOperation{uid: caller.UID}
	e.opMu.Lock()
	if e.opQueue == nil {
		e.opQueue = make(map[*queuedOperation]struct{})
	}
	e.opQueue[waiting] = struct{}{}
	e.opMu.Unlock()
	defer func() {
		e.opMu.Lock()
		delete(e.opQueue, waiting)
		e.opMu.Unlock()
	}()
	if err := e.lockFor(parent, caller); err != nil {
		return nil, nil, err
	}
	// Unlocked by defer unless the operation begins: a panic of a guard, which
	// the request handler recovers, must not leave the engine locked.
	begun := false
	defer func() {
		if !begun {
			e.mu.Unlock()
		}
	}()
	if err := e.checkContinuation(parent); err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	e.opMu.Lock()
	// Leaves the queue in the section that registers the cancellation: a
	// cancellation finds the operation in one or the other, never neither.
	delete(e.opQueue, waiting)
	if waiting.cancelled {
		e.opMu.Unlock()
		cancel()
		return nil, nil, errCancelled
	}
	e.opCancel = cancel
	e.opOwner = caller.UID
	if e.closing.Load() {
		// Shutdown began after the check above; beginShutdown cancels
		// under opMu, so either it saw this operation or this sees it.
		cancel()
	}
	e.opMu.Unlock()
	if hook := operationBegunHook.Load(); hook != nil {
		(*hook)(ctx)
	}
	begun = true
	return ctx, func() {
		e.opMu.Lock()
		e.opCancel = nil
		e.opMu.Unlock()
		cancel()
		e.mu.Unlock()
	}, nil
}

// operationBegunHook, when set by a test, sees the context of every long
// operation once beginOperation has derived it.
var operationBegunHook atomic.Pointer[func(context.Context)]

// cancelOperation cancels the running operation, and those waiting for the
// engine lock, for an explicit release of caller that passed the ownership
// check (disconnect): its own, those of an owner who is away, and every one
// for root. Requests that touch only the caller's own identity or profile
// never cancel another account's operation (cancelOwnOperations).
//
// An operation that queues after this call is not cancelled: it was asked
// for after the cancellation.
func (e *Engine) cancelOperation(caller ipc.Caller) {
	// The accounts with an operation, then whether caller may cancel each:
	// outside opMu, the presence of an owner may be asked of logind.
	allowed := make(map[uint32]bool)
	e.opMu.Lock()
	if e.opCancel != nil {
		allowed[e.opOwner] = false
	}
	for waiting := range e.opQueue {
		allowed[waiting.uid] = false
	}
	e.opMu.Unlock()
	for owner := range allowed {
		allowed[owner] = owner == caller.UID || caller.IsRoot() || e.access.ownerAway(owner)
	}
	e.opMu.Lock()
	if e.opCancel != nil && allowed[e.opOwner] {
		e.opCancel()
	}
	for waiting := range e.opQueue {
		if allowed[waiting.uid] {
			waiting.cancelled = true
		}
	}
	e.opMu.Unlock()
}

// cancelOwnOperations is cancelOperation for a request that concerns only the
// account uid: a stop limited to it (lockForOwnStop), or the reset of its
// identity or profile. It reaches the operations of that account only, also
// for root.
func (e *Engine) cancelOwnOperations(uid uint32) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if e.opCancel != nil && e.opOwner == uid {
		e.opCancel()
	}
	for waiting := range e.opQueue {
		if waiting.uid == uid {
			waiting.cancelled = true
		}
	}
}

// readOnlyMethods answer without authorization: status only.
var readOnlyMethods = map[string]map[string]bool{
	"system":    {"hello": true, "status": true, "waitEvent": true, "localDiagnostics": true, "connectivity": true},
	"wireguard": {"isConnected": true, "isNetworkProtectionActive": true, "networkProtectionStatus": true, "trafficStatistics": true, "tunnelTransport": true},
	"openvpn":   {"isAvailable": true, "isConnected": true, "isNetworkProtectionActive": true, "networkProtectionStatus": true, "trafficStatistics": true},
}

// userActionMethods change the tunnels on behalf of a user.
var userActionMethods = map[string]bool{
	"prepareConnection": true, "connect": true, "connectStealth": true, "connectAmneziaWG": true, "importAndConnect": true, "reconnect": true,
	"disconnect": true, "disconnectAll": true, "suspendForMigration": true, "resetIdentity": true, "resetAmneziaWGIdentity": true, "deleteProfile": true,
}

// ownMethods concern only the data of the calling account.
var ownMethods = map[string]map[string]bool{
	"system":    {"forgetAccount": true, "automaticNetwork": true},
	"wireguard": {"updateStealthEntries": true, "deviceMoved": true},
}

// ownScope reports whether req concerns only what already belongs to caller:
// its per-account store and data, its own connection at startup when it is
// disabled (setAutoConnect refuses to touch another one), or anything while it
// holds the protection or a tunnel. Such requests are also authorized from an inactive local
// session (PolkitOwnAction), so that switching to another user does not cut
// the owner off from its own tunnel.
func (e *Engine) ownScope(caller ipc.Caller, req ipc.Request) bool {
	if req.Channel == "store" || ownMethods[req.Channel][req.Method] {
		return true
	}
	if req.Channel == "wireguard" && req.Method == "disconnectAll" {
		if own, _ := ownOnlyArg(req.Args); own {
			return true
		}
	}
	if req.Channel == "system" && req.Method == "setAutoConnect" {
		var args autoConnectArgs
		if decode(req.Args, &args) && args.Enabled != nil && !*args.Enabled {
			return true
		}
	}
	return e.holds(caller)
}

// holds reports whether caller holds the protection or a running
// tunnel. Only state is read: callers that act on the answer hold e.mu.
func (e *Engine) holds(caller ipc.Caller) bool {
	e.state.RLock()
	defer e.state.RUnlock()
	uid := caller.UID
	return (e.prot != nil && e.prot.Owner == uid) ||
		(e.wgTunnel != nil && e.wgOwner == uid) ||
		(e.ovpnProc != nil && e.ovpnOwner == uid)
}

// Handle dispatches one request.
func (e *Engine) Handle(ctx context.Context, caller ipc.Caller, req ipc.Request) (any, *ipc.Error) {
	if req.Channel == "wireguard" && req.Method == "disconnectAll" {
		if _, err := ownOnlyArg(req.Args); err != nil {
			return nil, err
		}
	}
	if !readOnlyMethods[req.Channel][req.Method] {
		ownOnly, err := e.access.authorizeScope(ctx, caller, e.ownScope(caller, req))
		if err != nil {
			return nil, err
		}
		if ownOnly {
			// What needs the protection or a tunnel was allowed because
			// caller held it when the request arrived: lockOwned checks it
			// still does.
			ctx = context.WithValue(ctx, ownScopeOnlyKey{}, true)
		}
	}
	if req.Channel == "wireguard" || req.Channel == "openvpn" {
		switch req.Method {
		case "prepareConnection", "connect", "importAndConnect", "connectStealth", "connectAmneziaWG", "reconnect",
			"disconnect", "disconnectAll", "suspendForMigration",
			"prepareIdentityForAccount", "getOrCreatePublicKey", "getPublicKeyForPreparation", "recreateIdentityForAccount",
			"getOrCreateAmneziaWGPublicKey", "recreateAmneziaWGIdentity", "getOrCreateCsr", "renewCsr", "deleteProfile", "deviceMoved":
			guarded, err := e.guardContinuation(ctx, caller, req.Args)
			if err != nil {
				return nil, err
			}
			ctx = guarded
			// The window sends this one in the background only.
			if req.Method != "getPublicKeyForPreparation" {
				defer e.attemptRequest(caller)()
			}
		}
		switch req.Method {
		case "prepareIdentityForAccount", "getOrCreatePublicKey", "getPublicKeyForPreparation", "recreateIdentityForAccount",
			"getOrCreateAmneziaWGPublicKey", "recreateAmneziaWGIdentity", "getOrCreateCsr", "renewCsr", "deleteProfile",
			"connect", "connectStealth", "connectAmneziaWG", "importAndConnect":
			guarded, err := e.guardDevice(ctx, caller, req.Args)
			if err != nil {
				return nil, err
			}
			ctx = guarded
		case "suspendForMigration":
			guarded, err := e.guardSuspension(ctx, caller, Protocol(req.Channel))
			if err != nil {
				return nil, err
			}
			ctx = guarded
		}
		// A boot connection never overrides what a client does meanwhile. A
		// disconnect first sees whom it concerns (handleDisconnect).
		if userActionMethods[req.Method] && req.Method != "disconnect" && req.Method != "disconnectAll" {
			e.supersedeBoot(caller, req.Method)
		}
	}
	ctx = operationContext(ctx, req)
	switch req.Channel {
	case "system":
		return e.handleSystem(ctx, caller, req)
	case "store":
		return e.handleStore(ctx, caller, req)
	case "wireguard":
		return e.handleWireGuard(ctx, caller, req)
	case "openvpn":
		return e.handleOpenVPN(ctx, caller, req)
	}
	return nil, ipc.Errorf("not_implemented", "unknown channel")
}

// RunWatchdog keeps the protection, the tunnel interface, its routing and the
// resolver configuration in place, and removes a tunnel it cannot repair
// (removeTunnelLocked). The whole table is re-applied every minute, which also
// repairs a flushed chain. Missing tunnel routes and policy rules (another
// network manager such as systemd-networkd deletes foreign rules when it
// reloads) are put back without removing the others first.
func (e *Engine) RunWatchdog(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var w watchdogState
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		w.tick++
		e.watchdogPass(ctx, &w)
	}
}

// watchdogState is what the watchdog remembers from one pass to the next.
type watchdogState struct {
	tick int
	// routingFault is the last failure to check or repair the tunnel
	// routing and routingGap the last list of missing objects, each logged
	// once while it persists.
	routingFault, routingGap string
	// linkFault is the last thing found missing from the tunnel interface,
	// logged once while it persists.
	linkFault string
	// leftoverTable is set while a released protection left its table
	// installed, so the failure to remove it is logged once.
	leftoverTable bool
	// tableMissing is set while the table of the protection is missing and
	// cannot be put back, logged once too.
	tableMissing bool
}

// watchdogPass runs one turn of the watchdog. A panic ends the turn, not
// the service: the next tick starts over.
func (e *Engine) watchdogPass(ctx context.Context, w *watchdogState) {
	defer logPanic("watchdog")
	// The table first, and without e.mu: a connection holds e.mu for up to
	// 45 s (OpenVPN start, WireGuard endpoint resolution and handshake),
	// a minute and a half and more through the Stealth entries
	// (stealthOperationBudget),
	// and the table must not stay away that long when another program
	// flushes the ruleset. applyFirewall is serialized by fwMu and renders
	// the latest state, so it may run beside the operation.
	reapply := w.tick%12 == 0
	if reapply {
		// The bridges and local networks are otherwise read on link and
		// address events only: one that came before the watch started, or
		// that the watch missed, must not leave a bridge that became the
		// uplink among the local ones for good.
		e.onLocalNetworksChanged(ctx)
	}
	e.maintainFirewall(ctx, reapply, w)
	// Date the WireGuard handshake on every pass, also during an operation:
	// a handshake first seen long after it happened can only be dated from
	// the wall clock, which a step since may have moved (wg.Stats). Stats
	// takes the lock of the tunnel and fails once it is closed, so it needs
	// no e.mu.
	e.state.RLock()
	tunnel := e.wgTunnel
	e.state.RUnlock()
	if tunnel != nil {
		sampleHandshake(tunnel)
	}
	e.announcePreparationEnd()
	if !e.mu.TryLock() {
		return
	}
	defer e.mu.Unlock()
	// No operation is in progress: what is missing from the tunnel now is
	// a failure. Read again, the tunnel sampled above may have been replaced
	// meanwhile.
	current := e.currentTunnel()
	e.dropIPv6Locked(ctx)
	gone, broken := e.checkTunnelLinkLocked(ctx, current, w)
	if gone {
		e.removeTunnelLocked(ctx, current, true, broken)
		current, broken = tunnelState{}, nil
	}
	// What could not be read is not known to be missing: a busy or
	// interrupted netlink must not end a tunnel that works.
	unread := errors.Is(broken, netconf.ErrUnread)
	if unread {
		broken = nil
	}
	e.state.RLock()
	active := e.prot != nil
	e.state.RUnlock()
	if !active && e.recordLeftover && e.persistProtection(nil) == nil {
		slog.Info("record of the released protection removed")
	}
	// Without a protection too: a restore that failed is tried again.
	if e.dns.Maintain() {
		slog.Info("resolver configuration restored")
	}
	err := e.dropIPv6RoutesLocked()
	e.retryRoutesLocked(ctx)
	// Read after the removal above, which drops the routes. Every writer of
	// e.route holds e.mu, so it cannot change before Unlock.
	e.state.RLock()
	route := e.route
	e.state.RUnlock()
	fault, gap := "", ""
	detoured := false
	if route != nil {
		var missing []string
		if err == nil {
			missing, err = verifyRoutes(e.routing, *route)
		}
		if err == nil && len(missing) > 0 {
			gap = strings.Join(missing, ", ")
			if gap != w.routingGap {
				slog.Warn("tunnel routing incomplete; reinstalling", "missing", missing)
			}
			if _, err = e.routing.Repair(*route); err == nil && gap != w.routingGap {
				slog.Info("tunnel routing reinstalled")
			}
		}
		if err != nil {
			fault = err.Error()
			if fault != w.routingFault {
				slog.Error("tunnel routing not verified or repaired", "error", err)
			}
			switch {
			case errors.Is(err, netconf.ErrDetour):
				detoured = true
			case errors.Is(err, netconf.ErrUnread):
				unread = true
			default:
				broken = errors.Join(broken, err)
			}
		}
	}
	w.routingFault, w.routingGap = fault, gap
	e.recordTunnelCheckLocked(ctx, current, broken, unread, detoured)
	e.announceTunnelChange()
}

// maintainFirewall puts the table back when the protection is armed and the
// table is missing, after a failed apply, and when reapply is set. When no
// protection is armed and the last removal failed (a disconnect whose
// nft call failed or timed out), it removes the table again: otherwise the
// network would stay blocked for good. Until a removal succeeds, the status
// replies report it (releasePending).
func (e *Engine) maintainFirewall(ctx context.Context, reapply bool, w *watchdogState) {
	e.state.RLock()
	active := e.prot != nil
	e.state.RUnlock()
	if !active {
		// Without nft nothing can be removed, and nothing was installed.
		if !e.fwDirty.Load() || !nftAvailable() {
			w.leftoverTable = false
			return
		}
		if err := e.applyFirewall(ctx); err != nil {
			if !w.leftoverTable {
				slog.Error("table left installed with no protection armed; retrying its removal", "error", err)
			}
			w.leftoverTable = true
			return
		}
		if w.leftoverTable {
			slog.Info("table left installed with no protection armed: removed")
		}
		w.leftoverTable = false
		return
	}
	w.leftoverTable = false
	present, err := e.probeTable(ctx)
	e.state.RLock()
	active = e.prot != nil
	e.state.RUnlock()
	if !active {
		// Released meanwhile: the release removed the table itself.
		return
	}
	missing := err == nil && !present
	if missing && !w.tableMissing {
		slog.Warn("protection table missing; reinstalling")
		w.tableMissing = true
	}
	if missing || e.fwDirty.Load() || reapply {
		if e.applyFirewall(ctx) == nil {
			w.tableMissing = false
		}
	}
}

// probeTable asks nft whether the table is installed and caches the answer.
// Under fwMu, as the applies: a release that removes the table (and stores
// false) cannot land between the check and the Store, which would leave
// fwPresent true with no table until the next arm. The lock is released with
// defer, so a panic the watchdog recovers does not leave it held.
func (e *Engine) probeTable(ctx context.Context) (bool, error) {
	e.fwMu.Lock()
	defer e.fwMu.Unlock()
	present, err := tablePresent(ctx)
	if err == nil {
		e.fwPresent.Store(present)
	}
	return present, err
}

// refreshBridges records the bridges of this computer, local or not, and
// reports whether they changed.
func (e *Engine) refreshBridges() bool {
	bridges, uplinks, err := netconf.Bridges()
	if err != nil {
		return false
	}
	e.state.Lock()
	defer e.state.Unlock()
	if sameBridges(e.bridges, bridges) && slices.Equal(e.uplinkBridges, uplinks) {
		return false
	}
	e.bridges, e.uplinkBridges = bridges, uplinks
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
// it for later refreshes. spec.Networks are the networks announced with the
// tunnel addresses: only those that overlap no local network and, in
// exclusion mode, no excluded range are routed (routedNetworks). The
// announced list is kept as well, so that every refresh checks it again
// against the local networks of the moment (reapplyLocalNetworks): a network
// that appears after the connection (a roam, a second interface) is never
// taken into the tunnel.
//
// The rules of the physical addresses (spec.ReturnSources) are those of the
// moment as well, at the connection and at every change of network. The
// firewall guards each from before it exists until it is gone (returnGuard).
//
// Routes in place that the traffic does not follow, because of a rule of
// another program, are a failure too: the tunnel would be reported connected
// while it carries nothing.
func (e *Engine) applyRoutesLocked(spec netconf.RouteSpec) error {
	path, err := netconf.ReadPhysicalPath()
	if err != nil {
		return err
	}
	announced := spec.Networks
	spec.LocalPrefixes = e.bridgePrefixes()
	spec.Networks = routedNetworks(announced, e.localSubnets(), routeOptions(spec))
	spec.ReturnSources, spec.SharedNetworks = path.ReturnSources, path.SharedNetworks
	e.state.RLock()
	before := e.returnGuard
	e.state.RUnlock()
	if err := e.setReturnGuard(before.Union(spec.ReturnGuard())); err != nil {
		return err
	}
	if err := e.routing.Apply(spec); err != nil {
		return err
	}
	e.state.Lock()
	e.route = &spec
	e.routeAnnounced = announced
	e.state.Unlock()
	if err := e.setReturnGuard(spec.ReturnGuard()); err != nil {
		return err
	}
	_, err = e.routing.Verify(spec)
	return err
}

// routeOptions returns the options of spec that decide what stays outside
// the tunnel (keptOutside): the split mode and its ranges.
func routeOptions(spec netconf.RouteSpec) Options {
	opts := Options{SplitMode: spec.Split}
	for _, p := range spec.Ranges {
		opts.SplitRanges = append(opts.SplitRanges, p.String())
	}
	return opts
}

// refreshLocalNetworks records the subnets of the local networks
// (localSubnets) and what the routes take from the physical interfaces
// (netconf.PhysicalPath), and reports whether they changed.
func (e *Engine) refreshLocalNetworks() bool {
	nets := networkSnapshot(e.localSubnets())
	path, err := netconf.ReadPhysicalPath()
	e.state.Lock()
	defer e.state.Unlock()
	if err != nil {
		path = e.path
	}
	if slices.Equal(e.localNets, nets) && e.path.Equal(path) {
		return false
	}
	e.localNets, e.path = nets, path
	return true
}

// networkSnapshot returns prefixes sorted and without duplicates, so that
// two readings of the same networks compare equal whatever the order of the
// links and addresses.
func networkSnapshot(prefixes []netip.Prefix) []netip.Prefix {
	sorted := slices.Clone(prefixes)
	slices.SortFunc(sorted, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(sorted)
}

// onLocalNetworksChanged re-applies the firewall and the tunnel routes when
// the local networks change: a container or VM bridge appears or goes, an
// interface gains or loses a subnet, or the address of a strict reverse path
// filter changes, in the same subnet too.
func (e *Engine) onLocalNetworksChanged(ctx context.Context) {
	// The network watch and the watchdog both come here: one reading at a
	// time, or the older of two crossed readings could be recorded last.
	read := func() (bridges, changed bool) {
		e.localMu.Lock()
		defer e.localMu.Unlock()
		// Both snapshots are refreshed, whichever changed.
		bridges = e.refreshBridges()
		return bridges, e.refreshLocalNetworks() || bridges
	}
	bridges, changed := read()
	// Whatever changed: a route alone may move the Stealth transport to
	// another address.
	e.dropStaleStealth()
	if !changed {
		return
	}
	// The table at once, without the engine lock (as the watchdog does):
	// a connection holds that lock for a minute and more, and a bridge that
	// just became a way out must not keep its exception that long.
	e.state.RLock()
	active := e.prot != nil
	e.state.RUnlock()
	if bridges && active {
		_ = e.applyFirewall(ctx)
	}
	// The routes need the engine lock: never block the network watcher
	// behind a connection in progress.
	e.goBackground(func() { e.reapplyLocalNetworks(ctx) })
}

func (e *Engine) reapplyLocalNetworks(ctx context.Context) {
	defer logPanic("local networks refresh")
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reapplyLocalNetworksLocked(ctx)
}

func (e *Engine) reapplyLocalNetworksLocked(ctx context.Context) {
	if e.closing.Load() {
		return
	}
	e.state.RLock()
	active := e.prot != nil
	route := e.route
	announced := e.routeAnnounced
	addrs := e.tunnelAddrs
	e.state.RUnlock()
	if !active {
		return
	}
	_ = e.applyFirewall(ctx)
	if route == nil {
		return
	}
	spec := *route
	spec.Networks = announced
	err := e.applyRoutesLocked(spec)
	if errors.Is(err, netconf.ErrDetour) {
		// The routes are those of the network: nothing to try again, and the
		// watchdog watches the rule that comes before them.
		err = nil
	}
	e.recordRouteRefresh(err)
	// A tunnel address inside a local network refuses a configuration only
	// at the connection (addressConflict, for WireGuard and for OpenVPN).
	// One that a local network covers since then hides the host of that
	// network with the same address.
	hosts := make([]netip.Prefix, 0, len(addrs))
	for _, a := range addrs {
		hosts = append(hosts, netip.PrefixFrom(a, a.BitLen()))
	}
	if addressConflict(hosts, e.localSubnets(), routeOptions(spec)) {
		slog.Warn("a tunnel address now lies in a local network: the host of that network with the same address cannot be reached")
	}
}

// callerOwns reports whether caller may act on the current protection.
func (e *Engine) callerOwns(caller ipc.Caller) bool {
	owns, _, _ := e.ownership(caller, false)
	return owns
}

// callerMayRelease reports whether caller may release the current protection
// (disconnect, suspend): callerOwns, or its owner is away.
func (e *Engine) callerMayRelease(caller ipc.Caller) bool {
	owns, _, _ := e.ownership(caller, true)
	return owns
}

// ownership reports whether caller may act on the current protection: there
// is none, caller holds it, root acts for its owner, or it was restored from
// an unreadable record. For an explicit release (release true), an
// authorized account may also act when the owner is away
// (accessControl.ownerAway): the owner can no longer act, and the computer
// must not stay blocked until root steps in. takeover is then true. Taking
// over is limited to releasing: preparing or connecting still needs the
// protection released first, so that no client takes another account's
// tunnel over without being asked to. owner is the uid holding it.
func (e *Engine) ownership(caller ipc.Caller, release bool) (owns bool, owner uint32, takeover bool) {
	e.state.RLock()
	p := e.prot
	if p != nil {
		owner = p.Owner
	}
	e.state.RUnlock()
	if p == nil || owner == caller.UID || owner == ownerAnyone || caller.IsRoot() {
		return true, owner, false
	}
	if release && e.access.ownerAway(owner) {
		return true, owner, true
	}
	return false, owner, false
}

// ownedByAnother is the ownedByAnotherUser flag of the status replies for a
// protection held by owner: true when it belongs to another account, whether
// or not that account is there.
func ownedByAnother(caller ipc.Caller, owner uint32) bool {
	return owner != caller.UID && owner != ownerAnyone && !caller.IsRoot()
}

// ownerAwayFor is the ownerAway flag of the status replies: the protection
// belongs to another account that is away, so caller, once authorized, may
// release it (disconnect).
func (e *Engine) ownerAwayFor(caller ipc.Caller, owner uint32) bool {
	return ownedByAnother(caller, owner) && e.access.ownerAway(owner)
}

var errOwnedByAnotherUser = &ipc.Error{
	Code:    "runtime_owned_by_another_user",
	Message: "Another account of this computer controls the VPN. That account can release it, root too (sudo fuzevpn disconnect), and so can any authorized account by disconnecting once that account has no active session left.",
}
