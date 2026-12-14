// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"log/slog"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
)

// Recovery of a tunnel lost without a request.
//
// A tunnel can go away behind the service: another program deletes the
// WireGuard interface, the OpenVPN client exits or is killed. The watchdog
// removes what is left of it and keeps the protection in its prepared phase,
// so an armed kill switch goes on blocking. The window reconnects when it is
// open. Without it nothing did, and a user of the command line stayed
// offline until a new connection.
//
// The service therefore replays the connection itself, with the
// configuration it kept in memory for the reconnections (wgReconnect,
// ovpnReconnect), as a boot connection does: attempts under the engine lock,
// a delay doubled after each failure, a new attempt as soon as the network
// comes back, and the end of the run as soon as a client acts
// (supersedeBoot). The protection in place is never released by the run,
// whatever the outcome: only a disconnect lifts a kill switch.
//
// The account can turn this off with its automatic reconnection setting,
// which the clients send with every connection (autoReconnect). The status
// then tells that the connection was lost, and the command line client what
// to do.

// bootRecover is the run that replays a connection lost while the service
// was running.
const bootRecover bootKind = "recovery"

// recoverOpenVPN makes one attempt of an OpenVPN recovery. A variable for
// the tests.
var recoverOpenVPN = func(e *Engine, ctx context.Context, caller ipc.Caller, cache *ovpnReconnectCache) *ipc.Error {
	// The certificate was issued for a key the account no longer holds:
	// replaying it would fail the same way every time.
	if !e.openVPNReplayable(caller, cache.args) {
		return profileRejected()
	}
	// The guard of the run already checked, under the engine lock, that the
	// cache is still the one to replay (bootStillWanted).
	return e.connectOpenVPNWith(ctx, caller, cache.args, cache.opts, func() bool { return true })
}

// tunnelLinkGone reports whether the interface of a running tunnel no
// longer exists. A variable for the tests.
var tunnelLinkGone = netconf.LinkGone

// recoveryWanted reads the automatic reconnection setting sent with a
// connection. A client that does not send it (an earlier version) keeps
// the default of the setting, which is on.
func recoveryWanted(setting *bool) bool {
	return setting == nil || *setting
}

type recoveringKey struct{}

// recovering reports whether ctx belongs to a recovery run.
func recovering(ctx context.Context) bool {
	is, _ := ctx.Value(recoveringKey{}).(bool)
	return is
}

// announceConnected tells the clients that a connection succeeded. A
// recovery brings back the connection a client already knows, on the same
// server: the clients only have to read the state again (statusChanged),
// whereas tunnelConnected from another process means a location they cannot
// tell.
func (e *Engine) announceConnected(ctx context.Context, caller ipc.Caller) {
	if recovering(ctx) {
		e.events.publish("statusChanged")
		return
	}
	e.events.publishFor("tunnelConnected", caller)
}

// tunnelLostLocked records that the tunnel of protocol went away without a
// request and starts its recovery when the account allows it. The engine
// lock is held; the tunnel is already stopped and the protection lowered to
// its prepared phase.
func (e *Engine) tunnelLostLocked(ctx context.Context, protocol Protocol) {
	e.state.Lock()
	e.tunnelLost = true
	wgCache, ovpnCache, seen := e.wgReconnect, e.ovpnReconnect, e.connections
	e.state.Unlock()
	run := &bootRun{kind: bootRecover, restored: true}
	wanted := false
	switch protocol {
	case WireGuard:
		if wgCache == nil {
			return
		}
		cache := wgCache
		wanted = recoveryWanted(cache.args.AutoReconnect)
		run.uid, run.account, run.publicKey, run.args, run.opts = cache.uid, cache.account, cache.publicKey, cache.args, cache.opts
		run.still = func() bool {
			e.state.RLock()
			defer e.state.RUnlock()
			return e.wgReconnect == cache && e.connections == seen
		}
		run.connect = func(ctx context.Context, caller ipc.Caller) *ipc.Error {
			if !e.wireGuardReplayable(cache) {
				return errKeyUnavailable
			}
			return bootConnect(e, ctx, caller, cache.args, cache.opts)
		}
	case OpenVPN:
		if ovpnCache == nil {
			return
		}
		cache := ovpnCache
		wanted = recoveryWanted(cache.args.AutoReconnect)
		run.uid = cache.uid
		run.still = func() bool {
			e.state.RLock()
			defer e.state.RUnlock()
			return e.ovpnReconnect == cache && e.connections == seen
		}
		run.connect = func(ctx context.Context, caller ipc.Caller) *ipc.Error {
			return recoverOpenVPN(e, ctx, caller, cache)
		}
	}
	if !wanted {
		slog.Info("the lost tunnel is not reconnected: automatic reconnection is off for this connection", "protocol", string(protocol))
		return
	}
	if e.closing.Load() {
		return
	}
	slog.Info("reconnecting the lost tunnel", "protocol", string(protocol), "uid", run.uid)
	e.launchBoot(ctx, run)
}

// wireGuardReplayable reports whether cache can still be replayed: the
// identity of the account is the one that connected, and the Stealth
// entries, if any, have not expired (the checks of reconnectWireGuard).
func (e *Engine) wireGuardReplayable(cache *wgReconnectCache) bool {
	if cache.publicKey == "" {
		// Recorded before the identity was read: connectKey decides.
		return stealthReplayable(cache.args)
	}
	id, err := e.idsFor(cache.args).Load(cache.uid)
	if err != nil {
		return false
	}
	public, err := id.PublicKey()
	return err == nil && id.AccountID == cache.account && public == cache.publicKey && stealthReplayable(cache.args)
}

// reconnecting reports whether the service is bringing a connection back by
// itself for uid (or for anyone, for root): the connection at startup, the
// resumption after a restart of the service, or the recovery of a lost
// tunnel.
func (e *Engine) reconnecting(caller ipc.Caller) bool {
	e.bootMu.Lock()
	defer e.bootMu.Unlock()
	return e.boot != nil && e.boot.ctx.Err() == nil && (caller.IsRoot() || e.boot.uid == caller.UID)
}
