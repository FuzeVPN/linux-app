// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"log/slog"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

var errEnableProtection = &ipc.Error{Code: "network_protection_failed", Message: "The network protection could not be enabled."}

// errNothingToResume is what a reconnection gets when the configuration it
// read went away, or was replaced, while it waited for the engine lock: a
// disconnect released it, or another connection came first. It answers
// false, as when there is nothing to reconnect, and never reaches a client.
var errNothingToResume = &ipc.Error{Code: "nothing_to_resume", Message: "Nothing to reconnect."}

// reconnected is the answer of a reconnection whose connection returned
// ipcErr.
func reconnected(ipcErr *ipc.Error) (any, *ipc.Error) {
	switch {
	case ipcErr == errNothingToResume:
		return false, nil
	case ipcErr != nil:
		return nil, ipcErr
	}
	return true, nil
}

// resumeOptions returns the options of the protection of protocol in place,
// or fallback without one. A reconnection uses them: the clients prepare the
// protection with the current settings before they ask for it, and the
// options cached with an older configuration must never replace them.
func (e *Engine) resumeOptions(protocol Protocol, fallback Options) Options {
	e.state.RLock()
	defer e.state.RUnlock()
	if e.prot != nil && e.prot.Protocol == protocol {
		return e.prot.Options
	}
	return fallback
}

// armedOptions returns the options of the protection in place, whatever its
// protocol, or fallback without one. The connections the service makes by
// itself use them: the protection in place is the kill switch restored
// from the previous run, the one of the tunnel that was lost, or the one an
// earlier attempt of the same run armed (a client that arms one stops the
// run), and it is at least as recent as the options recorded with the
// connection, which must never replace it (a kill switch removed by the
// service alone).
func (e *Engine) armedOptions(fallback Options) Options {
	e.state.RLock()
	defer e.state.RUnlock()
	if e.prot != nil {
		return e.prot.Options
	}
	return fallback
}

type armedOptionsKey struct{}

// withArmedOptions returns ctx telling a connection to keep the options of
// the protection in place (armedOptions), read once the engine lock is held.
func withArmedOptions(ctx context.Context) context.Context {
	return context.WithValue(ctx, armedOptionsKey{}, true)
}

func keepsArmedOptions(ctx context.Context) bool {
	kept, _ := ctx.Value(armedOptionsKey{}).(bool)
	return kept
}

// startingOptions returns the options of a connection of protocol, once the
// engine lock is held and before it changes anything: those of the protection
// in place for an attempt of the service (armedOptions). A client starts from
// those of the protection in place, if it has the same protocol, for a
// reconnection (resumeOptions), and from opts for a new connection, which
// ends the resumption of a restored one; it never lowers what is in force
// (keepInForce). current is that of connectWireGuardWith.
func (e *Engine) startingOptions(ctx context.Context, caller ipc.Caller, protocol Protocol, opts Options, current func() bool) (Options, *ipc.Error) {
	switch {
	case current != nil && !current():
		return opts, errNothingToResume
	case keepsArmedOptions(ctx):
		return e.armedOptions(opts), nil
	case current != nil:
		opts = e.resumeOptions(protocol, opts)
	default:
		if err := e.forgetRestoredResumeFor(caller); err != nil {
			return opts, err
		}
	}
	opts, _ = e.keepInForce(opts)
	return opts, nil
}

// claimProtectionLocked gives the protection to caller before a connection.
// The tunnel uses the identity of caller, so the protection, the tunnel and
// its reconnection cache belong to the same account: root connecting with
// its own FuzeVPN identity takes over the protection of another account,
// whereas a prepareConnection of root alone keeps the owner (prepareLocked).
func (e *Engine) claimProtectionLocked(caller ipc.Caller) {
	e.state.Lock()
	if e.prot != nil {
		e.prot.Owner = caller.UID
	}
	e.state.Unlock()
}

// connectionReport logs local conflicts at debug level for a service run:
// runBoot already reports each cause once, even when it lasts for hours.
func connectionReport(ctx context.Context) func(string, ...any) {
	if keepsArmedOptions(ctx) {
		return slog.Debug
	}
	return slog.Warn
}

// replaceTunnelLocked is the point of no return for a validated connection.
// Stop the other protocol first, then the one about to restart. Both must
// be down before removing routes: a tunnel without its routes could show
// fresh handshakes while traffic leaves outside it. Keep protection armed.
func (e *Engine) replaceTunnelLocked(ctx context.Context, caller ipc.Caller, protocol Protocol, opts Options, reconnect bool) *ipc.Error {
	if failure := e.replaceOptionsLocked(ctx, caller, opts); failure != nil {
		return failure
	}
	if protocol == WireGuard {
		e.stopOpenVPNLocked()
		e.stopWireGuardLocked()
	} else {
		e.stopWireGuardLocked()
		e.stopOpenVPNLocked()
	}

	switch {
	case protocol == WireGuard && recovering(ctx):
		// The recovery replays the WireGuard cache. Keep it for retries.
		e.forgetReconnectLocked(OpenVPN)
	case !reconnect:
		e.forgetReconnectLocked(WireGuard, OpenVPN)
	}
	if protocol == WireGuard {
		e.state.Lock()
		e.endpoints = nil
		e.state.Unlock()
	}
	e.claimProtectionLocked(caller)
	e.lowerToPreparedLocked(ctx)
	return e.prepareLocked(ctx, caller, protocol, opts)
}

// recordConnectionLocked updates client intent after the tunnel has been
// confirmed. A replay keeps the device placement, and attempts made by the
// service leave the last explicit command alone.
func (e *Engine) recordConnectionLocked(ctx context.Context, uid uint32, location locationID, reconnect bool) {
	if keepsArmedOptions(ctx) {
		return
	}
	if !reconnect {
		e.deviceAtLocked(uid, location)
	}
	e.clientConnectedLocked()
}

// clientConnectedLocked follows a connection of either protocol that a client
// asked for, not one the service made by itself: the earlier commands are
// superseded, and the last disconnect no longer holds.
func (e *Engine) clientConnectedLocked() {
	e.attempts.Add(1)
	e.forgetStopLocked()
}

// forgetReconnectLocked drops the reconnection caches of protocols once the
// tunnels they describe were stopped by a newer request: a new connection
// (not a reconnection, which replays the cache and keeps it for its next
// attempt) or a suspension for a migration. Until a connection succeeds, a
// reconnection then resumes nothing instead of the configuration that was
// left, on another server or without the disguise the newer request asked
// for (as setWireGuardResumeLocked does for wireguard-last.json). The engine
// lock is held.
func (e *Engine) forgetReconnectLocked(protocols ...Protocol) {
	e.state.Lock()
	defer e.state.Unlock()
	for _, protocol := range protocols {
		if protocol == WireGuard {
			e.wgReconnect = nil
		} else {
			e.ovpnReconnect = nil
		}
	}
}

// connectedSince reports whether a connection of either protocol succeeded
// since connections was seen. Only a connection holding the engine lock
// changes the count, so the answer given to a caller holding that lock does
// not change until it lets go.
func (e *Engine) connectedSince(seen uint64) bool {
	e.state.RLock()
	defer e.state.RUnlock()
	return e.connections != seen
}
