// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"log/slog"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
)

// The path of the tunnel through the physical network: what must follow the
// addresses of this computer while the tunnel is up.

// setReturnGuard renders guard in the firewall. After a failure the previous
// one is kept, as in the table: the rules it stands for must not change.
func (e *Engine) setReturnGuard(guard firewall.ReturnGuard) error {
	e.state.Lock()
	before := e.returnGuard
	e.returnGuard = guard
	active := e.prot != nil
	e.state.Unlock()
	if !active || before.Equal(guard) {
		return nil
	}
	err := e.applyFirewall(context.Background())
	if err != nil {
		e.state.Lock()
		e.returnGuard = before
		e.state.Unlock()
	}
	return err
}

// recordRouteRefresh keeps the result of a refresh of the routes of the
// tunnel, for the watchdog, and logs a failure once.
func (e *Engine) recordRouteRefresh(err error) {
	fault := ""
	if err != nil {
		fault = err.Error()
	}
	e.state.Lock()
	changed := fault != e.routesFault
	e.routesDirty, e.routesFault = err != nil, fault
	e.state.Unlock()
	switch {
	case changed && err != nil:
		slog.Warn("routes not refreshed; retrying", "error", err)
	case changed:
		slog.Info("routes refreshed")
	}
}

// retryRoutesLocked brings the routes of the tunnel to the network of the
// moment when a refresh failed: nothing else would, the change of network is
// over.
func (e *Engine) retryRoutesLocked(ctx context.Context) {
	e.state.RLock()
	due := e.route != nil && e.routesDirty
	e.state.RUnlock()
	if due {
		e.reapplyLocalNetworksLocked(ctx)
	}
}

// dropStaleStealth closes the connections of the Stealth transport that left
// from an address this computer lost.
func (e *Engine) dropStaleStealth() {
	e.state.RLock()
	var engine stealthEngine
	if e.wgStealth != nil {
		engine = e.wgStealth.engine
	}
	e.state.RUnlock()
	if engine == nil {
		return
	}
	if n := engine.DropStale(); n > 0 {
		slog.Info("the network address changed: stealth connections of the previous one closed", "connections", n)
	}
}

// logForeignUplink names the likely cause of a connection that got no answer
// when the Internet access of this computer is itself a tunnel. The clients
// have no code for it.
func logForeignUplink() {
	if name := netconf.ForeignUplink(); name != "" {
		slog.Warn("the IPv4 access of this computer goes through another tunnel or a PPP link: "+
			"when a program carries it over IP (another VPN, clatd), the protection blocks its packets", "interface", name)
	}
}
