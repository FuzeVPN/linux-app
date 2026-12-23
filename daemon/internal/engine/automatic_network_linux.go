// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

const (
	automaticNetworkRecord = "automatic-network.json"
	automaticRetryInterval = 24 * time.Hour
	maxAutomaticNodes      = 256
	maxPendingUsers        = 32
	// How long the service keeps trying to record a reported result after
	// the client stopped waiting.
	automaticUpdateTimeout = 10 * time.Second
	automaticProbeInterval = 500 * time.Millisecond
)

// Keep only the current physical network. The watch also records a round
// trip A -> B -> A when nobody asked for a connection on B. Losing the
// default route briefly is not evidence that the network changed.
type automaticNetwork struct {
	mu          sync.Mutex
	watchQueued atomic.Bool
	identify    func(context.Context) string
	now         func() time.Time
	current     string
	change      string
	// One coalesced plan per Unix account, never exposed or written until
	// the service identifies the network again. Protected by mu.
	pending    map[uint32]automaticHints
	retryUntil time.Time
}

func (n *automaticNetwork) observe(ctx context.Context) string {
	id := n.identify(ctx)
	if id != "" {
		if n.current != "" && n.current != id {
			n.change = newEpoch()
			if len(n.pending) != 0 {
				slog.Info("automatic protocol result not recorded", "reason", "network changed while pending")
				clear(n.pending)
			}
		}
		n.current = id
	}
	return id
}

func (e *Engine) observeAutomaticNetwork(ctx context.Context) {
	// Never delay the netlink watch or lose the sole observation of a
	// different network while a deferred report is using the vault. Allow
	// just one waiting lookup, plus another event during the lookup itself.
	n := &e.automatic
	if !n.watchQueued.CompareAndSwap(false, true) {
		return
	}
	if !e.goBackground(func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.watchQueued.Store(false)
		if !e.closing.Load() && ctx.Err() == nil {
			e.retryAutomaticReportsLocked(ctx)
		}
	}) {
		n.watchQueued.Store(false)
	}
}

// A VPN link notification can coincide with an unavailable NM profile.
// The watch retries on link events. Also retry for the duration of a report
// in case the profile comes back without any further netlink event.
// Only one worker probes for all users. The next IPC read can also confirm
// the pending plan, even if the outage lasts longer than the retry budget.
func (e *Engine) queueAutomaticReportLocked(uid uint32, hints automaticHints) bool {
	n := &e.automatic
	if e.closing.Load() {
		return false
	}
	for account, plan := range n.pending {
		if !n.valid(plan, n.current) {
			slog.Info("automatic protocol result not recorded", "reason", "pending generation expired")
			delete(n.pending, account)
		}
	}
	if _, queued := n.pending[uid]; !queued && len(n.pending) >= maxPendingUsers {
		return false
	}
	if n.pending == nil {
		n.pending = make(map[uint32]automaticHints)
	}
	n.pending[uid] = hints
	if n.retryUntil.IsZero() && !e.goBackground(e.retryAutomaticReports) {
		delete(n.pending, uid)
		return false
	}
	n.retryUntil = time.Now().Add(automaticUpdateTimeout)
	return true
}

func (e *Engine) retryAutomaticReports() {
	// No faster than a profile lookup's own deadline. Never hold the
	// network lock between probes, or block the next step of the chain.
	tick := time.NewTicker(automaticProbeInterval)
	defer tick.Stop()
	for range tick.C {
		if !e.probeAutomaticReports() {
			return
		}
	}
}

func (e *Engine) probeAutomaticReports() bool {
	n := &e.automatic
	n.mu.Lock()
	defer n.mu.Unlock()
	if !e.closing.Load() && len(n.pending) != 0 && time.Now().Before(n.retryUntil) {
		ctx, cancel := context.WithDeadline(context.Background(), n.retryUntil)
		defer cancel()
		e.retryAutomaticReportsLocked(ctx)
		if len(n.pending) != 0 {
			return true
		}
	}
	n.retryUntil = time.Time{}
	return false
}

func (e *Engine) retryAutomaticReportsLocked(ctx context.Context) {
	n := &e.automatic
	network := n.observe(ctx)
	if network == "" {
		return
	}
	// A directory service may be slow. Do not start another account
	// lookup under the lock after spending one probe interval here.
	until := time.Now().Add(automaticProbeInterval)
	for uid, plan := range n.pending {
		if e.closing.Load() || ctx.Err() != nil || time.Now().After(until) {
			return
		}
		var saved automaticHints
		err := e.vault.ReadJSON(uid, automaticNetworkRecord, &saved)
		if e.closing.Load() || ctx.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, vault.ErrNotFound) && !errors.Is(err, vault.ErrDamaged) {
			continue
		}
		if err == nil && saved.Generation == plan.Generation && n.valid(saved, network) && n.valid(plan, network) {
			if e.vault.WriteJSON(uid, automaticNetworkRecord, plan) != nil {
				slog.Info("automatic protocol result not recorded", "reason", "storage write failed")
				continue
			}
		} else {
			slog.Info("automatic protocol result not recorded", "reason", "pending generation no longer valid")
		}
		delete(n.pending, uid)
	}
}

func (n *automaticNetwork) valid(hints automaticHints, network string) bool {
	now := n.now().UTC()
	return hints.Generation != "" && hints.Nodes != nil && hints.Network == network &&
		(n.change == "" || hints.Change == n.change) &&
		!now.Before(hints.Started) && now.Sub(hints.Started) < automaticRetryInterval
}

// The vault holds only hashes of the physical network and of node IDs.
// Neither the network's name nor an entry or a relay is recorded.
type automaticHints struct {
	Network    string                  `json:"network"`
	Change     string                  `json:"change,omitempty"`
	Generation string                  `json:"generation"`
	Started    time.Time               `json:"started"`
	Nodes      map[string]blockedSteps `json:"nodes"`
}

type blockedSteps struct {
	WireGuard bool `json:"wireguard"`
	AmneziaWG bool `json:"amneziawg"`
}

type automaticNetworkArgs struct {
	Location   string `json:"locationId"`
	Generation string `json:"generation"`
	Step       string `json:"step"`
	Blocked    *bool  `json:"blocked"`
}

func (e *Engine) handleAutomaticNetwork(ctx context.Context, caller ipc.Caller, req ipc.Request) (any, *ipc.Error) {
	var args automaticNetworkArgs
	if !decode(req.Args, &args) || strings.TrimSpace(args.Location) == "" || len(args.Location) > 256 {
		return nil, ipc.Errorf("invalid_argument", "missing or invalid location")
	}
	update := args.Blocked != nil
	if update && (args.Generation == "" || (args.Step != "wireguard" && args.Step != "amneziawg")) ||
		!update && (args.Generation != "" || args.Step != "") {
		return nil, ipc.Errorf("invalid_argument", "invalid automatic protocol hint")
	}
	// The client waits two seconds at most and the request ends when it
	// stops waiting. A result it reports was measured already: a busy
	// service or store must not lose it, so record it within a limit of
	// its own. A read that nobody waits for any more is abandoned.
	notRecorded := func(reason string) (any, *ipc.Error) {
		if update {
			slog.Info("automatic protocol result not recorded", "step", args.Step, "reason", reason)
		}
		return nil, nil
	}
	if update {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), automaticUpdateTimeout)
		defer cancel()
	}
	n := &e.automatic
	n.mu.Lock()
	defer n.mu.Unlock()
	if ctx.Err() != nil {
		return notRecorded("timeout")
	}
	network := n.observe(ctx)
	if !update && network == "" && ctx.Err() == nil {
		// Re-read the route and profile together. Two 500 ms lookups fit
		// within the GUI's two-second budget for the initial plan.
		network = n.observe(ctx)
	}
	if network == "" && (!update || n.current == "") {
		return notRecorded("network not identified")
	}
	var hints automaticHints
	err := e.vault.ReadJSON(caller.UID, automaticNetworkRecord, &hints)
	if err != nil && !errors.Is(err, vault.ErrNotFound) && !errors.Is(err, vault.ErrDamaged) {
		return notRecorded("storage unreadable")
	}
	// Read and write failures never fail a connection. Elapsed wall time
	// includes suspend. A backward clock jump forces a new direct attempt.
	// n.current identifies which outstanding generation can receive a
	// provisional report. It never authorizes using or persisting one.
	reset := err != nil || !n.valid(hints, n.current)
	pending, queued := n.pending[caller.UID]
	if queued && (reset || pending.Generation != hints.Generation || !n.valid(pending, n.current)) {
		slog.Info("automatic protocol result not recorded", "reason", "pending generation no longer valid")
		delete(n.pending, caller.UID)
		queued = false
	}
	if queued {
		hints = pending
		// A rejected update must not mutate the plan that is still queued.
		hints.Nodes = maps.Clone(pending.Nodes)
	}
	if reset {
		if update {
			return notRecorded("network changed or retry day elapsed")
		}
		hints = automaticHints{
			Network: network, Change: n.change, Generation: newEpoch(),
			Started: n.now().UTC(), Nodes: make(map[string]blockedSteps),
		}
	}
	key := networkDigest("node", args.Location)
	steps := hints.Nodes[key]
	if update {
		if args.Generation != hints.Generation {
			return notRecorded("earlier generation")
		}
		if args.Step == "wireguard" {
			steps.WireGuard = *args.Blocked
		} else {
			steps.AmneziaWG = *args.Blocked
		}
	}
	if reset || queued || steps != hints.Nodes[key] {
		if !steps.WireGuard && !steps.AmneziaWG {
			delete(hints.Nodes, key)
		} else {
			if _, found := hints.Nodes[key]; !found && len(hints.Nodes) >= maxAutomaticNodes {
				return notRecorded("too many nodes")
			}
			hints.Nodes[key] = steps
		}
		if ctx.Err() != nil {
			return notRecorded("timeout")
		}
		if network == "" {
			if !e.queueAutomaticReportLocked(caller.UID, hints) {
				return notRecorded("background retry unavailable")
			}
			return nil, nil
		}
		if e.vault.WriteJSON(caller.UID, automaticNetworkRecord, hints) != nil {
			return notRecorded("storage write failed")
		}
		delete(n.pending, caller.UID)
	}
	return map[string]any{
		"generation": hints.Generation,
		"wireguard":  steps.WireGuard,
		"amneziawg":  steps.AmneziaWG,
	}, nil
}
