// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

const (
	automaticNetworkRecord = "automatic-network.json"
	automaticRetryInterval = 24 * time.Hour
	maxAutomaticNodes      = 256
	// How long the service keeps trying to record a reported result after
	// the client stopped waiting.
	automaticUpdateTimeout = 10 * time.Second
)

// Keep only the current physical network. The watch also records a round
// trip A -> B -> A when nobody asked for a connection on B. Losing the
// default route briefly is not evidence that the network changed.
type automaticNetwork struct {
	mu       sync.Mutex
	identify func(context.Context) string
	now      func() time.Time
	current  string
	change   string
}

func (n *automaticNetwork) observe(ctx context.Context) string {
	id := n.identify(ctx)
	if id != "" {
		if n.current != "" && n.current != id {
			n.change = newEpoch()
		}
		n.current = id
	}
	return id
}

func (e *Engine) observeAutomaticNetwork(ctx context.Context) {
	// Never delay the netlink watch on a D-Bus call or an account lookup.
	e.goBackground(func() {
		n := &e.automatic
		if n.mu.TryLock() {
			defer n.mu.Unlock()
			n.observe(ctx)
		}
	})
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
	if network == "" {
		return notRecorded("network not identified")
	}
	var hints automaticHints
	err := e.vault.ReadJSON(caller.UID, automaticNetworkRecord, &hints)
	if err != nil && !errors.Is(err, vault.ErrNotFound) && !errors.Is(err, vault.ErrDamaged) {
		return notRecorded("storage unreadable")
	}
	// Read and write failures never fail a connection. Elapsed wall time
	// includes suspend. A backward clock jump forces a new direct attempt.
	now := n.now().UTC()
	reset := err != nil || hints.Generation == "" || hints.Nodes == nil ||
		hints.Network != network || n.change != "" && hints.Change != n.change ||
		now.Before(hints.Started) || now.Sub(hints.Started) >= automaticRetryInterval
	if reset {
		if update {
			return notRecorded("network changed or retry day elapsed")
		}
		hints = automaticHints{
			Network: network, Change: n.change, Generation: newEpoch(),
			Started: now, Nodes: make(map[string]blockedSteps),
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
	if reset || steps != hints.Nodes[key] {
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
		if e.vault.WriteJSON(caller.UID, automaticNetworkRecord, hints) != nil {
			return notRecorded("storage write failed")
		}
	}
	return map[string]any{
		"generation": hints.Generation,
		"wireguard":  steps.WireGuard,
		"amneziawg":  steps.AmneziaWG,
	}, nil
}
