// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// Explicit stops.
//
// "Disconnect" is a general stop: it concerns every account of the computer,
// and also releases the protection of an owner who is away. Signing out of an
// account or removing its device only ends the VPN of that account: the
// clients then send disconnectAll with ownOnly, an own stop, which never
// reaches the tunnel, the protection, the operation or the run of another
// account, whoever asks. A disconnect that finds nothing to stop is an own
// stop too: it must not cancel what another account is preparing.

// explicitStop is one request to stop the VPN.
type explicitStop struct {
	caller ipc.Caller
	// own limits the stop to the account of caller.
	own bool
	// conditional is set for a stop sent with the generation of an attempt: a
	// step of that attempt, not the wish of the user to stay disconnected.
	conditional bool
}

// ownOnlyArg reads the ownOnly argument of disconnectAll. A stop limited to
// its author is never a step of an attempt: with a generation it is refused,
// as anything but a boolean is.
func ownOnlyArg(raw json.RawMessage) (bool, *ipc.Error) {
	var args struct {
		OwnOnly    json.RawMessage `json:"ownOnly"`
		Generation any             `json:"stopGeneration"`
	}
	if len(raw) != 0 && !decode(raw, &args) {
		return false, errInvalidConfig
	}
	switch string(args.OwnOnly) {
	case "", "false":
		return false, nil
	case "true":
		if args.Generation == nil || args.Generation == "" {
			return true, nil
		}
	}
	return false, errInvalidConfig
}

// idle reports whether there is neither a protection nor a tunnel.
func (e *Engine) idle() bool {
	e.state.RLock()
	defer e.state.RUnlock()
	return e.prot == nil && e.wgTunnel == nil && e.ovpnProc == nil
}

// heldByAnother reports whether the protection, a tunnel or the connection in
// progress belongs to another account than uid. Unlike ownedByAnother it makes
// no exception for root: an own stop is about whose VPN it is, not about who
// may stop it. A protection without a known owner may be released by any
// account allowed to control the VPN, not by a request that PolkitOwnAction
// alone allowed (an inactive session): its author does not hold it.
func (e *Engine) heldByAnother(ctx context.Context, uid uint32) bool {
	ownScopeOnly, _ := ctx.Value(ownScopeOnlyKey{}).(bool)
	e.opMu.Lock()
	connecting := e.opCancel != nil && e.opOwner != uid
	e.opMu.Unlock()
	e.state.RLock()
	defer e.state.RUnlock()
	return connecting ||
		(e.prot != nil && e.prot.Owner != uid && (ownScopeOnly || e.prot.Owner != ownerAnyone)) ||
		(e.wgTunnel != nil && e.wgOwner != uid) ||
		(e.ovpnProc != nil && e.ovpnOwner != uid)
}

// lockForOwnStop takes the engine lock for an own stop of caller, once its
// runs and operations are cancelled. A VPN of another account refuses it at
// once, without a wait and before anything changes, and again under the lock.
func (e *Engine) lockForOwnStop(ctx context.Context, caller ipc.Caller) *ipc.Error {
	if e.heldByAnother(ctx, caller.UID) {
		return errOwnedByAnotherUser
	}
	mine := func(run *bootRun) bool { return run.uid == caller.UID }
	e.cancelBoot(mine)
	e.cancelOwnOperations(caller.UID)
	e.mu.Lock()
	if e.heldByAnother(ctx, caller.UID) {
		e.mu.Unlock()
		return errOwnedByAnotherUser
	}
	// Again under the lock, for the run a resumption may have left its place
	// to meanwhile (replaceBoot).
	e.cancelBoot(mine)
	return nil
}

// countStopLocked makes the generations of the accounts concerned by stop
// obsolete (stopGeneration). released tells that it releases a protection,
// which another account may have prepared (root for the owner).
func (e *Engine) countStopLocked(stop explicitStop, released bool) {
	if !stop.own {
		e.stops.Add(1)
		return
	}
	uid := stop.caller.UID
	e.ownStopsMu.Lock()
	defer e.ownStopsMu.Unlock()
	if e.ownStops == nil {
		e.ownStops = map[uint32]uint64{}
	}
	e.ownStops[uid]++
	if prepared := e.prepared.Load(); released && prepared != nil && prepared.uid != uid {
		e.ownStops[prepared.uid]++
	}
}

// The stop marker.
//
// The connection at startup is made once per start of the computer. The
// service itself starts more often: package update, restart, crash. An
// explicit stop therefore leaves a record of the boot it was made in, which
// keeps that connection from coming back before the computer restarts. A
// connection made by a client, or enabling the connection at startup, removes
// it. The resumption of a connection the service interrupted itself does not
// read it.
const stopRecord = "stopped.json"

type stopMarker struct {
	BootID string `json:"boot_id"`
	// All: a general stop. UIDs: the accounts of the own stops.
	All  bool     `json:"all"`
	UIDs []uint32 `json:"uids"`
}

// concerns reports whether uid was stopped during this boot. A nil marker
// concerns nobody.
func (m *stopMarker) concerns(uid uint32) bool {
	return m != nil && (m.All || slices.Contains(m.UIDs, uid))
}

// with returns the marker once stopped as well, or nil when the boot is
// unknown.
func (m *stopMarker) with(all bool, uids ...uint32) *stopMarker {
	next := &stopMarker{BootID: currentBootID(), All: all, UIDs: []uint32{}}
	if next.BootID == "" {
		return nil
	}
	if m != nil && m.BootID == next.BootID {
		next.All = all || m.All
		next.UIDs = append(next.UIDs, m.UIDs...)
	}
	for _, uid := range uids {
		if !slices.Contains(next.UIDs, uid) {
			next.UIDs = append(next.UIDs, uid)
		}
	}
	return next
}

// readStopMarker returns the marker of this boot, or nil: one that cannot be
// read, or of an unknown boot, stops nothing.
func readStopMarker(dir string) *stopMarker {
	data, err := os.ReadFile(filepath.Join(dir, stopRecord))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var m stopMarker
	if err == nil {
		err = json.Unmarshal(data, &m)
	}
	if err != nil {
		slog.Warn("record of the last disconnect unreadable", "error", err)
		return nil
	}
	if boot := currentBootID(); boot == "" || m.BootID != boot {
		return nil
	}
	return &m
}

func (m *stopMarker) write(dir string) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return vault.WriteFileAtomic(filepath.Join(dir, stopRecord), data, 0o600)
}

// recordStopLocked records stop before it changes anything. A failure never
// refuses the stop: it then holds until the service ends.
func (e *Engine) recordStopLocked(stop explicitStop) {
	var next *stopMarker
	if stop.own {
		next = e.stopped.Load().with(false, stop.caller.UID)
	} else {
		next = e.stopped.Load().with(true)
	}
	if next == nil {
		slog.Warn("disconnect not recorded: the start of the computer cannot be identified")
		return
	}
	e.stopped.Store(next)
	if err := next.write(e.cfg.StateDir); err != nil {
		slog.Warn("disconnect not recorded: the connection at startup may come back when the service restarts", "error", err)
	}
}

// forgetStopLocked removes the marker: a client wants a connection again.
func (e *Engine) forgetStopLocked() {
	e.stopped.Store(nil)
	if err := os.Remove(filepath.Join(e.cfg.StateDir, stopRecord)); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("record of the last disconnect not removed", "error", err)
	}
}

// RecordStop records a general stop for the next start of the service. The
// administrator recovery (fuzevpnd --recover-network) calls it with
// ForgetResume: neither the interrupted connection nor the one at startup
// comes back before the computer restarts.
func RecordStop(cfg Config) error {
	if _, err := os.Stat(cfg.StateDir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	next := readStopMarker(cfg.StateDir).with(true)
	if next == nil {
		return errors.New("the start of the computer cannot be identified")
	}
	return next.write(cfg.StateDir)
}
