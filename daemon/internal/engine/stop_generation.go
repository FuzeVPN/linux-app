// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// A preparation can be followed by several API requests and, in automatic
// mode, another preparation. During those gaps no operation is queued for
// cancelOperation to reach. A new preparation supersedes the earlier one
// even without a stop. A successful activation, including one by a legacy
// client without a preparation, also ends the previous attempt.
func (e *Engine) stopGeneration() string {
	return e.events.epoch + ":" + strconv.FormatUint(e.stops.Load(), 10) + ":" + strconv.FormatUint(e.attempts.Load(), 10)
}

// Only the process preparing the source of the migration can suspend it.
// In particular, older clients send no generation on suspendForMigration.
type preparedCommand struct {
	uid        uint32
	pid        int32
	protocol   Protocol
	generation string
}

func (e *Engine) guardSuspension(ctx context.Context, caller ipc.Caller, protocol Protocol) (context.Context, *ipc.Error) {
	source := e.prepared.Load()
	previous := operationGuard(ctx)
	guard := func() *ipc.Error {
		if previous != nil {
			if err := previous(); err != nil {
				return err
			}
		}
		if source == nil || e.prepared.Load() != source || source.uid != caller.UID ||
			source.pid != caller.PID || source.protocol != protocol || source.generation != e.stopGeneration() {
			return errCancelled
		}
		return nil
	}
	if err := guard(); err != nil {
		return nil, err
	}
	return withOperationGuard(ctx, guard), nil
}

// checkContinuation runs under mu after any wait, before the first change.
func (e *Engine) checkContinuation(ctx context.Context) *ipc.Error {
	if e.closing.Load() {
		return errShuttingDown
	}
	// A boot run superseded by a client has its own result, even if its
	// context was also cancelled while waiting for the engine.
	if guard := operationGuard(ctx); guard != nil {
		if err := guard(); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return errCancelled
	}
	return nil
}

// guardContinuation refuses an obsolete request before it changes the
// resumption state. Check again under mu in beginOperation or
// prepareConnection, as a disconnect may win the lock in the meantime.
func (e *Engine) guardContinuation(ctx context.Context, raw json.RawMessage) (context.Context, *ipc.Error) {
	var args struct {
		Generation string `json:"stopGeneration"`
	}
	if len(raw) != 0 && !decode(raw, &args) {
		return nil, errInvalidConfig
	}
	if args.Generation == "" {
		return ctx, nil
	}
	guard := func() *ipc.Error {
		if args.Generation != e.stopGeneration() {
			return errCancelled
		}
		return nil
	}
	if err := guard(); err != nil {
		return nil, err
	}
	return withOperationGuard(ctx, guard), nil
}

func (e *Engine) prepareConnection(ctx context.Context, caller ipc.Caller, protocol Protocol, raw json.RawMessage) (any, *ipc.Error) {
	var args struct {
		TrackStop  bool   `json:"trackStop"`
		Generation string `json:"stopGeneration"`
		NewAttempt bool   `json:"newAttempt"`
	}
	opts, err := parseOptions(raw)
	if err != nil || len(raw) != 0 && !decode(raw, &args) {
		return nil, errInvalidConfig
	}
	// A first preparation from a legacy client has no generation yet.
	// An explicit stop while it waits must still win.
	stops := e.stops.Load()
	if err := e.lockFor(ctx, caller); err != nil {
		return nil, err
	}
	defer e.mu.Unlock()
	if err := e.checkContinuation(ctx); err != nil {
		return nil, err
	}
	if stops != e.stops.Load() {
		return nil, errCancelled
	}
	// Tell the client whether this preparation armed the protection from
	// nothing. The client may release such a protection when the account
	// refuses the device before any tunnel was tried. A protection it found
	// in place, or a tunnel, stays.
	e.state.RLock()
	armed := e.prot == nil && e.wgTunnel == nil && e.ovpnProc == nil
	e.state.RUnlock()
	if err := e.prepareLocked(ctx, caller, protocol, opts); err != nil {
		return nil, err
	}
	// A generation from a passive status read fences the first preparation
	// too. Reuse the resulting attempt across subsequent protocol fallback.
	if args.Generation == "" || args.NewAttempt {
		e.attempts.Add(1)
	}
	generation := e.stopGeneration()
	e.prepared.Store(&preparedCommand{caller.UID, caller.PID, protocol, generation})
	e.events.publishFor("statusChanged", caller)
	if args.TrackStop {
		return map[string]any{"stopGeneration": generation, "armed": armed}, nil
	}
	return nil, nil
}
