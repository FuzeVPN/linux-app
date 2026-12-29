// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// A preparation can be followed by several API requests and, in automatic
// mode, another preparation. During those gaps no operation is queued for
// cancelOperation to reach. A new preparation supersedes the earlier one
// even without a stop. A successful activation, including one by a legacy
// client without a preparation, also ends the previous attempt. A connection
// the service brings back by itself does not: the attempt goes on.
//
// The generation is that of the account uid: a stop limited to another account
// leaves it as it is.
func (e *Engine) stopGeneration(uid uint32) string {
	return e.events.epoch + ":" + strconv.FormatUint(e.stopsOf(uid), 10) + ":" + strconv.FormatUint(e.attempts.Load(), 10)
}

// stopsOf counts the explicit stops that concern uid: the general ones and
// those of its account. Neither count ever goes down, so the sum changes with
// each of them.
func (e *Engine) stopsOf(uid uint32) uint64 {
	e.ownStopsMu.Lock()
	defer e.ownStopsMu.Unlock()
	return e.stops.Load() + e.ownStops[uid]
}

// preparedCommand is the last preparation. Its values never change once
// stored in the engine.
//
// Only the process preparing the source of the migration can suspend it, once.
// In particular, older clients send no generation on suspendForMigration.
type preparedCommand struct {
	uid        uint32
	pid        int32
	protocol   Protocol
	generation string
	// started is the start time of the process, which tells it from a later
	// one with the same pid; identified is false when it is not known.
	started    uint64
	identified bool
	// suspended is set once the process suspended its source, before it
	// goes on with the connection it prepares.
	suspended bool
	// opts are the options it asked for, which are not in force yet over the
	// tunnel of another account (preparationOptions).
	opts Options
	// work follows the requests of the process for that connection.
	work *attemptWork
}

// attemptIdle ends an attempt whose program sends nothing more for it: the
// window stays open after a connection that failed. It is longer than the
// wait of a client for one answer of the API (60 s for the command), during
// which the service hears nothing.
const attemptIdle = 75 * time.Second

// attemptWork tells an attempt that goes on from one that failed for good,
// which its program does not announce.
type attemptWork struct {
	mu      sync.Mutex
	running int       // requests in progress
	last    time.Time // when the last one began or ended
	told    bool      // its end was announced (announcePreparationEnd)
}

func (w *attemptWork) begin() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.running++
	w.last, w.told = time.Now(), false
}

func (w *attemptWork) end() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.running--
	w.last = time.Now()
}

func (w *attemptWork) goesOnLocked() bool {
	return w.running > 0 || time.Since(w.last) < attemptIdle
}

func (w *attemptWork) goesOn() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.goesOnLocked()
}

// takeEnd reports, once, that the attempt is over: its process exited
// (alive false) or sends nothing more.
func (w *attemptWork) takeEnd(alive bool) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.told || alive && w.goesOnLocked() {
		return false
	}
	w.told = true
	return true
}

// attemptRequest records that caller sends a request for the connection it
// prepares, if it prepares one, and returns what records its end. One that
// follows a pause resumes the attempt.
func (e *Engine) attemptRequest(caller ipc.Caller) (done func()) {
	p := e.prepared.Load()
	if p == nil || !p.madeBy(caller) || p.generation != e.stopGeneration(p.uid) {
		return func() {}
	}
	p.work.begin()
	return p.work.end
}

// processAlive is a variable for the tests.
var processAlive = ipc.ProcessAlive

// startTimeOf returns the start time of the process of caller, and false when
// it is not known.
func startTimeOf(caller ipc.Caller) (uint64, bool) {
	if caller.Process == nil {
		return 0, false
	}
	return caller.Process.StartTime()
}

// alive reports whether the process that prepared still exists.
func (p *preparedCommand) alive() bool {
	return p.identified && processAlive(p.pid, p.started, p.uid)
}

// madeBy reports whether caller is that process.
func (p *preparedCommand) madeBy(caller ipc.Caller) bool {
	started, known := startTimeOf(caller)
	return p.pid == caller.PID && (!known || started == p.started)
}

// preparing reports whether another process than caller is preparing a
// connection: it still exists and works at it (attemptWork), and neither a
// connection, a stop nor a newer preparation ended what it prepared
// (stopGeneration). Between its requests, nothing else tells that from the
// protection an abandoned command left. The caller of this method has checked
// that a protection is in force and that it concerns caller. No engine lock is
// needed.
func (e *Engine) preparing(caller ipc.Caller) bool {
	p := e.prepared.Load()
	return p != nil && p.generation == e.stopGeneration(p.uid) && !p.madeBy(caller) && p.alive() && p.work.goesOn()
}

// announcePreparationEnd tells the clients to read the status again when the
// process that prepared a connection exited, or gave up, without connecting,
// stopping or leaving its place to another one, which publish their own
// event. The watchdog calls it at each pass.
func (e *Engine) announcePreparationEnd() {
	p := e.prepared.Load()
	if p == nil || !p.identified || p.generation != e.stopGeneration(p.uid) {
		return
	}
	e.state.RLock()
	protected := e.prot != nil
	e.state.RUnlock()
	if !protected {
		return
	}
	alive := p.alive()
	if !p.work.takeEnd(alive) {
		return
	}
	if alive {
		slog.Info("the program that prepared a connection no longer works at it", "protocol", string(p.protocol))
	} else {
		slog.Info("the program that prepared a connection has exited", "protocol", string(p.protocol))
	}
	e.events.publish("statusChanged")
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
		if source == nil || e.prepared.Load() != source || source.suspended || source.uid != caller.UID ||
			source.pid != caller.PID || source.protocol != protocol || source.generation != e.stopGeneration(source.uid) {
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
func (e *Engine) guardContinuation(ctx context.Context, caller ipc.Caller, raw json.RawMessage) (context.Context, *ipc.Error) {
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
		if args.Generation != e.stopGeneration(caller.UID) {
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
	stops := e.stopsOf(caller.UID)
	if err := e.lockFor(ctx, caller); err != nil {
		return nil, err
	}
	defer e.mu.Unlock()
	if err := e.checkContinuation(ctx); err != nil {
		return nil, err
	}
	if stops != e.stopsOf(caller.UID) {
		return nil, errCancelled
	}
	// Tell the client whether this preparation armed the protection from
	// nothing. The client may release such a protection when the account
	// refuses the device before any tunnel was tried. A protection it found
	// in place, or a tunnel, stays.
	e.state.RLock()
	armed := e.prot == nil && e.wgTunnel == nil && e.ovpnProc == nil
	e.state.RUnlock()
	opts, kept := e.keepInForce(opts)
	if err := e.prepareLocked(ctx, caller, protocol, e.preparationOptions(caller, opts)); err != nil {
		return nil, err
	}
	// A generation from a passive status read fences the first preparation
	// too. Reuse the resulting attempt across subsequent protocol fallback.
	if args.Generation == "" || args.NewAttempt {
		e.attempts.Add(1)
	}
	generation := e.stopGeneration(caller.UID)
	started, identified := startTimeOf(caller)
	e.prepared.Store(&preparedCommand{uid: caller.UID, pid: caller.PID, protocol: protocol, generation: generation,
		started: started, identified: identified, opts: opts, work: &attemptWork{last: time.Now()}})
	e.events.publishFor("statusChanged", caller)
	if args.TrackStop {
		return map[string]any{"stopGeneration": generation, "armed": armed, "kept": kept}, nil
	}
	return nil, nil
}
