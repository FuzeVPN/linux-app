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
// cancelOperation to reach. Include the service epoch so restarting the
// daemon also ends the old attempt.
func (e *Engine) stopGeneration() string {
	return e.events.epoch + ":" + strconv.FormatUint(e.stops.Load(), 10)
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
		TrackStop bool `json:"trackStop"`
	}
	opts, err := parseOptions(raw)
	if err != nil || len(raw) != 0 && !decode(raw, &args) {
		return nil, errInvalidConfig
	}
	if err := e.lockFor(ctx, caller); err != nil {
		return nil, err
	}
	defer e.mu.Unlock()
	if guard := operationGuard(ctx); guard != nil {
		if err := guard(); err != nil {
			return nil, err
		}
	}
	if err := e.prepareLocked(ctx, caller, protocol, opts); err != nil {
		return nil, err
	}
	e.events.publishFor("statusChanged", caller)
	if args.TrackStop {
		return map[string]any{"stopGeneration": e.stopGeneration()}, nil
	}
	return nil, nil
}
