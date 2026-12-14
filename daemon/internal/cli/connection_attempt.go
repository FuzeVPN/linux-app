// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"errors"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// A two-step stop can cancel a connection prepared between the two calls.
// Only an older daemon needs both calls. Report any error from the atomic
// stop as a final cleanup error, never as a retriable first step.
func (a *App) stopVPN(ctx context.Context) (error, error) {
	err := a.daemon.Call(ctx, "wireguard", "disconnectAll", nil, nil)
	if !hasServiceCode(err, "not_implemented") {
		return nil, err
	}
	wg := a.daemon.Call(ctx, "wireguard", "disconnect", nil, nil)
	ovpn := a.daemon.Call(ctx, "openvpn", "disconnect", nil, nil)
	return wg, ovpn
}

// Observe the service before even reading preferences. This read does
// not prepare a connection. A legacy daemon may not return a generation.
func (a *App) stopGeneration(ctx context.Context) (string, error) {
	var state struct {
		Generation string `json:"stopGeneration"`
	}
	err := a.daemon.Call(ctx, "system", "status", map[string]bool{"trackStop": true, "generationOnly": true}, &state)
	if hasServiceCode(err, "not_implemented") {
		return "", nil
	}
	return state.Generation, err
}

// Keep the device binding the command started with. Change
// the expected value only after this command itself has committed an update.
type connectionAttempt struct {
	generation string
	tracked    bool
	// armed tells that the preparation of this command armed the
	// protection: the service had neither a protection nor a tunnel.
	armed bool

	deviceID    string
	deviceSet   bool // distinguish an absent key from a stored empty string
	deviceKnown bool
}

func (a *App) startAttempt(ctx context.Context) error {
	generation, err := a.stopGeneration(ctx)
	if err != nil {
		return err
	}
	a.enrollment.generation = generation
	a.enrollment.tracked = generation != ""
	return a.readInitialDevice(ctx)
}

func (a *App) readInitialDevice(ctx context.Context) error {
	id, set, err := a.readKey(ctx, "current_device_id")
	if err != nil {
		return deviceUpdateError(err)
	}
	a.enrollment.deviceID = id
	a.enrollment.deviceSet = set
	a.enrollment.deviceKnown = true
	return nil
}

// Check after waiting on another component, especially before a destructive
// API recovery. Local mutations also carry these preconditions to the daemon.
func (a *App) checkAttempt(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.enrollment.deviceKnown {
		if err := a.confirmDevice(ctx, a.enrollment.deviceID); err != nil {
			return deviceUpdateError(err)
		}
	}
	if a.enrollment.tracked {
		generation, err := a.stopGeneration(ctx)
		if err != nil {
			return err
		}
		if generation != a.enrollment.generation {
			return &ipc.Error{Code: "operation_cancelled"}
		}
	}
	return nil
}

var errDeviceChanged = errors.New("the current device changed during registration")

// Avoid a read-then-write race with the GUI or another command. An empty
// replacement clears the binding of the revoked device.
func (a *App) replaceDevice(ctx context.Context, id string) error {
	attempt := &a.enrollment
	if id == attempt.deviceID {
		return nil
	}
	var old, replacement *string
	if attempt.deviceSet {
		old = &attempt.deviceID
	}
	if id != "" {
		replacement = &id
	}
	ok, err := a.compareAndSet(ctx, "current_device_id", old, replacement)
	if err != nil {
		return err
	}
	if !ok {
		return errDeviceChanged
	}
	attempt.deviceID = id
	attempt.deviceSet = replacement != nil
	return nil
}

func (a *App) profileArgs() map[string]string {
	args := map[string]string{"expectedDeviceId": a.enrollment.deviceID}
	if a.enrollment.generation != "" {
		args["stopGeneration"] = a.enrollment.generation
	}
	return args
}

func (a *App) deleteOpenVPNProfile(ctx context.Context) error {
	if err := a.checkAttempt(ctx); err != nil {
		return err
	}
	return a.daemon.Call(ctx, "openvpn", "deleteProfile", a.profileArgs(), nil)
}
