// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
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

// stopOwnVPN is the stop of a sign-out: it never reaches the VPN of another
// account, even as root or when that account is away. left reports that a VPN
// was left in place, and said so.
func (a *App) stopOwnVPN(ctx context.Context) (left bool, wgErr, ovpnErr error) {
	const others = "The VPN of another account remains in place."
	var hello struct {
		Features []string `json:"features"`
	}
	if a.daemon.Call(ctx, "system", "hello", nil, &hello) == nil && slices.Contains(hello.Features, "disconnectOwnOnly") {
		err := a.daemon.Call(ctx, "wireguard", "disconnectAll", map[string]bool{"ownOnly": true}, nil)
		if hasServiceCode(err, "runtime_owned_by_another_user") {
			fmt.Fprintln(a.Out, others)
			return true, nil, nil
		}
		return false, nil, err
	}
	// An older service ignores ownOnly and would stop everything it lets
	// this account stop: see first whose VPN it is.
	status, err := a.daemonStatus(ctx)
	switch p := status.Protection; {
	case err == nil && p != nil && p.OwnedByAnotherUser:
		fmt.Fprintln(a.Out, others)
		return true, nil, nil
	case a.root && (err != nil || !status.connectionKnown || p != nil || status.Tunnel != nil):
		fmt.Fprintln(a.Err, "The VPN was left in place: restart the FuzeVPN service, then run fuzevpn disconnect if this VPN is yours.")
		return true, nil, nil
	}
	wgErr, ovpnErr = a.stopVPN(ctx)
	return false, wgErr, ovpnErr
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
	// protection, the service having neither a protection nor a tunnel, and
	// that no tunnel was tried since.
	armed bool
	// kept lists the options that preparation kept in force although the
	// saved settings no longer ask for them.
	kept []string

	deviceID    string
	deviceSet   bool // distinguish an absent key from a stored empty string
	deviceKnown bool

	// client calls the API for this attempt; nil until the first request.
	client *api.Client
	// listed is the device of this computer as the account lists it.
	listed api.Device
	// refused tells that the API refused the last request that placed the
	// device at the location asked for.
	refused bool
	// unsettled tells that the API may have carried out one of these
	// requests, whatever it answered since.
	unsettled bool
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
	// The generation first: after a stop, a device that changed as well is
	// not what ended the command.
	if a.enrollment.tracked {
		generation, err := a.stopGeneration(ctx)
		if err != nil {
			return err
		}
		if generation != a.enrollment.generation {
			return &ipc.Error{Code: "operation_cancelled"}
		}
	}
	if a.enrollment.deviceKnown {
		if err := a.confirmDevice(ctx, a.enrollment.deviceID); err != nil {
			return deviceUpdateError(err)
		}
	}
	return nil
}

// errDeviceChanged is the error of the service for the same finding.
var errDeviceChanged = &ipc.Error{Code: "device_changed", Message: "The device of this computer changed during the operation."}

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

// forgetDevice clears the binding of a device that the account userID no
// longer has, as a device list read with success shows, then the cached
// profiles that served it alone. device_removed is written first, so that no
// client registers the computer after it without the user asking for it.
func (a *App) forgetDevice(ctx context.Context, userID string) error {
	// An older service refuses the key: its clients then never register the
	// computer by themselves.
	written := a.writeKey(ctx, deviceRemovedKey, userID)
	if written != nil && !hasServiceCode(written, "invalid_argument") {
		return written
	}
	if err := a.replaceDevice(ctx, ""); err != nil {
		if written == nil && errors.Is(err, errDeviceChanged) {
			// Another client has just bound a device.
			_ = a.deleteKey(ctx, deviceRemovedKey)
		}
		return err
	}
	a.deleteCaches(ctx, "amneziawg_profile", "stealth_cache")
	return nil
}

func (a *App) deleteCaches(ctx context.Context, keys ...string) {
	for _, key := range keys {
		// A service that refuses the key cannot have stored it.
		if err := a.deleteKey(ctx, key); err != nil && !hasServiceCode(err, "invalid_argument", "not_implemented") {
			fmt.Fprintf(a.Err, "Local cleanup failed for %s (%s).\n", key, describe(err))
		}
	}
}

// deviceRemovedKey holds the user_id of the account whose device on this
// computer was removed: until the user asks for a connection, no client
// registers the computer in that account again.
const deviceRemovedKey = "device_removed"

// clearDeviceRemoved ends that state once the API has confirmed the device of
// a connection the user asked for. After any failure, the next connection
// tries again.
func (a *App) clearDeviceRemoved(ctx context.Context, userID string) {
	if removed, ok, err := a.readKey(ctx, deviceRemovedKey); err == nil && ok && removed == userID {
		_ = a.deleteKey(ctx, deviceRemovedKey)
	}
}

// moving wraps an API request that places device at the location target. The
// service hears of it first: from then on, it no longer starts by itself a
// connection made for another location. When the API refuses, and no request
// of this attempt left a doubt, the device is still where the list found it.
func (a *App) moving(ctx context.Context, device api.Device, target string, request func() error) error {
	if err := a.deviceMoved(ctx, target); err != nil {
		return err
	}
	err := request()
	attempt := &a.enrollment
	attempt.refused = refusedLocation(err)
	attempt.unsettled = attempt.unsettled || api.Unsettled(err)
	if !attempt.unsettled && refusedMove(err) && device.Location != nil && device.Location.ID != "" {
		_ = a.deviceMoved(context.WithoutCancel(ctx), device.Location.ID)
	}
	return err
}

// deviceMoved fails only when this attempt was stopped or replaced. The
// request may go on whatever else happens, with an older service included.
func (a *App) deviceMoved(ctx context.Context, location string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	args := map[string]string{"locationId": location}
	if a.enrollment.generation != "" {
		args["stopGeneration"] = a.enrollment.generation
	}
	if err := a.daemon.Call(ctx, "wireguard", "deviceMoved", args, nil); hasServiceCode(err, "operation_cancelled") {
		return err
	}
	return nil
}

// refusedLocation reports a complete answer of the API that refuses to place
// the device where the request asked.
func refusedLocation(err error) bool {
	var refusal *api.Error
	return errors.As(err, &refusal) && !refusal.Incomplete && refusal.Code != "" &&
		refusal.Status >= 400 && !api.MoveAccepted(err)
}

// refusedMove reports a refusal that says by itself that the device did not
// move. A server failure and another move in progress do not.
func refusedMove(err error) bool {
	var refusal *api.Error
	return refusedLocation(err) && errors.As(err, &refusal) &&
		(refusal.Status < 500 || refusal.Status == 503) && !strings.HasPrefix(refusal.Code, "location_migration_")
}

// tiedDevice is a device_location_locked refusal, with the location the
// account lists for the device.
type tiedDevice struct {
	error
	id, city string
}

func (e *tiedDevice) Unwrap() error { return e.error }

// nameTiedLocation adds to a refusal to leave the location of the device
// which one it is. A list that shows the location just refused does not tell.
func (a *App) nameTiedLocation(err error, refused string) error {
	l := a.enrollment.listed.Location
	if l == nil || !api.IsCode(err, "device_location_locked") {
		return err
	}
	id, city := api.Printable(l.ID), api.Printable(l.City)
	if city == "" {
		city = api.Printable(l.DisplayName)
	}
	if id == "" || city == "" || l.ID == refused {
		return err
	}
	return &tiedDevice{error: err, id: id, city: city}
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
	return a.tunnelCall(ctx, "openvpn", "deleteProfile", a.profileArgs(), nil)
}
