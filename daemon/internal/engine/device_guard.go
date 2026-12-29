// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// errDeviceChanged refuses an operation prepared for another device than the
// one of this computer. It is not a stop: the client may try again.
var errDeviceChanged = &ipc.Error{Code: "device_changed", Message: "The device of this computer changed during the operation."}

// guardDevice binds an enrollment step or a connection to the device the
// client observed before making its API request. An explicit empty ID means
// the first registration. Older clients omit the field. The guard already in
// ctx comes first: a stop wins over a change of device. The location of a
// connection is refused here when it is malformed, before the request has any
// effect.
func (e *Engine) guardDevice(ctx context.Context, caller ipc.Caller, raw json.RawMessage) (context.Context, *ipc.Error) {
	var args struct {
		Expected   *string    `json:"expectedDeviceId"`
		DeviceID   string     `json:"deviceId"`
		LocationID locationID `json:"locationId"`
	}
	if len(raw) != 0 && !decode(raw, &args) {
		return nil, errInvalidConfig
	}
	if args.Expected == nil {
		return ctx, nil
	}
	if args.DeviceID != "" && args.DeviceID != *args.Expected {
		return nil, errDeviceChanged
	}
	previous := operationGuard(ctx)
	check := func() *ipc.Error {
		if previous != nil {
			if err := previous(); err != nil {
				return err
			}
		}
		current, _, err := e.store.Read(caller.UID, "current_device_id")
		if err != nil {
			return errStorage
		}
		if current != *args.Expected {
			return errDeviceChanged
		}
		return nil
	}
	// Refuse a stale request at dispatch, and check again under the same
	// engine lock that serializes changes to current_device_id.
	if err := check(); err != nil {
		return nil, err
	}
	return withOperationGuard(ctx, check), nil
}
