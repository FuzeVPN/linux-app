// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// guardDevice binds an enrollment step to the device the client observed
// before making its API request. An explicit empty ID means the first
// registration. Older clients omit the field.
func (e *Engine) guardDevice(ctx context.Context, caller ipc.Caller, raw json.RawMessage) (context.Context, *ipc.Error) {
	var args struct {
		Expected *string `json:"expectedDeviceId"`
		DeviceID string  `json:"deviceId"`
	}
	if len(raw) != 0 && !decode(raw, &args) {
		return nil, errInvalidConfig
	}
	if args.Expected == nil {
		return ctx, nil
	}
	if args.DeviceID != "" && args.DeviceID != *args.Expected {
		return nil, errCancelled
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
			return errCancelled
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
