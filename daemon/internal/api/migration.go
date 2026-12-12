// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"errors"
	"net/http"
	"time"
)

type locationMigration struct {
	ID       string `json:"migration_id"`
	DeviceID string `json:"device_id"`
	Source   string `json:"source_location_id"`
	Target   string `json:"target_location_id"`
	Status   string `json:"status"`
	Retry    int    `json:"retry_after_seconds"`
}

// MigrateDevice moves all profiles together. Only a confirmed ready state
// permits the caller to retrieve the configuration at the new location.
func (c *Client) MigrateDevice(ctx context.Context, deviceID, source, target string) error {
	if !ValidDeviceID(deviceID) {
		return ErrInvalidDeviceID
	}
	path := "/v1/devices/" + escape(deviceID) + "/location-migrations"
	var migration locationMigration
	status, headers, err := c.doWithRenewal(ctx, http.MethodPost, path, map[string]string{"location_id": target}, &migration)
	if err != nil {
		return err
	}
	id := migration.ID
	if !ValidDeviceID(id) {
		return invalidResponse(status)
	}
	deadline := time.Now().Add(time.Minute)
	for poll := 0; ; poll++ {
		if migration.ID != id || migration.DeviceID != deviceID || migration.Target != target ||
			(migration.Source != source && !(migration.Source == target && migration.Status == "ready")) {
			return invalidResponse(status)
		}
		switch migration.Status {
		case "ready":
			if status != http.StatusOK {
				return invalidResponse(status)
			}
			return nil
		case "blocked":
			return errors.New("the location change is blocked. Try again later or contact support")
		case "draining", "activating":
			if (poll == 0 && status != http.StatusAccepted) || (poll > 0 && status != http.StatusOK) {
				return invalidResponse(status)
			}
		default:
			return invalidResponse(status)
		}
		wait, ok := retryAfterHeader(headers.Get("Retry-After"), time.Now())
		if migration.Retry > 0 {
			wait = max(wait, time.Duration(min(migration.Retry, 86400))*time.Second)
		} else if !ok {
			wait = 2 * time.Second
		}
		// The same POST can later resume an unfinished move. Bound the CLI
		// wait without polling ahead of the interval requested by the API.
		if poll >= 30 || time.Until(deadline) < wait {
			return errors.New("the location change is still in progress. Try again later")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		migration = locationMigration{}
		status, headers, err = c.doWithRenewal(ctx, http.MethodGet, path+"/"+escape(id), nil, &migration)
		if err != nil {
			return err
		}
	}
}
