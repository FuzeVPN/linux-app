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

// migrationBudget bounds the wait for a location change, its reads
// included. A variable for the tests.
var migrationBudget = time.Minute

// migrationPoll is the wait between two reads the API gives no delay for.
const migrationPoll = 2 * time.Second

var errMigrationInProgress = errors.New("the location change is still in progress. Try again later")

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
	if err := c.followMove(ctx, path, deviceID, source, target, migration, status, headers); err != nil {
		return &acceptedMove{err}
	}
	return nil
}

// acceptedMove is a failure that follows the acceptance of a move: the
// device may be at either location. Its text is that of the failure.
type acceptedMove struct{ error }

func (e *acceptedMove) Unwrap() error { return e.error }

// MoveAccepted reports whether err came after the API had accepted the
// location change (MigrateDevice): it is no refusal of the change itself.
func MoveAccepted(err error) bool {
	var accepted *acceptedMove
	return errors.As(err, &accepted)
}

// followMove waits for the end of the move that migration, status and
// headers describe.
func (c *Client) followMove(ctx context.Context, path, deviceID, source, target string, migration locationMigration, status int, headers http.Header) (err error) {
	id := migration.ID
	if !ValidDeviceID(id) {
		return invalidResponse(status)
	}
	deadline := time.Now().Add(migrationBudget)
	polling, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	for poll := 0; ; poll++ {
		var wait time.Duration
		if err != nil {
			// The move goes on whatever happens to one read of its state:
			// after a passing failure, the read alone is sent again.
			var again bool
			if wait, again = pollAgain(err); !again {
				return err
			}
		} else {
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
			var ok bool
			wait, ok = retryAfterHeader(headers.Get("Retry-After"), time.Now())
			if migration.Retry > 0 {
				wait = max(wait, time.Duration(min(migration.Retry, 86400))*time.Second)
			} else if !ok {
				wait = migrationPoll
			}
		}
		// The same POST can later resume an unfinished move. Bound the CLI
		// wait without polling ahead of the interval requested by the API.
		if poll >= 30 || time.Until(deadline) < wait {
			if err != nil {
				return err
			}
			return errMigrationInProgress
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		if err != nil && c.BeforeRetry != nil {
			if err := c.BeforeRetry(ctx); err != nil {
				return err
			}
		}
		migration = locationMigration{}
		status, headers, err = c.doWithRenewal(polling, http.MethodGet, path+"/"+escape(id), nil, &migration)
		if err != nil && ctx.Err() == nil && polling.Err() != nil {
			return errMigrationInProgress
		}
	}
}

// pollAgain reports whether a failed read of the state of a location change
// says nothing about the change itself, and how long to wait before the next
// one: 408, 429, any 5xx or a transport failure, as in the interface.
func pollAgain(err error) (time.Duration, bool) {
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Interrupted() {
		_, transient := transientWait(err)
		return migrationPoll, transient
	}
	wait := migrationPoll
	if refusal.HasRetryAfter {
		wait = refusal.RetryAfter
	}
	return wait, refusal.Status == http.StatusRequestTimeout ||
		refusal.Status == http.StatusTooManyRequests || refusal.Status >= 500
}
