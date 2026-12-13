// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// publicKeyForPreparation is the background counterpart to the interactive
// enrollment methods. Only an absent, unused key can be created. Repairs and
// account switches belong to a foreground connection as they may stop a
// tunnel and discard the configuration used to resume it.
func (e *Engine) publicKeyForPreparation(ctx context.Context, caller ipc.Caller, raw json.RawMessage) (any, *ipc.Error) {
	var args struct {
		AccountID string  `json:"accountId"`
		AmneziaWG *bool   `json:"amneziaWg"`
		Expected  *string `json:"expectedDeviceId"`
	}
	if !decode(raw, &args) || !identity.ValidAccountID(args.AccountID) || args.AmneziaWG == nil ||
		args.Expected == nil || (*args.Expected != "" && !identity.ValidDeviceID(*args.Expected)) {
		return nil, errInvalidConfig
	}
	if err := e.lockFor(ctx, caller); err != nil {
		return nil, err
	}
	defer e.mu.Unlock()
	// Recheck the device binding observed by the UI before the lock.
	if err := e.checkContinuation(ctx); err != nil {
		return nil, err
	}

	uid, amnezia := caller.UID, *args.AmneziaWG
	keys, other := e.wgIDs, e.awgIDs
	if amnezia {
		keys, other = other, keys
	}
	e.state.RLock()
	active := e.wgTunnel != nil && e.wgOwner == uid && e.wgAmnezia == amnezia
	cache := e.wgReconnect
	e.state.RUnlock()
	cached := cache != nil && cache.uid == uid && (cache.args.AmneziaWG != nil) == amnezia
	id, err := keys.Load(uid)
	if errors.Is(err, vault.ErrNotFound) {
		if active || cached {
			return nil, errKeyUnavailable
		}
		// A replacement must never make the service replay a previous
		// key's boot profile with the newly generated key.
		var last lastWireGuard
		if readErr := e.vault.ReadJSON(uid, lastWireGuardRecord, &last); readErr == nil {
			if (last.Args.AmneziaWG != nil) == amnezia || last.AccountID != args.AccountID {
				return nil, errKeyUnavailable
			}
		} else if !errors.Is(readErr, vault.ErrNotFound) {
			return nil, errStorage
		}
		if bound, readErr := other.Load(uid); readErr == nil {
			if bound.AccountID != args.AccountID {
				return nil, errKeyUnavailable
			}
		} else if !errors.Is(readErr, vault.ErrNotFound) {
			return nil, errStorage
		}
		if cache != nil && cache.uid == uid && cache.account != args.AccountID {
			return nil, errKeyUnavailable
		}
		id, err = keys.Create(uid, args.AccountID)
	}
	if err != nil {
		return nil, errStorage
	}
	public, err := id.PublicKey()
	if err != nil || id.AccountID != args.AccountID ||
		(cached && (cache.account != id.AccountID || cache.publicKey != public)) {
		return nil, errKeyUnavailable
	}
	return public, nil
}
