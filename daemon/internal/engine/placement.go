// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// The city and the device of a kept connection.
//
// A device has one city at a time. A registration or a migration for another
// one moves it there, and the servers of the city it left no longer answer
// it. What the service keeps to connect without a client (wireguard-last.json,
// the reconnection caches, the connection of a run) must then not be replayed:
// it would try a server that refuses it, without end, behind the kill switch
// it arms. The clients therefore say where the device is about to be before
// they ask the API (wireguard.deviceMoved), and each connection keeps the city
// it was made for (locationId). A device that came back to that city makes the
// connection usable again: nothing is erased.

// locationID identifies a city in the catalogue; empty when it is unknown.
// Decoding refuses anything else than 1 to 128 printable ASCII characters
// without a space.
type locationID string

const locationIDMax = 128

func (l *locationID) UnmarshalJSON(data []byte) error {
	var value *string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	if value == nil {
		return nil
	}
	if *value == "" || len(*value) > locationIDMax ||
		strings.ContainsFunc(*value, func(r rune) bool { return r < '!' || r > '~' }) {
		return errors.New("invalid location identifier")
	}
	*l = locationID(*value)
	return nil
}

// placement is what ties a kept connection to the registration it was made
// with: the device, and its city then. Each is empty when unknown.
type placement struct {
	device string
	city   locationID
}

func (args wgConnectArgs) placement() placement {
	return placement{device: args.DeviceID, city: args.LocationID}
}

// The activation of an OpenVPN connection does not name its device: its
// certificate does (openVPNReplayable).
func (args ovpnActivationArgs) placement() placement {
	return placement{city: args.LocationID}
}

var (
	errCityLeft   = errors.New("the device was moved to another location since that connection")
	errDeviceLeft = errors.New("the device of that connection is no longer the one of this computer")
)

// errMisplaced ends a run whose connection no longer leads where the device
// is (placementFault). Never sent to a client.
var errMisplaced = &ipc.Error{Code: "connection_misplaced", Message: "The device or its location changed since that connection."}

// accountRecords reads what the service keeps for an account: its records,
// and the keys of its store.
type accountRecords struct {
	vault.Reader
	key func(uid uint32, key string) (value string, ok bool, err error)
}

func (e *Engine) records() accountRecords { return accountRecords{e.vault, e.store.Read} }

// knownRecords is records for a status, which waits for nothing.
func (e *Engine) knownRecords() accountRecords {
	return accountRecords{e.vault.Known(), e.store.Peek}
}

// knownCity returns the city where the clients of uid last said its device
// is, or is about to be; empty when none did. Until one does in this run of
// the service, it is the one kept in wireguard-last.json. The error says that
// the record cannot be read now.
func (e *Engine) knownCity(records accountRecords, uid uint32) (locationID, error) {
	e.state.RLock()
	city, ok := e.knownCities[uid]
	e.state.RUnlock()
	if ok {
		return city, nil
	}
	var last lastWireGuard
	switch err := records.ReadJSON(uid, lastWireGuardRecord, &last); {
	case err == nil:
		return last.MovedTo, nil
	case errors.Is(err, vault.ErrNotFound) || errors.Is(err, vault.ErrDamaged):
		return "", nil
	default:
		return "", err
	}
}

// placementFault tells whether a kept connection of uid, made at, can still be
// used. fault says why it cannot: the device is known to be in another city,
// or it is not the device of this computer any more. undecided is set when
// what was read shows no such fault but the rest cannot be read now. It logs
// nothing: a client may ask often.
func (e *Engine) placementFault(records accountRecords, uid uint32, at placement) (fault error, undecided bool) {
	if at.city != "" {
		city, err := e.knownCity(records, uid)
		if city != "" && city != at.city {
			return errCityLeft, false
		}
		undecided = err != nil
	}
	if at.device != "" {
		device, _, err := records.key(uid, "current_device_id")
		if err == nil && device != at.device {
			return errDeviceLeft, false
		}
		undecided = undecided || err != nil
	}
	return nil, undecided
}

// stillPlaced reports whether a reconnection may replay a connection of uid
// kept in memory: only a known fault prevents it.
func (e *Engine) stillPlaced(uid uint32, at placement) bool {
	fault, _ := e.placementFault(e.records(), uid, at)
	return fault == nil
}

// deviceAtLocked records that the device of uid is, or is about to be, in
// city, and reports whether the next start of the service will know it. The
// engine lock is held. A last configuration that cannot be marked is deleted:
// left as it is, the connection at startup would replay it.
func (e *Engine) deviceAtLocked(uid uint32, city locationID) bool {
	if city == "" {
		return true
	}
	e.state.Lock()
	if e.knownCities == nil {
		e.knownCities = map[uint32]locationID{}
	}
	e.knownCities[uid] = city
	e.state.Unlock()
	var last lastWireGuard
	err := e.vault.ReadJSON(uid, lastWireGuardRecord, &last)
	if errors.Is(err, vault.ErrNotFound) || (err == nil && last.MovedTo == city) {
		return true
	}
	if err == nil {
		err = e.writeLastWireGuard(uid, last)
	}
	if err == nil {
		return true
	}
	slog.Warn("location of the device not recorded with the last WireGuard configuration, which is deleted", "error", err)
	if err := e.vault.Delete(uid, lastWireGuardRecord); err != nil {
		slog.Warn("last WireGuard configuration not deleted", "error", err)
		return false
	}
	return true
}

// writeLastWireGuard writes the last WireGuard configuration of uid with the
// known city of its device. The engine lock is held.
func (e *Engine) writeLastWireGuard(uid uint32, last lastWireGuard) error {
	// A record that cannot be read no longer says any city.
	last.MovedTo, _ = e.knownCity(e.records(), uid)
	return e.vault.WriteJSON(uid, lastWireGuardRecord, last)
}

// deviceMoved is wireguard.deviceMoved: a client of caller is about to ask the
// API for something that may place the device in a city. Like forgetAccount it
// touches only what belongs to the caller, and it applies even if the client
// left meanwhile: the request may already be on its way. Only an attempt that
// was stopped or replaced is refused, so that its client does not send it.
func (e *Engine) deviceMoved(ctx context.Context, caller ipc.Caller, raw json.RawMessage) *ipc.Error {
	var args struct {
		LocationID locationID `json:"locationId"`
	}
	if !decode(raw, &args) || args.LocationID == "" {
		return errInvalidConfig
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if guard := operationGuard(ctx); guard != nil {
		if err := guard(); err != nil {
			return err
		}
	}
	if !e.deviceAtLocked(caller.UID, args.LocationID) {
		return errStorage
	}
	return nil
}

// replayState tells whether a reconnection can replay what the service keeps.
type replayState int

const (
	replayNothing    replayState = iota // nothing to replay now
	replayUnverified                    // the account cannot be verified now
	replayObsolete                      // the cache can never be replayed again
	replayReady
)

// replayTarget is what a reconnection replays: the cache of its protocol, or
// the last WireGuard connection of a restored protection (lastWireGuardFor).
type replayTarget struct {
	wireGuard *wgReconnectCache
	openVPN   *ovpnReconnectCache
	last      *lastWireGuard
	// seen is e.connections when the caches were read.
	seen uint64
	// fault is why a record that exists cannot be read, for the log.
	fault error
}

// city returns the city of the connection, empty when it is unknown.
func (t replayTarget) city() locationID {
	switch {
	case t.wireGuard != nil:
		return t.wireGuard.args.LocationID
	case t.openVPN != nil:
		return t.openVPN.args.LocationID
	case t.last != nil:
		return t.last.Args.LocationID
	}
	return ""
}

func (t replayTarget) logFault() {
	if t.fault != nil {
		slog.Warn("nothing reconnected: the connection or its identity cannot be read", "error", t.fault)
	}
}

// reconnectTarget decides what a reconnect of caller on the channel of
// protocol replays, as records tell now: a connection of this account, with
// the identity that made it, Stealth entries that have not expired, and a
// device still where it was. An identity replaced since (another account, new
// keys) and expired entries would make the replay fail the same way at every
// attempt: that cache is obsolete. Nothing is changed, and nothing is logged:
// the status asks often.
func (e *Engine) reconnectTarget(records accountRecords, caller ipc.Caller, protocol Protocol) (replayTarget, replayState) {
	e.state.RLock()
	target := replayTarget{seen: e.connections}
	if protocol == OpenVPN {
		target.openVPN = e.ovpnReconnect
	} else {
		target.wireGuard = e.wgReconnect
	}
	e.state.RUnlock()
	var at placement
	state := replayReady
	if cache := target.openVPN; cache != nil && cache.uid == caller.UID {
		at = cache.args.placement()
		switch err := e.openVPNReplayable(records, caller, cache.args); err {
		case nil:
		case errStorage:
			state, target.fault = replayUnverified, vault.ErrAccountUnverified
		default:
			return target, replayObsolete
		}
	} else if cache := target.wireGuard; cache != nil && cache.uid == caller.UID {
		at = cache.args.placement()
		usable := stealthReplayable(cache.args)
		id, err := e.idsFor(cache.args).LoadFrom(records, caller.UID)
		switch {
		case errors.Is(err, vault.ErrAccountUnverified) && usable:
			state, target.fault = replayUnverified, err
		case err != nil:
			target.fault = err
			return target, replayNothing
		default:
			if public, err := id.PublicKey(); err != nil || id.AccountID != cache.account || public != cache.publicKey || !usable {
				return target, replayObsolete
			}
		}
	} else {
		target.wireGuard, target.openVPN = nil, nil
		if protocol != WireGuard {
			return target, replayNothing
		}
		last, ok, err := e.readLastWireGuard(records, caller)
		target.fault = err
		if !ok || !stealthReplayable(last.Args) {
			return target, replayNothing
		}
		target.last = &last
		return target, replayReady
	}
	if fault, _ := e.placementFault(records, caller.UID, at); fault != nil {
		return target, replayNothing
	}
	return target, state
}

// resumable tells whether a reconnect of caller for the protection of protocol
// would bring back the connection it still wants: one that can be replayed,
// and whose city is not another one than the city selected since. An account
// that cannot be verified without waiting leaves the caches to decide.
func (e *Engine) resumable(caller ipc.Caller, protocol Protocol) bool {
	records := e.knownRecords()
	target, state := e.reconnectTarget(records, caller, protocol)
	if state != replayReady && state != replayUnverified {
		return false
	}
	city := target.city()
	if city == "" {
		return true
	}
	selected, ok, err := records.key(caller.UID, "selected_location")
	return err != nil || !ok || locationID(selected) == city
}

// autoConnectReady tells whether the connection at startup, which uid enabled,
// would try anything at the next start of the computer. An account that cannot
// be checked without waiting leaves the question open: it is ready until
// something shows otherwise.
func (e *Engine) autoConnectReady(uid uint32) bool {
	records := e.knownRecords()
	var last lastWireGuard
	ready, ok, _ := e.readBootConnection(records, uid, &last)
	if !ready {
		return ok
	}
	fault, _ := e.placementFault(records, uid, last.Args.placement())
	return fault == nil && stealthReplayable(last.Args)
}
