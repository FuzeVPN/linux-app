// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"unicode/utf8"
)

// storeRecord is the file holding the account session and preferences.
const storeRecord = "store.json"

// MaxValueBytes bounds one stored value.
const MaxValueBytes = 64 * 1024

// AllowedKeys is the fixed list of keys clients may store. It matches the
// Windows protected store, plus the Linux notification preference. Anything
// else is refused so the vault cannot become a general-purpose file store.
var AllowedKeys = map[string]bool{
	"access_token":                          true,
	"renewable_session":                     true,
	"selected_location":                     true,
	"theme_mode":                            true,
	"vpn_protocol":                          true,
	"app_language":                          true,
	"kill_switch":                           true,
	"dns_protection":                        true,
	"ipv6_protection":                       true,
	"automatic_reconnect":                   true,
	"security_settings":                     true,
	"split_tunnel_settings":                 true,
	"auto_connect_on_launch":                true,
	"windows_notifications":                 true,
	"favorite_locations":                    true,
	"recent_locations":                      true,
	"current_device_id":                     true,
	"amneziawg_device_id":                   true,
	"device_removed":                        true,
	"location_migration_id":                 true,
	"location_migration_device_id":          true,
	"location_migration_target_location_id": true,
	"location_migration_user_id":            true,
	"location_migration_state":              true,
	"diagnostics_state":                     true,
	// The Stealth entries of the device (JSON written by the interface),
	// which hold credentials of the account.
	"stealth_cache": true,
	// Static WireGuard activation bound to the local public key, the
	// signed-in account and this device's current node.
	"wireguard_profile": true,
	// The AmneziaWG profile of the device (JSON written by the interface),
	// whose header protection key is a secret of the node.
	"amneziawg_profile": true,
}

// ErrKeyNotAllowed is returned for a key outside AllowedKeys.
var ErrKeyNotAllowed = errors.New("key not allowed")

// ErrValueTooLarge is returned for an oversized or non UTF-8 value.
var ErrValueTooLarge = errors.New("invalid value")

// ErrProfileBinding means a delayed activation no longer has a matching
// local binding or active session. It must not replace the current cache.
var ErrProfileBinding = errors.New("profile binding changed")

// Store is the per-account key/value record.
type Store struct {
	vault *Vault
	mu    sync.Mutex
	// accounts serializes the read-modify-write of each uid's record. A
	// lock per uid keeps one account whose directory service is slow to
	// answer from stalling the store of the others.
	accounts map[uint32]*sync.Mutex
}

// NewStore wraps v.
func NewStore(v *Vault) *Store { return &Store{vault: v, accounts: map[uint32]*sync.Mutex{}} }

// lock locks the record of uid and returns the function that unlocks it.
func (s *Store) lock(uid uint32) func() {
	s.mu.Lock()
	m, ok := s.accounts[uid]
	if !ok {
		m = &sync.Mutex{}
		s.accounts[uid] = m
	}
	s.mu.Unlock()
	m.Lock()
	return m.Unlock
}

// load returns the values of uid. It never returns a nil map: a record
// holding `null` decodes to one. A record that cannot be decoded would
// otherwise lock the account out of its session for good (not even signing
// out could clear it): it is set aside and the account starts again from an
// empty record, as a damaged identity is replaced.
func (s *Store) load(uid uint32) (map[string]string, error) {
	values := map[string]string{}
	err := s.vault.ReadJSON(uid, storeRecord, &values)
	switch {
	case errors.Is(err, ErrNotFound):
		return map[string]string{}, nil
	case errors.Is(err, ErrDamaged):
		aside, asideErr := s.vault.SetAside(uid, storeRecord)
		if asideErr != nil {
			slog.Error("damaged account store not set aside", "uid", uid, "error", asideErr)
			return nil, err
		}
		slog.Warn("damaged account store set aside", "uid", uid, "file", aside, "error", err)
		return map[string]string{}, nil
	case err != nil:
		return nil, err
	}
	if values == nil {
		values = map[string]string{}
	}
	return values, nil
}

// Read returns the value of key, or ok=false when absent.
func (s *Store) Read(uid uint32, key string) (value string, ok bool, err error) {
	if !AllowedKeys[key] {
		return "", false, ErrKeyNotAllowed
	}
	defer s.lock(uid)()
	values, err := s.load(uid)
	if err != nil {
		return "", false, err
	}
	value, ok = values[key]
	return value, ok, nil
}

// Peek is Read for a caller that must answer at once (Vault.Known): it waits
// neither for a name service nor for a change in progress. A damaged record
// reads as empty, as Read makes it, but stays in place.
func (s *Store) Peek(uid uint32, key string) (value string, ok bool, err error) {
	if !AllowedKeys[key] {
		return "", false, ErrKeyNotAllowed
	}
	var values map[string]string
	err = s.vault.Known().ReadJSON(uid, storeRecord, &values)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDamaged) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	value, ok = values[key]
	return value, ok, nil
}

// Write stores value under key.
func (s *Store) Write(uid uint32, key, value string) error {
	_, err := s.update(uid, key, &value, false, nil)
	return err
}

// Delete removes key. A missing key is not an error.
func (s *Store) Delete(uid uint32, key string) error {
	_, err := s.update(uid, key, nil, false, nil)
	return err
}

// CompareAndSet applies a change only if the stored bytes still match the
// caller's last read. A nil expected value means the key must be absent.
// A nil replacement deletes the key. A conflict returns false without error.
func (s *Store) CompareAndSet(uid uint32, key string, expected, value *string) (bool, error) {
	return s.update(uid, key, value, true, expected)
}

func (s *Store) update(uid uint32, key string, value *string, compare bool, expected *string) (bool, error) {
	if !AllowedKeys[key] {
		return false, ErrKeyNotAllowed
	}
	for _, field := range []*string{value, expected} {
		if field != nil && (len(*field) > MaxValueBytes || !utf8.ValidString(*field)) {
			return false, ErrValueTooLarge
		}
	}
	defer s.lock(uid)()
	values, err := s.load(uid)
	if err != nil {
		return false, err
	}
	current, present := values[key]
	if compare {
		if expected == nil && present || expected != nil && (!present || current != *expected) {
			return false, nil
		}
	}
	if key == "wireguard_profile" && value != nil {
		var record struct {
			DeviceID string `json:"deviceId"`
		}
		if json.Unmarshal([]byte(*value), &record) != nil || record.DeviceID == "" ||
			record.DeviceID != values["current_device_id"] ||
			(values["access_token"] == "" && values["renewable_session"] == "") {
			return false, ErrProfileBinding
		}
	}
	if value == nil {
		if !present {
			return true, nil
		}
		delete(values, key)
	} else {
		values[key] = *value
	}
	// Invalidate the activation in the same commit, including changes
	// from an older CLI. Routine renewable token rotation keeps it.
	switch key {
	case "current_device_id", "access_token":
		if value == nil || *value != current {
			delete(values, "wireguard_profile")
		}
	case "renewable_session":
		if value == nil && values["access_token"] == "" {
			delete(values, "wireguard_profile")
		}
	}
	err = s.vault.WriteJSON(uid, storeRecord, values)
	return err == nil, err
}
