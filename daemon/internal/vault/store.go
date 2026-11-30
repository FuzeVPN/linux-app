// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"errors"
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
	"location_migration_id":                 true,
	"location_migration_device_id":          true,
	"location_migration_target_location_id": true,
	"location_migration_user_id":            true,
	"location_migration_state":              true,
	"diagnostics_state":                     true,
}

// ErrKeyNotAllowed is returned for a key outside AllowedKeys.
var ErrKeyNotAllowed = errors.New("key not allowed")

// ErrValueTooLarge is returned for an oversized or non UTF-8 value.
var ErrValueTooLarge = errors.New("invalid value")

// Store is the per-account key/value record.
type Store struct {
	vault *Vault
	mu    sync.Mutex
}

// NewStore wraps v.
func NewStore(v *Vault) *Store { return &Store{vault: v} }

func (s *Store) load(uid uint32) (map[string]string, error) {
	values := map[string]string{}
	err := s.vault.ReadJSON(uid, storeRecord, &values)
	if errors.Is(err, ErrNotFound) {
		return map[string]string{}, nil
	}
	return values, err
}

// Read returns the value of key, or ok=false when absent.
func (s *Store) Read(uid uint32, key string) (value string, ok bool, err error) {
	if !AllowedKeys[key] {
		return "", false, ErrKeyNotAllowed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	values, err := s.load(uid)
	if err != nil {
		return "", false, err
	}
	value, ok = values[key]
	return value, ok, nil
}

// Write stores value under key.
func (s *Store) Write(uid uint32, key, value string) error {
	if !AllowedKeys[key] {
		return ErrKeyNotAllowed
	}
	if len(value) > MaxValueBytes || !utf8.ValidString(value) {
		return ErrValueTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	values, err := s.load(uid)
	if err != nil {
		return err
	}
	values[key] = value
	return s.vault.WriteJSON(uid, storeRecord, values)
}

// Delete removes key. A missing key is not an error.
func (s *Store) Delete(uid uint32, key string) error {
	if !AllowedKeys[key] {
		return ErrKeyNotAllowed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	values, err := s.load(uid)
	if err != nil {
		return err
	}
	if _, ok := values[key]; !ok {
		return nil
	}
	delete(values, key)
	return s.vault.WriteJSON(uid, storeRecord, values)
}
