// SPDX-License-Identifier: MPL-2.0

// Package identity creates and keeps the VPN identities of each local account.
// Private keys are generated inside the daemon and never leave it: clients
// only ever receive a WireGuard public key or an OpenVPN CSR.
package identity

import (
	"errors"
	"regexp"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

const wireGuardRecord = "wireguard.json"

// accountIDPattern bounds the opaque account identifier received from the
// API. It is only used as a binding label, never as a path.
var accountIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// ValidAccountID reports whether id can be used as a binding.
func ValidAccountID(id string) bool { return accountIDPattern.MatchString(id) }

// ErrAccountMismatch means the stored identity belongs to another account.
var ErrAccountMismatch = errors.New("identity bound to another account")

// WireGuardIdentity is the stored key pair of one local account.
type WireGuardIdentity struct {
	AccountID  string `json:"account_id"`
	PrivateKey string `json:"private_key"`
}

// Key parses the private key.
func (i WireGuardIdentity) Key() (wgtypes.Key, error) {
	return wgtypes.ParseKey(i.PrivateKey)
}

// PublicKey returns the base64 public key.
func (i WireGuardIdentity) PublicKey() (string, error) {
	key, err := i.Key()
	if err != nil {
		return "", err
	}
	return key.PublicKey().String(), nil
}

// WireGuardStore manages WireGuard identities.
type WireGuardStore struct{ Vault *vault.Vault }

// Load returns the stored identity. A damaged record is reported as an error
// distinct from vault.ErrNotFound.
func (s WireGuardStore) Load(uid uint32) (WireGuardIdentity, error) {
	var id WireGuardIdentity
	if err := s.Vault.ReadJSON(uid, wireGuardRecord, &id); err != nil {
		return WireGuardIdentity{}, err
	}
	if !ValidAccountID(id.AccountID) {
		return WireGuardIdentity{}, errors.New("damaged WireGuard identity")
	}
	if _, err := id.Key(); err != nil {
		return WireGuardIdentity{}, errors.New("damaged WireGuard identity")
	}
	return id, nil
}

// Create replaces any identity with a new key pair bound to accountID.
func (s WireGuardStore) Create(uid uint32, accountID string) (WireGuardIdentity, error) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return WireGuardIdentity{}, err
	}
	id := WireGuardIdentity{AccountID: accountID, PrivateKey: key.String()}
	if err := s.Vault.WriteJSON(uid, wireGuardRecord, id); err != nil {
		return WireGuardIdentity{}, err
	}
	return id, nil
}

// Delete erases the identity.
func (s WireGuardStore) Delete(uid uint32) error {
	return s.Vault.Delete(uid, wireGuardRecord)
}

// BoundAccount returns the account of the stored identity, or "" when none.
func (s WireGuardStore) BoundAccount(uid uint32) string {
	id, err := s.Load(uid)
	if err != nil {
		return ""
	}
	return id.AccountID
}
