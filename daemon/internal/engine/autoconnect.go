// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// lastWireGuardRecord keeps the last WireGuard configuration that connected.
// It holds no secret: addresses, DNS servers, the server public key and the
// endpoint. The private key stays in the identity record.
const lastWireGuardRecord = "wireguard-last.json"

type lastWireGuard struct {
	AccountID string        `json:"account_id"`
	Args      wgConnectArgs `json:"args"`
	Options   Options       `json:"options"`
	SavedAt   time.Time     `json:"saved_at"`
}

func (e *Engine) saveLastWireGuard(uid uint32, args wgConnectArgs, opts Options) error {
	id, err := e.wgIDs.Load(uid)
	if err != nil {
		return err
	}
	return e.vault.WriteJSON(uid, lastWireGuardRecord, lastWireGuard{AccountID: id.AccountID, Args: args, Options: opts, SavedAt: time.Now().UTC()})
}

// settings are machine-wide daemon preferences, changed by root or by the
// account that enables them.
type settings struct {
	// AutoConnectUID is the account whose last WireGuard configuration is
	// reconnected when the service starts (at boot). Nil when disabled.
	AutoConnectUID *uint32 `json:"autoconnect_uid,omitempty"`
}

func (e *Engine) settingsPath() string { return filepath.Join(e.cfg.StateDir, "settings.json") }

func (e *Engine) loadSettings() settings {
	var s settings
	data, err := os.ReadFile(e.settingsPath())
	if err == nil {
		_ = json.Unmarshal(data, &s)
	}
	return s
}

func (e *Engine) saveSettings(s settings) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return vault.WriteFileAtomic(e.settingsPath(), data, 0o600)
}

// setAutoConnect enables or disables the boot connection for caller.
func (e *Engine) setAutoConnect(caller ipc.Caller, enabled bool) *ipc.Error {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.loadSettings()
	if s.AutoConnectUID != nil && *s.AutoConnectUID != caller.UID && !caller.IsRoot() {
		return errOwnedByAnotherUser
	}
	if enabled {
		var last lastWireGuard
		if err := e.vault.ReadJSON(caller.UID, lastWireGuardRecord, &last); err != nil {
			return &ipc.Error{Code: "autoconnect_unavailable", Message: "Connect once with WireGuard before enabling the connection at startup."}
		}
		uid := caller.UID
		s.AutoConnectUID = &uid
	} else {
		s.AutoConnectUID = nil
	}
	if err := e.saveSettings(s); err != nil {
		return errStorage
	}
	return nil
}

func (e *Engine) autoConnectEnabledFor(uid uint32) bool {
	s := e.loadSettings()
	return s.AutoConnectUID != nil && *s.AutoConnectUID == uid
}

// autoConnect reconnects the configured account at startup with its last
// WireGuard configuration. ownerHint is the owner of a restored kill switch;
// another account's boot connection never replaces it.
func (e *Engine) autoConnect(ctx context.Context, ownerHint uint32) {
	s := e.loadSettings()
	if s.AutoConnectUID == nil {
		return
	}
	uid := *s.AutoConnectUID
	e.state.RLock()
	restored := e.prot != nil
	e.state.RUnlock()
	if restored && ownerHint != uid {
		return
	}
	var last lastWireGuard
	if err := e.vault.ReadJSON(uid, lastWireGuardRecord, &last); err != nil {
		if !errors.Is(err, vault.ErrNotFound) {
			slog.Warn("boot connection unavailable", "error", err)
		}
		return
	}
	if e.wgIDs.BoundAccount(uid) != last.AccountID {
		return
	}
	actions := e.userActions.Load()
	go func() {
		// The network may not be ready yet at boot: retry for a while, but
		// never against what a user did meanwhile.
		caller := ipc.Caller{UID: uid}
		for attempt := 0; attempt < 12; attempt++ {
			if ctx.Err() != nil || e.userActions.Load() != actions {
				return
			}
			e.state.RLock()
			busy := e.wgTunnel != nil || e.ovpnProc != nil
			e.state.RUnlock()
			if busy {
				return
			}
			if err := e.connectWireGuard(ctx, caller, last.Args, last.Options); err == nil {
				slog.Info("boot connection established")
				return
			} else {
				slog.Info("boot connection attempt failed", "code", err.Code)
				if err.Code == "invalid_configuration" || err.Code == "key_unavailable" {
					return
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
		}
	}()
}
