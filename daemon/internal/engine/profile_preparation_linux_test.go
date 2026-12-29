// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

func preparationKeyRequest(amnezia bool, device string) ipc.Request {
	args, _ := json.Marshal(map[string]any{
		"accountId": "account-1", "expectedDeviceId": device, "amneziaWg": amnezia,
	})
	return ipc.Request{Channel: "wireguard", Method: "getPublicKeyForPreparation", Args: args}
}

func TestProfilePreparationPreservesTheCurrentTunnel(t *testing.T) {
	for _, amnezia := range []bool{false, true} {
		e := apiTestEngine(t)
		caller := ipc.Caller{}
		initial := e.stopGeneration(0)
		get := func(amnezia bool, device string) string {
			t.Helper()
			result, err := e.Handle(t.Context(), caller, preparationKeyRequest(amnezia, device))
			key, ok := result.(string)
			if err != nil || !ok || key == "" {
				t.Fatalf("preparing public key: %v", err)
			}
			return key
		}
		first := get(amnezia, "")
		if err := e.store.Write(caller.UID, "current_device_id", "device-1"); err != nil {
			t.Fatal(err)
		}
		tunnel := &wg.Tunnel{Amnezia: amnezia}
		cache := &wgReconnectCache{uid: caller.UID, account: "account-1", publicKey: first}
		if amnezia {
			cache.args.AmneziaWG = &amneziaArgs{}
		}
		p := &protection{Owner: caller.UID, Protocol: WireGuard}
		e.wgTunnel, e.wgAmnezia, e.wgReconnect, e.prot = tunnel, amnezia, cache, p
		if err := e.saveLastWireGuard(caller.UID, cache.args, Options{}); err != nil {
			t.Fatal(err)
		}
		second := get(!amnezia, "device-1")
		if second == first || get(amnezia, "device-1") != first || get(!amnezia, "device-1") != second {
			t.Fatal("key pairs are not distinct and stable")
		}
		if e.wgTunnel != tunnel || e.wgReconnect != cache || e.prot != p || e.stopGeneration(0) != initial {
			t.Fatal("enrollment changed the active connection")
		}
		var saved lastWireGuard
		if err := e.vault.ReadJSON(caller.UID, lastWireGuardRecord, &saved); err != nil || (saved.Args.AmneziaWG != nil) != amnezia {
			t.Fatal("enrollment changed the boot configuration")
		}
	}
}

func TestProfilePreparationRefusesIdentityReplacement(t *testing.T) {
	for _, record := range []string{"wireguard.json", identity.AmneziaWGRecord} {
		for _, kind := range []string{"other account", "damaged", "running", "cached", "saved"} {
			t.Run(record+"/"+kind, func(t *testing.T) {
				e := apiTestEngine(t)
				amnezia := record == identity.AmneziaWGRecord
				var args wgConnectArgs
				if amnezia {
					args.AmneziaWG = &amneziaArgs{}
				}
				var before identity.WireGuardIdentity
				var err error
				switch kind {
				case "other account":
					before, err = e.idsFor(args).Create(0, "another-account")
				case "damaged":
					before = identity.WireGuardIdentity{AccountID: "account-1", PrivateKey: "invalid"}
					err = e.vault.WriteJSON(0, record, before)
				case "running":
					e.wgTunnel, e.wgAmnezia = &wg.Tunnel{}, amnezia
				case "cached":
					e.wgReconnect = &wgReconnectCache{args: args, account: "account-1"}
				case "saved":
					err = e.vault.WriteJSON(0, lastWireGuardRecord, lastWireGuard{AccountID: "account-1", Args: args})
				}
				if err != nil {
					t.Fatal(err)
				}
				if result, refusal := e.Handle(t.Context(), ipc.Caller{}, preparationKeyRequest(amnezia, "")); refusal == nil || result != nil {
					t.Fatal("replaced or exposed an unavailable identity")
				}
				var after identity.WireGuardIdentity
				err = e.vault.ReadJSON(0, record, &after)
				if before.AccountID == "" {
					if !errors.Is(err, vault.ErrNotFound) {
						t.Fatal("missing identity was replaced")
					}
				} else if err != nil || after != before {
					t.Fatal("existing identity changed")
				}
			})
		}
	}
}

func TestProfilePreparationRequiresTheSameDeviceUnderLock(t *testing.T) {
	e := apiTestEngine(t)
	req := preparationKeyRequest(false, "")
	caller := ipc.Caller{}
	ctx, err := e.guardDevice(t.Context(), caller, req.Args)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.Write(caller.UID, "current_device_id", "different"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.handleWireGuard(ctx, caller, req); err != errDeviceChanged {
		t.Fatalf("changed binding during wait: %v", err)
	}
	if _, err := e.Handle(t.Context(), caller, req); err != errDeviceChanged {
		t.Fatalf("stale device: %v", err)
	}
	req = preparationKeyRequest(false, "different")
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.Handle(cancelled, caller, req); err != errCancelled {
		t.Fatalf("cancelled preparation: %v", err)
	}
	req.Args = json.RawMessage(`{"accountId":"account-1","amneziaWg":false}`)
	if _, err := e.Handle(t.Context(), caller, req); err != errInvalidConfig {
		t.Fatalf("missing expectedDeviceId: %v", err)
	}
	if _, err := e.wgIDs.Load(caller.UID); !errors.Is(err, vault.ErrNotFound) {
		t.Fatal("created a key for a cancelled preparation")
	}
}
