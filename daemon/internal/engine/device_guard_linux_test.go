// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

func TestEnrollmentGuardsAtDispatch(t *testing.T) {
	e := apiTestEngine(t)
	caller := ipc.Caller{}
	ctx := context.Background()
	if err := e.store.Write(caller.UID, "current_device_id", "device-2"); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct{ channel, method string }{
		{"wireguard", "prepareIdentityForAccount"},
		{"wireguard", "getOrCreatePublicKey"},
		{"wireguard", "recreateIdentityForAccount"},
		{"wireguard", "getOrCreateAmneziaWGPublicKey"},
		{"wireguard", "recreateAmneziaWGIdentity"},
		{"wireguard", "connect"},
		{"wireguard", "connectStealth"},
		{"wireguard", "connectAmneziaWG"},
		{"openvpn", "getOrCreateCsr"},
		{"openvpn", "renewCsr"},
		{"openvpn", "deleteProfile"},
		{"openvpn", "importAndConnect"},
	} {
		for raw, want := range map[string]*ipc.Error{
			`{"expectedDeviceId":"device-1"}`:                          errDeviceChanged,
			`{"expectedDeviceId":""}`:                                  errDeviceChanged,
			`{"expectedDeviceId":"device-2","deviceId":"device-1"}`:    errDeviceChanged,
			`{"expectedDeviceId":"device-2","stopGeneration":"old:0"}`: errCancelled,
			// A stop says more than a change of device: it comes first.
			`{"expectedDeviceId":"device-1","stopGeneration":"old:0"}`: errCancelled,
		} {
			_, err := e.Handle(ctx, caller, ipc.Request{
				Channel: check.channel, Method: check.method, Args: json.RawMessage(raw),
			})
			if err != want {
				t.Errorf("%s.%s %s: got %v, want %v", check.channel, check.method, raw, err, want)
			}
		}
	}
}

func TestEnrollmentRechecksDeviceAndGenerationUnderLock(t *testing.T) {
	for change, want := range map[string]*ipc.Error{"device": errDeviceChanged, "stop": errCancelled, "both": errCancelled} {
		t.Run(change, func(t *testing.T) {
			e := apiTestEngine(t)
			caller := ipc.Caller{}
			ctx := context.Background()
			if err := e.store.Write(caller.UID, "current_device_id", "device-1"); err != nil {
				t.Fatal(err)
			}
			args := json.RawMessage(`{"accountId":"account-1","deviceId":"device-1","expectedDeviceId":"device-1","stopGeneration":"` + e.stopGeneration(0) + `"}`)
			req := ipc.Request{Channel: "openvpn", Method: "getOrCreateCsr", Args: args}
			if _, err := e.Handle(ctx, caller, req); err != nil {
				t.Fatalf("initial enrollment: %v", err)
			}
			amnezia, err := e.Handle(ctx, caller, ipc.Request{Channel: "wireguard", Method: "getOrCreateAmneziaWGPublicKey", Args: args})
			if err != nil {
				t.Fatalf("initial AmneziaWG enrollment: %v", err)
			}
			guarded, err := e.guardContinuation(ctx, caller, args)
			if err != nil {
				t.Fatal(err)
			}
			guarded, err = e.guardDevice(guarded, caller, args)
			if err != nil {
				t.Fatal(err)
			}

			// A second request was processed between dispatch and execution.
			if change != "stop" {
				if err := e.store.Write(caller.UID, "current_device_id", "device-2"); err != nil {
					t.Fatal(err)
				}
			}
			if change != "device" {
				e.mu.Lock()
				e.stops.Add(1)
				e.mu.Unlock()
			}
			for _, method := range []string{"deleteProfile", "renewCsr"} {
				req.Method = method
				if _, err := e.handleOpenVPN(guarded, caller, req); err != want {
					t.Fatalf("%s: %v", method, err)
				}
			}
			id, loadErr := e.ovpnIDs.Load(caller.UID)
			if loadErr != nil || id.DeviceID != "device-1" || id.Pending != nil {
				t.Fatalf("existing profile changed, load error %v", loadErr)
			}
			if _, err := e.wireGuardIdentity(guarded, caller, "recreateIdentityForAccount", "account-1"); err != want {
				t.Fatalf("replace identity: %v", err)
			}
			for _, method := range []string{"recreateAmneziaWGIdentity", "getOrCreateAmneziaWGPublicKey"} {
				if _, err := e.amneziaWGIdentity(guarded, caller, method, "account-1"); err != want {
					t.Fatalf("%s: %v", method, err)
				}
			}
			if kept, err := e.amneziaWGIdentity(ctx, caller, "getOrCreateAmneziaWGPublicKey", "account-1"); err != nil || kept != amnezia {
				t.Fatalf("AmneziaWG key changed: %v", err)
			}
			if _, done, err := e.beginOperation(guarded, caller); err != want {
				if done != nil {
					done()
				}
				t.Fatalf("begin activation: %v", err)
			}
		})
	}
}

func TestEnrollmentAllowsUnboundDeviceOnlyForInitialRegistration(t *testing.T) {
	e := apiTestEngine(t)
	caller := ipc.Caller{}
	ctx := context.Background()
	req := ipc.Request{
		Channel: "wireguard", Method: "getOrCreatePublicKey",
		Args: json.RawMessage(`{"accountId":"account-1","expectedDeviceId":""}`),
	}
	key, err := e.Handle(ctx, caller, req)
	if err != nil || key == nil {
		t.Fatalf("unbound registration: %v", err)
	}
	if err := e.store.Write(caller.UID, "current_device_id", "device-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Handle(ctx, caller, req); err != errDeviceChanged {
		t.Fatalf("initial enrollment repeated after binding: %v", err)
	}
	req.Args = json.RawMessage(`{"accountId":"account-1"}`)
	if got, err := e.Handle(ctx, caller, req); err != nil || got != key {
		t.Fatalf("legacy request: %v", err)
	}
}

func TestEnrollmentReleaseChecksProfileDevice(t *testing.T) {
	e := apiTestEngine(t)
	caller := ipc.Caller{}
	ctx := context.Background()
	req := ipc.Request{
		Channel: "openvpn", Method: "getOrCreateCsr",
		Args: json.RawMessage(`{"accountId":"account-1","deviceId":"device-1"}`),
	}
	if _, err := e.Handle(ctx, caller, req); err != nil {
		t.Fatal(err)
	}
	req.Method = "deleteProfile"
	for _, id := range []string{"device-2", "device-1"} {
		if err := e.store.Write(caller.UID, "current_device_id", id); err != nil {
			t.Fatal(err)
		}
		req.Args = json.RawMessage(`{"expectedDeviceId":"` + id + `"}`)
		_, err := e.Handle(ctx, caller, req)
		if id == "device-2" {
			if err != errDeviceChanged {
				t.Fatalf("release of a different device: %v", err)
			}
			if profile, err := e.ovpnIDs.Load(caller.UID); err != nil || profile.DeviceID != "device-1" {
				t.Fatalf("lost previous device profile: %v", err)
			}
		} else if err != nil {
			t.Fatalf("release of the matching device: %v", err)
		}
	}
}
