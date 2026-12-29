// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// The socket of the service accepts every local account: Handle is the only
// gate between a connection and the handlers. These tests go through it, as
// a request does.

// statusMethods are the methods that answer without authorization, written
// out again here: a method added to readOnlyMethods must be added here too,
// by someone who checked that it tells nothing an unauthorized account may
// not know and changes nothing.
var statusMethods = map[string]map[string]bool{
	"system":    {"hello": true, "status": true, "waitEvent": true, "localDiagnostics": true, "connectivity": true},
	"wireguard": {"isConnected": true, "isNetworkProtectionActive": true, "networkProtectionStatus": true, "trafficStatistics": true, "tunnelTransport": true},
	"openvpn":   {"isAvailable": true, "isConnected": true, "isNetworkProtectionActive": true, "networkProtectionStatus": true, "trafficStatistics": true},
}

// dispatchedMethods are the methods the handlers know, by channel.
var dispatchedMethods = map[string][]string{
	"system": {"hello", "status", "waitEvent", "setAutoConnect", "forgetAccount", "localDiagnostics", "connectivity", "automaticNetwork"},
	"store":  {"read", "write", "delete", "compareAndSet"},
	"wireguard": {
		"resolveApiAddresses", "isConnected", "isNetworkProtectionActive", "networkProtectionStatus", "trafficStatistics",
		"getOrCreateAmneziaWGPublicKey", "recreateAmneziaWGIdentity", "resetAmneziaWGIdentity",
		"getOrCreatePublicKey", "prepareIdentityForAccount", "recreateIdentityForAccount", "resetIdentity",
		"prepareConnection", "connect", "connectStealth", "connectAmneziaWG", "tunnelTransport",
		"updateStealthEntries", "deviceMoved", "reconnect", "disconnect", "disconnectAll", "suspendForMigration",
	},
	"openvpn": {
		"resolveApiAddresses", "isAvailable", "isConnected", "isNetworkProtectionActive", "networkProtectionStatus",
		"trafficStatistics", "prepareConnection", "getOrCreateCsr", "renewCsr", "importAndConnect", "reconnect",
		"disconnect", "suspendForMigration", "deleteProfile",
	},
}

func TestReadOnlyMethodsAreOnlyTheStatusOnes(t *testing.T) {
	if !reflect.DeepEqual(readOnlyMethods, statusMethods) {
		t.Fatalf("methods that need no authorization:\n%v\nwant exactly:\n%v", readOnlyMethods, statusMethods)
	}
	if len(readOnlyMethods["store"]) != 0 {
		t.Fatal("the store answers without authorization")
	}
	// Every status method is one the handlers know: a name left behind by
	// a renamed method would open the new meaning of that name later.
	for channel, methods := range statusMethods {
		for method := range methods {
			known := false
			for _, name := range dispatchedMethods[channel] {
				known = known || name == method
			}
			if !known {
				t.Errorf("%s.%s needs no authorization but no handler knows it", channel, method)
			}
		}
	}
}

// Every request that is not a status one is refused to whoever the access
// control does not accept, before any handler sees it: an account outside
// the fuzevpn group that polkit refuses, a uid without an account, a service
// account that is in the group but is not a login account, and an account
// of the group whose connecting process is gone.
func TestHandleRefusesWhoIsNotAuthorized(t *testing.T) {
	e := bootTestEngine(t)
	a, d := newTestAccess(t) // polkit refuses every action
	e.access = a
	gone := newFakePeer()
	gone.current.Store(false)
	callers := []struct {
		name   string
		caller ipc.Caller
	}{
		{"outside the group, refused by polkit", testCaller(1000, newFakePeer())},
		{"uid without an account", testCaller(testSubordinateUID, newFakePeer())},
		// Only its uid refuses this one: its account resolves and is in the
		// group.
		{"service account in the group", testCaller(61200, newFakePeer())},
		{"member of the group, process gone", testCaller(1001, gone)},
	}
	// Arguments a handler would accept, where a refusal could otherwise be
	// taken for the answer to a malformed request.
	args := map[string]string{
		"store.read":                     `{"key":"theme_mode"}`,
		"store.write":                    `{"key":"theme_mode","value":"dark"}`,
		"store.compareAndSet":            `{"key":"current_device_id","expected":null,"value":"dev-1"}`,
		"store.delete":                   `{"key":"theme_mode"}`,
		"system.setAutoConnect":          `{"enabled":true}`,
		"system.automaticNetwork":        `{"locationId":"paris-01"}`,
		"wireguard.disconnect":           `{}`,
		"openvpn.disconnect":             `{}`,
		"wireguard.resetIdentity":        `{}`,
		"openvpn.deleteProfile":          `{}`,
		"wireguard.reconnect":            `{}`,
		"openvpn.reconnect":              `{}`,
		"system.forgetAccount":           `{}`,
		"wireguard.deviceMoved":          `{"locationId":"paris-01"}`,
		"wireguard.getOrCreatePublicKey": `{"accountId":"acct-1"}`,
	}
	requests := []ipc.Request{
		// Unknown names are refused like the others: the gate does not
		// depend on what the handlers know.
		{Channel: "wireguard", Method: "noSuchMethod"},
		{Channel: "noSuchChannel", Method: "status"},
		{Channel: "system", Method: ""},
		{Channel: "", Method: "hello"},
		// A status method of another channel is not one of this channel.
		{Channel: "store", Method: "status"},
		{Channel: "wireguard", Method: "isAvailable"},
	}
	for channel, methods := range dispatchedMethods {
		for _, method := range methods {
			if statusMethods[channel][method] {
				continue
			}
			req := ipc.Request{Version: 1, Channel: channel, Method: method}
			if raw, ok := args[channel+"."+method]; ok {
				req.Args = json.RawMessage(raw)
			}
			requests = append(requests, req)
		}
	}
	if len(requests) < 30 {
		t.Fatalf("only %d requests to refuse: the list of methods is incomplete", len(requests))
	}
	for _, c := range callers {
		for _, req := range requests {
			result, err := e.Handle(context.Background(), c.caller, req)
			if err != errPermissionDenied || result != nil {
				t.Errorf("%s: %s.%s answered %v, %v; want permission_denied and nothing else",
					c.name, req.Channel, req.Method, result, err)
			}
		}
	}
	if d.polkitCalls.Load() == 0 {
		t.Fatal("polkit never asked: the account outside the group was refused for another reason")
	}
	// Nothing was done on their behalf.
	e.state.RLock()
	armed := e.prot != nil
	e.state.RUnlock()
	if armed {
		t.Fatal("a refused request armed the protection")
	}
	for _, c := range callers {
		if _, ok, err := e.store.Read(c.caller.UID, "theme_mode"); err != nil || ok {
			t.Fatalf("%s: a refused request wrote to the store (ok=%v err=%v)", c.name, ok, err)
		}
	}
	if e.loadSettings().AutoConnectUID != nil {
		t.Fatal("a refused request enabled the connection at startup")
	}

	// The same requests pass the gate for an account the access control
	// accepts: the refusals above come from the caller, not from the engine.
	bob := testCaller(1001, newFakePeer())
	write := ipc.Request{Version: 1, Channel: "store", Method: "write", Args: json.RawMessage(args["store.write"])}
	if _, err := e.Handle(context.Background(), bob, write); err != nil {
		t.Fatalf("member of the group refused: %v", err)
	}
	read := ipc.Request{Version: 1, Channel: "store", Method: "read", Args: json.RawMessage(args["store.read"])}
	if value, err := e.Handle(context.Background(), bob, read); err != nil || value != "dark" {
		t.Fatalf("member of the group reads %v, %v; want its own value", value, err)
	}
	// And the status methods answer the refused callers.
	for _, c := range callers {
		if _, err := e.Handle(context.Background(), c.caller, ipc.Request{Version: 1, Channel: "system", Method: "hello"}); err != nil {
			t.Fatalf("%s: system.hello refused: %v", c.name, err)
		}
		if _, err := e.Handle(context.Background(), c.caller, ipc.Request{Version: 1, Channel: "wireguard", Method: "tunnelTransport"}); err != nil {
			t.Fatalf("%s: wireguard.tunnelTransport refused: %v", c.name, err)
		}
	}
}

// A request that only com.fuzevpn.control-own allowed (an inactive session
// that holds the protection) reaches its operation marked as such, and is
// refused once it gets the engine lock if another account released the
// protection meanwhile. A fully authorized request carries no mark.
func TestHandleMarksWhatOnlyTheOwnScopeAllowed(t *testing.T) {
	v, err := vault.New(t.TempDir(), vaultOptions...)
	if err != nil {
		t.Fatal(err)
	}
	a, d := newTestAccess(t)
	d.polkit = func(_ context.Context, caller ipc.Caller, action string) (bool, error) {
		// alice: an inactive local session; carol: an active one.
		return action == PolkitOwnAction || caller.UID == 60001, nil
	}
	hold := func(e *Engine, uid uint32) {
		e.state.Lock()
		defer e.state.Unlock()
		if uid == ownerAnyone {
			e.prot = nil
			return
		}
		e.prot = &protection{Owner: uid, Protocol: WireGuard, Phase: firewall.PhasePrepared}
	}
	var marks []bool
	hook := func(ctx context.Context) {
		only, _ := ctx.Value(ownScopeOnlyKey{}).(bool)
		marks = append(marks, only)
	}
	operationBegunHook.Store(&hook)
	defer operationBegunHook.Store(nil)
	// No identity is stored: the connection stops right after it took the
	// engine lock, with key_unavailable.
	connect := ipc.Request{Version: 1, Channel: "wireguard", Method: "connect", Args: json.RawMessage(
		`{"endpoint":"vpn.example.com:51820","addresses":["10.64.0.2/32"],"dns":["10.64.0.1"],"serverPublicKey":"` + testPeerKey + `"}`)}
	e := &Engine{access: a, wgIDs: identity.WireGuardStore{Vault: v}, events: newEventHub()}
	alice, carol := testCaller(1000, newFakePeer()), testCaller(60001, newFakePeer())

	hold(e, 1000)
	if _, ipcErr := e.Handle(context.Background(), alice, connect); ipcErr != errKeyUnavailable {
		t.Fatalf("inactive owner: %v, want the connection to begin (key_unavailable)", ipcErr)
	}
	if len(marks) != 1 || !marks[0] {
		t.Fatalf("operations began with the marks %v, want one marked as own scope only", marks)
	}

	// The same request waits for the engine lock while another account
	// releases the protection.
	e.mu.Lock()
	answered := make(chan *ipc.Error, 1)
	go func() {
		_, ipcErr := e.Handle(context.Background(), alice, connect)
		answered <- ipcErr
	}()
	waitFor(t, func() bool {
		e.opMu.Lock()
		defer e.opMu.Unlock()
		return len(e.opQueue) == 1
	})
	hold(e, ownerAnyone)
	e.mu.Unlock()
	if ipcErr := <-answered; ipcErr != errPermissionDenied {
		t.Fatalf("own scope request once the protection is released: %v, want permission_denied", ipcErr)
	}
	if len(marks) != 1 {
		t.Fatalf("%d operations began, want the released one refused before it begins", len(marks))
	}
	// Holding nothing, alice is refused at the gate.
	if _, ipcErr := e.Handle(context.Background(), alice, connect); ipcErr != errPermissionDenied || len(marks) != 1 {
		t.Fatalf("inactive session that holds nothing: %v after %d operations, want permission_denied", ipcErr, len(marks))
	}

	// An active session is fully authorized: no mark, whether it holds the
	// protection or not.
	for _, uid := range []uint32{ownerAnyone, 60001} {
		hold(e, uid)
		marks = nil
		if _, ipcErr := e.Handle(context.Background(), carol, connect); ipcErr != errKeyUnavailable {
			t.Fatalf("active session: %v, want the connection to begin (key_unavailable)", ipcErr)
		}
		if len(marks) != 1 || marks[0] {
			t.Fatalf("fully authorized operation began with the marks %v, want one without", marks)
		}
	}
}
