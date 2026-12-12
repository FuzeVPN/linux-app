// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// These tests need no privilege: nothing is connected.

// amneziaTestParameters are the parameters of a profile as the API gives
// them (contract: S1 to S4 at 16, H1 to H4 from 1 to 4), with change applied.
func amneziaTestParameters(t *testing.T, change func(map[string]any)) json.RawMessage {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	params := map[string]any{
		"S1": 16, "S2": 16, "S3": 16, "S4": 16,
		"H1": "1", "H2": "2", "H3": "3", "H4": "4",
		"HeaderProtectionKey": base64.StdEncoding.EncodeToString(key),
		"RandomTrailers":      true,
		"DisableCookies":      false,
	}
	if change != nil {
		change(params)
	}
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// amneziaTestArgs is a ready profile of the contract, as the clients send it.
func amneziaTestArgs(t *testing.T) wgConnectArgs {
	t.Helper()
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return wgConnectArgs{
		DeviceID:        "dev-test-01",
		Addresses:       []string{"10.240.0.2/32"},
		DNS:             []string{"10.240.0.1"},
		ServerPublicKey: peer.PublicKey().String(),
		Endpoint:        "192.0.2.10:51821",
		AllowedIPs:      []string{"0.0.0.0/0"},
		AmneziaWG: &amneziaArgs{
			ProtocolVersion:     "3.1",
			MTU:                 1280,
			PersistentKeepalive: 25,
			Parameters:          amneziaTestParameters(t, nil),
		},
	}
}

func TestAmneziaPlanAcceptsTheContractProfile(t *testing.T) {
	args := amneziaTestArgs(t)
	plan, ok := args.AmneziaWG.plan()
	if !ok {
		t.Fatal("profile of the contract refused")
	}
	if plan.params.S != [4]uint16{16, 16, 16, 16} || plan.params.H != [4]string{"1", "2", "3", "4"} {
		t.Fatalf("paddings %v, headers %v", plan.params.S, plan.params.H)
	}
	if !plan.params.RandomTrailers || plan.params.DisableCookies {
		t.Fatalf("switches: random trailers %v, disable cookies %v", plan.params.RandomTrailers, plan.params.DisableCookies)
	}
	if plan.mtu != 1280 || plan.keepalive != 25*time.Second {
		t.Fatalf("mtu %d, keepalive %v", plan.mtu, plan.keepalive)
	}
	tunnel, ok := args.plan()
	if !ok || !amneziaTunnelPlan(tunnel) {
		t.Fatal("tunnel part of the profile refused")
	}
	if tunnel.tunnelIPv6 {
		t.Fatal("an IPv4 profile carries IPv6")
	}

	// Defaults, ranges and their canonical form.
	args.AmneziaWG.MTU, args.AmneziaWG.PersistentKeepalive = 0, 0
	args.AmneziaWG.Parameters = amneziaTestParameters(t, func(m map[string]any) {
		m["H1"], m["H2"], m["H3"], m["H4"] = "100-200", "201", "4294967295", "5-5"
		m["S4"] = 128
	})
	if plan, ok = args.AmneziaWG.plan(); !ok {
		t.Fatal("ranges refused")
	}
	if plan.params.H != [4]string{"100-200", "201", "4294967295", "5"} || plan.mtu != 1280 || plan.keepalive != 25*time.Second {
		t.Fatalf("headers %v, mtu %d, keepalive %v", plan.params.H, plan.mtu, plan.keepalive)
	}

	// The largest MTU with the largest transport padding that still fits an
	// IPv4 path of 1500 bytes with it.
	args.AmneziaWG.MTU = 1420
	args.AmneziaWG.Parameters = amneziaTestParameters(t, func(m map[string]any) { m["S4"] = 20 })
	if _, ok = args.AmneziaWG.plan(); !ok {
		t.Fatal("MTU 1420 with S4 20 refused")
	}
}

func TestAmneziaPlanRefusesMalformedProfiles(t *testing.T) {
	param := func(change func(map[string]any)) func(*testing.T, *amneziaArgs) {
		return func(t *testing.T, a *amneziaArgs) { a.Parameters = amneziaTestParameters(t, change) }
	}
	for name, change := range map[string]func(*testing.T, *amneziaArgs){
		"unknown version":     func(_ *testing.T, a *amneziaArgs) { a.ProtocolVersion = "2.0" },
		"no version":          func(_ *testing.T, a *amneziaArgs) { a.ProtocolVersion = "" },
		"small MTU":           func(_ *testing.T, a *amneziaArgs) { a.MTU = 1279 },
		"large MTU":           func(_ *testing.T, a *amneziaArgs) { a.MTU = 1421 },
		"short keepalive":     func(_ *testing.T, a *amneziaArgs) { a.PersistentKeepalive = 5 },
		"long keepalive":      func(_ *testing.T, a *amneziaArgs) { a.PersistentKeepalive = 121 },
		"negative keepalive":  func(_ *testing.T, a *amneziaArgs) { a.PersistentKeepalive = -1 },
		"no parameters":       func(_ *testing.T, a *amneziaArgs) { a.Parameters = nil },
		"parameters array":    func(_ *testing.T, a *amneziaArgs) { a.Parameters = json.RawMessage(`[]`) },
		"unknown parameter":   param(func(m map[string]any) { m["Jc"] = 4 }),
		"lowercase parameter": param(func(m map[string]any) { m["s1"] = m["S1"]; delete(m, "S1") }),
		"missing S2":          param(func(m map[string]any) { delete(m, "S2") }),
		"short padding":       param(func(m map[string]any) { m["S1"] = 11 }),
		"long padding":        param(func(m map[string]any) { m["S4"] = 129 }),
		"padding as text":     param(func(m map[string]any) { m["S3"] = "16" }),
		"fractional padding":  param(func(m map[string]any) { m["S3"] = 16.5 }),
		"missing H3":          param(func(m map[string]any) { delete(m, "H3") }),
		"header as number":    param(func(m map[string]any) { m["H1"] = 1 }),
		"zero header":         param(func(m map[string]any) { m["H1"] = "0" }),
		"signed header":       param(func(m map[string]any) { m["H1"] = "+1" }),
		"leading zero":        param(func(m map[string]any) { m["H1"] = "01" }),
		"spaced header":       param(func(m map[string]any) { m["H1"] = " 1" }),
		"reversed range":      param(func(m map[string]any) { m["H1"] = "9-8" }),
		"open range":          param(func(m map[string]any) { m["H1"] = "8-" }),
		"double range":        param(func(m map[string]any) { m["H1"] = "1-2-3" }),
		"header too large":    param(func(m map[string]any) { m["H1"] = "4294967296" }),
		"line in header":      param(func(m map[string]any) { m["H1"] = "1\nprivate_key=00" }),
		"equal headers":       param(func(m map[string]any) { m["H2"] = "1" }),
		"overlapping ranges":  param(func(m map[string]any) { m["H1"], m["H2"] = "10-20", "20-30" }),
		"range over a value":  param(func(m map[string]any) { m["H1"] = "1-3" }),
		"missing key":         param(func(m map[string]any) { delete(m, "HeaderProtectionKey") }),
		"short key":           param(func(m map[string]any) { m["HeaderProtectionKey"] = base64.StdEncoding.EncodeToString(make([]byte, 31)) }),
		"zero key":            param(func(m map[string]any) { m["HeaderProtectionKey"] = base64.StdEncoding.EncodeToString(make([]byte, 32)) }),
		"url-safe key":        param(func(m map[string]any) { m["HeaderProtectionKey"] = strings.Repeat("_", 43) + "=" }),
		"unpadded key": param(func(m map[string]any) {
			m["HeaderProtectionKey"] = strings.TrimRight(m["HeaderProtectionKey"].(string), "=")
		}),
		"missing trailers": param(func(m map[string]any) { delete(m, "RandomTrailers") }),
		"trailers as text": param(func(m map[string]any) { m["RandomTrailers"] = "on" }),
		"null trailers":    param(func(m map[string]any) { m["RandomTrailers"] = nil }),
		"missing cookies":  param(func(m map[string]any) { delete(m, "DisableCookies") }),
		"null cookies":     param(func(m map[string]any) { m["DisableCookies"] = nil }),
		"null padding":     param(func(m map[string]any) { m["S2"] = nil }),
		// 1420 + 21 + 60 bytes no longer fit an IPv4 path of 1500.
		"padding beyond the path": func(t *testing.T, a *amneziaArgs) {
			a.MTU = 1420
			a.Parameters = amneziaTestParameters(t, func(m map[string]any) { m["S4"] = 21 })
		},
	} {
		args := amneziaTestArgs(t)
		change(t, args.AmneziaWG)
		if _, ok := args.AmneziaWG.plan(); ok {
			t.Errorf("%s: profile accepted", name)
		}
	}
	// Trailing data after the parameters object.
	args := amneziaTestArgs(t)
	args.AmneziaWG.Parameters = append(args.AmneziaWG.Parameters, []byte(` {}`)...)
	if _, ok := args.AmneziaWG.plan(); ok {
		t.Error("trailing data accepted")
	}
}

// The endpoint is the IPv4 literal of the node; the profile is IPv4 or dual
// stack, with an IPv6 address and IPv6 routes together.
func TestAmneziaTunnelPlanFamilies(t *testing.T) {
	for name, change := range map[string]func(*wgConnectArgs){
		"IPv6 address alone": func(a *wgConnectArgs) { a.Addresses = append(a.Addresses, "fd42::2/128") },
		"IPv6 route alone":   func(a *wgConnectArgs) { a.AllowedIPs = append(a.AllowedIPs, "::/0") },
		"IPv6 only": func(a *wgConnectArgs) {
			a.Address, a.Addresses, a.AllowedIPs = "fd42::2/128", []string{"fd42::2/128"}, []string{"::/0"}
		},
		"host name":     func(a *wgConnectArgs) { a.Endpoint = "node.example.com:51821" },
		"IPv6 endpoint": func(a *wgConnectArgs) { a.Endpoint = "[2001:db8::10]:51821" },
	} {
		args := amneziaTestArgs(t)
		change(&args)
		plan, ok := args.plan()
		if ok && amneziaTunnelPlan(plan) {
			t.Errorf("%s: accepted", name)
		}
	}

	dual := amneziaTestArgs(t)
	dual.Addresses = append(dual.Addresses, "fd0d:295d:995b:1234::2/128")
	dual.AllowedIPs = append(dual.AllowedIPs, "::/0")
	plan, ok := dual.plan()
	if !ok || !amneziaTunnelPlan(plan) {
		t.Fatal("dual-stack profile refused")
	}
	if !plan.tunnelIPv6 {
		t.Fatal("a dual-stack profile does not carry IPv6")
	}
}

func TestConnectAmneziaWGRefusesBeforeStarting(t *testing.T) {
	e := wgTestEngine(t)
	unchanged := func(name string) {
		t.Helper()
		e.state.RLock()
		defer e.state.RUnlock()
		if e.prot != nil || e.wgTunnel != nil {
			t.Fatalf("%s changed the engine state", name)
		}
	}
	call := func(method string, request map[string]any) *ipc.Error {
		t.Helper()
		_, ipcErr := stealthTestCall(t, e, method, request)
		return ipcErr
	}
	direct := stealthTestRequest(t, wgTestArgs(t))
	if ipcErr := call("connectAmneziaWG", direct); ipcErr == nil || ipcErr.Code != errInvalidConfig.Code {
		t.Fatalf("without amneziawg: %+v", ipcErr)
	}
	malformed := amneziaTestArgs(t)
	malformed.AmneziaWG.ProtocolVersion = "4.0"
	if ipcErr := call("connectAmneziaWG", stealthTestRequest(t, malformed)); ipcErr == nil || ipcErr.Code != errInvalidConfig.Code {
		t.Fatalf("unknown version: %+v", ipcErr)
	}
	both := stealthTestRequest(t, amneziaTestArgs(t))
	both["stealth"] = stealthTestRequest(t, stealthTestArgs(t))["stealth"]
	if ipcErr := call("connectAmneziaWG", both); ipcErr == nil || ipcErr.Code != errInvalidConfig.Code {
		t.Fatalf("with stealth: %+v", ipcErr)
	}
	if ipcErr := call("connectStealth", both); ipcErr == nil || ipcErr.Code != errInvalidConfig.Code {
		t.Fatalf("connectStealth with amneziawg: %+v", ipcErr)
	}
	unchanged("refused requests")

	// Without an AmneziaWG identity a valid request stops at the key, even
	// when the WireGuard identity exists: the key pairs are distinct.
	if _, err := e.wgIDs.Create(disconnectTestUser.UID, "account-a"); err != nil {
		t.Fatal(err)
	}
	if ipcErr := call("connectAmneziaWG", stealthTestRequest(t, amneziaTestArgs(t))); ipcErr == nil || ipcErr.Code != errKeyUnavailable.Code {
		t.Fatalf("without an AmneziaWG identity: %+v", ipcErr)
	}
	unchanged("connectAmneziaWG without identity")

	ids := e.idsFor(wgTestArgs(t))
	if ids.Record != "" {
		t.Fatalf("a WireGuard tunnel uses the %s identity", ids.Record)
	}
	if ids = e.idsFor(amneziaTestArgs(t)); ids.Record != identity.AmneziaWGRecord {
		t.Fatalf("an AmneziaWG tunnel uses the %q identity", ids.Record)
	}
}

// The AmneziaWG key pair is separate from the WireGuard one, bound to the
// account like it, and replaced or erased on its own.
func TestAmneziaWGIdentity(t *testing.T) {
	e := wgTestEngine(t)
	ctx := context.Background()
	caller := disconnectTestUser
	request := func(method, account string) (any, *ipc.Error) {
		t.Helper()
		raw, _ := json.Marshal(map[string]string{"accountId": account})
		return e.handleWireGuard(ctx, caller, ipc.Request{Version: 1, Channel: "wireguard", Method: method, Args: raw})
	}
	wgPublic, ipcErr := request("getOrCreatePublicKey", "account-a")
	if ipcErr != nil {
		t.Fatal(ipcErr)
	}
	awgPublic, ipcErr := request("getOrCreateAmneziaWGPublicKey", "account-a")
	if ipcErr != nil {
		t.Fatal(ipcErr)
	}
	if awgPublic == wgPublic {
		t.Fatal("AmneziaWG uses the WireGuard key pair")
	}
	again, _ := request("getOrCreateAmneziaWGPublicKey", "account-a")
	if again != awgPublic {
		t.Fatal("AmneziaWG key pair not kept")
	}
	if _, ipcErr := request("getOrCreateAmneziaWGPublicKey", "account-b"); ipcErr == nil || ipcErr.Code != errKeyUnavailable.Code {
		t.Fatalf("other account: %+v", ipcErr)
	}
	if _, ipcErr := request("getOrCreateAmneziaWGPublicKey", "../x"); ipcErr == nil || ipcErr.Code != errKeyUnavailable.Code {
		t.Fatalf("invalid account: %+v", ipcErr)
	}

	// A configuration that connected through it is bound to it.
	args := amneziaTestArgs(t)
	if err := e.saveLastWireGuard(caller.UID, args, Options{KillSwitch: true}); err != nil {
		t.Fatal(err)
	}
	returned, recreateErr := request("recreateAmneziaWGIdentity", "account-a")
	if recreateErr != nil {
		t.Fatal(recreateErr)
	}
	renewed, _ := request("getOrCreateAmneziaWGPublicKey", "account-a")
	if renewed == awgPublic || renewed == wgPublic {
		t.Fatal("AmneziaWG key pair not replaced")
	}
	if returned != renewed {
		t.Fatal("recreateAmneziaWGIdentity did not return the new public key")
	}
	var last lastWireGuard
	if err := e.vault.ReadJSON(caller.UID, lastWireGuardRecord, &last); err == nil {
		t.Fatal("last AmneziaWG configuration kept with the replaced key")
	}
	if current, _ := request("getOrCreatePublicKey", "account-a"); current != wgPublic {
		t.Fatal("replacing the AmneziaWG key replaced the WireGuard one")
	}

	// Replacing the WireGuard key leaves an AmneziaWG configuration alone,
	// and the reverse.
	if err := e.saveLastWireGuard(caller.UID, amneziaTestArgs(t), Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := request("recreateIdentityForAccount", "account-a"); err != nil {
		t.Fatal(err)
	}
	if err := e.vault.ReadJSON(caller.UID, lastWireGuardRecord, &last); err != nil || last.Args.AmneziaWG == nil {
		t.Fatalf("WireGuard key replacement removed the AmneziaWG configuration: %v", err)
	}
	if current, _ := request("getOrCreateAmneziaWGPublicKey", "account-a"); current != renewed {
		t.Fatal("replacing the WireGuard key replaced the AmneziaWG one")
	}

	// Another account on this Unix account: its AmneziaWG pair goes too.
	if _, err := request("prepareIdentityForAccount", "account-b"); err != nil {
		t.Fatal(err)
	}
	if bound := e.awgIDs.BoundAccount(caller.UID); bound != "" {
		t.Fatalf("AmneziaWG identity of the previous account kept (%s)", bound)
	}
	other, ipcErr := request("getOrCreateAmneziaWGPublicKey", "account-b")
	if ipcErr != nil || other == renewed {
		t.Fatalf("new account: %v, %+v", other, ipcErr)
	}

	// The WireGuard pair already bound to the account asked for, the
	// AmneziaWG one to another (they are replaced separately): preparing the
	// account removes it all the same, and the WireGuard pair is kept.
	wgBefore, _ := request("getOrCreatePublicKey", "account-b")
	if _, err := e.awgIDs.Create(caller.UID, "account-a"); err != nil {
		t.Fatal(err)
	}
	if err := e.saveLastWireGuard(caller.UID, amneziaTestArgs(t), Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := request("prepareIdentityForAccount", "account-b"); err != nil {
		t.Fatal(err)
	}
	if bound := e.awgIDs.BoundAccount(caller.UID); bound != "" {
		t.Fatalf("AmneziaWG identity of another account kept beside the WireGuard one (%s)", bound)
	}
	if err := e.vault.ReadJSON(caller.UID, lastWireGuardRecord, &last); err == nil {
		t.Fatal("last AmneziaWG configuration of another account kept")
	}
	if current, _ := request("getOrCreatePublicKey", "account-b"); current != wgBefore {
		t.Fatal("preparing the account it is bound to replaced the WireGuard key")
	}
	other, ipcErr = request("getOrCreateAmneziaWGPublicKey", "account-b")
	if ipcErr != nil {
		t.Fatalf("AmneziaWG key after the repair: %+v", ipcErr)
	}

	// The reset erases it.
	if _, ipcErr := request("resetAmneziaWGIdentity", ""); ipcErr != nil {
		t.Fatal(ipcErr)
	}
	if bound := e.awgIDs.BoundAccount(caller.UID); bound != "" {
		t.Fatal("AmneziaWG identity kept after the reset")
	}
	if current, _ := request("getOrCreatePublicKey", "account-b"); current != wgBefore {
		t.Fatal("resetting the AmneziaWG identity touched the WireGuard one")
	}

	// Removing the device (resetIdentity) takes the AmneziaWG pair and its
	// last configuration with the WireGuard identity: the profile was
	// attached to that device.
	if _, ipcErr := request("getOrCreateAmneziaWGPublicKey", "account-b"); ipcErr != nil {
		t.Fatal(ipcErr)
	}
	if err := e.saveLastWireGuard(caller.UID, amneziaTestArgs(t), Options{KillSwitch: true}); err != nil {
		t.Fatal(err)
	}
	e.state.Lock()
	e.wgReconnect = &wgReconnectCache{uid: caller.UID, account: "account-b", args: amneziaTestArgs(t)}
	e.state.Unlock()
	if _, ipcErr := request("resetIdentity", ""); ipcErr != nil {
		t.Fatal(ipcErr)
	}
	if e.wgIDs.BoundAccount(caller.UID) != "" || e.awgIDs.BoundAccount(caller.UID) != "" {
		t.Fatal("an identity kept after resetIdentity")
	}
	if err := e.vault.ReadJSON(caller.UID, lastWireGuardRecord, &last); err == nil {
		t.Fatal("last AmneziaWG configuration kept after resetIdentity")
	}
	e.state.RLock()
	kept := e.wgReconnect
	e.state.RUnlock()
	if kept != nil {
		t.Fatal("AmneziaWG reconnection cache kept after resetIdentity")
	}
}

func TestAmneziaWGMethodsRegistered(t *testing.T) {
	for name, list := range map[string]map[string]bool{
		"userActionMethods": userActionMethods, "bootSharedMethods": bootSharedMethods,
		"connectionMethods": connectionMethods, "detachableMethods": detachableMethods["wireguard"],
	} {
		if !list["connectAmneziaWG"] {
			t.Errorf("connectAmneziaWG missing from %s", name)
		}
	}
	if !userActionMethods["resetAmneziaWGIdentity"] {
		t.Error("resetAmneziaWGIdentity is not a user action")
	}
	for _, method := range []string{"connectAmneziaWG", "getOrCreateAmneziaWGPublicKey", "recreateAmneziaWGIdentity", "resetAmneziaWGIdentity"} {
		if readOnlyMethods["wireguard"][method] {
			t.Errorf("%s needs no authorization", method)
		}
	}
}

// system.hello names the engine and the protocol versions, which the
// clients compare with the catalog of the API; the status and
// tunnelTransport tell an AmneziaWG tunnel, without address or secret.
func TestAmneziaWGInHelloAndStatus(t *testing.T) {
	e := wgTestEngine(t)
	hello, _ := e.hello()["amneziawg"].(map[string]any)
	if hello["engine"] != "amneziawg-go" || hello["version"] != wg.AmneziaVersion ||
		!slices.Equal(hello["protocolVersions"].([]string), []string{"3.1"}) {
		t.Fatalf("hello amneziawg = %v", hello)
	}
	caller := ipc.Caller{UID: 1000, GID: 1000}
	e.wgTunnel, e.wgOwner, e.wgAmnezia = &wg.Tunnel{Amnezia: true}, 1001, true
	tunnel, _ := e.status(context.Background(), caller)["tunnel"].(map[string]any)
	if tunnel["protocol"] != "wireguard" || tunnel["transport"] != "amneziawg" {
		t.Fatalf("AmneziaWG tunnel = %v", tunnel)
	}
	if got := e.tunnelTransport(); got["amneziawg"] != true || got["stealth"] != false || len(got) != 2 {
		t.Fatalf("tunnelTransport = %v", got)
	}
}

// The AmneziaWG object goes wherever the connection arguments go (the last
// configuration and the resume record), and is bound to the AmneziaWG key.
func TestAmneziaWGArgumentsPersisted(t *testing.T) {
	e := wgTestEngine(t)
	const uid = 1000
	if _, err := e.awgIDs.Create(uid, "account-a"); err != nil {
		t.Fatal(err)
	}
	args := amneziaTestArgs(t)
	want, _ := args.AmneziaWG.plan()
	if err := e.saveLastWireGuard(uid, args, Options{KillSwitch: true}); err != nil {
		t.Fatal(err)
	}
	var last lastWireGuard
	if ready, ok := e.loadBootConnection(uid, &last); !ready || !ok {
		t.Fatalf("boot connection: ready %v, ok %v", ready, ok)
	}
	data, err := json.Marshal(resumeIntent{UID: uid, Args: last.Args})
	if err != nil {
		t.Fatal(err)
	}
	var resumed resumeIntent
	if err := json.Unmarshal(data, &resumed); err != nil {
		t.Fatal(err)
	}
	for name, saved := range map[string]wgConnectArgs{"wireguard-last.json": last.Args, "resume.json": resumed.Args} {
		if saved.AmneziaWG == nil {
			t.Fatalf("%s: amneziawg object lost", name)
		}
		got, ok := saved.AmneziaWG.plan()
		if !ok || got != want {
			t.Fatalf("%s: amneziawg object changed: %+v", name, got)
		}
	}
	// Bound to the AmneziaWG identity: a WireGuard identity of the same
	// account alone does not make it usable.
	if err := e.awgIDs.Delete(uid); err != nil {
		t.Fatal(err)
	}
	if _, err := e.wgIDs.Create(uid, "account-a"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.loadBootConnection(uid, &last); ok {
		t.Fatal("AmneziaWG boot connection usable without its identity")
	}
	// A direct configuration stays without the object.
	if data, _ := json.Marshal(wgTestArgs(t)); strings.Contains(string(data), "amneziawg") {
		t.Fatalf("direct configuration with an amneziawg field: %s", data)
	}
}
