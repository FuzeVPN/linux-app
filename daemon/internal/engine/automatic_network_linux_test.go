// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

func automaticCall(t *testing.T, e *Engine, location, generation, step string, blocked bool) map[string]any {
	t.Helper()
	args := automaticNetworkArgs{Location: location, Generation: generation, Step: step}
	if step != "" {
		args.Blocked = &blocked
	}
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	result, failure := e.Handle(t.Context(), ipc.Caller{}, ipc.Request{
		Channel: "system", Method: "automaticNetwork", Args: raw,
	})
	if failure != nil {
		t.Fatal(failure)
	}
	if result == nil {
		return nil
	}
	return result.(map[string]any)
}

func TestAutomaticNetworkPersistsPerNodeUntilDailyRetry(t *testing.T) {
	e := apiTestEngine(t)
	now := time.Now().UTC()
	network := networkDigest("profile", "wifi-test")
	stub := func() {
		e.automatic.identify = func(context.Context) string { return network }
		e.automatic.now = func() time.Time { return now }
	}
	stub()
	const city = "test-node-01"
	read := func() map[string]any { return automaticCall(t, e, city, "", "", false) }
	plan := read()
	epoch := plan["generation"].(string)
	if epoch == network || epoch == "" || len(plan) != 3 || plan["wireguard"] != false || plan["amneziawg"] != false {
		t.Fatalf("unexpected first plan %v", plan)
	}
	automaticCall(t, e, city, epoch, "wireguard", true)
	if p := read(); p["wireguard"] != true || p["amneziawg"] != false {
		t.Fatalf("one blocked transport %v", p)
	}
	if p := automaticCall(t, e, "another-node", "", "", false); p["wireguard"] != false || p["amneziawg"] != false {
		t.Fatalf("hints crossed nodes %v", p)
	}
	var err error
	e, err = New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	stub()
	now = now.Add(23 * time.Hour)
	automaticCall(t, e, city, epoch, "amneziawg", true)
	if p := read(); p["wireguard"] != true || p["amneziawg"] != true {
		t.Fatalf("second block did not preserve the first %v", p)
	}
	var saved automaticHints
	if err := e.vault.ReadJSON(0, automaticNetworkRecord, &saved); err != nil {
		t.Fatal(err)
	}
	record, _ := json.Marshal(saved)
	if strings.Contains(string(record), city) || strings.Contains(string(record), "wifi-test") {
		t.Fatal("the vault contains a clear-text network or location")
	}
	automaticCall(t, e, city, epoch, "wireguard", false)
	if p := read(); p["wireguard"] != false || p["amneziawg"] != true {
		t.Fatalf("success lost an independent hint %v", p)
	}
	now = now.Add(time.Hour)
	automaticCall(t, e, city, epoch, "wireguard", true)
	if p := read(); p["generation"] == epoch || p["wireguard"] != false || p["amneziawg"] != false {
		t.Fatalf("a repeated update postponed the daily retry %v", p)
	}
	epoch = read()["generation"].(string)
	automaticCall(t, e, city, epoch, "wireguard", true)
	now = now.Add(-time.Hour)
	if p := read(); p["generation"] == epoch || p["wireguard"] != false {
		t.Fatal("a clock rollback extended a block")
	}
}

func TestAutomaticNetworkReportsDuringProfileGap(t *testing.T) {
	for _, action := range []string{"read", "watch", "background", "manual", "other-network", "expire", "logout", "deleted"} {
		t.Run(action, func(t *testing.T) {
			e := apiTestEngine(t)
			var network atomic.Value
			network.Store("A")
			e.automatic.identify = func(context.Context) string { return network.Load().(string) }
			start := time.Now().UTC()
			var age atomic.Int64
			e.automatic.now = func() time.Time { return start.Add(time.Duration(age.Load())) }
			read := func() map[string]any { return automaticCall(t, e, "S1", "", "", false) }
			generation := read()["generation"].(string)
			network.Store("")
			for _, step := range []string{"wireguard", "amneziawg"} {
				automaticCall(t, e, "S1", generation, step, true)
			}
			var persisted automaticHints
			if err := e.vault.ReadJSON(0, automaticNetworkRecord, &persisted); err != nil || len(persisted.Nodes) != 0 {
				t.Fatal("unconfirmed network affected the saved plan")
			}
			if action == "manual" {
				automaticCall(t, e, "S1", generation, "wireguard", false)
			}
			if action == "logout" {
				if err := e.forgetAccount(ipc.Caller{}); err != nil {
					t.Fatal(err)
				}
			}
			if action == "deleted" {
				if err := e.vault.Delete(0, automaticNetworkRecord); err != nil {
					t.Fatal(err)
				}
			}
			if action == "expire" {
				age.Store(int64(automaticRetryInterval))
			}
			if action == "other-network" {
				network.Store("B")
			} else {
				network.Store("A")
			}
			if action == "watch" {
				e.observeAutomaticNetwork(t.Context())
			}
			if action == "background" || action == "watch" {
				e.bg.Wait()
				if err := e.vault.ReadJSON(0, automaticNetworkRecord, &persisted); err != nil ||
					persisted.Nodes[networkDigest("node", "S1")] != (blockedSteps{true, true}) {
					t.Error("profile recovery did not persist both transport failures")
				}
			}
			plan := read()
			e.bg.Wait()
			keep := action == "read" || action == "watch" || action == "manual" || action == "background"
			if plan["wireguard"] != (keep && action != "manual") || plan["amneziawg"] != keep {
				t.Errorf("wrong deferred P08 result: %v", plan)
			}
			if keep && plan["generation"] != generation {
				t.Fatal("deferred reports restarted the daily window")
			}
			if other := automaticCall(t, e, "S2", "", "", false); other["wireguard"] != false || other["amneziawg"] != false {
				t.Fatal("deferred reports crossed nodes")
			}
		})
	}
}

func TestAutomaticNetworkPendingCapacityExpires(t *testing.T) {
	e := apiTestEngine(t)
	var network atomic.Value
	network.Store("A")
	e.automatic.identify = func(context.Context) string { return network.Load().(string) }
	epoch := automaticCall(t, e, "S1", "", "", false)["generation"].(string)
	e.automatic.pending = make(map[uint32]automaticHints)
	for id := range uint32(maxPendingUsers) {
		e.automatic.pending[id+1] = automaticHints{
			Generation: "old", Network: "A", Nodes: make(map[string]blockedSteps),
			Started: time.Now().Add(-automaticRetryInterval),
		}
	}
	network.Store("")
	automaticCall(t, e, "S1", epoch, "wireguard", true)
	network.Store("A")
	plan := automaticCall(t, e, "S1", "", "", false)
	e.bg.Wait()
	if plan["wireguard"] != true || len(e.automatic.pending) != 0 {
		t.Fatal("expired reports prevented learning for another user")
	}
}

func TestAutomaticNetworkInitialLookupRetriesMissingProfile(t *testing.T) {
	e := apiTestEngine(t)
	reads := 0
	e.automatic.identify = func(context.Context) string {
		reads++
		if reads == 1 {
			return ""
		}
		return "A"
	}
	if plan := automaticCall(t, e, "S1", "", "", false); plan == nil || reads != 2 {
		t.Fatal("a temporary lookup failure disabled learning for the whole chain")
	}
}

func TestAutomaticNetworkSeparateUsers(t *testing.T) {
	e := apiTestEngine(t)
	e.automatic.identify = func(context.Context) string { return "mobile" }
	v, err := vault.New(t.TempDir(), vault.WithAccountLookup(func(uid uint32) (vault.Account, error) {
		return vault.Account{Name: "test"}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	e.vault = v
	epoch := automaticCall(t, e, "n", "", "", false)["generation"].(string)
	automaticCall(t, e, "n", epoch, "wireguard", true)
	other, failure := e.handleAutomaticNetwork(t.Context(), ipc.Caller{UID: 1002}, ipc.Request{
		Args: json.RawMessage(`{"locationId":"n"}`),
	})
	if failure != nil || other == nil {
		t.Fatal("other user cannot read its own hints")
	}
	if p := other.(map[string]any); p["generation"] == epoch || p["wireguard"] != false {
		t.Fatal("hints crossed users")
	}
}

// A profile retry or an account lookup can hold the lock when the only
// netlink notification for B arrives. On returning to A we must try WG.
func TestAutomaticNetworkWatchDuringReport(t *testing.T) {
	e := apiTestEngine(t)
	network := "A"
	reads := 0
	e.automatic.identify = func(context.Context) string {
		reads++
		return network
	}
	read := func() map[string]any { return automaticCall(t, e, "S1", "", "", false) }
	epoch := read()["generation"].(string)
	automaticCall(t, e, "S1", epoch, "wireguard", true)
	network, reads = "B", 0
	e.automatic.mu.Lock()
	for range 32 {
		e.observeAutomaticNetwork(t.Context())
	}
	e.automatic.mu.Unlock()
	e.bg.Wait()
	if reads != 1 {
		t.Errorf("got %d observations of B, want a single pending lookup", reads)
	}
	network = "A"
	if got := read(); got["generation"] == epoch || got["wireguard"] != false {
		t.Fatal("event lost while the report lock was held, A retained its old block")
	}
}

func TestAutomaticNetworkChangesInvalidateLateResults(t *testing.T) {
	e := apiTestEngine(t)
	network := "wifi-A"
	e.automatic.identify = func(context.Context) string { return network }
	const city = "node"
	read := func() map[string]any { return automaticCall(t, e, city, "", "", false) }
	epoch := read()["generation"].(string)
	automaticCall(t, e, city, epoch, "wireguard", true)
	network = ""
	if p := read(); p != nil {
		t.Fatalf("network unknown, got %v", p)
	}
	network = "wifi-A"
	if p := read(); p["wireguard"] != true {
		t.Fatalf("losing the route briefly lost the hint %v", p)
	}
	network = "mobile"
	if p := automaticCall(t, e, city, epoch, "amneziawg", true); p != nil {
		t.Fatalf("late result on another network accepted %v", p)
	}
	if p := read(); p["wireguard"] != false || p["amneziawg"] != false || p["generation"] == epoch {
		t.Fatalf("carried hints onto mobile %v", p)
	}
	epoch = read()["generation"].(string)
	automaticCall(t, e, city, epoch, "wireguard", true)
	// No connection was requested while on the intermediate network.
	network = "wifi-B"
	e.observeAutomaticNetwork(t.Context())
	e.bg.Wait()
	network = "mobile"
	if p := read(); p["generation"] == epoch || p["wireguard"] != false {
		t.Fatalf("round-trip to another network retained a stale hint %v", p)
	}
	automaticCall(t, e, city, epoch, "amneziawg", true)
	if p := read(); p["amneziawg"] != false {
		t.Fatal("accepted a result from the old network generation")
	}
}

// The app waits two seconds for an answer and the request ends when it stops
// waiting. A success it reports must still clear the block it learned when
// the service was busy meanwhile: otherwise WireGuard stays skipped for a
// day on a network where it works.
func TestAutomaticNetworkRecordsAResultTheClientStoppedWaitingFor(t *testing.T) {
	e := apiTestEngine(t)
	e.automatic.identify = func(ctx context.Context) string {
		if ctx.Err() != nil {
			return "" // As physicalNetworkID does.
		}
		return "wifi-A"
	}
	const city = "node"
	epoch := automaticCall(t, e, city, "", "", false)["generation"].(string)
	automaticCall(t, e, city, epoch, "wireguard", true)
	automaticCall(t, e, city, epoch, "amneziawg", true)

	report := func(step string, blocked bool) {
		raw, err := json.Marshal(automaticNetworkArgs{
			Location: city, Generation: epoch, Step: step, Blocked: &blocked,
		})
		if err != nil {
			t.Fatal(err)
		}
		// The service is busy: the app gives up before the lock is free.
		e.automatic.mu.Lock()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = e.Handle(ctx, ipc.Caller{}, ipc.Request{
				Channel: "system", Method: "automaticNetwork", Args: raw,
			})
		}()
		cancel()
		e.automatic.mu.Unlock()
		<-done
	}
	report("wireguard", false)
	if p := automaticCall(t, e, city, "", "", false); p["wireguard"] != false || p["amneziawg"] != true {
		t.Fatalf("a success reported by a client that stopped waiting was lost: %v", p)
	}
	report("wireguard", true)
	if p := automaticCall(t, e, city, "", "", false); p["wireguard"] != true || p["generation"] != epoch {
		t.Fatalf("a block reported by a client that stopped waiting was lost: %v", p)
	}
}

func TestAutomaticNetworkRejectsEntriesAndIncompleteResults(t *testing.T) {
	e := apiTestEngine(t)
	e.automatic.identify = func(context.Context) string { return "mobile" }
	for _, raw := range []string{
		`{}`,
		`{"locationId":"n","generation":"g","step":"wireguard"}`,
		`{"locationId":"n","step":"wireguard","blocked":true}`,
		`{"locationId":"n","generation":"g","step":"stealth","blocked":true}`,
		`{"locationId":"n","generation":"g","step":"openvpn","blocked":true}`,
		`{"locationId":"n","generation":"g","step":"relay","blocked":true}`,
	} {
		_, err := e.Handle(t.Context(), ipc.Caller{}, ipc.Request{
			Channel: "system", Method: "automaticNetwork", Args: json.RawMessage(raw),
		})
		if err == nil || err.Code != "invalid_argument" {
			t.Errorf("args %s returned %v", raw, err)
		}
	}
}
