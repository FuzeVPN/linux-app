// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
)

// F-09: the service keeps the Stealth entries of the connection, which are
// only valid for a time and which only the window renews. Once they expired,
// a reconnection must not answer stealth_entries_expired at every attempt:
// it answers false, which tells the client to make a new connection, and
// forgets the cache.
func TestReconnectWithExpiredStealthEntriesAsksForANewConnection(t *testing.T) {
	reconnectTestGuard(t)
	e := wgTestEngine(t)
	caller := disconnectTestUser
	if _, err := e.wgIDs.Create(caller.UID, "account-a"); err != nil {
		t.Fatal(err)
	}
	id, err := e.wgIDs.Load(caller.UID)
	if err != nil {
		t.Fatal(err)
	}
	public, err := id.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	valid := stealthTestArgs(t)
	expired := stealthTestArgs(t)
	expired.Stealth.ValidUntil = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	if !stealthReplayable(wgTestArgs(t)) || !stealthReplayable(valid) || stealthReplayable(expired) {
		t.Fatalf("replayable: direct %v, valid entries %v, expired entries %v, want true, true, false",
			stealthReplayable(wgTestArgs(t)), stealthReplayable(valid), stealthReplayable(expired))
	}
	opts := Options{KillSwitch: true}

	cache := &wgReconnectCache{uid: caller.UID, account: id.AccountID, publicKey: public, args: expired, opts: opts}
	e.state.Lock()
	e.wgReconnect = cache
	e.state.Unlock()
	result, ipcErr := e.reconnectWireGuard(context.Background(), caller)
	if ipcErr != nil || result != false {
		t.Fatalf("reconnect with expired entries in the cache = %v, %+v, want false", result, ipcErr)
	}
	e.state.RLock()
	left := e.wgReconnect
	e.state.RUnlock()
	if left != nil {
		t.Fatal("the cache with expired entries is kept")
	}

	// The record of the last connection, which a restarted service waits
	// for the interface to resume.
	if err := e.vault.WriteJSON(caller.UID, lastWireGuardRecord, lastWireGuard{AccountID: id.AccountID, Args: expired, Options: opts, SavedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	armed := &protection{Owner: caller.UID, Protocol: WireGuard, Options: opts, Phase: firewall.PhasePrepared}
	e.state.Lock()
	e.prot = armed
	e.wgResumeLast = true
	e.state.Unlock()
	if _, ok := e.lastWireGuardFor(caller); !ok {
		t.Fatal("the record of the last connection is not offered: this test proves nothing")
	}
	result, ipcErr = e.reconnectWireGuard(context.Background(), caller)
	if ipcErr != nil || result != false {
		t.Fatalf("reconnect with expired entries in the last record = %v, %+v, want false", result, ipcErr)
	}
	e.state.RLock()
	defer e.state.RUnlock()
	if e.prot != armed || armed.Phase != firewall.PhasePrepared {
		t.Fatalf("the protection changed: %+v", e.prot)
	}
}

// F-09: the same for OpenVPN when the identity of the account was replaced
// since the activation was issued: the replay would fail with
// openvpn_local_identity_mismatch at every attempt.
func TestOpenVPNReconnectAfterTheIdentityChangedAsksForANewConnection(t *testing.T) {
	reconnectTestGuard(t)
	e := openVPNTestEngine(t)
	current := openVPNFailureTestArgs(t, e, "198.51.100.20")
	if err := e.openVPNReplayable(e.vault, disconnectTestUser, current); err != nil {
		t.Fatalf("the activation of the identity in place is not replayable: %+v", err)
	}
	// An activation whose certificate belongs to other keys.
	stale := openVPNFailureTestArgs(t, openVPNTestEngine(t), "198.51.100.20")
	cache := &ovpnReconnectCache{uid: disconnectTestUser.UID, args: stale, opts: Options{KillSwitch: true}}
	e.state.Lock()
	e.ovpnReconnect = cache
	e.state.Unlock()
	result, ipcErr := openVPNTestCall(t, e, "reconnect", nil)
	if ipcErr != nil || result != false {
		t.Fatalf("reconnect with the activation of another identity = %v, %+v, want false", result, ipcErr)
	}
	e.state.RLock()
	defer e.state.RUnlock()
	if e.ovpnReconnect != nil {
		t.Fatal("the cache of another identity is kept")
	}
}

// shutdownTestLog collects the log of the service.
type shutdownTestLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *shutdownTestLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *shutdownTestLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// F-22: without a kill switch the stop of the service removes the table.
// When that fails and the table is still there, nothing retries: the log
// must say that the network stays filtered and how to recover.
func TestShutdownLogsATableItCouldNotRemove(t *testing.T) {
	for _, present := range []bool{true, false} {
		e := wgTestEngine(t)
		failure := errors.New("nft: Operation not permitted")
		stubTableRemoval(t, true, &failure)
		stubTablePresent(t, present, nil)
		var log shutdownTestLog
		saved := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
		e.Shutdown()
		slog.SetDefault(saved)
		logged := strings.Contains(log.String(), "protection table not removed at shutdown") &&
			strings.Contains(log.String(), "--recover-network") && strings.Contains(log.String(), failure.Error())
		if logged != present {
			t.Fatalf("table still there: %v, failure logged with the recovery command: %v\n%s", present, logged, log.String())
		}
	}
}
