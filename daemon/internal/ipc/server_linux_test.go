// SPDX-License-Identifier: MPL-2.0

package ipc

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Login accounts of the tests: the usual login.defs range.
const (
	testUIDMin = 1000
	testUIDMax = 60000
)

func newTestServer() *Server {
	s := &Server{}
	WithLoginUIDs(func(uid uint32) bool { return uid >= testUIDMin && uid <= testUIDMax })(s)
	return s
}

func mustAcquire(t *testing.T, s *Server, uid uint32) func() {
	t.Helper()
	release, ok := s.acquire(uid)
	if !ok {
		t.Fatalf("uid %d refused, want admitted", uid)
	}
	if release == nil {
		t.Fatalf("uid %d admitted without a release function", uid)
	}
	return release
}

func mustRefuse(t *testing.T, s *Server, uid uint32) {
	t.Helper()
	if release, ok := s.acquire(uid); ok {
		release()
		t.Fatalf("uid %d admitted, want refused", uid)
	}
}

// fillLoginPool takes every slot of the login pool with distinct accounts,
// each up to its own quota.
func fillLoginPool(t *testing.T, s *Server) []func() {
	t.Helper()
	var releases []func()
	for uid := uint32(testUIDMin); len(releases) < maxLoginConnections; uid++ {
		for i := 0; i < maxConnectionsPerUID && len(releases) < maxLoginConnections; i++ {
			releases = append(releases, mustAcquire(t, s, uid))
		}
	}
	return releases
}

// fillForeignPool takes every slot of the shared pool, one uid per slot as a
// holder of subordinate uids would.
func fillForeignPool(t *testing.T, s *Server) []func() {
	t.Helper()
	var releases []func()
	for i := 0; i < maxForeignConnections; i++ {
		releases = append(releases, mustAcquire(t, s, uint32(100000+i)))
	}
	return releases
}

func assertNoSlotsHeld(t *testing.T, s *Server) {
	t.Helper()
	s.slotsMu.Lock()
	defer s.slotsMu.Unlock()
	if s.rootConns != 0 || s.loginConns != 0 || s.foreignConns != 0 || len(s.perLoginUID) != 0 {
		t.Fatalf("slots still held: root=%d login=%d foreign=%d perUID=%v",
			s.rootConns, s.loginConns, s.foreignConns, s.perLoginUID)
	}
}

func TestRootAdmittedWhenOtherPoolsAreFull(t *testing.T) {
	s := newTestServer()
	held := append(fillLoginPool(t, s), fillForeignPool(t, s)...)

	mustRefuse(t, s, 30000)  // a login account with an unused quota
	mustRefuse(t, s, 200000) // another foreign uid
	release := mustAcquire(t, s, 0)
	release()

	for _, r := range held {
		r()
	}
	assertNoSlotsHeld(t, s)
}

func TestRootHasItsOwnBound(t *testing.T) {
	// Even a predicate that would call root a login account (UID_MIN 0)
	// leaves it in its own pool.
	s := &Server{}
	WithLoginUIDs(func(uint32) bool { return true })(s)
	var held []func()
	for i := 0; i < maxRootConnections; i++ {
		held = append(held, mustAcquire(t, s, 0))
	}
	mustRefuse(t, s, 0)

	// A busy root does not take anything from the other accounts.
	held = append(held, mustAcquire(t, s, testUIDMin))

	held[0]()
	held = held[1:]
	held = append(held, mustAcquire(t, s, 0))
	for _, r := range held {
		r()
	}
	assertNoSlotsHeld(t, s)
}

func TestForeignUIDsShareOnePool(t *testing.T) {
	s := newTestServer()
	held := fillForeignPool(t, s)

	// A new uid does not bring a new quota: system accounts, subordinate
	// uids and the overflow uid all compete for the same slots.
	for _, uid := range []uint32{1, 999, testUIDMax + 1, 65534, 100000 + maxForeignConnections, 1 << 31} {
		mustRefuse(t, s, uid)
	}

	// Login accounts and root are unaffected.
	held = append(held, mustAcquire(t, s, testUIDMin), mustAcquire(t, s, testUIDMax), mustAcquire(t, s, 0))

	for _, r := range held {
		r()
	}
	assertNoSlotsHeld(t, s)
}

func TestLoginAccountQuota(t *testing.T) {
	s := newTestServer()
	var held []func()
	for i := 0; i < maxConnectionsPerUID; i++ {
		held = append(held, mustAcquire(t, s, 1000))
	}
	mustRefuse(t, s, 1000)

	// Another login account has its own quota, and the shared pool of the
	// other uids is untouched.
	held = append(held, mustAcquire(t, s, 1001), mustAcquire(t, s, 100000))

	for _, r := range held {
		r()
	}
	assertNoSlotsHeld(t, s)
}

func TestLoginPoolCeiling(t *testing.T) {
	s := newTestServer()
	held := fillLoginPool(t, s)

	// The ceiling applies even to an account below its own quota.
	mustRefuse(t, s, testUIDMax)
	held = append(held, mustAcquire(t, s, 100000), mustAcquire(t, s, 0))

	for _, r := range held {
		r()
	}
	assertNoSlotsHeld(t, s)
}

func TestReleaseRestoresSlots(t *testing.T) {
	s := newTestServer()

	login := make([]func(), 0, maxConnectionsPerUID)
	for i := 0; i < maxConnectionsPerUID; i++ {
		login = append(login, mustAcquire(t, s, 1000))
	}
	foreign := fillForeignPool(t, s)
	root := make([]func(), 0, maxRootConnections)
	for i := 0; i < maxRootConnections; i++ {
		root = append(root, mustAcquire(t, s, 0))
	}
	mustRefuse(t, s, 1000)
	mustRefuse(t, s, 100000)
	mustRefuse(t, s, 0)

	// Giving one slot back admits exactly one more caller of that pool.
	login[0]()
	login[0] = mustAcquire(t, s, 1000)
	mustRefuse(t, s, 1000)

	foreign[0]()
	foreign[0] = mustAcquire(t, s, 300000) // any uid of the pool may take it
	mustRefuse(t, s, 100000)

	root[0]()
	root[0] = mustAcquire(t, s, 0)
	mustRefuse(t, s, 0)

	for _, group := range [][]func(){login, foreign, root} {
		for _, r := range group {
			r()
		}
	}
	assertNoSlotsHeld(t, s)

	// Everything is available again.
	held := append(fillLoginPool(t, s), fillForeignPool(t, s)...)
	for _, r := range held {
		r()
	}
	assertNoSlotsHeld(t, s)
}

func TestWithoutLoginRangeOnlyRootHasItsOwnPool(t *testing.T) {
	s := &Server{}
	var held []func()
	for i := 0; i < maxForeignConnections; i++ {
		held = append(held, mustAcquire(t, s, uint32(testUIDMin+i)))
	}
	mustRefuse(t, s, testUIDMin)
	mustRefuse(t, s, 100000)
	held = append(held, mustAcquire(t, s, 0))

	for _, r := range held {
		r()
	}
	assertNoSlotsHeld(t, s)
}

func TestSlotsConcurrentAcquireRelease(t *testing.T) {
	s := newTestServer()
	uids := []uint32{0, 1000, 1001, 100000, 100001, 65534}
	var wg sync.WaitGroup
	for _, uid := range uids {
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 200; i++ {
					if release, ok := s.acquire(uid); ok {
						release()
					}
				}
			}()
		}
	}
	wg.Wait()
	assertNoSlotsHeld(t, s)
}

// refusedConnection opens a connection to s once the pool of this account is
// full.
func refusedConnection(t *testing.T, s *Server) *net.UnixConn {
	t.Helper()
	s.isLoginUID = func(uint32) bool { return true }
	for {
		release, ok := s.acquire(uint32(os.Getuid()))
		if !ok {
			break
		}
		t.Cleanup(release)
	}
	address := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	client, err := net.DialUnix("unix", nil, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		s.serveConn(t.Context(), conn)
	}()
	t.Cleanup(func() { client.Close(); <-served })
	return client
}

func readErrorCode(t *testing.T, conn net.Conn) string {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := readLine(bufio.NewReader(conn), MaxMessageBytes)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	var response Response
	if err := json.Unmarshal(line, &response); err != nil || response.Error == nil {
		t.Fatalf("answer %q, error %v", line, err)
	}
	return response.Error.Code
}

func TestBusyAnswerReachesASlowClient(t *testing.T) {
	s := newTestServer()
	client := refusedConnection(t, s)
	// Time for an answer sent before the request was read, and for the
	// connection to be closed under the client.
	time.Sleep(100 * time.Millisecond)
	if _, err := client.Write([]byte("{\"v\":1,\"channel\":\"system\",\"method\":\"status\"}\n")); err != nil {
		t.Fatalf("the request could not be sent: %v", err)
	}
	if code := readErrorCode(t, client); code != "broker_busy" {
		t.Fatalf("code %q, want broker_busy", code)
	}
}

func TestBusyAnswersDoNotPileUp(t *testing.T) {
	s := newTestServer()
	s.refusals = maxRefusalReads
	client := refusedConnection(t, s)
	begun := time.Now()
	if code := readErrorCode(t, client); code != "broker_busy" {
		t.Fatalf("code %q, want broker_busy", code)
	}
	if elapsed := time.Since(begun); elapsed >= refusalReadTimeout {
		t.Fatalf("answered after %v although no request may be awaited", elapsed)
	}
	if s.refusals != maxRefusalReads {
		t.Fatalf("%d refusals counted, want %d", s.refusals, maxRefusalReads)
	}
}
