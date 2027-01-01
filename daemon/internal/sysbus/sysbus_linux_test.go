// SPDX-License-Identifier: MPL-2.0

package sysbus

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus/bustest"
)

// fresh gives the test a package without a connection, with the opening
// bounded by timeout.
func fresh(t *testing.T, timeout time.Duration) {
	t.Helper()
	savedTimeout, savedConnect := openTimeout, connect
	reset := func() {
		Close()
		mu.Lock()
		opening = nil
		mu.Unlock()
	}
	reset()
	openTimeout = timeout
	t.Cleanup(func() {
		reset()
		openTimeout, connect = savedTimeout, savedConnect
	})
}

// waitNoOpening returns once the opening in progress returned.
func waitNoOpening(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		over := opening == nil
		mu.Unlock()
		if over {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the opening that returned is still the one in progress")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func busID(t *testing.T, conn *dbus.Conn) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var id string
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetId", 0).Store(&id); err != nil {
		t.Fatalf("call on the connection: %v", err)
	}
	return id
}

// One connection serves every caller, and one that was closed is replaced.
func TestConnIsSharedAndReopened(t *testing.T) {
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", bustest.Start(t))
	fresh(t, 5*time.Second)
	first, err := Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	busID(t, first)
	if again, err := Conn(context.Background()); err != nil || again != first {
		t.Fatalf("second caller: %p, %v, want the connection %p", again, err, first)
	}
	_ = first.Close()
	next, err := Conn(context.Background())
	if err != nil || next == first {
		t.Fatalf("after the connection closed: %p, %v, want a new one", next, err)
	}
	busID(t, next)
}

// A computer without a bus is told from a bus that fails, wherever the bus is
// looked for.
func TestNoBus(t *testing.T) {
	address := bustest.Start(t)
	_, socket, _ := strings.Cut(address, "path=")
	socket, _, _ = strings.Cut(socket, ",")
	none := filepath.Join(t.TempDir(), "none")
	// A bus that stopped without removing its socket.
	left := filepath.Join(t.TempDir(), "left")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: left, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	listener.Close()
	saved := sockets
	t.Cleanup(func() { sockets = saved })
	for _, tc := range []struct {
		name, address string
		sockets       []string
		want          error
	}{
		{"no socket", "", []string{none, none}, ErrNoBus},
		{"no socket at the address given", "unix:path=" + none, []string{socket}, ErrNoBus},
		{"socket nothing listens on", "", []string{none, left}, syscall.ECONNREFUSED},
		{"first place", "", []string{socket, left}, nil},
		{"second place", "", []string{none, socket}, nil},
	} {
		t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", tc.address)
		fresh(t, 5*time.Second)
		sockets = tc.sockets
		_, err := Conn(context.Background())
		if !errors.Is(err, tc.want) || tc.want != ErrNoBus && errors.Is(err, ErrNoBus) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

// F-20: a bus that accepts the connection and never answers the
// authentication must not hold its callers. The attempt ends after
// openTimeout, and a caller whose own context ends first leaves with it.
func TestConnGivesUpOnABusThatDoesNotAnswer(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "bus")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dropped := make(chan struct{}, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 512)
				for {
					if _, err := conn.Read(buf); err != nil {
						dropped <- struct{}{}
						return
					}
				}
			}()
		}
	}()
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path="+socket)
	fresh(t, 300*time.Millisecond)

	// Bounded, so that a regression fails instead of hanging the tests.
	patient, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := Conn(patient); !errors.Is(err, errOpenTimeout) {
		t.Fatalf("connection to a silent bus: %v after %v, want %v", err, time.Since(start), errOpenTimeout)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("gave up after %v, with %v to open the connection", elapsed, openTimeout)
	}
	select {
	case <-dropped:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection being authenticated was left open")
	}

	// A caller in a hurry does not wait for the attempt, a new one once
	// the first returned.
	waitNoOpening(t)
	mu.Lock()
	openTimeout = 2 * time.Second
	mu.Unlock()
	hurried, cancelHurried := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelHurried()
	start = time.Now()
	if _, err := Conn(hurried); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("caller with 50 ms: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("a caller with 50 ms waited %v for the attempt", elapsed)
	}
	// Nothing of this opening reaches the next test.
	waitNoOpening(t)
}

// F-20: the connection to the socket of the bus itself cannot be
// interrupted. While one hangs, the callers are refused at once and no
// second opening starts behind it.
func TestConnDoesNotPileUpBehindAStuckOpening(t *testing.T) {
	fresh(t, time.Second)
	var openings atomic.Int32
	release := make(chan struct{})
	connect = func() (*dbus.Conn, error) {
		openings.Add(1)
		<-release
		return nil, errors.New("bus gone")
	}
	patient, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for range 3 {
		start := time.Now()
		if _, err := Conn(patient); !errors.Is(err, errOpenTimeout) {
			t.Fatalf("stuck opening: %v, want %v", err, errOpenTimeout)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("a caller waited %v behind a stuck opening", elapsed)
		}
	}
	if n := openings.Load(); n != 1 {
		t.Fatalf("%d openings started behind the stuck one, want 1", n)
	}
	// Once it returned, the next caller opens again.
	close(release)
	waitNoOpening(t)
	if _, err := Conn(patient); err == nil || errors.Is(err, errOpenTimeout) {
		t.Fatalf("opening after the stuck one returned: %v, want the error of a new opening", err)
	}
	if n := openings.Load(); n != 2 {
		t.Fatalf("%d openings, want 2", n)
	}
}

// A connection closed as soon as it opened, before the opening ended on its
// side, is not given to the next caller.
func TestConnectionClosedAtOnceIsReplaced(t *testing.T) {
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", bustest.Start(t))
	fresh(t, 5*time.Second)
	a := &attempt{done: make(chan struct{})}
	mu.Lock()
	opening = a
	mu.Unlock()
	first, err := a.open()
	if err != nil {
		t.Fatal(err)
	}
	a.answer(first, nil)
	Close()
	next, err := Conn(context.Background())
	if err != nil || next == first {
		t.Fatalf("after the connection closed: %p, %v, want a new one", next, err)
	}
	busID(t, next)
}
