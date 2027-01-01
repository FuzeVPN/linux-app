// SPDX-License-Identifier: MPL-2.0

// Package sysbus holds the connection of the service to the system bus.
//
// The shared connection of godbus (dbus.SystemBus) is opened under a lock of
// the library, with no deadline on the connection, the authentication or
// the Hello: when the bus stops answering, every caller waits behind the
// first one, and the context of its request cannot free it. The service
// makes these calls under its engine lock.
//
// Here one attempt at a time opens the connection, in the time of
// openTimeout at most, and each caller waits for it no longer than its own
// context.
package sysbus

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

// openTimeout bounds one attempt to open the connection.
var openTimeout = 5 * time.Second

// ErrNoBus reports a computer without a system bus, such as a server installed
// without D-Bus: nothing that is reached through it runs there.
var ErrNoBus = errors.New("no system bus")

// errOpenTimeout is the result of an attempt that ran out of time.
var errOpenTimeout = errors.New("system bus: no connection in time")

var (
	mu      sync.Mutex
	current *dbus.Conn
	opening *attempt
	// connect reaches the system bus, without authenticating.
	connect = dial
	// sockets are where the bus listens when DBUS_SYSTEM_BUS_ADDRESS does
	// not say.
	sockets = []string{"/run/dbus/system_bus_socket", "/var/run/dbus/system_bus_socket"}
)

// dial looks for the socket of the bus itself: the error of godbus does not
// tell a computer that has none from a bus that fails.
func dial() (*dbus.Conn, error) {
	address := os.Getenv("DBUS_SYSTEM_BUS_ADDRESS")
	for _, path := range sockets {
		if address != "" {
			break
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			address = "unix:path=" + path
		}
	}
	if address == "" {
		return nil, ErrNoBus
	}
	conn, err := dbus.Dial(address)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %w", ErrNoBus, err)
	}
	return conn, err
}

// attempt is one opening of the connection, which every caller that arrives
// meanwhile waits for.
type attempt struct {
	done chan struct{} // closed once conn and err are set
	conn *dbus.Conn
	err  error
	// pending is the connection being authenticated, closed when the time
	// runs out: that is what ends an Auth or a Hello the bus never answers.
	pending *dbus.Conn
}

// Conn returns the connection of the service to the system bus, opened if
// there is none or if the last one was closed. It returns with ctx at the
// latest; the calls made on the connection take their own context.
func Conn(ctx context.Context) (*dbus.Conn, error) {
	mu.Lock()
	if current != nil {
		if current.Connected() {
			conn := current
			mu.Unlock()
			return conn, nil
		}
		_ = current.Close()
		current = nil
	}
	a := opening
	if a == nil {
		a = &attempt{done: make(chan struct{})}
		opening = a
		go a.run()
	}
	mu.Unlock()
	select {
	case <-a.done:
		return a.conn, a.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// run opens the connection and gives the attempt its result, or the timer
// does first. The attempt stays the one in progress until the opening itself
// returns: while a connection to the socket of the bus hangs, which nothing
// can interrupt, later callers get the same refusal at once instead of
// starting an opening each.
func (a *attempt) run() {
	timer := time.AfterFunc(openTimeout, func() {
		if !a.answer(nil, errOpenTimeout) {
			return
		}
		mu.Lock()
		pending := a.pending
		mu.Unlock()
		if pending != nil {
			_ = pending.Close()
		}
	})
	conn, err := a.open()
	timer.Stop()
	if !a.answer(conn, err) && conn != nil {
		// Opened after the time ran out: nobody waits for it.
		_ = conn.Close()
	}
	mu.Lock()
	if opening == a {
		opening = nil
	}
	mu.Unlock()
}

func (a *attempt) open() (*dbus.Conn, error) {
	conn, err := connect()
	if err != nil {
		return nil, err
	}
	mu.Lock()
	a.pending = conn
	mu.Unlock()
	select {
	case <-a.done:
		// The time ran out before there was a connection to close.
		_ = conn.Close()
		return nil, errOpenTimeout
	default:
	}
	if err := conn.Auth(nil); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := conn.Hello(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// answer gives the attempt its result and reports whether it was the first
// to do so. A connection that opened becomes the one of the service.
func (a *attempt) answer(conn *dbus.Conn, err error) bool {
	mu.Lock()
	defer mu.Unlock()
	select {
	case <-a.done:
		return false
	default:
	}
	a.conn, a.err = conn, err
	if err == nil {
		// The opening is over: a caller that finds this connection closed
		// starts another one.
		current, opening = conn, nil
	}
	close(a.done)
	return true
}

// Close closes the connection of the service, if it has one. The next Conn
// opens another.
func Close() {
	mu.Lock()
	conn := current
	current = nil
	mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}
