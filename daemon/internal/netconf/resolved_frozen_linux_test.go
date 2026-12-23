// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus"
	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus/bustest"
)

// F-20: systemd-resolved takes a call and never answers it. The
// configuration of the tunnel and its removal run under the engine lock:
// they give up after resolvedTimeout, with an error, as when resolved
// refuses.
func TestResolvedThatDoesNotAnswerIsGivenUp(t *testing.T) {
	address := bustest.Start(t)
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", address)
	sysbus.Close()
	t.Cleanup(sysbus.Close)

	service, err := dbus.Connect(address)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	received := make(chan string, 16)
	release := make(chan struct{})
	defer close(release)
	frozen := func(method string) *dbus.Error {
		received <- method
		<-release
		return nil
	}
	err = service.ExportMethodTable(map[string]any{
		"SetLinkDNS":  func(int32, []resolvedAddress) *dbus.Error { return frozen("SetLinkDNS") },
		"RevertLink":  func(int32) *dbus.Error { return frozen("RevertLink") },
		"FlushCaches": func() *dbus.Error { return frozen("FlushCaches") },
	}, "/org/freedesktop/resolve1", "org.freedesktop.resolve1.Manager")
	if err != nil {
		t.Fatal(err)
	}
	if reply, err := service.RequestName(resolvedName, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("name of resolved on the test bus: %v, %v", reply, err)
	}

	saved := resolvedTimeout
	resolvedTimeout = 300 * time.Millisecond
	defer func() { resolvedTimeout = saved }()
	// The engine already removed the tunnel. Evict cached answers
	// without asking resolved to revert an index that can be reused.
	if err := (resolvedBus{}).revert(0); err != nil {
		t.Fatal(err)
	}
	select {
	case method := <-received:
		if method != "FlushCaches" {
			t.Fatalf("resolved received %s for a vanished link", method)
		}
	default:
		t.Fatal("cached tunnel answers not flushed")
	}
	for _, c := range []struct {
		name, method string
		call         func() error
	}{
		{"configuration of the tunnel", "SetLinkDNS", func() error {
			return resolvedBus{}.setTunnel(context.Background(), 7, []netip.Addr{netip.MustParseAddr("10.8.0.1")})
		}},
		{"removal", "RevertLink", func() error { return resolvedBus{}.revert(7) }},
	} {
		done := make(chan error, 1)
		start := time.Now()
		go func() { done <- c.call() }()
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s: %v after %v, want the deadline", c.name, err, time.Since(start))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s still waits for resolved after 5 s, with %v for its calls", c.name, resolvedTimeout)
		}
		select {
		case method := <-received:
			if method != c.method {
				t.Fatalf("%s: resolved received %s, want %s", c.name, method, c.method)
			}
		default:
			t.Fatalf("%s: resolved received no call: this test proves nothing", c.name)
		}
	}
}
