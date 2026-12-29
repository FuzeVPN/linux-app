// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus"
	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus/bustest"
)

// polkitTestAuthority answers CheckAuthorization on the test bus.
type polkitTestAuthority struct {
	mu      sync.Mutex
	request *dbus.Message
	answer  func() (polkitResult, *dbus.Error)
}

func (a *polkitTestAuthority) CheckAuthorization(request dbus.Message, _ polkitSubject, _ string, _ map[string]string, _ uint32, _ string) (polkitResult, *dbus.Error) {
	a.mu.Lock()
	a.request = &request
	answer := a.answer
	a.mu.Unlock()
	return answer()
}

// The message polkit gets names the process exactly, asks for no interaction,
// and only a plain authorization allows the action.
func TestPolkitCheck(t *testing.T) {
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", bustest.Start(t))
	sysbus.Close()
	t.Cleanup(sysbus.Close)
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const name = "org.freedesktop.PolicyKit1"
	if _, err := conn.RequestName(name, dbus.NameFlagDoNotQueue); err != nil {
		t.Fatal(err)
	}
	authority := &polkitTestAuthority{}
	if err := conn.Export(authority, "/org/freedesktop/PolicyKit1/Authority", name+".Authority"); err != nil {
		t.Fatal(err)
	}
	caller := ipc.Caller{PID: 4321, UID: 1000, GID: 1000}
	const startTime = uint64(987654321)

	silent := make(chan struct{})
	defer close(silent)
	for outcome, c := range map[string]struct {
		answer  func() (polkitResult, *dbus.Error)
		allowed bool
		failed  bool
	}{
		"authorized": {func() (polkitResult, *dbus.Error) { return polkitResult{IsAuthorized: true}, nil }, true, false},
		"challenge":  {func() (polkitResult, *dbus.Error) { return polkitResult{IsChallenge: true}, nil }, false, false},
		"refused":    {func() (polkitResult, *dbus.Error) { return polkitResult{}, nil }, false, false},
		"error": {func() (polkitResult, *dbus.Error) {
			return polkitResult{IsAuthorized: true}, dbus.NewError(name+".Error.Failed", nil)
		}, false, true},
		"no answer": {func() (polkitResult, *dbus.Error) {
			// Far beyond the deadline: a call that outlives it is allowed.
			select {
			case <-silent:
			case <-time.After(3 * time.Second):
			}
			return polkitResult{IsAuthorized: true}, nil
		}, false, true},
	} {
		t.Run(outcome, func(t *testing.T) {
			authority.mu.Lock()
			authority.request, authority.answer = nil, c.answer
			authority.mu.Unlock()
			limit := 10 * time.Second
			if outcome == "no answer" {
				limit = 200 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			start := time.Now()
			allowed, err := polkitCheck(ctx, caller, startTime, PolkitAction)
			if allowed != c.allowed || (err != nil) != c.failed {
				t.Fatalf("polkitCheck = %t, %v, want %t (error: %t)", allowed, err, c.allowed, c.failed)
			}
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("answer after %s", elapsed)
			}
			authority.mu.Lock()
			request := authority.request
			authority.mu.Unlock()
			if request == nil {
				t.Fatal("polkit not asked")
			}
			if signature := request.Headers[dbus.FieldSignature].Value(); signature != dbus.ParseSignatureMust("(sa{sv})sa{ss}us") {
				t.Errorf("signature %v", signature)
			}
			want := []any{
				[]any{"unix-process", map[string]dbus.Variant{
					"pid": dbus.MakeVariant(uint32(4321)), "start-time": dbus.MakeVariant(startTime), "uid": dbus.MakeVariant(int32(1000)),
				}},
				"com.fuzevpn.control", map[string]string{}, uint32(0), "",
			}
			if !reflect.DeepEqual(request.Body, want) {
				t.Errorf("request %#v,\nwant %#v", request.Body, want)
			}
		})
	}
}
