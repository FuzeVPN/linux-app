// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/stealth"
)

func TestInitialTrafficAfterHandshake(t *testing.T) {
	if handshakeTimeout != 8*time.Second || stealthAttemptBudget != handshakeTimeout || initialTrafficTimeout != 15*time.Second {
		t.Fatal("direct and stealth connections must share an 8 s handshake and 15 s stall check")
	}
	for _, tc := range []struct {
		name    string
		replyAt time.Duration
		delay   time.Duration
		ok      bool
	}{
		{"reply to the first probe", time.Millisecond, 200 * time.Millisecond, true},
		{"last poll still counts", 14999 * time.Millisecond, 15 * time.Second, true},
		{"only keepalives", time.Minute, 15 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				probes := 0
				read := func() (tunnelTraffic, error) {
					// Nonzero baseline and a 32-byte keepalive every second
					// must never be enough to validate a connection.
					elapsed := time.Since(start)
					n := uint64(elapsed / time.Second)
					rx := tunnelTraffic{packets: 8 + n, bytes: 1900 + 32*n}
					if elapsed >= tc.replyAt && probes > 0 {
						rx.packets++
						rx.bytes += 45
					}
					return rx, nil
				}
				ok, err := waitInitialTraffic(t.Context(), true, read, func() bool {
					probes++
					return true
				})
				if err != nil || ok != tc.ok || time.Since(start) != tc.delay {
					t.Fatalf("ready = %v, %v in %v, want %v after %v", ok, err, time.Since(start), tc.ok, tc.delay)
				}
				if probes == 0 || !tc.ok && probes != 15 {
					t.Fatalf("%d probes", probes)
				}
			})
		})
	}
}

// On TUN, keepalives never reach the interface and a 32-byte packet is
// already evidence of a working WireGuard or AmneziaWG data path.
func TestInitialTrafficOnUserspaceTunnel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var traffic tunnelTraffic
		ok, err := waitInitialTraffic(t.Context(), false, func() (tunnelTraffic, error) {
			return traffic, nil
		}, func() bool {
			traffic = tunnelTraffic{1, 32}
			return true
		})
		if !ok || err != nil {
			t.Fatalf("32-byte packet on TUN rejected: %v", err)
		}
	})
}

func TestInitialTrafficLocalFailuresAndStop(t *testing.T) {
	for _, reason := range []string{"read", "reset", "send", "stop"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				start := time.Now()
				read := func() (tunnelTraffic, error) {
					if time.Since(start) > 0 {
						switch reason {
						case "read":
							return tunnelTraffic{}, errors.New("tunnel gone")
						case "reset":
							return tunnelTraffic{}, nil
						}
					}
					return tunnelTraffic{1, 200}, nil
				}
				ok, err := waitInitialTraffic(ctx, true, read, func() bool {
					if reason == "stop" {
						cancel()
					}
					return reason != "send"
				})
				if ok || err == nil {
					t.Fatalf("%s treated as a blocked transport or success", reason)
				}
				if reason == "stop" && (!errors.Is(err, context.Canceled) || time.Since(start) != 0) {
					t.Fatalf("stop took %s, error %v", time.Since(start), err)
				}
			})
		})
	}
}

// Each transport can complete a handshake at the last instant, then
// freeze. The last transport still has time to exchange traffic.
func TestStealthAllTwelveAttemptsGetAFullStallCheck(t *testing.T) {
	e := wgTestEngine(t)
	synctest.Test(t, func(t *testing.T) {
		entries := stealthTestStealth(t)
		entries.Entries = append(entries.Entries, entries.Entries[0])
		entries.Entries[2].EntryID = "ent_c"
		for i := range entries.Entries {
			entries.Entries[i].AddressIPv6 = "2001:db8::1"
		}
		plan, ok := entries.plan()
		if !ok || len(plan.attempts) != 12 {
			t.Fatal("expected 12 attempts")
		}
		e.wgStealth = &stealthTunnel{}
		var started, last time.Time
		f := &stealthFake{fail: func(stealth.Attempt) bool {
			started = time.Now()
			return false
		}}
		stubStealth(t, f)
		checks, resets := 0, 0
		watch := handshakeWatch{
			last: func() time.Time {
				if !started.IsZero() && time.Since(started) >= handshakeTimeout {
					last = time.Now()
				}
				return last
			},
			probe: func() {},
			restart: func() error {
				resets++
				last = time.Time{}
				return nil
			},
			confirm: func(ctx context.Context) (bool, error) {
				checks++
				if !sleepContext(ctx, initialTrafficTimeout) {
					t.Fatal("the last attempts ran out of time")
				}
				return checks == 12, nil
			},
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		attempt, err := e.runStealthAttemptsLocked(t.Context(), plan, stealth.StartConfig{}, nil, watch)
		if err != nil || checks != 12 || resets != 11 || attempt.Entry.ID != "ent_c" ||
			attempt.Transport.Type != stealth.TransportXHTTP || !attempt.Entry.Address.Is6() {
			t.Fatalf("result %s/%s, %v, checks=%d resets=%d", attempt.Entry.ID, attempt.Transport.Type, err, checks, resets)
		}
		if got, want := f.steps(), stealthTestSteps(plan.attempts); !slices.Equal(got, want) {
			t.Fatalf("attempts %v, want %v", got, want)
		}
	})
}

func TestStealthLateHandshakeAlsoRequiresReturnTraffic(t *testing.T) {
	e := wgTestEngine(t)
	synctest.Test(t, func(t *testing.T) {
		tunnel := newStealthTestTunnel()
		f := &stealthFake{onClose: func(a stealth.Attempt) { tunnel.handshake() }}
		stubStealth(t, f)
		watch := tunnel.watch(func() {
			if a, ok := stealthTestCurrent(e); ok && a.Transport.Type == stealth.TransportXHTTP {
				tunnel.handshake()
			}
		})
		checks, resets := 0, 0
		watch.confirm = func(context.Context) (bool, error) {
			checks++
			return checks == 2, nil
		}
		watch.restart = func() error { resets++; return nil }
		a, _, err := stealthTestRunWatch(t, e, t.Context(), watch)
		if err != nil || a.Entry.ID != "ent_a" || a.Transport.Type != stealth.TransportXHTTP || checks != 2 || resets != 1 {
			t.Fatalf("picked %s/%s, %v after %d checks and %d resets", a.Entry.ID, a.Transport.Type, err, checks, resets)
		}
	})
}

func TestStealthStallCheckLocalErrorStopsAttempts(t *testing.T) {
	for _, reason := range []string{"counter", "restart"} {
		t.Run(reason, func(t *testing.T) {
			e := wgTestEngine(t)
			f := &stealthFake{}
			stubStealth(t, f)
			w := stealthTestWatch(e, func(stealth.Attempt) bool { return true })
			local := errors.New("local interface failure")
			w.confirm = func(context.Context) (bool, error) {
				if reason == "counter" {
					return false, local
				}
				return false, nil
			}
			w.restart = func() error { return local }
			stealthTestBudgets(t, 100*time.Millisecond, time.Minute)
			_, _, err := stealthTestRunWatch(t, e, t.Context(), w)
			if err != local || len(f.steps()) > 2 {
				t.Fatalf("got %v, attempts %v", err, f.steps())
			}
		})
	}
}

func TestStealthEntryExpiresBeforeFollowingAttempt(t *testing.T) {
	e := wgTestEngine(t)
	f := &stealthFake{}
	stubStealth(t, f)
	saved := stealthNow
	t.Cleanup(func() { stealthNow = saved })
	w := stealthTestWatch(e, func(stealth.Attempt) bool { return true })
	w.confirm = func(context.Context) (bool, error) {
		stealthNow = func() time.Time { return time.Now().Add(2 * time.Hour) }
		return false, nil
	}
	stealthTestBudgets(t, 100*time.Millisecond, time.Minute)
	_, _, err := stealthTestRunWatch(t, e, t.Context(), w)
	if err != errStealthExpired || len(f.steps()) != 1 {
		t.Fatalf("got %v, attempts %v", err, f.steps())
	}
}

// Use the same isolated peer as the relay tests, this time over direct
// UDP. The peer accepts the key but initially rejects our inner source IP.
func TestRootDirectTunnelStallsAfterHandshake(t *testing.T) {
	e := disconnectTestEngine(t)
	stealthRootNamespace(t)
	wgRootTestIdentity(t, e, disconnectTestUser.UID, "account-a")
	args := stealthRootArgs(t, stealthRootPeerUp(t, e))
	args.Stealth = nil
	calls := 0
	stubPortal(t, false, &calls)
	stubClock(t, time.Now(), false, false)
	stubConnectivity(t, netconf.ConnectivityOnline, nil)
	saved := initialTrafficTimeout
	initialTrafficTimeout = 2 * time.Second
	t.Cleanup(func() { initialTrafficTimeout = saved })
	frozen := args
	frozen.Address = "10.66.0.3/32"
	frozen.Addresses = []string{frozen.Address}
	start := time.Now()
	_, fail := stealthTestCall(t, e, "connect", stealthTestRequest(t, frozen))
	if fail != errHandshake || e.wireGuardConnected() {
		t.Fatalf("frozen direct tunnel, want a transport failure, got %v", fail)
	}
	if elapsed := time.Since(start); elapsed < initialTrafficTimeout || elapsed >= handshakeTimeout {
		t.Fatalf("expected a successful handshake followed by a %v stall, got %v", initialTrafficTimeout, elapsed)
	}
	disconnectTestAssertProtected(t, e, WireGuard)
	if _, err := stealthTestCall(t, e, "connect", stealthTestRequest(t, args)); err != nil || !e.wireGuardConnected() {
		t.Fatalf("working direct tunnel failed, got %v", err)
	}
	disconnectTestStop(t, e, WireGuard)
}
