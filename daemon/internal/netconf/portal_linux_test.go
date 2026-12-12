// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The portal verdict is the result of the connectivity probe: concurrent
// callers share one probe, a caller whose context ends stops waiting at
// once, and no lock is held while the probe runs.
func TestPortalProbeIsSharedAndCancellable(t *testing.T) {
	release := make(chan struct{})
	var probes atomic.Int32
	stubConnectivity(t, false, func(context.Context, uint32, string) Connectivity {
		probes.Add(1)
		<-release
		return ConnectivityCaptivePortal
	})

	// A cancelled caller returns without waiting for the probe.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if CaptivePortalSuspected(ctx, 1) {
		t.Fatal("a cancelled caller reports a portal")
	}

	var wg sync.WaitGroup
	results := make([]bool, 4)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = CaptivePortalSuspected(context.Background(), 1)
		}(i)
	}
	// While the probe hangs, a caller with a deadline gives up on time.
	short, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer stop()
	started := time.Now()
	if CaptivePortalSuspected(short, 1) || time.Since(started) > 2*time.Second {
		t.Fatal("a caller waited past its deadline")
	}
	close(release)
	wg.Wait()
	for i, got := range results {
		if !got {
			t.Fatalf("caller %d missed the shared result", i)
		}
	}
	if n := probes.Load(); n != 1 {
		t.Fatalf("%d probes for concurrent callers", n)
	}
	// The result is reused, and it is the one system.connectivity gives:
	// a failed connection pays one probe for both questions.
	if !CaptivePortalSuspected(context.Background(), 1) || probes.Load() != 1 {
		t.Fatal("result not reused")
	}
	if got := CheckConnectivity(context.Background(), 1); got != ConnectivityCaptivePortal || probes.Load() != 1 {
		t.Fatalf("connectivity %s after %d probes, want the shared result", got, probes.Load())
	}
}

// Only the verdict of a sign-in page is one: a network that answers
// nothing, an online one and a computer without link are not, and the
// first is remembered too, so callers on a network that answers nothing do
// not each wait for a new probe.
func TestPortalSuspectedOnlyOnTheVerdictOfTheProbe(t *testing.T) {
	for _, state := range []Connectivity{ConnectivityNoAnswer, ConnectivityOnline} {
		var probes atomic.Int32
		stubConnectivity(t, false, func(context.Context, uint32, string) Connectivity {
			probes.Add(1)
			return state
		})
		for i := 0; i < 3; i++ {
			if CaptivePortalSuspected(context.Background(), 1) {
				t.Fatalf("%s reports a portal", state)
			}
		}
		if n := probes.Load(); n != 1 {
			t.Fatalf("%s: %d probes", state, n)
		}
	}
	// Without link or route no packet is sent, and nothing is suspected.
	var probes atomic.Int32
	stubConnectivity(t, true, func(context.Context, uint32, string) Connectivity {
		probes.Add(1)
		return ConnectivityCaptivePortal
	})
	if CaptivePortalSuspected(context.Background(), 1) || probes.Load() != 0 {
		t.Fatalf("portal suspected without link, after %d probes", probes.Load())
	}
}
