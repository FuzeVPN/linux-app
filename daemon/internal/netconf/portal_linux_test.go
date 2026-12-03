// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stubPortalProbe replaces the network probe and clears the shared result.
func stubPortalProbe(t *testing.T, probe func(ctx context.Context, mark uint32) (bool, error)) {
	t.Helper()
	reset := func() {
		portalState.Lock()
		portalState.until = time.Time{}
		portalState.suspected = false
		portalState.running = nil
		portalState.Unlock()
	}
	saved := portalProbe
	portalProbe = probe
	reset()
	t.Cleanup(func() {
		portalProbe = saved
		reset()
	})
}

// Concurrent callers share one probe, a caller whose context ends stops
// waiting at once, and no lock is held while the probe runs.
func TestPortalProbeIsSharedAndCancellable(t *testing.T) {
	release := make(chan struct{})
	var probes atomic.Int32
	stubPortalProbe(t, func(context.Context, uint32) (bool, error) {
		probes.Add(1)
		<-release
		return true, nil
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
	// The conclusive result is reused.
	if !CaptivePortalSuspected(context.Background(), 1) || probes.Load() != 1 {
		t.Fatal("conclusive result not reused")
	}
}

// An inconclusive probe is remembered too, so callers on a network that
// answers nothing do not each wait for a new probe.
func TestPortalProbeRemembersInconclusiveResults(t *testing.T) {
	var probes atomic.Int32
	stubPortalProbe(t, func(context.Context, uint32) (bool, error) {
		probes.Add(1)
		return false, errors.New("no answer")
	})
	for i := 0; i < 3; i++ {
		if CaptivePortalSuspected(context.Background(), 1) {
			t.Fatal("an inconclusive probe reports a portal")
		}
	}
	if n := probes.Load(); n != 1 {
		t.Fatalf("%d probes", n)
	}
	portalState.Lock()
	life := time.Until(portalState.until)
	portalState.Unlock()
	if life <= 0 || life > portalRetryLife {
		t.Fatalf("inconclusive result kept for %v", life)
	}
}
