// SPDX-License-Identifier: MPL-2.0

package wg

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The handshake age follows the boot clock: a jump of the system clock in
// either direction neither keeps a dead tunnel connected nor ages a healthy
// one, and the time spent suspended counts.
func TestHandshakeAgeIgnoresClockJumps(t *testing.T) {
	const freshness = 190 * time.Second
	start := 1000 * time.Second // boot clock reading
	wall := time.Unix(1_800_000_000, 0)
	fresh := func(seen time.Duration, ok bool, now time.Duration) bool { return ok && now-seen < freshness }

	t.Run("clock moved back after the handshake", func(t *testing.T) {
		var o handshakeObservation
		o.observe(time.Time{}, start, wall)
		handshake := wall.Add(time.Second)
		seen, ok := o.observe(handshake, start+time.Second, handshake)
		if !fresh(seen, ok, start+time.Second) {
			t.Fatal("new handshake not fresh")
		}
		// NTP moves the clock back by two hours; the server rejects every
		// renewal, so the reported handshake never changes again.
		later := start + 200*time.Second
		seen, ok = o.observe(handshake, later, wall.Add(200*time.Second-2*time.Hour))
		if fresh(seen, ok, later) {
			t.Fatal("handshake older than 190 s on the boot clock still fresh after the clock moved back")
		}
	})

	t.Run("clock moved forward after the handshake", func(t *testing.T) {
		var o handshakeObservation
		o.observe(time.Time{}, start, wall)
		handshake := wall.Add(time.Second)
		o.observe(handshake, start+time.Second, handshake)
		// chrony moves the clock forward by a day through the tunnel.
		now := start + 30*time.Second
		seen, ok := o.observe(handshake, now, wall.Add(30*time.Second+24*time.Hour))
		if !fresh(seen, ok, now) {
			t.Fatal("30 s old handshake reported stale after the clock moved forward")
		}
	})

	t.Run("suspended after the handshake", func(t *testing.T) {
		var o handshakeObservation
		handshake := wall.Add(-time.Second)
		if seen, ok := o.observe(handshake, start, wall); !fresh(seen, ok, start) {
			t.Fatal("new handshake not fresh")
		}
		// An hour of suspend: the boot clock and the wall clock both moved
		// on, the dead tunnel made no handshake since.
		now := start + time.Hour
		if seen, ok := o.observe(handshake, now, wall.Add(time.Hour)); fresh(seen, ok, now) {
			t.Fatal("handshake made before an hour of suspend still fresh")
		}
	})

	t.Run("handshake reported in the future", func(t *testing.T) {
		var o handshakeObservation
		o.observe(time.Time{}, start, wall)
		// The clock moved back between the handshake and the sample.
		now := start + 4*time.Second
		seen, ok := o.observe(wall.Add(time.Hour), now, wall.Add(4*time.Second))
		if !ok || seen != now || !fresh(seen, ok, now) {
			t.Fatalf("future handshake dated %v, want the sample instant", seen)
		}
		later := now + 191*time.Second
		if seen, ok := o.observe(wall.Add(time.Hour), later, wall.Add(195*time.Second)); fresh(seen, ok, later) {
			t.Fatal("future handshake fresh for longer than 190 s")
		}
	})

	t.Run("new value is not older than the previous sample", func(t *testing.T) {
		var o handshakeObservation
		o.observe(wall, start, wall)
		// The clock moved forward by an hour, then a new handshake happened
		// between two samples 4 s apart: it dates from at most 4 s ago.
		now := start + 10*time.Second
		o.observe(wall, start+6*time.Second, wall.Add(time.Hour))
		seen, _ := o.observe(wall.Add(5*time.Second), now, wall.Add(time.Hour+10*time.Second))
		if now-seen > 4*time.Second {
			t.Fatalf("new handshake dated %v before the sample", now-seen)
		}
	})

	// F045: the watchdog samples every 5 s, so a renewal that falls after
	// a step forward of the clock is dated within 5 s, however far the wall
	// clock moved.
	t.Run("sampled every 5 s around a step forward", func(t *testing.T) {
		var o handshakeObservation
		handshake := wall
		now := start
		o.observe(handshake, now, wall)
		step := time.Duration(0)
		for i := 1; i <= 60; i++ {
			now += 5 * time.Second
			if i == 30 {
				step = 10 * time.Minute // NTP steps the clock forward
			}
			wallNow := wall.Add(time.Duration(i)*5*time.Second + step)
			if i%24 == 0 {
				// A renewal 2 s before this sample, on the wall clock.
				handshake = wallNow.Add(-2 * time.Second)
			}
			seen, ok := o.observe(handshake, now, wallNow)
			if i%24 == 0 && (!ok || now-seen > 5*time.Second) {
				t.Fatalf("sample %d: renewal dated %v old, want at most 5 s", i, now-seen)
			}
		}
	})

	t.Run("no handshake", func(t *testing.T) {
		var o handshakeObservation
		if _, ok := o.observe(time.Time{}, start, wall); ok {
			t.Fatal("zero handshake dated")
		}
	})
}

// bootNow reads CLOCK_BOOTTIME, the clock of /proc/uptime, which counts the
// time spent suspended.
func TestBootClockIsTheUptimeClock(t *testing.T) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		t.Skipf("no /proc/uptime: %v", err)
	}
	before := bootNow()
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		t.Fatalf("/proc/uptime: %q", data)
	}
	seconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		t.Fatal(err)
	}
	uptime := time.Duration(seconds * float64(time.Second))
	if diff := before - uptime; diff < -time.Second || diff > time.Second {
		t.Fatalf("boot clock %v, uptime %v", before, uptime)
	}
	if after := bootNow(); after < before {
		t.Fatalf("boot clock went back: %v then %v", before, after)
	}
}

// An IPv4-mapped prefix used to reach netlink with a nil mask and panic the
// service; every prefix must keep a mask that matches its address.
func TestTunnelPrefixesAreConsistent(t *testing.T) {
	mapped := []netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.2/128")}
	cfg := Config{Endpoint: netip.MustParseAddrPort("198.51.100.10:51820")}
	cfg.Addresses = mapped
	if cfg.validate() == nil {
		t.Fatal("IPv4-mapped address accepted")
	}
	cfg.Addresses, cfg.AllowedIPs = nil, mapped
	if cfg.validate() == nil {
		t.Fatal("IPv4-mapped allowed IP accepted")
	}
	cfg.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	cfg.Addresses = []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32"), netip.MustParsePrefix("fd00::2/128")}
	if err := cfg.validate(); err != nil {
		t.Fatalf("valid configuration refused: %v", err)
	}
	for _, n := range ipNets(append(append([]netip.Prefix{}, mapped...), cfg.AllowedIPs...)) {
		ones, bits := n.Mask.Size()
		if n.Mask == nil || bits != len(n.IP)*8 || ones > bits {
			t.Fatalf("%v: mask %v does not match the address", n.IP, n.Mask)
		}
	}
	if got := ipNets([]netip.Prefix{netip.MustParsePrefix("10.1.2.3/16")}); got[0].String() != (&net.IPNet{IP: net.IPv4(10, 1, 0, 0).To4(), Mask: net.CIDRMask(16, 32)}).String() {
		t.Fatalf("ipNets = %v", got)
	}
}
