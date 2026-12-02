// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
)

// These tests need neither root nor the network: they cover the persisted
// protection record and the validation of the protection options.

func recordTestEngine(t *testing.T) *Engine {
	t.Helper()
	return &Engine{cfg: Config{StateDir: t.TempDir()}}
}

func TestSavedProtectionWithoutRecord(t *testing.T) {
	e := recordTestEngine(t)
	saved, err := e.savedProtection()
	if err != nil || saved != nil {
		t.Fatalf("no record must mean no protection, got %+v %v", saved, err)
	}
}

// An unreadable record fails closed: an armed kill switch that any
// authorized account may release (docs/architecture.md).
func TestSavedProtectionUnreadableRecordFailsClosed(t *testing.T) {
	records := map[string]string{
		"truncated":        "{",
		"empty":            "",
		"null":             "null",
		"not an object":    `["wireguard"]`,
		"unknown protocol": `{"owner":1000,"protocol":"ipsec","options":{"killSwitch":false}}`,
		"no protocol":      `{"owner":1000,"options":{"killSwitch":true}}`,
		"wrong types":      `{"owner":"root","protocol":"wireguard","options":{"killSwitch":true}}`,
	}
	for name, record := range records {
		t.Run(name, func(t *testing.T) {
			e := recordTestEngine(t)
			if err := os.WriteFile(e.protectionPath(), []byte(record), 0o600); err != nil {
				t.Fatal(err)
			}
			requireFailClosed(t, e)
		})
	}
	t.Run("unreadable file", func(t *testing.T) {
		e := recordTestEngine(t)
		// A directory in place of the record cannot be read, even by root.
		if err := os.Mkdir(e.protectionPath(), 0o700); err != nil {
			t.Fatal(err)
		}
		requireFailClosed(t, e)
	})
}

func requireFailClosed(t *testing.T, e *Engine) {
	t.Helper()
	saved, err := e.savedProtection()
	if err != nil {
		t.Fatal(err)
	}
	if saved == nil {
		t.Fatal("an unreadable record must keep the network blocked")
	}
	if saved.Owner != ownerAnyone || saved.Protocol != WireGuard || saved.Phase != firewall.PhasePrepared {
		t.Fatalf("unexpected fail-closed protection %+v", saved)
	}
	if !saved.Options.KillSwitch || !saved.Options.DNSProtection || !saved.Options.WebRTCProtection {
		t.Fatalf("every protection must be armed, got %+v", saved.Options)
	}
}

// After a restart only the prepared baseline exists, whatever the phase
// before, and the owner and options are kept.
func TestSavedProtectionRestoresThePreparedPhase(t *testing.T) {
	e := recordTestEngine(t)
	before := &protection{
		Owner:    1000,
		Protocol: OpenVPN,
		Options: Options{
			KillSwitch:  true,
			SplitMode:   firewall.SplitExclude,
			SplitRanges: []string{"192.0.2.0/24"},
			SplitLAN:    true,
		},
		Phase: firewall.PhaseTunnel,
	}
	if err := e.persistProtection(before); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(e.protectionPath())
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if _, persisted := raw["phase"]; persisted {
		t.Fatalf("the phase must not be persisted: %s", data)
	}
	if info, err := os.Stat(e.protectionPath()); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the record must be private: %v %v", info.Mode(), err)
	}
	saved, err := e.savedProtection()
	if err != nil || saved == nil {
		t.Fatalf("got %+v %v", saved, err)
	}
	if saved.Phase != firewall.PhasePrepared {
		t.Fatalf("restored phase %q, want prepared", saved.Phase)
	}
	if saved.Owner != 1000 || saved.Protocol != OpenVPN || !saved.Options.KillSwitch ||
		saved.Options.SplitMode != firewall.SplitExclude || !saved.Options.SplitLAN ||
		!slices.Equal(saved.Options.SplitRanges, before.Options.SplitRanges) {
		t.Fatalf("restored %+v, want the persisted owner and options", saved)
	}
	if err := e.persistProtection(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(e.cfg.StateDir, "protection.json")); !os.IsNotExist(err) {
		t.Fatalf("persisting no protection must remove the record: %v", err)
	}
	if err := e.persistProtection(nil); err != nil {
		t.Fatalf("removing an absent record must succeed: %v", err)
	}
}

// Absent booleans take the secure value, as on Windows.
func TestParseOptionsDefaultsToEveryProtection(t *testing.T) {
	for _, raw := range []string{"", "{}", `{"splitTunnelMode":"off"}`} {
		opts, err := parseOptions(json.RawMessage(raw))
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		if !opts.KillSwitch || !opts.DNSProtection || !opts.WebRTCProtection || opts.splitMode() != firewall.SplitOff ||
			len(opts.SplitRanges) != 0 || opts.SplitLAN {
			t.Fatalf("%q: got %+v", raw, opts)
		}
	}
	opts, err := parseOptions(json.RawMessage(`{"killSwitch":false,"dnsProtection":false,"webRtcProtection":false}`))
	if err != nil || opts.KillSwitch || opts.DNSProtection || opts.WebRTCProtection {
		t.Fatalf("explicit values must be kept: %+v %v", opts, err)
	}
}

func TestParseOptionsAcceptsValidSplitTunnels(t *testing.T) {
	opts, err := parseOptions(json.RawMessage(`{"splitTunnelMode":"exclude","splitTunnelRoutes":["192.0.2.0/24","2001:db8::/32"],"splitTunnelLan":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if opts.splitMode() != firewall.SplitExclude || !opts.SplitLAN ||
		!slices.Equal(opts.SplitRanges, []string{"192.0.2.0/24", "2001:db8::/32"}) || len(opts.prefixes()) != 2 {
		t.Fatalf("got %+v", opts)
	}
	opts, err = parseOptions(json.RawMessage(`{"splitTunnelMode":"include","splitTunnelRoutes":["198.51.100.7/32"]}`))
	if err != nil || opts.splitMode() != firewall.SplitInclude || len(opts.SplitRanges) != 1 {
		t.Fatalf("got %+v %v", opts, err)
	}
	many := make([]string, maxSplitRanges)
	for i := range many {
		many[i] = fmt.Sprintf("10.%d.0.0/16", i)
	}
	data, _ := json.Marshal(map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": many})
	if _, err := parseOptions(data); err != nil {
		t.Fatalf("%d ranges must be accepted: %v", maxSplitRanges, err)
	}
}

// The privileged boundary refuses what the interface would never send.
func TestParseOptionsRejectsInvalidSplitTunnels(t *testing.T) {
	tooMany := make([]string, maxSplitRanges+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("10.%d.0.0/16", i)
	}
	cases := map[string]any{
		"ranges without mode":   map[string]any{"splitTunnelRoutes": []string{"192.0.2.0/24"}},
		"LAN without mode":      map[string]any{"splitTunnelMode": "off", "splitTunnelLan": true},
		"unknown mode":          map[string]any{"splitTunnelMode": "bypass", "splitTunnelRoutes": []string{"192.0.2.0/24"}},
		"inclusion of nothing":  map[string]any{"splitTunnelMode": "include"},
		"inclusion with LAN":    map[string]any{"splitTunnelMode": "include", "splitTunnelRoutes": []string{"192.0.2.0/24"}, "splitTunnelLan": true},
		"too many ranges":       map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": tooMany},
		"unmasked prefix":       map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": []string{"192.0.2.1/24"}},
		"default route":         map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": []string{"0.0.0.0/0"}},
		"IPv6 default route":    map[string]any{"splitTunnelMode": "include", "splitTunnelRoutes": []string{"::/0"}},
		"duplicate":             map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": []string{"192.0.2.0/24", "192.0.2.0/24"}},
		"not a prefix":          map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": []string{"192.0.2.0"}},
		"loopback":              map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": []string{"127.0.0.0/8"}},
		"inside loopback":       map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": []string{"127.0.0.1/32"}},
		"covering loopback":     map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": []string{"64.0.0.0/2"}},
		"this network":          map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": []string{"0.0.0.0/8"}},
		"multicast":             map[string]any{"splitTunnelMode": "include", "splitTunnelRoutes": []string{"239.0.0.0/8"}},
		"reserved":              map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": []string{"240.0.0.0/4"}},
		"IPv6 loopback":         map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": []string{"::1/128"}},
		"IPv6 covering ::":      map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": []string{"::/8"}},
		"IPv4-mapped IPv6":      map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": []string{"::ffff:192.0.2.0/120"}},
		"IPv6 multicast":        map[string]any{"splitTunnelMode": "include", "splitTunnelRoutes": []string{"ff02::/16"}},
		"wrong type":            map[string]any{"killSwitch": "yes"},
		"wrong type for ranges": map[string]any{"splitTunnelMode": "exclude", "splitTunnelRoutes": "192.0.2.0/24"},
	}
	for name, args := range cases {
		data, _ := json.Marshal(args)
		if opts, err := parseOptions(data); err == nil {
			t.Errorf("%s: %s accepted as %+v", name, data, opts)
		}
	}
	if _, err := parseOptions(json.RawMessage("{")); err == nil {
		t.Error("malformed options accepted")
	}
}
