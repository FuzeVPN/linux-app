// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
)

func TestSecurityFormatMatchesInterface(t *testing.T) {
	cases := map[string]security{
		"v3|1|0|1|0":   {true, false, true, false},
		"v2|0|1|1|0|1": {false, true, false, true},
		"v1|1|1|0|0":   {true, true, true, false},
	}
	for raw, want := range cases {
		got, ok := parseSecurity(raw)
		if !ok || got != want {
			t.Errorf("%s: got %+v %v", raw, got, ok)
		}
	}
	if _, ok := parseSecurity("v3|1|x|1|1"); ok {
		t.Error("damaged record accepted")
	}
	s := security{true, false, true, false}
	if s.encode() != "v3|1|0|1|0" {
		t.Errorf("encode: %s", s.encode())
	}
}

func TestProtectionArgsFollowEffectiveSplitMode(t *testing.T) {
	sec := secureDefaults
	off := protectionArgs(sec, splitTunnel{Version: 1, Enabled: true, Mode: "include"})
	if _, ok := off["splitTunnelMode"]; ok {
		t.Error("an empty inclusion is off")
	}
	lan := protectionArgs(sec, splitTunnel{Version: 1, Enabled: true, Mode: "exclude", LAN: true, Exclude: []string{}})
	if lan["splitTunnelMode"] != "exclude" || lan["splitTunnelLan"] != true {
		t.Errorf("got %v", lan)
	}
	include := protectionArgs(sec, splitTunnel{Version: 1, Enabled: true, Mode: "include", Include: []string{"10.1.0.0/16"}, LAN: true})
	if include["splitTunnelLan"] != false {
		t.Error("local network access only applies to exclusion")
	}
}

func TestParseSplitRange(t *testing.T) {
	ok := map[string]string{
		"192.168.1.7":    "192.168.1.7/32",
		"10.1.2.3/16":    "10.1.0.0/16",
		"2001:db8::1/48": "2001:db8::/48",
	}
	for in, want := range ok {
		got, err := parseSplitRange(in)
		if err != nil || got != want {
			t.Errorf("%s: got %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "127.0.0.1", "224.0.0.1", "ff02::1", "nonsense", "fe80::1%eth0"} {
		if _, err := parseSplitRange(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestMatchLocation(t *testing.T) {
	locations := []api.Location{
		{ID: "frankfurt-01", City: "Frankfurt", CountryCode: "DE", DisplayName: "Frankfurt"},
		{ID: "paris-01", City: "Paris", CountryCode: "FR", DisplayName: "Paris"},
	}
	for query, want := range map[string]string{"paris-01": "paris-01", "Frankfurt": "frankfurt-01", "fr": "paris-01", "frank": "frankfurt-01"} {
		got, ok := matchLocation(locations, query, nil)
		if !ok || got.ID != want {
			t.Errorf("%s: got %q", query, got.ID)
		}
	}
	if _, ok := matchLocation(locations, "tokyo", nil); ok {
		t.Error("unknown location matched")
	}
}
