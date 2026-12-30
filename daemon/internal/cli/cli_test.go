// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/prefs"
)

func TestProtectionArgsFollowEffectiveSplitMode(t *testing.T) {
	sec := prefs.SecureDefaults
	off := protectionArgs(sec, prefs.Split{Version: 1, Enabled: true, Mode: "include"})
	if _, ok := off["splitTunnelMode"]; ok {
		t.Error("an empty inclusion is off")
	}
	lan := protectionArgs(sec, prefs.Split{Version: 1, Enabled: true, Mode: "exclude", LAN: true, Exclude: []string{}})
	if lan["splitTunnelMode"] != "exclude" || lan["splitTunnelLan"] != true {
		t.Errorf("got %v", lan)
	}
	include := protectionArgs(sec, prefs.Split{Version: 1, Enabled: true, Mode: "include", Include: []string{"10.1.0.0/16"}, LAN: true})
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
		got, err := prefs.ParseRange(in)
		if err != nil || got != want {
			t.Errorf("%s: got %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "127.0.0.1", "224.0.0.1", "ff02::1", "nonsense", "fe80::1%eth0"} {
		if _, err := prefs.ParseRange(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestMatchLocation(t *testing.T) {
	locations := []api.Location{
		{ID: "gravelines-03", City: "Gravelines", CountryCode: "FR", DisplayName: "Gravelines"},
		{ID: "roubaix-01", City: "Roubaix", CountryCode: "FR", DisplayName: "Roubaix"},
		{ID: "paris-01", City: "Paris", CountryCode: "FR", DisplayName: "Paris"},
		{ID: "warsaw-01", City: "Warsaw", CountryCode: "PL", DisplayName: "Warsaw"},
		{ID: "chisinau-01", City: "Chisinau", CountryCode: "MD", DisplayName: "Chisinau"},
		{ID: "lausanne-01", City: "Lausanne", CountryCode: "CH", DisplayName: "Lausanne"},
		{ID: "frankfurt-01", City: "Frankfurt", CountryCode: "DE", DisplayName: "Frankfurt"},
		{ID: "frankfurt-02", City: "Frankfurt", CountryCode: "DE", DisplayName: "Frankfurt 2"},
		{ID: "san-jose-01", City: "San Jose", CountryCode: "US", DisplayName: "San Jose"},
		{ID: "san-diego-01", City: "San Diego", CountryCode: "US", DisplayName: "San Diego"},
	}
	for query, want := range map[string]string{
		"paris-01": "paris-01", "Frankfurt": "frankfurt-01", "fr": "gravelines-03", "frank": "frankfurt-01",
		"FRANKFURT 2": "frankfurt-02", "frankfurt-0": "frankfurt-01", "jose": "san-jose-01", "san d": "san-diego-01",
	} {
		got, ok := matchLocation(locations, query, nil)
		if !ok || got.ID != want {
			t.Errorf("%s: got %q", query, got.ID)
		}
	}
	// A country without a location, a part of a name that is not the start
	// of a word, and a start shared by two cities find nothing.
	for _, query := range []string{"tokyo", "gr", "ro", "is", "es", "in", "li", "ar", "au", "uk", "01", "usa", "ris", "san", "p"} {
		if got, ok := matchLocation(locations, query, nil); ok {
			t.Errorf("%s: got %q", query, got.ID)
		}
	}
	// Two cities stay a doubt when only one offers the protocol, and the
	// locations of one city do not: the usable one is chosen.
	only := func(id string) func(api.Location) bool { return func(l api.Location) bool { return l.ID == id } }
	if got, ok := matchLocation(locations, "san", only("san-jose-01")); ok {
		t.Errorf("san: got %q", got.ID)
	}
	if got, _ := matchLocation(locations, "frank", only("frankfurt-02")); got.ID != "frankfurt-02" {
		t.Errorf("frank: got %q", got.ID)
	}
}

func BenchmarkMatchLocation(b *testing.B) {
	locations := make([]api.Location, 500)
	for i := range locations {
		locations[i] = api.Location{
			ID: fmt.Sprintf("paris-%03d", i), City: "Paris", CountryCode: "FR", DisplayName: "Paris",
		}
	}
	usable := func(l api.Location) bool { return l.ID == "paris-499" }
	for _, query := range []string{"paris-499", "fr", "pari"} {
		b.Run(query, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if got, ok := matchLocation(locations, query, usable); !ok || !usable(got) {
					b.Fatalf("unexpected match for %q: %q", query, got.ID)
				}
			}
		})
	}
}
