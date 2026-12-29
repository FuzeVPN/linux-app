// SPDX-License-Identifier: MPL-2.0

package prefs

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/FuzeVPN/linux-app/daemon/internal/api/testdata"
)

func TestSettingsRecords(t *testing.T) {
	var records struct {
		Security struct {
			Readable []struct {
				Value, Written                                             string
				KillSwitch, DNSProtection, WebRTCProtection, AutoReconnect bool
			}
			Unreadable []string
		} `json:"security_settings"`
		Split struct {
			Readable []struct {
				Value, Written    string
				SplitTunnelMode   string
				SplitTunnelRoutes []string
				SplitTunnelLan    bool
			}
			Unreadable []string
		} `json:"split_tunnel_settings"`
	}
	if err := json.Unmarshal(testdata.SettingsRecords, &records); err != nil {
		t.Fatal(err)
	}
	if len(records.Security.Readable) == 0 || len(records.Split.Readable) == 0 {
		t.Fatal("no example")
	}
	for _, r := range records.Security.Readable {
		got, ok := ParseSecurity(r.Value)
		if want := (Security{r.KillSwitch, r.DNSProtection, r.WebRTCProtection, r.AutoReconnect}); !ok || got != want || got.Encode() != r.Written {
			t.Errorf("%q: %+v, %v", r.Value, got, ok)
		}
	}
	for _, value := range records.Security.Unreadable {
		if got, ok := ParseSecurity(value); ok {
			t.Errorf("%q accepted: %+v", value, got)
		}
	}
	for _, r := range records.Split.Readable {
		got, ok := ParseSplit(r.Value)
		mode, ranges, lan := got.Effective()
		written, err := got.Encode()
		if !ok || err != nil || written != r.Written || mode != r.SplitTunnelMode || !slices.Equal(ranges, r.SplitTunnelRoutes) || lan != r.SplitTunnelLan {
			t.Errorf("%s: %+v, %v, %s", r.Value, got, ok, written)
		}
	}
	for _, value := range records.Split.Unreadable {
		if got, ok := ParseSplit(value); ok {
			t.Errorf("%s accepted: %+v", value, got)
		}
	}
}
