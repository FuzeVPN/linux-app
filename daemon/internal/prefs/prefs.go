// SPDX-License-Identifier: MPL-2.0

// Package prefs reads and writes the settings records that the window, the
// command and the service share in the store of each account. The window has
// its own implementation: api/testdata/settings_records.json holds the
// examples that every implementation must follow.
package prefs

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// Keys of the records in the store.
const (
	SecurityKey = "security_settings"
	SplitKey    = "split_tunnel_settings"
)

// MaxRanges is the largest number of ranges of each list.
const MaxRanges = 16

// Security is the security_settings record.
type Security struct {
	KillSwitch       bool
	DNSProtection    bool
	WebRTCProtection bool
	AutoReconnect    bool
}

// SecureDefaults apply when the record is absent or unreadable.
var SecureDefaults = Security{true, true, true, true}

// ParseSecurity reads a record. It reports false for an unreadable one, of
// which nothing may be used. Every flag is checked, also the IPv6 protection
// of the earlier versions, which no longer has a meaning.
func ParseSecurity(text string) (Security, bool) {
	parts := strings.Split(text, "|")
	on := make([]bool, len(parts))
	for i, part := range parts[1:] {
		if part != "0" && part != "1" {
			return Security{}, false
		}
		on[i+1] = part == "1"
	}
	switch {
	case parts[0] == "v3" && len(parts) == 5:
		return Security{on[1], on[2], on[3], on[4]}, true
	case parts[0] == "v2" && len(parts) == 6:
		return Security{on[1], on[2], on[4], on[5]}, true
	case parts[0] == "v1" && len(parts) == 5:
		return Security{on[1], on[2], true, on[4]}, true
	}
	return Security{}, false
}

// Encode writes the record in its current version.
func (s Security) Encode() string {
	text := "v3"
	for _, on := range []bool{s.KillSwitch, s.DNSProtection, s.WebRTCProtection, s.AutoReconnect} {
		if on {
			text += "|1"
		} else {
			text += "|0"
		}
	}
	return text
}

// Split is the split_tunnel_settings record.
type Split struct {
	Version int      `json:"v"`
	Enabled bool     `json:"enabled"`
	Mode    string   `json:"mode"`
	Exclude []string `json:"exclude"`
	Include []string `json:"include"`
	LAN     bool     `json:"lan"`
}

// DefaultSplit applies when the record is absent.
func DefaultSplit() Split {
	return Split{Version: 1, Mode: "exclude", Exclude: []string{}, Include: []string{}}
}

// ParseSplit reads a record. It reports false for an unreadable one, of
// which nothing may be used.
func ParseSplit(text string) (Split, bool) {
	// The names are checked first: encoding/json ignores their case.
	var members map[string]json.RawMessage
	if json.Unmarshal([]byte(text), &members) != nil || len(members) != 6 {
		return Split{}, false
	}
	for _, name := range []string{"v", "enabled", "mode", "exclude", "include", "lan"} {
		if value, ok := members[name]; !ok || string(value) == "null" {
			return Split{}, false
		}
	}
	var s Split
	if json.Unmarshal([]byte(text), &s) != nil || s.Version != 1 || (s.Mode != "exclude" && s.Mode != "include") {
		return Split{}, false
	}
	for _, list := range [][]string{s.Exclude, s.Include} {
		if len(list) > MaxRanges {
			return Split{}, false
		}
		for i, entry := range list {
			prefix, err := ParseRange(entry)
			if err != nil || slices.Contains(list[:i], prefix) {
				return Split{}, false
			}
			list[i] = prefix
		}
	}
	return s, true
}

// Encode writes the record.
func (s Split) Encode() (string, error) {
	s.Version = 1
	s.Exclude = append([]string{}, s.Exclude...)
	s.Include = append([]string{}, s.Include...)
	data, err := json.Marshal(s)
	return string(data), err
}

// Effective returns what the record changes in the tunnel, in the terms of
// the prepareConnection arguments: "off", "exclude" or "include", the ranges
// of that mode, and whether the local network stays reachable.
func (s Split) Effective() (mode string, ranges []string, lan bool) {
	switch {
	case !s.Enabled:
	case s.Mode == "include" && len(s.Include) > 0:
		return "include", s.Include, false
	case s.Mode == "exclude" && (len(s.Exclude) > 0 || s.LAN):
		return "exclude", s.Exclude, s.LAN
	}
	return "off", nil, false
}

// Ranges that split tunneling never accepts.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"), netip.MustParsePrefix("ff00::/8"),
}

// ParseRange returns the stored form of an address or a CIDR range: with its
// length, without host bits.
func ParseRange(text string) (string, error) {
	text = strings.TrimSpace(text)
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		address, addressErr := netip.ParseAddr(text)
		if addressErr != nil || address.Zone() != "" {
			return "", errors.New("enter a valid IP address or CIDR range")
		}
		prefix = netip.PrefixFrom(address, address.BitLen())
	}
	prefix = prefix.Masked()
	for _, r := range reserved {
		if prefix.Bits() == 0 || r.Overlaps(prefix) {
			return "", errors.New("this range is reserved (loopback, multicast or non-routable)")
		}
	}
	return prefix.String(), nil
}
