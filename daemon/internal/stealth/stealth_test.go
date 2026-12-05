// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestVersionAndTransports(t *testing.T) {
	if Version() != "26.11.9" {
		t.Fatalf("engine version %q, want 26.11.9 (third_party/xray-core)", Version())
	}
	if got := Transports(); !slices.Equal(got, []string{"vless-reality-raw", "vless-reality-xhttp"}) {
		t.Fatalf("transports %v", got)
	}
	// A copy: a caller cannot change the list of the package.
	Transports()[0] = "changed"
	if Transports()[0] != TransportRaw {
		t.Fatal("Transports returns a shared slice")
	}
}

// Every field of a transport is checked, and an error names the field,
// never the value: it may reach a client or the log.
func TestTransportValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Transport)
		field  string // "" when valid
	}{
		{"raw", func(*Transport) {}, ""},
		{"empty fingerprint is chrome", func(tr *Transport) { tr.Fingerprint = "" }, ""},
		{"empty short id", func(tr *Transport) { tr.ShortID = "" }, ""},
		{"16-digit short id", func(tr *Transport) { tr.ShortID = "0123456789abcdef" }, ""},
		{"unknown type", func(tr *Transport) { tr.Type = "vless-reality-grpc" }, "transport type"},
		{"empty type", func(tr *Transport) { tr.Type = "" }, "transport type"},
		{"uppercase uuid", func(tr *Transport) { tr.UUID = strings.ToUpper(tr.UUID) }, "uuid"},
		{"nil uuid", func(tr *Transport) { tr.UUID = "00000000-0000-0000-0000-000000000000" }, "uuid"},
		{"uuid without hyphens", func(tr *Transport) { tr.UUID = "6f1c4a0e7b0a4c9e9a5e2d5c1b7f3a10" }, "uuid"},
		{"uuid in braces", func(tr *Transport) { tr.UUID = "{6f1c4a0e-7b0a-4c9e-9a5e-2d5c1b7f3a}" }, "uuid"},
		{"uuid with a misplaced hyphen", func(tr *Transport) { tr.UUID = "6f1c4a0e7-b0a-4c9e-9a5e-2d5c1b7f3a10" }, "uuid"},
		{"padded key", func(tr *Transport) { tr.PublicKey += "=" }, "public key"},
		{"standard base64 key", func(tr *Transport) { tr.PublicKey = strings.ReplaceAll(tr.PublicKey, "-", "+") }, "public key"},
		{"short key", func(tr *Transport) { tr.PublicKey = tr.PublicKey[:42] }, "public key"},
		{"key with a line break", func(tr *Transport) { tr.PublicKey = tr.PublicKey[:20] + "\n" + tr.PublicKey[21:] }, "public key"},
		{"key with non-zero trailing bits", func(tr *Transport) { tr.PublicKey = tr.PublicKey[:42] + "h" }, "public key"},
		{"odd short id", func(tr *Transport) { tr.ShortID = "abc" }, "short id"},
		{"uppercase short id", func(tr *Transport) { tr.ShortID = "ABCD" }, "short id"},
		{"long short id", func(tr *Transport) { tr.ShortID = "0123456789abcdef01" }, "short id"},
		{"non-hex short id", func(tr *Transport) { tr.ShortID = "zz" }, "short id"},
		{"server name with one label", func(tr *Transport) { tr.ServerName = "localhost" }, "server name"},
		{"uppercase server name", func(tr *Transport) { tr.ServerName = "www.Example.test" }, "server name"},
		{"server name is an IPv4 address", func(tr *Transport) { tr.ServerName = "203.0.113.24" }, "server name"},
		{"server name is an IPv6 address", func(tr *Transport) { tr.ServerName = "2001:db8::1" }, "server name"},
		{"numeric last label", func(tr *Transport) { tr.ServerName = "www.10" }, "server name"},
		{"short server name", func(tr *Transport) { tr.ServerName = "a.b" }, "server name"},
		{"server name with an empty label", func(tr *Transport) { tr.ServerName = "www..test" }, "server name"},
		{"server name with a trailing dot", func(tr *Transport) { tr.ServerName = "www.example.test." }, "server name"},
		{"server name label starting with a hyphen", func(tr *Transport) { tr.ServerName = "-www.example.test" }, "server name"},
		{"server name with a port", func(tr *Transport) { tr.ServerName = "www.example.test:443" }, "server name"},
		{"server name label of 64 characters", func(tr *Transport) { tr.ServerName = strings.Repeat("a", 64) + ".test" }, "server name"},
		{"server name of 254 characters", func(tr *Transport) { tr.ServerName = strings.Repeat(strings.Repeat("a", 62)+".", 4) + "test" }, "server name"},
		{"other fingerprint", func(tr *Transport) { tr.Fingerprint = "firefox" }, "fingerprint"},
		{"unsafe fingerprint", func(tr *Transport) { tr.Fingerprint = "unsafe" }, "fingerprint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := testRaw
			tc.change(&tr)
			got, err := tr.Normalized()
			checkValidation(t, err, tc.field, tr)
			if err == nil && got.Fingerprint != Fingerprint {
				t.Fatalf("fingerprint %q", got.Fingerprint)
			}
		})
	}
}

func TestXHTTPValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Transport)
		mode   string // normalized mode when valid
		field  string
	}{
		{"auto", func(*Transport) {}, "auto", ""},
		{"empty mode is auto", func(tr *Transport) { tr.Mode = "" }, "auto", ""},
		{"packet-up", func(tr *Transport) { tr.Mode = "packet-up" }, "packet-up", ""},
		{"stream-up", func(tr *Transport) { tr.Mode = "stream-up" }, "stream-up", ""},
		{"stream-one", func(tr *Transport) { tr.Mode = "stream-one" }, "stream-one", ""},
		{"nested path", func(tr *Transport) { tr.Path = "/a/B_c-9/" }, "auto", ""},
		{"longest path", func(tr *Transport) { tr.Path = "/" + strings.Repeat("a", 64) }, "auto", ""},
		{"unknown mode", func(tr *Transport) { tr.Mode = "stream" }, "", "XHTTP mode"},
		{"uppercase mode", func(tr *Transport) { tr.Mode = "AUTO" }, "", "XHTTP mode"},
		{"empty path", func(tr *Transport) { tr.Path = "" }, "", "XHTTP path"},
		{"root path", func(tr *Transport) { tr.Path = "/" }, "", "XHTTP path"},
		{"relative path", func(tr *Transport) { tr.Path = "lab" }, "", "XHTTP path"},
		{"path with a query", func(tr *Transport) { tr.Path = "/lab?x=1" }, "", "XHTTP path"},
		{"path with a dot", func(tr *Transport) { tr.Path = "/../lab" }, "", "XHTTP path"},
		{"path with a space", func(tr *Transport) { tr.Path = "/la b" }, "", "XHTTP path"},
		{"path too long", func(tr *Transport) { tr.Path = "/" + strings.Repeat("a", 65) }, "", "XHTTP path"},
		{"bad uuid", func(tr *Transport) { tr.UUID = "x" }, "", "uuid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := testXHTTP
			tc.change(&tr)
			got, err := tr.Normalized()
			checkValidation(t, err, tc.field, tr)
			if err == nil && got.Mode != tc.mode {
				t.Fatalf("mode %q, want %q", got.Mode, tc.mode)
			}
		})
	}
}

// Path and mode mean nothing for raw TCP: they are dropped, not refused.
func TestRawDropsXHTTPFields(t *testing.T) {
	tr := testRaw
	tr.Path, tr.Mode = "/lab", "nonsense"
	got, err := tr.Normalized()
	if err != nil {
		t.Fatal(err)
	}
	if got.Path != "" || got.Mode != "" {
		t.Fatalf("path %q mode %q kept", got.Path, got.Mode)
	}
	if !KnownTransport(TransportRaw) || !KnownTransport(TransportXHTTP) || KnownTransport("vless-reality-grpc") {
		t.Fatal("KnownTransport")
	}
}

func checkValidation(t *testing.T, err error, field string, tr Transport) {
	t.Helper()
	if field == "" {
		if err != nil {
			t.Fatalf("refused: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatal("accepted")
	}
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v does not wrap ErrInvalid", err)
	}
	if err.Error() != "invalid stealth "+field {
		t.Fatalf("error %q, want the field %q", err, field)
	}
	for _, secret := range []string{tr.UUID, tr.PublicKey, tr.ShortID, tr.ServerName, tr.Path} {
		if len(secret) > 3 && strings.Contains(err.Error(), secret) {
			t.Fatalf("error %q contains a value", err)
		}
	}
}
