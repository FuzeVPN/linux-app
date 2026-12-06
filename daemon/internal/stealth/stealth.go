// SPDX-License-Identifier: MPL-2.0

// Package stealth runs the Xray-core engine of the Stealth transport: a UDP
// "tunnel" inbound on the loopback, which kernel WireGuard uses as its
// endpoint, and one VLESS + REALITY outbound (raw TCP or XHTTP) to a stealth
// entry, which unwraps the packets to the WireGuard endpoint of the node.
//
// Only fuzevpnd links this package: the command line tool must not import
// it. The engine is the patched copy of third_party/xray-core
// (FUZEVPN-PATCHES.md). Its configuration is built as protobuf, without
// infra/conf, which would link every protocol of Xray: config_test.go checks
// it against the configuration infra/conf builds from JSON.
package stealth

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"

	"github.com/xtls/xray-core/core"
)

// Transport types, as POST /v1/devices/{id}/stealth names them.
const (
	TransportRaw   = "vless-reality-raw"
	TransportXHTTP = "vless-reality-xhttp"
)

// Fingerprint is the only TLS fingerprint the engine sends.
const Fingerprint = "chrome"

// Transport is one way to reach an entry. JSON names are those of the
// wireguard.connectStealth arguments.
type Transport struct {
	Type        string `json:"type"`
	UUID        string `json:"uuid"`
	ServerName  string `json:"serverName"`
	PublicKey   string `json:"publicKey"`
	ShortID     string `json:"shortId"`
	Fingerprint string `json:"fingerprint"`
	Path        string `json:"path,omitempty"` // XHTTP only
	Mode        string `json:"mode,omitempty"` // XHTTP only
}

// Entry is one stealth entry: the node itself or a relay, TCP 443 in
// practice. Address is the one address an attempt dials.
type Entry struct {
	ID         string
	Address    netip.Addr
	Port       uint16
	Transports []Transport
}

// Attempt is one (entry, transport) pair: what one engine runs.
type Attempt struct {
	Entry     Entry
	Transport Transport
}

// Version is the version of the linked engine ("26.11.9"), sent to the API
// as engine_version.
func Version() string { return core.Version() }

// Transports lists the transport types the engine supports, in the order
// they are tried for an entry.
func Transports() []string { return []string{TransportRaw, TransportXHTTP} }

// ErrInvalid is wrapped by every validation error. The messages name the
// field, never its value: they may reach a client or the log.
var ErrInvalid = errors.New("invalid stealth configuration")

type invalidError string

func (e invalidError) Error() string { return "invalid stealth " + string(e) }
func (invalidError) Unwrap() error   { return ErrInvalid }

// Normalized checks a transport received from the API and returns it with
// the defaults filled in: fingerprint "chrome", XHTTP mode "auto". Path and
// mode are dropped from a raw transport. An unknown type is an error too:
// callers skip those transports before (a newer API may offer more).
func (t Transport) Normalized() (Transport, error) {
	switch t.Type {
	case TransportRaw:
		t.Path, t.Mode = "", ""
	case TransportXHTTP:
		if !ValidPath(t.Path) {
			return t, invalidError("XHTTP path")
		}
		mode, ok := NormalizedMode(t.Mode)
		if !ok {
			return t, invalidError("XHTTP mode")
		}
		t.Mode = mode
	default:
		return t, invalidError("transport type")
	}
	if !ValidUUID(t.UUID) {
		return t, invalidError("uuid")
	}
	if !ValidServerName(t.ServerName) {
		return t, invalidError("server name")
	}
	if !ValidPublicKey(t.PublicKey) {
		return t, invalidError("public key")
	}
	if !ValidShortID(t.ShortID) {
		return t, invalidError("short id")
	}
	switch t.Fingerprint {
	case "", Fingerprint:
		t.Fingerprint = Fingerprint
	default:
		return t, invalidError("fingerprint")
	}
	return t, nil
}

// KnownTransport tells whether the engine supports a transport type.
func KnownTransport(kind string) bool {
	return kind == TransportRaw || kind == TransportXHTTP
}

// ValidUUID accepts a canonical lowercase UUID (8-4-4-4-12), not the nil one.
func ValidUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	zero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case isLowerHex(c):
			zero = zero && c == '0'
		default:
			return false
		}
	}
	return !zero
}

// publicKeyLength is the unpadded base64 length of a 32-byte key.
const publicKeyLength = 43

// ValidPublicKey accepts a REALITY public key: unpadded base64url decoding
// to 32 bytes.
func ValidPublicKey(s string) bool {
	// The decoder skips line breaks: the length check keeps them out.
	if len(s) != publicKeyLength {
		return false
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(key) == 32
}

// ValidShortID accepts a REALITY short id: 0 to 16 lowercase hexadecimal
// digits, an even number of them.
func ValidShortID(s string) bool {
	if len(s) > 16 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isLowerHex(s[i]) {
			return false
		}
	}
	return true
}

// ValidServerName accepts the REALITY server name: a lowercase DNS name of
// 4 to 253 characters and at least two labels, not an IP address.
func ValidServerName(s string) bool {
	if len(s) < 4 || len(s) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	// A numeric last label is never a public name, and some parsers read
	// such a name ("10.1", "1.2.3") as an IPv4 address.
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != ""
}

// maxPathLength bounds the XHTTP path after its leading slash.
const maxPathLength = 64

// ValidPath accepts an XHTTP path: "/" then 1 to 64 characters among
// letters, digits, "/", "_" and "-".
func ValidPath(s string) bool {
	if len(s) < 2 || len(s) > 1+maxPathLength || s[0] != '/' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '/' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// NormalizedMode returns the XHTTP mode, "auto" when empty, and whether it
// is one the engine knows.
func NormalizedMode(s string) (string, bool) {
	switch s {
	case "":
		return "auto", true
	case "auto", "packet-up", "stream-up", "stream-one":
		return s, true
	}
	return s, false
}

func isLowerHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f'
}
