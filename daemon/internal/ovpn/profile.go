// SPDX-License-Identifier: MPL-2.0

// Package ovpn drives the system OpenVPN 2.x client. OpenVPN 2.6 and later
// use the data channel offload (DCO) kernel module automatically when it is
// loaded (ovpn-dco from openvpn-dco-dkms, or the "ovpn" module of Linux 6.16
// and later with OpenVPN 2.7); otherwise the classic TUN path is used.
package ovpn

import (
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// InterfaceName is the OpenVPN interface owned by FuzeVPN.
const InterfaceName = "fuzevpn-ovpn"

// Port is the product's OpenVPN transport: UDP 1194.
const Port = 1194

// TunnelMTU is the MTU of the OpenVPN interface, OpenVPN's default tun-mtu.
// The profile fixes it and ignores a pushed tun-mtu, and ConfigureInterface
// sets it on the interface, which OpenVPN leaves alone with ifconfig-noexec:
// the interface and OpenVPN's framing always agree.
const TunnelMTU = 1500

var allowedCiphers = map[string]bool{
	"AES-256-GCM":       true,
	"AES-128-GCM":       true,
	"CHACHA20-POLY1305": true,
}

var serverNamePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
var base64Line = regexp.MustCompile(`^[A-Za-z0-9+/=]{1,128}$`)

// Profile is everything needed to build the client configuration.
type Profile struct {
	Endpoint         netip.Addr
	ServerName       string
	Ciphers          []string
	CACertificates   string
	Certificate      string
	PrivateKey       string
	TLSCryptV2Key    string
	IPv6             bool
	ManagementSocket string
	Mark             uint32
}

// ErrInvalidProfile reports a profile that must not reach OpenVPN.
var ErrInvalidProfile = errors.New("invalid OpenVPN profile")

// canonicalPEM re-encodes every block of value, accepting only the given
// type, so that nothing but well-formed PEM can be embedded in the
// configuration (no directive or closing tag can be smuggled in).
func canonicalPEM(value string, blockType string, multiple bool) (string, error) {
	rest := []byte(strings.TrimSpace(value))
	var out strings.Builder
	count := 0
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != blockType || len(block.Headers) != 0 {
			return "", ErrInvalidProfile
		}
		out.Write(pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes}))
		count++
		rest = []byte(strings.TrimSpace(string(rest)))
	}
	if count == 0 || (!multiple && count != 1) {
		return "", ErrInvalidProfile
	}
	return out.String(), nil
}

// canonicalTLSCryptV2 validates an "OpenVPN tls-crypt-v2 client key" block.
// It is not standard PEM (OpenVPN writes its own armor), so it is checked
// line by line.
func canonicalTLSCryptV2(value string) (string, error) {
	const begin = "-----BEGIN OpenVPN tls-crypt-v2 client key-----"
	const end = "-----END OpenVPN tls-crypt-v2 client key-----"
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(value), "\r\n", "\n"), "\n")
	if len(lines) < 3 || len(lines) > 128 || strings.TrimSpace(lines[0]) != begin || strings.TrimSpace(lines[len(lines)-1]) != end {
		return "", ErrInvalidProfile
	}
	var out strings.Builder
	out.WriteString(begin + "\n")
	for _, line := range lines[1 : len(lines)-1] {
		line = strings.TrimSpace(line)
		if !base64Line.MatchString(line) {
			return "", ErrInvalidProfile
		}
		out.WriteString(line + "\n")
	}
	out.WriteString(end + "\n")
	return out.String(), nil
}

// Config renders the OpenVPN client configuration.
//
// Addresses, routing and DNS are handled by fuzevpnd (ifconfig-noexec,
// route-noexec, pushed DNS options ignored): OpenVPN configures nothing on
// the interface. The service compares the addresses OpenVPN reports with
// the activation, then assigns them itself as host addresses
// (ConfigureInterface), so a pushed netmask, net30 peer or IPv6 prefix never
// becomes a route of the main table. The server identity is checked twice:
// the chain against the CA received from the API and the exact certificate
// name with verify-x509-name.
func (p Profile) Config() (string, error) {
	endpoint := p.Endpoint.Unmap()
	if !endpoint.Is4() || !endpoint.IsGlobalUnicast() || endpoint.IsPrivate() {
		return "", ErrInvalidProfile
	}
	if !serverNamePattern.MatchString(p.ServerName) {
		return "", ErrInvalidProfile
	}
	if len(p.Ciphers) == 0 || len(p.Ciphers) > 16 {
		return "", ErrInvalidProfile
	}
	for _, c := range p.Ciphers {
		if !allowedCiphers[c] {
			return "", ErrInvalidProfile
		}
	}
	if !strings.HasPrefix(p.ManagementSocket, "/run/") || strings.ContainsAny(p.ManagementSocket, " \t\n\"'") {
		return "", ErrInvalidProfile
	}
	ca, err := canonicalPEM(p.CACertificates, "CERTIFICATE", true)
	if err != nil {
		return "", err
	}
	cert, err := canonicalPEM(p.Certificate, "CERTIFICATE", false)
	if err != nil {
		return "", err
	}
	key, err := canonicalPEM(p.PrivateKey, "PRIVATE KEY", false)
	if err != nil {
		return "", err
	}
	tlsCrypt, err := canonicalTLSCryptV2(p.TLSCryptV2Key)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("# Generated by fuzevpnd. Lives in memory only for the duration of the start.")
	line("client")
	line("dev %s", InterfaceName)
	line("dev-type tun")
	line("proto udp4")
	line("remote %s %d", endpoint, Port)
	line("nobind")
	line("remote-cert-tls server")
	line("verify-x509-name %s name", p.ServerName)
	line("tls-version-min 1.2")
	line("allow-compression no")
	line("auth-nocache")
	line("data-ciphers %s", strings.Join(p.Ciphers, ":"))
	line("server-poll-timeout 10")
	line("connect-retry 2 10")
	// No "user"/"group": OpenVPN would drop root only once the server has
	// answered. The service starts it under its own account instead, with
	// CAP_NET_ADMIN only (Start, AccountName): the socket it recreates at
	// each internal restart needs that capability for its mark, and so does
	// DCO.
	line("persist-tun")
	line("persist-key")
	line("ifconfig-noexec")
	// With ifconfig-noexec OpenVPN no longer sets the MTU of its interface:
	// ConfigureInterface sets TunnelMTU, and OpenVPN frames for the same
	// value whatever the server pushes.
	line("tun-mtu %d", TunnelMTU)
	line(`pull-filter ignore "tun-mtu"`)
	line("route-noexec")
	line(`pull-filter ignore "redirect-gateway"`)
	line(`pull-filter ignore "route "`)
	line(`pull-filter ignore "dhcp-option"`)
	line(`pull-filter ignore "block-outside-dns"`)
	line(`pull-filter ignore "register-dns"`)
	// OpenVPN 2.7 applies pushed "dns" options with its own handler; the
	// service owns the resolver configuration.
	line(`pull-filter ignore "dns "`)
	line("ignore-unknown-option dns-updown")
	line("dns-updown disable")
	if !p.IPv6 {
		line(`pull-filter ignore "ifconfig-ipv6"`)
		line(`pull-filter ignore "route-ipv6"`)
	}
	if p.Mark != 0 {
		line("mark %d", p.Mark)
	}
	line("script-security 1")
	line("management %s unix", p.ManagementSocket)
	line("management-hold")
	line("management-client-user root")
	line("verb 3")
	line("mute-replay-warnings")
	b.WriteString("<ca>\n" + ca + "</ca>\n")
	b.WriteString("<cert>\n" + cert + "</cert>\n")
	b.WriteString("<key>\n" + key + "</key>\n")
	b.WriteString("<tls-crypt-v2>\n" + tlsCrypt + "</tls-crypt-v2>\n")
	return b.String(), nil
}
