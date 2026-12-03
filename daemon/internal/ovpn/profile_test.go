// SPDX-License-Identifier: MPL-2.0

package ovpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

func testCertificate(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

const tlsCrypt = "-----BEGIN OpenVPN tls-crypt-v2 client key-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\nYWJjZA==\n-----END OpenVPN tls-crypt-v2 client key-----\n"

func validProfile(t *testing.T) Profile {
	cert, key := testCertificate(t)
	return Profile{
		Endpoint:         netip.MustParseAddr("203.0.113.10"),
		ServerName:       "node-01.openvpn.vpn1euro.internal",
		Ciphers:          []string{"AES-256-GCM", "CHACHA20-POLY1305"},
		CACertificates:   cert + cert,
		Certificate:      cert,
		PrivateKey:       key,
		TLSCryptV2Key:    tlsCrypt,
		ManagementSocket: "/run/fuzevpn/openvpn-management.sock",
		Mark:             0x6675,
	}
}

func TestConfigContainsServerVerification(t *testing.T) {
	config, err := validProfile(t).Config()
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		"remote 203.0.113.10 1194\n",
		"proto udp4\n",
		"remote-cert-tls server\n",
		"verify-x509-name node-01.openvpn.vpn1euro.internal name\n",
		"allow-compression no\n",
		"data-ciphers AES-256-GCM:CHACHA20-POLY1305\n",
		"route-noexec\n",
		"ifconfig-noexec\n",
		"tun-mtu 1500\n",
		`pull-filter ignore "tun-mtu"`,
		`pull-filter ignore "redirect-gateway"`,
		`pull-filter ignore "ifconfig-ipv6"`,
		"<tls-crypt-v2>\n-----BEGIN OpenVPN tls-crypt-v2 client key-----",
		"management-hold\n",
		"dev-type tun\n",
	} {
		if !strings.Contains(config, fragment) {
			t.Errorf("missing %q", fragment)
		}
	}
	if compressionDirective.MatchString(config) {
		t.Errorf("compression must stay disabled: %q", compressionDirective.FindString(config))
	}
}

// compressionDirective matches a line that enables compression, whatever
// its algorithm; "allow-compression no" is not one.
var compressionDirective = regexp.MustCompile(`(?m)^\s*(compress|comp-lzo)\b`)

func TestCompressionDirectiveDetected(t *testing.T) {
	for _, line := range []string{"compress lz4-v2", "compress stub-v2", "compress", "comp-lzo", "comp-lzo no", "  compress lzo"} {
		if !compressionDirective.MatchString("client\n" + line + "\nverb 3\n") {
			t.Errorf("%q not detected", line)
		}
	}
	for _, line := range []string{"allow-compression no", "# compress lz4", "comp-noadapt-x"} {
		if compressionDirective.MatchString("client\n" + line + "\n") {
			t.Errorf("%q detected", line)
		}
	}
}

func TestConfigRejectsInjection(t *testing.T) {
	cases := map[string]func(*Profile){
		"server name newline": func(p *Profile) { p.ServerName = "node\nscript-security 3" },
		"server name space":   func(p *Profile) { p.ServerName = "node name" },
		"unknown cipher":      func(p *Profile) { p.Ciphers = []string{"BF-CBC"} },
		"no cipher":           func(p *Profile) { p.Ciphers = nil },
		"ipv6 endpoint":       func(p *Profile) { p.Endpoint = netip.MustParseAddr("2001:db8::1") },
		"private endpoint":    func(p *Profile) { p.Endpoint = netip.MustParseAddr("10.0.0.1") },
		"cert with directive": func(p *Profile) { p.Certificate += "\n</cert>\nup /bin/sh\n" },
		"tls-crypt injection": func(p *Profile) {
			p.TLSCryptV2Key = strings.Replace(tlsCrypt, "YWJjZA==", "</tls-crypt-v2>", 1)
		},
		"key of wrong type": func(p *Profile) { p.PrivateKey = p.Certificate },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := validProfile(t)
			mutate(&p)
			if _, err := p.Config(); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestIPv6ProfileKeepsPushedIPv6(t *testing.T) {
	p := validProfile(t)
	p.IPv6 = true
	config, err := p.Config()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(config, `pull-filter ignore "ifconfig-ipv6"`) {
		t.Fatal("IPv6 address must be accepted for a dual-stack profile")
	}
}
