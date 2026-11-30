// SPDX-License-Identifier: MPL-2.0

package identity

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

func TestWireGuardIdentityBinding(t *testing.T) {
	v, _ := vault.New(t.TempDir())
	store := WireGuardStore{Vault: v}
	created, err := store.Create(1000, "account-1")
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load(1000)
	if err != nil || loaded.AccountID != "account-1" {
		t.Fatalf("got %+v %v", loaded, err)
	}
	a, _ := created.PublicKey()
	b, _ := loaded.PublicKey()
	if a != b || len(a) != 44 {
		t.Fatalf("public keys differ: %q %q", a, b)
	}
	if store.BoundAccount(1001) != "" {
		t.Fatal("another account must have no identity")
	}
}

func TestOpenVPNKeyMatchesItsCertificateOnly(t *testing.T) {
	key, err := NewOpenVPNKey()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(key.CSRPEM))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("invalid CSR: %v", err)
	}
	if len(csr.Extensions) != 0 || len(csr.DNSNames) != 0 {
		t.Fatal("the CSR must carry no extension or SAN")
	}
	if _, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatal("expected a P-256 key")
	}
	sign := func(public any) string {
		caKey, _ := ecdsa.GenerateKey(csr.PublicKey.(*ecdsa.PublicKey).Curve, rand.Reader)
		template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "device"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, template, template, public, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	if !key.MatchesCertificate(sign(csr.PublicKey)) {
		t.Fatal("certificate of the CSR key must match")
	}
	other, _ := NewOpenVPNKey()
	if other.MatchesCertificate(sign(csr.PublicKey)) {
		t.Fatal("another key must not match")
	}
}
