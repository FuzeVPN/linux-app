// SPDX-License-Identifier: MPL-2.0

package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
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
	v, err := vault.New(t.TempDir(), vault.WithAccountLookup(func(uint32) (vault.Account, error) {
		return vault.Account{Name: "alice", Local: true}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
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
	// The API contract is an ECDSA P-256 CSR signed with SHA-256 under the
	// fixed label; sign below follows the CSR curve, so check it here.
	public, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected a P-256 key, got %T", csr.PublicKey)
	}
	if public.Curve != elliptic.P256() {
		t.Fatalf("expected a P-256 key, got %s", public.Curve.Params().Name)
	}
	if csr.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Fatalf("expected an ECDSA SHA-256 signature, got %v", csr.SignatureAlgorithm)
	}
	if csr.Subject.CommonName != "FuzeVPN Linux" {
		t.Fatalf("unexpected subject %q", csr.Subject.String())
	}
	if len(csr.Subject.Names) != 1 {
		t.Fatalf("the subject must only carry the common name: %q", csr.Subject.String())
	}
	keyBlock, _ := pem.Decode([]byte(key.KeyPEM))
	if keyBlock == nil {
		t.Fatal("unreadable private key")
	}
	private, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if ecKey, ok := private.(*ecdsa.PrivateKey); !ok || !ecKey.PublicKey.Equal(public) {
		t.Fatal("the private key must be the key of the CSR")
	}
	sign := func(subjectKey any) string {
		caKey, _ := ecdsa.GenerateKey(csr.PublicKey.(*ecdsa.PublicKey).Curve, rand.Reader)
		template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "device"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, template, template, subjectKey, caKey)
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
