// SPDX-License-Identifier: MPL-2.0

package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"regexp"

	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

const openVPNRecord = "openvpn.json"

// csrCommonName is a fixed label: the API derives the real certificate
// subject itself and refuses user-supplied extensions or SANs.
const csrCommonName = "FuzeVPN Linux"

var deviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// ValidDeviceID reports whether id can be used as a binding.
func ValidDeviceID(id string) bool { return deviceIDPattern.MatchString(id) }

// OpenVPNKey is one P-256 key, its CSR and, once imported, its certificate.
type OpenVPNKey struct {
	KeyPEM         string `json:"key_pem"`
	CSRPEM         string `json:"csr_pem"`
	CertificatePEM string `json:"certificate_pem,omitempty"`
}

// OpenVPNIdentity is the OpenVPN identity of one local account and device.
// Pending holds a renewal key until a tunnel using it has connected.
type OpenVPNIdentity struct {
	AccountID string      `json:"account_id"`
	DeviceID  string      `json:"device_id"`
	Active    OpenVPNKey  `json:"active"`
	Pending   *OpenVPNKey `json:"pending,omitempty"`
}

// OpenVPNStore manages OpenVPN identities.
type OpenVPNStore struct{ Vault *vault.Vault }

// Load returns the stored identity.
func (s OpenVPNStore) Load(uid uint32) (OpenVPNIdentity, error) {
	return s.LoadFrom(s.Vault, uid)
}

// LoadFrom is Load through records, a view of the same vault.
func (s OpenVPNStore) LoadFrom(records vault.Reader, uid uint32) (OpenVPNIdentity, error) {
	var id OpenVPNIdentity
	if err := records.ReadJSON(uid, openVPNRecord, &id); err != nil {
		return OpenVPNIdentity{}, err
	}
	if !ValidAccountID(id.AccountID) || !ValidDeviceID(id.DeviceID) || id.Active.KeyPEM == "" || id.Active.CSRPEM == "" {
		return OpenVPNIdentity{}, errors.New("damaged OpenVPN identity")
	}
	return id, nil
}

// Save replaces the stored identity.
func (s OpenVPNStore) Save(uid uint32, id OpenVPNIdentity) error {
	return s.Vault.WriteJSON(uid, openVPNRecord, id)
}

// Delete erases the identity.
func (s OpenVPNStore) Delete(uid uint32) error { return s.Vault.Delete(uid, openVPNRecord) }

// NewOpenVPNKey generates a P-256 key and its CSR.
func NewOpenVPNKey() (OpenVPNKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return OpenVPNKey{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return OpenVPNKey{}, err
	}
	template := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: csrCommonName},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return OpenVPNKey{}, err
	}
	return OpenVPNKey{
		KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
	}, nil
}

// MatchesCertificate reports whether certPEM certifies the public key of k.
func (k OpenVPNKey) MatchesCertificate(certPEM string) bool {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	keyBlock, _ := pem.Decode([]byte(k.KeyPEM))
	if keyBlock == nil {
		return false
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return false
	}
	private, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return false
	}
	public, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return false
	}
	ours, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		return false
	}
	theirs, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return false
	}
	return bytes.Equal(ours, theirs)
}
