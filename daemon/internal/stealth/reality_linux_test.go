// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/reality"
)

// realitySiteEnv tells the test binary to play the client of
// TestRealityFetchesNothingFromARealSite.
const realitySiteEnv = "FUZEVPN_TEST_REALITY_SITE"

// F-28: when the server at the address of the entry presents a certificate
// that is valid for the server name (a real site: the entry was replaced,
// redirected, or chosen by whoever asked for the connection), the REALITY
// client of Xray used to browse that site over the connection, reading every
// body whole and keeping each link in a table of the process. The service
// links that client as root: the connection is closed instead, and nothing
// is asked of that server (FUZEVPN-PATCHES/xray-reality-no-spider.patch).
//
// The client verifies the certificate with the roots of the system, read
// once per process: the test runs again in a process of its own, whose
// roots are the authority of the test (SSL_CERT_FILE).
func TestRealityFetchesNothingFromARealSite(t *testing.T) {
	if roots := os.Getenv(realitySiteEnv); roots != "" {
		realitySiteClient(t, roots)
		return
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	roots := filepath.Join(dir, "roots.pem")
	cmd := exec.Command(os.Args[0], "-test.run=^TestRealityFetchesNothingFromARealSite$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), realitySiteEnv+"="+roots, "SSL_CERT_FILE="+roots, "SSL_CERT_DIR="+filepath.Join(dir, "certs"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func realitySiteClient(t *testing.T, roots string) {
	const name = "site.example"
	// The authority of the test and the certificate of the site, written
	// before anything reads the roots of the system.
	authorityKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authority := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test authority"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	authorityDER, err := x509.CreateCertificate(rand.Reader, authority, authority, &authorityKey.PublicKey, authorityKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authorityDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	siteKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	siteDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, authority, &siteKey.PublicKey, authorityKey)
	if err != nil {
		t.Fatal(err)
	}

	var requests, closed atomic.Int32
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`<a href="/more">more</a>`))
	}))
	site.EnableHTTP2 = true
	site.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{siteDER}, PrivateKey: siteKey}}}
	site.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed.Add(1)
		}
	}
	site.StartTLS()
	defer site.Close()

	// What an entry gives: a public key and a short identifier, here of a
	// REALITY server that does not exist.
	entryKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := &reality.Config{
		ServerName: name, Fingerprint: "chrome", PublicKey: entryKey.PublicKey().Bytes(),
		ShortId: make([]byte, 8), SpiderX: "/", SpiderY: make([]int64, 10),
	}
	address := site.Listener.Addr().(*net.TCPAddr)
	raw, err := net.DialTCP("tcp", nil, address)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := reality.UClient(raw, config, ctx, xnet.TCPDestination(xnet.IPAddress(address.IP), xnet.Port(address.Port)))
	if err == nil {
		conn.Close()
		t.Fatal("a real site was taken for the REALITY entry")
	}
	// The handshake completed, so the certificate was accepted as the one of
	// a real site: that is the case under test, not a refused certificate.
	if !strings.Contains(err.Error(), "REALITY: processed invalid connection") {
		t.Fatalf("the site was not seen as a real one: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for closed.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the connection to the site stays open (%d requests sent)", requests.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	if n := requests.Load(); n != 0 {
		t.Fatalf("%d requests sent to the site", n)
	}
}
