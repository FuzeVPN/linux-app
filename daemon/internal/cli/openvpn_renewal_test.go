// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// openVPNAnswer is the API's answer to one profile request.
type openVPNAnswer struct {
	status int
	body   any
}

func refusal(status int, code string) openVPNAnswer {
	return openVPNAnswer{status, map[string]string{"error": code}}
}

func issued(certificate string, validity time.Duration) openVPNAnswer {
	return openVPNAnswer{http.StatusCreated, api.OpenVPNActivation{
		DeviceID: "dev-1", Protocol: "openvpn", Address: "10.9.0.2/32",
		Addresses: []string{"10.9.0.2/32"}, IPFamilies: []string{"ipv4"},
		CertificatePEM: certificate, NotAfter: time.Now().Add(validity).UTC().Format(time.RFC3339),
	}}
}

// openVPNHarness is a fake service that keeps an OpenVPN identity as the
// engine does (renewCsr starts a new identity, whose key is active at once,
// when there is none), and a fake API whose answer to each request ("create
// csr-N" or "renew csr-N") the test sets.
type openVPNHarness struct {
	d      *fakeDaemon
	app    *App
	client *api.Client

	mu         sync.Mutex
	generation int
	active     string
	pending    string
	deletes    int
	requests   []string
	answers    map[string]openVPNAnswer
	imported   []string
	refused    map[string]string // the failure of a tunnel, by certificate
}

func newOpenVPNHarness(t *testing.T, answers map[string]openVPNAnswer) *openVPNHarness {
	t.Helper()
	h := &openVPNHarness{answers: answers}
	h.d, h.app = startFakeDaemon(t)
	h.d.set("current_device_id", "dev-1")
	wireGuardIdentity(h.d)
	newKey := func() string {
		h.generation++
		return fmt.Sprintf("csr-%d", h.generation)
	}
	h.d.handle("openvpn.prepareConnection", func(json.RawMessage) (any, *ipc.Error) { return nil, nil })
	h.d.handle("openvpn.getOrCreateCsr", func(json.RawMessage) (any, *ipc.Error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.active == "" {
			h.active, h.pending = newKey(), ""
		}
		return h.active, nil
	})
	h.d.handle("openvpn.renewCsr", func(json.RawMessage) (any, *ipc.Error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.active == "" {
			h.active = newKey()
			return h.active, nil
		}
		if h.pending == "" {
			h.pending = newKey()
		}
		return h.pending, nil
	})
	h.d.handle("openvpn.deleteProfile", func(json.RawMessage) (any, *ipc.Error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.active, h.pending = "", ""
		h.deletes++
		return nil, nil
	})
	h.d.handle("openvpn.importAndConnect", func(raw json.RawMessage) (any, *ipc.Error) {
		var args struct {
			CertificatePEM string `json:"certificatePem"`
		}
		_ = json.Unmarshal(raw, &args)
		h.mu.Lock()
		defer h.mu.Unlock()
		h.imported = append(h.imported, args.CertificatePEM)
		if code := h.refused[args.CertificatePEM]; code != "" {
			return nil, &ipc.Error{Code: code, Message: "The OpenVPN connection failed."}
		}
		return nil, nil
	})
	const profile = "/v1/devices/dev-1/profiles/openvpn"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/v1/devices" {
			legacyDeviceList(w, "dev-1")
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/devices" {
			_ = json.NewEncoder(w).Encode(api.DeviceConfiguration{DeviceID: "dev-1", Address: "10.8.0.2/32"})
			return
		}
		kind := "create"
		switch {
		case r.Method != http.MethodPost:
			http.NotFound(w, r)
			return
		case r.URL.Path == profile+"/renew":
			kind = "renew"
		case r.URL.Path != profile:
			http.NotFound(w, r)
			return
		}
		var body struct {
			CSR string `json:"csr_pem"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		request := kind + " " + body.CSR
		h.mu.Lock()
		h.requests = append(h.requests, request)
		answer, ok := h.answers[request]
		h.mu.Unlock()
		if !ok {
			answer = refusal(http.StatusInternalServerError, "unexpected_request")
		}
		w.WriteHeader(answer.status)
		_ = json.NewEncoder(w).Encode(answer.body)
	}))
	t.Cleanup(srv.Close)
	h.client = api.New("token", "test", nil)
	h.client.BaseURL = srv.URL
	return h
}

// withIdentity gives the fake service an active key and, optionally, a
// pending one left by an earlier attempt.
func (h *openVPNHarness) withIdentity(pending bool) *openVPNHarness {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.active, h.generation = "csr-1", 1
	if pending {
		h.pending, h.generation = "csr-2", 2
	}
	return h
}

func (h *openVPNHarness) connect(t *testing.T) error {
	t.Helper()
	location := api.Location{ID: "fr-par-01", DisplayName: "Paris", CountryCode: "FR", SupportedProtocols: []string{"wireguard", "openvpn"}}
	return h.app.connectOpenVPN(context.Background(), h.client, api.Profile{UserID: "u1"}, location, map[string]any{"killSwitch": true})
}

func (h *openVPNHarness) expect(t *testing.T, requests []string, deletes int, imported []string) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if !reflect.DeepEqual(h.requests, requests) {
		t.Errorf("requests %q, want %q", h.requests, requests)
	}
	if h.deletes != deletes {
		t.Errorf("%d deleteProfile, want %d", h.deletes, deletes)
	}
	if !reflect.DeepEqual(h.imported, imported) {
		t.Errorf("imported %q, want %q", h.imported, imported)
	}
}

const longValidity = 90 * 24 * time.Hour

// F020: the certificate issued for the pending key expired before any
// tunnel used it, and the server only signs that key again. Like the
// interface, the command discards both keys with deleteProfile and renews
// once with the new key, instead of sending the same pending CSR forever.
func TestOpenVPNRenewalExpiredReplacesTheIdentity(t *testing.T) {
	h := newOpenVPNHarness(t, map[string]openVPNAnswer{
		"create csr-1": refusal(http.StatusConflict, "openvpn_profile_exists"),
		"renew csr-2":  refusal(http.StatusConflict, "openvpn_renewal_expired"),
		"renew csr-3":  issued("cert-3", longValidity),
	}).withIdentity(true)
	if err := h.connect(t); err != nil {
		t.Fatalf("connect: %v", err)
	}
	h.expect(t, []string{"create csr-1", "renew csr-2", "renew csr-3"}, 1, []string{"cert-3"})
}

// A single replacement per attempt: a second refusal is the answer.
func TestOpenVPNRenewalExpiredReplacesTheIdentityOnce(t *testing.T) {
	h := newOpenVPNHarness(t, map[string]openVPNAnswer{
		"create csr-1": refusal(http.StatusConflict, "openvpn_renewal_expired"),
		"renew csr-2":  refusal(http.StatusConflict, "openvpn_renewal_expired"),
		"renew csr-3":  refusal(http.StatusConflict, "openvpn_renewal_expired"),
	}).withIdentity(false)
	if err := h.connect(t); !api.IsCode(err, "openvpn_renewal_expired") {
		t.Fatalf("connect: %v, want openvpn_renewal_expired", err)
	}
	h.expect(t, []string{"create csr-1", "renew csr-2", "renew csr-3"}, 1, nil)
}

// The server refuses to renew a revoked profile: as the action of the
// interface's card does, the local identity is deleted and a new one
// enrolls, once.
func TestOpenVPNRevokedProfileEnrollsANewIdentity(t *testing.T) {
	h := newOpenVPNHarness(t, map[string]openVPNAnswer{
		"create csr-1": refusal(http.StatusConflict, "openvpn_profile_revoked"),
		"renew csr-2":  refusal(http.StatusConflict, "openvpn_profile_revoked"),
		"create csr-3": issued("cert-3", longValidity),
	}).withIdentity(false)
	if err := h.connect(t); err != nil {
		t.Fatalf("connect: %v", err)
	}
	h.expect(t, []string{"create csr-1", "renew csr-2", "create csr-3"}, 1, []string{"cert-3"})

	again := newOpenVPNHarness(t, map[string]openVPNAnswer{
		"create csr-1": refusal(http.StatusConflict, "openvpn_profile_revoked"),
		"renew csr-2":  refusal(http.StatusConflict, "openvpn_profile_revoked"),
		"create csr-3": refusal(http.StatusConflict, "openvpn_profile_revoked"),
		"renew csr-4":  refusal(http.StatusConflict, "openvpn_profile_revoked"),
	}).withIdentity(false)
	if err := again.connect(t); !api.IsCode(err, "openvpn_profile_revoked") {
		t.Fatalf("revoked again: %v", err)
	}
	again.expect(t, []string{"create csr-1", "renew csr-2", "create csr-3", "renew csr-4"}, 1, nil)
}

// The renewal of a certificate that is only due follows the same recovery.
// Once the identity was replaced, the current certificate has no key left
// and the failure stands; otherwise the current certificate still connects.
func TestOpenVPNDueRenewalRecovery(t *testing.T) {
	soon := 3 * 24 * time.Hour
	t.Run("renewed with a new key", func(t *testing.T) {
		h := newOpenVPNHarness(t, map[string]openVPNAnswer{
			"create csr-1": issued("cert-1", soon),
			"renew csr-2":  refusal(http.StatusConflict, "openvpn_renewal_expired"),
			"renew csr-3":  issued("cert-3", longValidity),
		}).withIdentity(true)
		if err := h.connect(t); err != nil {
			t.Fatalf("connect: %v", err)
		}
		h.expect(t, []string{"create csr-1", "renew csr-2", "renew csr-3"}, 1, []string{"cert-3"})
	})
	t.Run("identity replaced, renewal failed", func(t *testing.T) {
		h := newOpenVPNHarness(t, map[string]openVPNAnswer{
			"create csr-1": issued("cert-1", soon),
			"renew csr-2":  refusal(http.StatusConflict, "openvpn_renewal_expired"),
			"renew csr-3":  refusal(http.StatusServiceUnavailable, "openvpn_signer_unavailable"),
		}).withIdentity(true)
		if err := h.connect(t); !api.IsCode(err, "openvpn_signer_unavailable") {
			t.Fatalf("connect: %v, want openvpn_signer_unavailable", err)
		}
		h.expect(t, []string{"create csr-1", "renew csr-2", "renew csr-3"}, 1, nil)
	})
	t.Run("renewal failed, identity kept", func(t *testing.T) {
		h := newOpenVPNHarness(t, map[string]openVPNAnswer{
			"create csr-1": issued("cert-1", soon),
			"renew csr-2":  refusal(http.StatusServiceUnavailable, "openvpn_signer_unavailable"),
		}).withIdentity(true)
		if err := h.connect(t); err != nil {
			t.Fatalf("connect: %v", err)
		}
		h.expect(t, []string{"create csr-1", "renew csr-2"}, 0, []string{"cert-1"})
	})
}

// The API replays a certificate as long as it is valid, even one the VPN
// server refuses: the command renews it and tries once more. A certificate
// that is already new is not renewed, and nothing is tried a third time.
func TestOpenVPNCertificateRefusedByTheServerIsRenewedOnce(t *testing.T) {
	const rejected, busy = "openvpn_client_certificate_rejected", "openvpn_signer_unavailable"
	first := issued("cert-1", longValidity)
	for _, tc := range []struct {
		name     string
		answers  map[string]openVPNAnswer
		refused  map[string]string
		requests []string
		deletes  int
		imported []string
		fails    string // the code of the error, of the service or of the API
	}{
		{"rejected", map[string]openVPNAnswer{"create csr-1": first, "renew csr-2": issued("cert-2", longValidity)},
			map[string]string{"cert-1": rejected}, []string{"create csr-1", "renew csr-2"}, 0, []string{"cert-1", "cert-2"}, ""},
		{"expired", map[string]openVPNAnswer{"create csr-1": first, "renew csr-2": issued("cert-2", longValidity)},
			map[string]string{"cert-1": "openvpn_certificate_expired"}, []string{"create csr-1", "renew csr-2"}, 0, []string{"cert-1", "cert-2"}, ""},
		{"unconfirmed", map[string]openVPNAnswer{"create csr-1": first, "renew csr-2": issued("cert-2", longValidity)},
			map[string]string{"cert-1": "openvpn_client_certificate_unconfirmed"}, []string{"create csr-1", "renew csr-2"}, 0, []string{"cert-1", "cert-2"}, ""},
		{"rejected twice", map[string]openVPNAnswer{"create csr-1": first, "renew csr-2": issued("cert-2", longValidity)},
			map[string]string{"cert-1": rejected, "cert-2": rejected}, []string{"create csr-1", "renew csr-2"}, 0, []string{"cert-1", "cert-2"}, rejected},
		{"already renewed for the API", map[string]openVPNAnswer{"create csr-1": refusal(http.StatusConflict, "openvpn_profile_exists"), "renew csr-2": issued("cert-2", longValidity)},
			map[string]string{"cert-2": rejected}, []string{"create csr-1", "renew csr-2"}, 0, []string{"cert-2"}, rejected},
		{"already renewed for its date", map[string]openVPNAnswer{"create csr-1": issued("cert-1", 72*time.Hour), "renew csr-2": issued("cert-2", longValidity)},
			map[string]string{"cert-2": rejected}, []string{"create csr-1", "renew csr-2"}, 0, []string{"cert-2"}, rejected},
		{"renewal unavailable", map[string]openVPNAnswer{"create csr-1": first, "renew csr-2": refusal(http.StatusServiceUnavailable, busy)},
			map[string]string{"cert-1": rejected}, []string{"create csr-1", "renew csr-2"}, 0, []string{"cert-1"}, rejected},
		{"renewal refused", map[string]openVPNAnswer{"create csr-1": first, "renew csr-2": refusal(http.StatusForbidden, "subscription_required")},
			map[string]string{"cert-1": rejected}, []string{"create csr-1", "renew csr-2"}, 0, []string{"cert-1"}, "subscription_required"},
		{"other failure", map[string]openVPNAnswer{"create csr-1": first},
			map[string]string{"cert-1": "openvpn_tls_handshake_failed"}, []string{"create csr-1"}, 0, []string{"cert-1"}, "openvpn_tls_handshake_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newOpenVPNHarness(t, tc.answers).withIdentity(false)
			h.refused = tc.refused
			err := h.connect(t)
			if tc.fails == "" && err != nil || tc.fails != "" && !hasServiceCode(err, tc.fails) && !api.IsCode(err, tc.fails) {
				t.Fatalf("got %v, want %q", err, tc.fails)
			}
			h.expect(t, tc.requests, tc.deletes, tc.imported)
		})
	}
	// Each failure of a certificate says what to do.
	for _, code := range refusedOpenVPNCertificate {
		if said := describe(&ipc.Error{Code: code, Message: "The OpenVPN connection failed."}); !strings.Contains(said, "certificate of this device") || !strings.Contains(said, "--protocol wireguard") {
			t.Errorf("%s: %q", code, said)
		}
	}
}
