// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// apiForm pads prefix to the API's token form (43 base64url characters).
func apiForm(prefix string) string { return prefix + strings.Repeat("a", 43-len(prefix)) }

var (
	accessOld   = apiForm("accessOLD")
	accessNew   = apiForm("accessNEW")
	refreshOld  = apiForm("refreshOLD")
	refreshNew  = apiForm("refreshNEW")
	storedReqID = apiForm("storedREQUESTid")
)

var testNow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// fakeService answers the store, system and tunnel calls of the command over
// a Unix socket in a temporary directory.
type fakeService struct {
	mu     sync.Mutex
	store  map[string]string
	calls  []string
	forget *ipc.Error
}

func (f *fakeService) get(key string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.store[key]
	return v, ok
}

func (f *fakeService) called(call string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == call {
			return true
		}
	}
	return false
}

func (f *fakeService) handle(req ipc.Request) (any, *ipc.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, req.Channel+"."+req.Method)
	var args map[string]string
	_ = json.Unmarshal(req.Args, &args)
	switch req.Channel + "." + req.Method {
	case "store.read":
		if v, ok := f.store[args["key"]]; ok {
			return v, nil
		}
		return nil, nil
	case "store.write":
		f.store[args["key"]] = args["value"]
		return nil, nil
	case "store.delete":
		delete(f.store, args["key"])
		return nil, nil
	case "system.forgetAccount":
		if f.forget != nil {
			return nil, f.forget
		}
		return nil, nil
	case "wireguard.disconnect", "openvpn.disconnect":
		return nil, nil
	case "system.status":
		return map[string]any{"tunnel": nil, "protection": nil, "autoConnect": false}, nil
	case "wireguard.resolveApiAddresses":
		return []string{}, nil
	}
	return nil, ipc.Errorf("not_implemented", "unknown method")
}

func startService(t *testing.T, store map[string]string) (*fakeService, ipc.Client) {
	t.Helper()
	dir, err := os.MkdirTemp("", "fzcli")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	if store == nil {
		store = map[string]string{}
	}
	f := &fakeService{store: store}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadBytes('\n')
				if err != nil {
					return
				}
				var req ipc.Request
				if json.Unmarshal(line, &req) != nil {
					return
				}
				result, callErr := f.handle(req)
				resp := ipc.Response{Error: callErr}
				if callErr == nil {
					resp.Result, _ = json.Marshal(result)
				}
				data, _ := json.Marshal(resp)
				conn.Write(append(data, '\n'))
			}()
		}
	}()
	return f, ipc.Client{Path: path}
}

// fakeAPI records the requests and lets each test answer them.
type fakeAPI struct {
	mu       sync.Mutex
	requests []string
	answer   func(w http.ResponseWriter, r *http.Request, body map[string]string)
}

func (f *fakeAPI) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func startAPI(t *testing.T, answer func(w http.ResponseWriter, r *http.Request, body map[string]string)) *fakeAPI {
	t.Helper()
	f := &fakeAPI{answer: answer}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		data, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(data, &body)
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		f.mu.Unlock()
		f.answer(w, r, body)
	}))
	t.Cleanup(server.Close)
	previous := apiBaseURL
	apiBaseURL = server.URL
	t.Cleanup(func() { apiBaseURL = previous })
	return f
}

func testApp(daemon ipc.Client) (*App, *strings.Builder, *strings.Builder) {
	var out, errOut strings.Builder
	return &App{
		Version: "test",
		Out:     &out,
		Err:     &errOut,
		daemon:  daemon,
		sessions: &sessionRenewal{
			now:    func() time.Time { return testNow },
			wait:   func(context.Context, time.Duration) error { return nil },
			random: rand.Reader,
		},
	}, &out, &errOut
}

func renewableRecord(t *testing.T, access string, expires time.Time, refresh string, pending *pendingRequest) string {
	t.Helper()
	tokens := api.SessionTokens{AccessToken: access, ExpiresAt: expires, RefreshToken: refresh, RefreshExpiresAt: expires.Add(30 * 24 * time.Hour)}
	encoded, err := renewableSession{Tokens: &tokens, Pending: pending}.encode()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func writeTokens(w http.ResponseWriter, access, refresh string) {
	json.NewEncoder(w).Encode(map[string]string{
		"access_token":       access,
		"expires_at":         testNow.Add(15 * time.Minute).Format(time.RFC3339),
		"refresh_token":      refresh,
		"refresh_expires_at": testNow.Add(30 * 24 * time.Hour).Format(time.RFC3339),
	})
}

// writeTokensUntil answers a pair whose access expires at expires.
func writeTokensUntil(w http.ResponseWriter, access, refresh string, expires time.Time) {
	json.NewEncoder(w).Encode(map[string]string{
		"access_token":       access,
		"expires_at":         expires.Format(time.RFC3339),
		"refresh_token":      refresh,
		"refresh_expires_at": testNow.Add(30 * 24 * time.Hour).Format(time.RFC3339),
	})
}

func unauthorized(w http.ResponseWriter) {
	w.WriteHeader(http.StatusUnauthorized)
	io.WriteString(w, `{"error":"unauthorized"}`)
}

func TestRenewableSessionFormatMatchesInterface(t *testing.T) {
	// As RenewableSession.encode writes it (lib/core/models.dart).
	dart := `{"version":1,"access_token":"` + accessOld + `","expires_at":"2026-12-02T12:03:00.000Z","refresh_token":"` + refreshOld +
		`","refresh_expires_at":"2027-01-01T12:00:00.000Z","pending":{"route":"refresh","token":"` + refreshOld + `","request_id":"` + storedReqID + `"}}`
	session, ok := decodeRenewable(dart)
	if !ok || session.Tokens == nil || session.Tokens.AccessToken != accessOld || session.Pending == nil || session.Pending.Upgrade || session.Pending.RequestID != storedReqID {
		t.Fatalf("got %+v %v", session, ok)
	}
	encoded, err := session.encode()
	if err != nil {
		t.Fatal(err)
	}
	var a, b map[string]any
	json.Unmarshal([]byte(dart), &a)
	json.Unmarshal([]byte(encoded), &b)
	aj, _ := json.Marshal(a)
	bj, _ := json.Marshal(b)
	if string(aj) != string(bj) {
		t.Errorf("re-encoded record differs:\n%s\n%s", aj, bj)
	}
	upgrade := `{"version":1,"pending":{"route":"upgrade","token":"` + accessOld + `","request_id":"` + storedReqID + `"}}`
	if s, ok := decodeRenewable(upgrade); !ok || s.Tokens != nil || !s.Pending.Upgrade || s.accessToken() != accessOld {
		t.Errorf("pending conversion: %+v %v", s, ok)
	}
	for _, bad := range []string{
		strings.Replace(dart, `"version":1`, `"version":2`, 1),
		strings.Replace(dart, storedReqID, "short", 1),
		strings.Replace(dart, `"route":"refresh"`, `"route":"other"`, 1),
		strings.Replace(dart, `2026-12-02T12:03:00.000Z`, `2026-12-02T12:03:00`, 1),
		`{"version":1,"pending":{"route":"refresh","token":"` + refreshOld + `","request_id":"` + storedReqID + `"}}`,
		`{"version":1}`,
		`null`,
		`[]`,
	} {
		if _, ok := decodeRenewable(bad); ok {
			t.Errorf("accepted: %s", bad)
		}
	}
}

func TestDueSessionIsRenewedWithTheStoredRequest(t *testing.T) {
	service, daemon := startService(t, map[string]string{
		"renewable_session": renewableRecord(t, accessOld, testNow.Add(2*time.Minute), refreshOld, nil),
	})
	var sentID string
	startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		if r.URL.Path != "/v1/auth/session/refresh" || r.Header.Get("Authorization") != "Bearer "+refreshOld {
			t.Errorf("unexpected %s %s", r.URL.Path, r.Header.Get("Authorization"))
		}
		// The request is stored before it is sent.
		raw, _ := service.get("renewable_session")
		stored, ok := decodeRenewable(raw)
		if !ok || stored.Pending == nil || stored.Pending.RequestID != body["request_id"] || stored.Pending.Token != refreshOld || stored.Pending.Upgrade {
			t.Errorf("request not stored before it was sent: %s", raw)
		}
		sentID = body["request_id"]
		writeTokens(w, accessNew, refreshNew)
	})
	app, _, _ := testApp(daemon)
	token, err := app.sessionToken(context.Background())
	if err != nil || token != accessNew {
		t.Fatalf("got %q %v", token, err)
	}
	if !requestIDPattern.MatchString(sentID) {
		t.Errorf("request ID %q", sentID)
	}
	raw, _ := service.get("renewable_session")
	stored, ok := decodeRenewable(raw)
	if !ok || stored.Pending != nil || stored.Tokens.AccessToken != accessNew || stored.Tokens.RefreshToken != refreshNew {
		t.Errorf("stored after renewal: %s", raw)
	}
}

func TestFreshSessionIsNotRenewed(t *testing.T) {
	_, daemon := startService(t, map[string]string{
		"renewable_session": renewableRecord(t, accessOld, testNow.Add(10*time.Minute), refreshOld, nil),
	})
	fake := startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		t.Errorf("unexpected request %s", r.URL.Path)
	})
	app, _, _ := testApp(daemon)
	if token, err := app.sessionToken(context.Background()); err != nil || token != accessOld {
		t.Fatalf("got %q %v", token, err)
	}
	if len(fake.seen()) != 0 {
		t.Errorf("requests: %v", fake.seen())
	}
}

// A clock running ahead of the server's calls a pair due the moment it is
// received. The command renews once, then leaves that pair to the server's
// refusal: every further rotation would retire a token that the interface,
// which shares this storage, may still be using.
func TestClockAheadDoesNotRenewAFreshPairAgain(t *testing.T) {
	access3, refresh3 := apiForm("accessTHIRD"), apiForm("refreshTHIRD")
	service, daemon := startService(t, map[string]string{
		"renewable_session": renewableRecord(t, accessOld, testNow.Add(-time.Hour), refreshOld, nil),
	})
	var presented []string
	startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		if r.URL.Path != "/v1/auth/session/refresh" {
			t.Errorf("unexpected %s", r.URL.Path)
			return
		}
		presented = append(presented, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		// Just issued, and already inside the margin by the command's clock.
		if len(presented) == 1 {
			writeTokensUntil(w, accessNew, refreshNew, testNow.Add(2*time.Minute))
		} else {
			writeTokensUntil(w, access3, refresh3, testNow.Add(2*time.Minute))
		}
	})
	app, _, _ := testApp(daemon)
	for use := 0; use < 3; use++ {
		if token, err := app.sessionToken(context.Background()); err != nil || token != accessNew {
			t.Fatalf("use %d: got %q %v", use, token, err)
		}
	}
	if len(presented) != 1 || presented[0] != refreshOld {
		t.Fatalf("rotations: %v", presented)
	}
	// A call still carrying the replaced token gets the stored one, without
	// another rotation.
	if token, err := app.renewAfterUnauthorized(context.Background(), accessOld); err != nil || token != accessNew {
		t.Fatalf("retry of the replaced token: got %q %v", token, err)
	}
	if len(presented) != 1 {
		t.Fatalf("rotations: %v", presented)
	}
	// The server's refusal of that pair still renews it.
	if token, err := app.renewAfterUnauthorized(context.Background(), accessNew); err != nil || token != access3 {
		t.Fatalf("after a refusal: got %q %v", token, err)
	}
	if len(presented) != 2 || presented[1] != refreshNew {
		t.Fatalf("rotations: %v", presented)
	}
	if token, err := app.sessionToken(context.Background()); err != nil || token != access3 {
		t.Fatalf("got %q %v", token, err)
	}
	if len(presented) != 2 {
		t.Fatalf("rotations: %v", presented)
	}
	raw, _ := service.get("renewable_session")
	if stored, ok := decodeRenewable(raw); !ok || stored.Pending != nil || stored.Tokens.AccessToken != access3 {
		t.Errorf("stored: %s", raw)
	}
}

// The answer to a request found in storage may be as old as that request: a
// restored pair that has expired since is renewed at once, as before.
func TestRestoredPairAlreadyExpiredIsRenewedAtOnce(t *testing.T) {
	access3, refresh3 := apiForm("accessTHIRD"), apiForm("refreshTHIRD")
	_, daemon := startService(t, map[string]string{
		"renewable_session": renewableRecord(t, accessOld, testNow.Add(-2*time.Hour), refreshOld,
			&pendingRequest{Token: refreshOld, RequestID: storedReqID}),
	})
	var presented []string
	startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		presented = append(presented, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if len(presented) == 1 {
			writeTokensUntil(w, accessNew, refreshNew, testNow.Add(-time.Minute))
		} else {
			writeTokensUntil(w, access3, refresh3, testNow.Add(time.Hour))
		}
	})
	app, _, _ := testApp(daemon)
	if token, err := app.sessionToken(context.Background()); err != nil || token != access3 {
		t.Fatalf("got %q %v", token, err)
	}
	if len(presented) != 2 || presented[0] != refreshOld || presented[1] != refreshNew {
		t.Fatalf("rotations: %v", presented)
	}
}

func TestPendingRequestIsSentAgainAsItIs(t *testing.T) {
	pending := &pendingRequest{Token: refreshOld, RequestID: storedReqID}
	service, daemon := startService(t, map[string]string{
		// Not due: only the pending request is sent.
		"renewable_session": renewableRecord(t, accessOld, testNow.Add(time.Hour), refreshOld, pending),
	})
	var ids []string
	startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		ids = append(ids, body["request_id"])
		if r.Header.Get("Authorization") != "Bearer "+refreshOld {
			t.Errorf("presented %s", r.Header.Get("Authorization"))
		}
		writeTokens(w, accessNew, refreshNew)
	})
	app, _, _ := testApp(daemon)
	if token, err := app.sessionToken(context.Background()); err != nil || token != accessNew {
		t.Fatalf("got %q %v", token, err)
	}
	if len(ids) != 1 || ids[0] != storedReqID {
		t.Errorf("request IDs sent: %v", ids)
	}
	raw, _ := service.get("renewable_session")
	if stored, ok := decodeRenewable(raw); !ok || stored.Pending != nil {
		t.Errorf("pending request kept: %s", raw)
	}
}

func TestTemporaryFailureKeepsTheRequestStored(t *testing.T) {
	service, daemon := startService(t, map[string]string{
		"renewable_session": renewableRecord(t, accessOld, testNow.Add(time.Minute), refreshOld, nil),
	})
	var ids []string
	startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		ids = append(ids, body["request_id"])
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	app, _, _ := testApp(daemon)
	if token, err := app.sessionToken(context.Background()); err != nil || token != accessOld {
		t.Fatalf("got %q %v", token, err)
	}
	// Three attempts of one request, then nothing more in this run.
	if len(ids) != 3 || ids[0] != ids[1] || ids[1] != ids[2] {
		t.Fatalf("attempts: %v", ids)
	}
	if _, err := app.settleSession(context.Background(), accessOld); err == nil {
		t.Error("no failure reported")
	}
	if len(ids) != 3 {
		t.Errorf("sent again in the same run: %v", ids)
	}
	raw, _ := service.get("renewable_session")
	stored, ok := decodeRenewable(raw)
	if !ok || stored.Pending == nil || stored.Pending.RequestID != ids[0] || stored.Tokens.AccessToken != accessOld {
		t.Errorf("stored: %s", raw)
	}
}

func TestRefusedAccessIsRenewedAndTheCallRetried(t *testing.T) {
	_, daemon := startService(t, map[string]string{
		// The local clock does not call it due.
		"renewable_session": renewableRecord(t, accessOld, testNow.Add(time.Hour), refreshOld, nil),
	})
	startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		switch {
		case r.URL.Path == "/v1/auth/session/refresh":
			writeTokens(w, accessNew, refreshNew)
		case r.Header.Get("Authorization") == "Bearer "+accessNew:
			io.WriteString(w, `{"user_id":"u1","email":"me@example.com"}`)
		default:
			unauthorized(w)
		}
	})
	app, _, _ := testApp(daemon)
	client, err := app.apiClient(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if me, err := client.Me(context.Background()); err != nil || me.Email != "me@example.com" {
		t.Fatalf("got %+v %v", me, err)
	}
}

func TestRefusedRenewalLeadsToSignIn(t *testing.T) {
	_, daemon := startService(t, map[string]string{
		"renewable_session": renewableRecord(t, accessOld, testNow.Add(time.Hour), refreshOld, nil),
	})
	startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) { unauthorized(w) })
	app, _, _ := testApp(daemon)
	client, _ := app.apiClient(context.Background(), true)
	if _, err := client.Me(context.Background()); !api.IsUnauthorized(err) {
		t.Fatalf("got %v", err)
	}
}

func TestUnavailableRenewalIsNotAnExpiredSession(t *testing.T) {
	service, daemon := startService(t, map[string]string{
		"renewable_session": renewableRecord(t, accessOld, testNow.Add(time.Hour), refreshOld, nil),
	})
	startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		if r.URL.Path == "/v1/auth/session/refresh" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		unauthorized(w)
	})
	app, _, _ := testApp(daemon)
	client, _ := app.apiClient(context.Background(), true)
	_, err := client.Me(context.Background())
	if err == nil || api.IsUnauthorized(err) || !strings.Contains(err.Error(), "could not be renewed") {
		t.Fatalf("got %v", err)
	}
	if _, ok := service.get("renewable_session"); !ok {
		t.Error("session removed")
	}
}

func TestSignInEndsTheReplacedRenewableSession(t *testing.T) {
	service, daemon := startService(t, map[string]string{
		"renewable_session": renewableRecord(t, accessOld, testNow.Add(time.Hour), refreshOld, nil),
	})
	fake := startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		w.WriteHeader(http.StatusNoContent)
	})
	app, _, _ := testApp(daemon)
	if err := app.storeSession(context.Background(), "classic-token"); err != nil {
		t.Fatal(err)
	}
	if seen := fake.seen(); len(seen) != 1 || seen[0] != "POST /v1/auth/logout Bearer "+refreshOld {
		t.Errorf("requests: %v", seen)
	}
	if _, ok := service.get("renewable_session"); ok {
		t.Error("renewable session kept")
	}
	if token, _ := service.get("access_token"); token != "classic-token" {
		t.Errorf("classic token %q", token)
	}
}

func TestLogoutEndsTheSessionAndForgetsTheAccount(t *testing.T) {
	service, daemon := startService(t, map[string]string{
		"renewable_session":   renewableRecord(t, accessOld, testNow.Add(time.Hour), refreshOld, nil),
		"access_token":        accessOld,
		"current_device_id":   "device-1",
		"amneziawg_device_id": "device-1",
		"wireguard_profile":   `{"version":1}`,
		"stealth_cache":       `{"version":1}`,
		"amneziawg_profile":   `{"version":1}`,
		"selected_location":   "paris-01",
	})
	fake := startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		w.WriteHeader(http.StatusNoContent)
	})
	app, out, _ := testApp(daemon)
	if err := app.logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	if seen := fake.seen(); len(seen) != 1 || seen[0] != "POST /v1/auth/logout Bearer "+refreshOld {
		t.Errorf("requests: %v", seen)
	}
	for _, call := range []string{"wireguard.disconnect", "openvpn.disconnect", "system.forgetAccount"} {
		if !service.called(call) {
			t.Errorf("%s not called", call)
		}
	}
	for _, key := range []string{"renewable_session", "access_token", "current_device_id", "wireguard_profile", "stealth_cache", "amneziawg_profile"} {
		if _, ok := service.get(key); ok {
			t.Errorf("%s kept", key)
		}
	}
	if _, ok := service.get("selected_location"); !ok {
		t.Error("preferences removed")
	}
	if id, ok := service.get("amneziawg_device_id"); !ok || id != "device-1" {
		t.Error("missing AmneziaWG device hint for a later sign-in")
	}
	if !strings.Contains(out.String(), "Signed out.") {
		t.Errorf("output %q", out.String())
	}
}

func TestLogoutOfAClassicSessionCallsNoRoute(t *testing.T) {
	service, daemon := startService(t, map[string]string{"access_token": accessOld})
	service.forget = ipc.Errorf("not_implemented", "unknown method")
	fake := startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		t.Errorf("unexpected request %s", r.URL.Path)
	})
	app, _, _ := testApp(daemon)
	if err := app.logout(context.Background()); err != nil {
		t.Fatalf("an older service must not fail the sign-out: %v", err)
	}
	if len(fake.seen()) != 0 {
		t.Errorf("requests: %v", fake.seen())
	}
	if _, ok := service.get("access_token"); ok {
		t.Error("session kept")
	}
}

func TestLogoutReportsFailures(t *testing.T) {
	service, daemon := startService(t, map[string]string{
		"renewable_session": renewableRecord(t, accessOld, testNow.Add(time.Hour), refreshOld, nil),
	})
	service.forget = ipc.Errorf("permission_denied", "denied")
	startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	app, _, errOut := testApp(daemon)
	err := app.logout(context.Background())
	var ipcErr *ipc.Error
	if !errors.As(err, &ipcErr) || ipcErr.Code != "permission_denied" {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(errOut.String(), "could not be ended on the server") || !strings.Contains(errOut.String(), "autoconnect off") {
		t.Errorf("stderr %q", errOut.String())
	}
	if _, ok := service.get("renewable_session"); ok {
		t.Error("local session kept")
	}
}

func TestRemoteOrHeadless(t *testing.T) {
	env := func(pairs ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(pairs); i += 2 {
			m[pairs[i]] = pairs[i+1]
		}
		return func(k string) string { return m[k] }
	}
	cases := []struct {
		getenv func(string) string
		want   bool
	}{
		{env("DISPLAY", ":0"), false},
		{env("WAYLAND_DISPLAY", "wayland-0"), false},
		{env(), true},
		{env("DISPLAY", ":0", "SSH_CONNECTION", "10.0.0.2 51000 10.0.0.1 22"), true},
		{env("WAYLAND_DISPLAY", "wayland-0", "SSH_TTY", "/dev/pts/3"), true},
	}
	for i, tc := range cases {
		if got := remoteOrHeadless(tc.getenv); got != tc.want {
			t.Errorf("case %d: got %v", i, got)
		}
	}
}

func TestSignalDuringPasswordRestoresTheTerminal(t *testing.T) {
	signals := make(chan os.Signal, 1)
	done := make(chan struct{})
	var order []string
	finished := make(chan int, 1)
	go func() {
		restoreOnSignal(signals, done, func() { order = append(order, "restore") }, func(status int) {
			order = append(order, "exit")
			finished <- status
		})
	}()
	signals <- syscall.SIGINT
	if status := <-finished; status != 130 {
		t.Errorf("status %d", status)
	}
	if strings.Join(order, ",") != "restore,exit" {
		t.Errorf("order %v", order)
	}
	// Once the password is read, a later signal is not handled here.
	quiet := make(chan struct{})
	close(quiet)
	restoreOnSignal(make(chan os.Signal), quiet, func() { t.Error("restored") }, func(int) { t.Error("exited") })
}

func TestStatusCleansTheStoredLocation(t *testing.T) {
	// The interface stores the API's location id without checking it.
	_, daemon := startService(t, map[string]string{"selected_location": "paris\x1b]0;pwned\a\x1b[2J-01‮"})
	app, out, _ := testApp(daemon)
	if err := app.status(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "paris]0;pwned[2J-01") {
		t.Errorf("output %q", got)
	}
	for _, r := range got {
		if r != '\n' && (r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '‮') {
			t.Fatalf("control character %U in %q", r, got)
		}
	}
}
