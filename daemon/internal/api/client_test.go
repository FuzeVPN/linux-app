// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const goodToken = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"

func testClient(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	c := New("", "test", nil)
	c.BaseURL = server.URL
	return c, server
}

func TestRedirectsAreNeverFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
	}))
	defer other.Close()
	var followed atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/login":
			http.Redirect(w, r, other.URL+"/v1/auth/login", http.StatusTemporaryRedirect)
		case "/v1/me":
			http.Redirect(w, r, "/v1/me/elsewhere", http.StatusFound)
		default:
			followed.Add(1)
		}
	})
	_, err := c.Login(context.Background(), "a@b.c", "hunter2")
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTemporaryRedirect {
		t.Fatalf("307: got %v", err)
	}
	c.Token = goodToken
	if _, err := c.Me(context.Background()); !errors.As(err, &apiErr) || apiErr.Status != http.StatusFound {
		t.Fatalf("302: got %v", err)
	}
	if elsewhere.Load() != 0 || followed.Load() != 0 {
		t.Fatalf("a redirection was followed (%d other host, %d same host)", elsewhere.Load(), followed.Load())
	}
}

func TestDialOnlyReachesTheAPIHost(t *testing.T) {
	c := New("", "test", nil)
	if err := c.checkDialAddress("api.fuzevpn.com:443"); err != nil {
		t.Errorf("API host refused: %v", err)
	}
	for _, address := range []string{"evil.example:443", "api.fuzevpn.com:80", "api.fuzevpn.com.evil.example:443", "garbage"} {
		if c.checkDialAddress(address) == nil {
			t.Errorf("%s accepted", address)
		}
	}
	c.BaseURL = "http://127.0.0.1:8080"
	if c.checkDialAddress("127.0.0.1:8080") != nil || c.checkDialAddress("127.0.0.1:8081") == nil {
		t.Error("explicit port not enforced")
	}
}

func TestErrorEnvelope(t *testing.T) {
	cases := []struct {
		body, header string
		code         string
		retry        time.Duration
	}{
		{`{"error":"\u001b]0;pwned\u0007\u001b[2J"}`, "", "", 0},
		{`{"error":"Rate Limited"}`, "", "", 0},
		{`{"error":"rate_limited","retry_after_seconds":"30"}`, "", "rate_limited", 30 * time.Second},
		{`{"error":"rate_limited","retry_after_seconds":30}`, "", "rate_limited", 30 * time.Second},
		{`{"error":"rate_limited","retry_after_seconds":7.0}`, "", "rate_limited", 7 * time.Second},
		{`{"error":"rate_limited","retry_after_seconds":2.5}`, "", "rate_limited", 0},
		{`{"error":"rate_limited","retry_after_seconds":"2.5"}`, "", "rate_limited", 0},
		{`{"error":"rate_limited","retry_after_seconds":-4}`, "", "rate_limited", 0},
		{`{"error":"rate_limited","retry_after_seconds":"99999999999999999999999"}`, "", "rate_limited", maxRetryAfter},
		{`{"error":"rate_limited","retry_after_seconds":{"x":1}}`, "", "rate_limited", 0},
		{`{"error":"openvpn_operation_pending","retry_after_seconds":"3"}`, "12", "openvpn_operation_pending", 12 * time.Second},
		{`{"error":42}`, "", "", 0},
		{`not json`, "", "", 0},
	}
	for _, tc := range cases {
		header := http.Header{}
		if tc.header != "" {
			header.Set("Retry-After", tc.header)
		}
		got := errorFromResponse(429, header, []byte(tc.body))
		if got.Code != tc.code || got.RetryAfter != tc.retry {
			t.Errorf("%s: got code %q retry %v", tc.body, got.Code, got.RetryAfter)
		}
	}
	date := time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat)
	if d, ok := retryAfterHeader(date, time.Now()); !ok || d < 80*time.Second || d > 91*time.Second {
		t.Errorf("HTTP date: got %v %v", d, ok)
	}
}

func TestPrintable(t *testing.T) {
	cases := map[string]string{
		"Zürich 東京 🚀":                   "Zürich 東京 🚀",
		"\x1b]0;pwned\a\x1b[2Jx":        "]0;pwned[2Jx",
		"a\u009b31mb":                   "a31mb",
		"evil\u202egnp.exe":             "evilgnp.exe",
		"line\u2028break\tand\nnewline": "linebreakandnewline",
		"bad\xffutf8":                   "badutf8",
	}
	for in, want := range cases {
		if got := Printable(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestDisplayedFieldsAreCleaned(t *testing.T) {
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/locations":
			io.WriteString(w, `{"locations":[{"id":"paris-01","city":"Par\u001b[2Jis","country_code":"FR","display_name":"\u001b]52;c;cHduZWQ=\u0007Paris"}]}`)
		case "/v1/me":
			io.WriteString(w, `{"user_id":"u1","email":"me\u001b[31m@example.com"}`)
		case "/v1/devices":
			io.WriteString(w, `{"limit":5,"devices":[{"device_id":"d1","name":"pc\u009b2J","location":{"display_name":"\u202eParis"}}]}`)
		}
	})
	ctx := context.Background()
	locations, err := c.Locations(ctx)
	if err != nil || len(locations) != 1 || locations[0].City != "Par[2Jis" || locations[0].DisplayName != "]52;c;cHduZWQ=Paris" {
		t.Errorf("locations: %+v %v", locations, err)
	}
	me, err := c.Me(ctx)
	if err != nil || me.Email != "me[31m@example.com" {
		t.Errorf("me: %+v %v", me, err)
	}
	devices, err := c.Devices(ctx)
	if err != nil || devices.Devices[0].Name != "pc2J" || devices.Devices[0].Location.DisplayName != "Paris" {
		t.Errorf("devices: %+v %v", devices, err)
	}
}

func TestEscapeEncodesUTF8Bytes(t *testing.T) {
	for in, want := range map[string]string{"é": "%C3%A9", "€": "%E2%82%AC", "a/b": "a%2Fb", "A-z_0.~": "A-z_0.~", "..%": "..%25"} {
		if got := escape(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestDeviceIdentifierCheckedBeforeAnyRequest(t *testing.T) {
	var requests atomic.Int32
	var path atomic.Value
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		path.Store(r.URL.EscapedPath())
		w.WriteHeader(http.StatusNoContent)
	})
	c.Token = goodToken
	ctx := context.Background()
	for _, bad := range []string{"é", "", "../me", "a/b", strings.Repeat("a", 129)} {
		if err := c.RevokeDevice(ctx, bad); !errors.Is(err, ErrInvalidDeviceID) {
			t.Errorf("%q: got %v", bad, err)
		}
		if err := c.RevokeOpenVPNProfile(ctx, bad); !errors.Is(err, ErrInvalidDeviceID) {
			t.Errorf("%q: got %v", bad, err)
		}
		if err := c.RevokeAmneziaWGProfile(ctx, bad); !errors.Is(err, ErrInvalidDeviceID) {
			t.Errorf("%q: got %v", bad, err)
		}
		if _, err := c.AttachWireGuardProfile(ctx, bad, "wg-key", nil); !errors.Is(err, ErrInvalidDeviceID) {
			t.Errorf("%q: got %v", bad, err)
		}
		if err := c.MigrateDevice(ctx, bad, "source", "target"); !errors.Is(err, ErrInvalidDeviceID) {
			t.Errorf("%q: got %v", bad, err)
		}
	}
	if requests.Load() != 0 {
		t.Fatalf("%d requests sent for invalid identifiers", requests.Load())
	}
	if err := c.RevokeDevice(ctx, "dev_1-A"); err != nil || path.Load() != "/v1/devices/dev_1-A" {
		t.Errorf("valid identifier: %v %v", err, path.Load())
	}
}

func TestSignInAnswersAreValidated(t *testing.T) {
	var loginBody, exchangeBody string
	var exchangeStatus int
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/login":
			io.WriteString(w, loginBody)
		case "/v1/auth/desktop/token":
			w.WriteHeader(exchangeStatus)
			io.WriteString(w, exchangeBody)
		}
	})
	ctx := context.Background()
	for _, body := range []string{`{}`, `{"access_token":""}`, `{"access_token":"has space"}`, `{"access_token":"` + strings.Repeat("a", 8193) + `"}`, ``} {
		loginBody = body
		if _, err := c.Login(ctx, "a@b.c", "pw"); !IsCode(err, "invalid_api_response") {
			t.Errorf("login %.40q: got %v", body, err)
		}
	}
	loginBody = `{"access_token":"` + goodToken + `"}`
	if s, err := c.Login(ctx, "a@b.c", "pw"); err != nil || s.AccessToken != goodToken {
		t.Errorf("valid login: %+v %v", s, err)
	}
	valid := `{"access_token":"` + goodToken + `","expires_at":"2026-12-31T10:00:00Z"}`
	for _, tc := range []struct {
		status int
		body   string
	}{
		{http.StatusOK, valid},
		{http.StatusCreated, `{"access_token":"` + goodToken + `"}`},
		{http.StatusCreated, `{"access_token":"` + goodToken + `","expires_at":"tomorrow"}`},
		{http.StatusCreated, `{"expires_at":"2026-12-31T10:00:00Z"}`},
	} {
		exchangeStatus, exchangeBody = tc.status, tc.body
		if _, err := c.ExchangeDesktopCode(ctx, "id", "code", "http://127.0.0.1:1/auth/callback", "v"); !IsCode(err, "invalid_api_response") {
			t.Errorf("exchange %d %s: got %v", tc.status, tc.body, err)
		}
	}
	exchangeStatus, exchangeBody = http.StatusCreated, valid
	if s, err := c.ExchangeDesktopCode(ctx, "id", "code", "http://127.0.0.1:1/auth/callback", "v"); err != nil || s.AccessToken != goodToken {
		t.Errorf("valid exchange: %+v %v", s, err)
	}
}

func TestRenewOnUnauthorizedRetriesOnce(t *testing.T) {
	const renewed = "RENEWEDhijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	var seen []string
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer "+renewed {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":"unauthorized"}`)
			return
		}
		io.WriteString(w, `{"user_id":"u1","email":"me@example.com"}`)
	})
	ctx := context.Background()
	c.Token = goodToken
	var calls int
	c.Renew = func(ctx context.Context, rejected string) (string, error) {
		calls++
		if rejected != goodToken {
			t.Errorf("rejected %q", rejected)
		}
		return renewed, nil
	}
	if me, err := c.Me(ctx); err != nil || me.Email != "me@example.com" || calls != 1 || c.Token != renewed {
		t.Fatalf("got %+v %v, %d renewals, token %q", me, err, calls, c.Token)
	}
	if len(seen) != 2 {
		t.Fatalf("requests: %v", seen)
	}

	// No new token: the refusal stays.
	c.Token = goodToken
	c.Renew = func(context.Context, string) (string, error) { return "", nil }
	if _, err := c.Me(ctx); !IsUnauthorized(err) {
		t.Errorf("got %v", err)
	}
	// A renewal failure replaces the refusal.
	failure := errors.New("renewal unavailable")
	c.Renew = func(context.Context, string) (string, error) { return "", failure }
	if _, err := c.Me(ctx); !errors.Is(err, failure) {
		t.Errorf("got %v", err)
	}
}

func TestRotateSession(t *testing.T) {
	var answer string
	var status int
	var got struct{ path, auth, body string }
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		got.path, got.auth, got.body = r.URL.Path, r.Header.Get("Authorization"), string(data)
		w.WriteHeader(status)
		io.WriteString(w, answer)
	})
	// A refusal never goes through Renew.
	c.Renew = func(context.Context, string) (string, error) {
		t.Error("Renew called for a rotation")
		return "", nil
	}
	ctx := context.Background()
	status, answer = http.StatusOK, `{"access_token":"A","expires_at":"2026-12-02T10:00:00.000Z","refresh_token":"R","refresh_expires_at":"2027-01-02T10:00:00+01:00"}`
	tokens, err := c.RotateSession(ctx, false, "refresh-token", "req")
	if err != nil || tokens.AccessToken != "A" || tokens.RefreshToken != "R" || !tokens.RefreshExpiresAt.Equal(time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("got %+v %v", tokens, err)
	}
	if got.path != "/v1/auth/session/refresh" || got.auth != "Bearer refresh-token" || got.body != `{"request_id":"req"}` {
		t.Errorf("request: %+v", got)
	}
	if _, err := c.RotateSession(ctx, true, "classic", "req"); err != nil || got.path != "/v1/auth/session/upgrade" {
		t.Errorf("upgrade: %v %s", err, got.path)
	}
	for _, bad := range []string{`{}`, `{"access_token":"A","expires_at":"2026-12-02T10:00:00","refresh_token":"R","refresh_expires_at":"2027-01-02T10:00:00Z"}`, `[`} {
		answer = bad
		if _, err := c.RotateSession(ctx, false, "r", "req"); !IsCode(err, "invalid_api_response") {
			t.Errorf("%s: got %v", bad, err)
		}
	}
	status, answer = http.StatusUnauthorized, `{"error":"unauthorized"}`
	c.Token = goodToken
	if _, err := c.RotateSession(ctx, false, "r", "req"); !IsUnauthorized(err) {
		t.Errorf("got %v", err)
	}
}

func TestLogoutPresentsTheRefreshToken(t *testing.T) {
	var auth, method, path string
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		auth, method, path = r.Header.Get("Authorization"), r.Method, r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	})
	c.Token = goodToken
	if err := c.Logout(context.Background(), "the-refresh-token"); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer the-refresh-token" || method != http.MethodPost || path != "/v1/auth/logout" {
		t.Errorf("got %s %s %s", method, path, auth)
	}
}
