// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// useStdin gives input to the command on a pipe, then the end of input.
func useStdin(t *testing.T, input string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, input); err != nil {
		t.Fatal(err)
	}
	w.Close()
	previous := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = previous; r.Close() })
}

// signInAPI accepts one password and one authorization code.
func signInAPI(t *testing.T) *fakeAPI {
	return startAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]string) {
		switch r.URL.Path {
		case "/v1/auth/login":
			if body["password"] != "correct horse" || body["email"] != "me@example.com" {
				w.WriteHeader(http.StatusUnauthorized)
				io.WriteString(w, `{"error":"invalid_credentials"}`)
				return
			}
			io.WriteString(w, `{"access_token":"`+accessNew+`"}`)
		case "/v1/auth/desktop/token":
			if body["code"] != "code-1" || body["client_id"] != desktopClientID || body["code_verifier"] == "" ||
				!strings.HasPrefix(body["redirect_uri"], "http://127.0.0.1:") {
				t.Errorf("exchange %v", body)
			}
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"access_token":"`+accessNew+`","expires_at":"2027-01-01T00:00:00Z"}`)
		case "/v1/auth/logout":
			w.WriteHeader(http.StatusNoContent)
		case "/v1/me":
			io.WriteString(w, `{"user_id":"u1","email":"me@example.com"}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
}

func TestPasswordSignIn(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
		requests          int
		ok                bool
	}{
		{"line", "correct horse\n", "Signed in as me@example.com.", 2, true},
		{"no final newline", "correct horse", "Signed in as me@example.com.", 2, true},
		{"refused", "wrong\n", "Incorrect e-mail address or password.", 1, false},
		{"empty line", "\n", "empty password", 0, false},
		// cron, a systemd service, ssh -n, /dev/null.
		{"no input", "", "no password received", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, daemon := startService(t, map[string]string{"access_token": accessOld})
			fake := signInAPI(t)
			app, output, errOutput := testApp(daemon)
			useStdin(t, tc.input)
			code := app.Run([]string{"login", "--email", "me@example.com"})
			said := output.String() + errOutput.String()
			if (code == 0) != tc.ok || !strings.Contains(said, tc.want) || len(fake.seen()) != tc.requests {
				t.Fatalf("exit %d, %q, requests %v", code, said, fake.seen())
			}
			// Nobody reads a prompt on a pipe.
			if strings.Contains(said, "Password:") || strings.Contains(said, "EOF") {
				t.Errorf("said %q", said)
			}
			want := accessOld
			if tc.ok {
				want = accessNew
			}
			if token, _ := service.get("access_token"); token != want {
				t.Errorf("stored session %q", token)
			}
		})
	}
}

// Nothing is asked of the user, nor of the API, for a session the service
// could not store.
func TestSignInChecksTheStoreFirst(t *testing.T) {
	for _, refused := range []bool{false, true} {
		for _, args := range [][]string{{"login", "--email", "me@example.com"}, {"login", "--no-browser"}} {
			fake := signInAPI(t)
			d, app := startFakeDaemon(t)
			want := "The FuzeVPN service is not running."
			if refused {
				want = "This account may not control FuzeVPN."
				d.handle("store.read", func(json.RawMessage) (any, *ipc.Error) { return nil, &ipc.Error{Code: "permission_denied"} })
			} else {
				app.daemon.Path = filepath.Join(t.TempDir(), "absent")
			}
			useStdin(t, "correct horse\n")
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			err := app.login(ctx, args[1:])
			cancel()
			if err == nil || !strings.Contains(describe(err), want) {
				t.Errorf("%v, refused %v: %v", args, refused, err)
			}
			if len(fake.seen()) != 0 || out(app) != "" {
				t.Errorf("%v, refused %v: requests %v, output %q", args, refused, fake.seen(), out(app))
			}
		}
	}
}

// The session in use is only ended on the server once the new one has taken
// its place in the store.
func TestSignInKeepsTheSessionItCannotReplace(t *testing.T) {
	for _, failing := range []string{"store.write", "store.delete"} {
		t.Run(failing, func(t *testing.T) {
			fake := signInAPI(t)
			d, base := startFakeDaemon(t)
			app, _, errOutput := testApp(base.daemon)
			record := renewableRecord(t, accessOld, testNow.Add(time.Hour), refreshOld, nil)
			d.set("renewable_session", record)
			d.handle("wireguard.resolveApiAddresses", func(json.RawMessage) (any, *ipc.Error) { return []string{}, nil })
			d.handle(failing, func(json.RawMessage) (any, *ipc.Error) { return nil, &ipc.Error{Code: "storage_failure"} })
			useStdin(t, "correct horse\n")
			code := app.Run([]string{"login", "--email", "me@example.com"})
			if code != 1 || !strings.Contains(errOutput.String(), "storage_failure") {
				t.Fatalf("exit %d, %q", code, errOutput.String())
			}
			// Signed in, and the session still stored was not ended.
			if seen := fake.seen(); len(seen) != 1 || !strings.HasPrefix(seen[0], "POST /v1/auth/login ") {
				t.Fatalf("requests %v", seen)
			}
			if d.get("renewable_session") != record {
				t.Errorf("stored %q", d.get("renewable_session"))
			}
			if token, err := app.sessionToken(t.Context()); err != nil || token != accessOld {
				t.Errorf("session in use: %q, %v", token, err)
			}
		})
	}
}

// syncBuffer is an output read while the command still writes to it.
type syncBuffer struct {
	mu   sync.Mutex
	text strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.String()
}

func (b *syncBuffer) waitFor(t *testing.T, text string) string {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if said := b.String(); strings.Contains(said, text) {
			return said
		}
	}
	t.Fatalf("%q never came: %q", text, b.String())
	return ""
}

// browserSignIn is a browser sign-in waiting for its return.
type browserSignIn struct {
	out, err        *syncBuffer
	redirect, state string
	done            chan error
}

// startBrowserSignIn runs the command until it waits for the browser, of
// which it only prints the address.
func startBrowserSignIn(t *testing.T, ctx context.Context, daemon ipc.Client) *browserSignIn {
	t.Helper()
	app, _, _ := testApp(daemon)
	s := &browserSignIn{out: &syncBuffer{}, err: &syncBuffer{}, done: make(chan error, 1)}
	app.Out, app.Err = s.out, s.err
	go func() { s.done <- app.login(ctx, []string{"--no-browser"}) }()
	said := s.out.waitFor(t, "Waiting for the authorization")
	for _, line := range strings.Split(said, "\n") {
		if address, found := strings.CutPrefix(line, "  "+portalConnect+"?"); found {
			query, err := url.ParseQuery(address)
			if err != nil {
				t.Fatal(err)
			}
			if query.Get("code_challenge") == "" || query.Get("code_challenge_method") != "S256" || query.Get("client_id") != desktopClientID {
				t.Errorf("address %q", line)
			}
			s.redirect, s.state = query.Get("redirect_uri"), query.Get("state")
		}
	}
	if s.redirect == "" || s.state == "" {
		t.Fatalf("no address in %q", said)
	}
	return s
}

// back is the browser's return, on a connection of its own.
func (s *browserSignIn) back(query string) (int, string, error) {
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 10 * time.Second}
	resp, err := client.Get(s.redirect + "?" + query)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	page, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(page), err
}

func (s *browserSignIn) result(t *testing.T) error {
	t.Helper()
	select {
	case err := <-s.done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the command still waits")
		return nil
	}
}

// The outcome of the sign-in is known before its page has left: the
// receiver waits for the page, and not for a browser that keeps it open.
func TestReceiverClosesAfterItsPage(t *testing.T) {
	for _, stuck := range []bool{false, true} {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		outcome, release := make(chan struct{}), make(chan struct{})
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			callbackPage(w, http.StatusOK, "Authorization denied", "")
			close(outcome)
			if stuck {
				<-release
			}
			time.Sleep(50 * time.Millisecond)
		})}
		go func() { _ = server.Serve(listener) }()
		page := make(chan string, 1)
		go func() {
			s := browserSignIn{redirect: "http://" + listener.Addr().String()}
			_, body, _ := s.back("")
			page <- body
		}()
		<-outcome
		started := time.Now()
		closeReceiver(server)
		if took := time.Since(started); took > 5*time.Second {
			t.Errorf("stuck %v: closed after %v", stuck, took)
		}
		close(release)
		if body := <-page; strings.HasSuffix(body, "</html>") == stuck {
			t.Errorf("stuck %v: page %q", stuck, body)
		}
	}
}

// A protection without a connected tunnel blocks the DNS of the browser:
// the command says so at once instead of waiting ten minutes. WebRTC
// protection alone still lets a resolver of the local network through when
// that network is allowed, which the status does not tell: only a note.
func TestBrowserSignInBehindTheProtection(t *testing.T) {
	prepared := func(more map[string]any) map[string]any {
		p := map[string]any{"protocol": "other", "phase": "prepared"}
		for k, v := range more {
			p[k] = v
		}
		return p
	}
	killSwitch := prepared(map[string]any{"killSwitch": true})
	webRTC := func(split string, anotherUser bool) map[string]any {
		return prepared(map[string]any{"webRtcProtection": true, "splitTunnel": split, "ownedByAnotherUser": anotherUser})
	}
	unreadable := func(json.RawMessage) (any, *ipc.Error) { return nil, &ipc.Error{Code: "storage_failure"} }
	for _, tc := range []struct {
		name    string
		status  func(json.RawMessage) (any, *ipc.Error)
		remote  bool
		refusal []string // nil: the command waits for the browser.
		note    []string // Remedies named while it waits; nil: nothing is said.
	}{
		{name: "kill switch", status: statusWith(killSwitch, nil), refusal: []string{"fuzevpn disconnect", "fuzevpn login --email ADDRESS"}},
		{name: "DNS protection", status: statusWith(prepared(map[string]any{"dnsProtection": true}), nil), refusal: []string{"fuzevpn disconnect"}},
		{name: "connecting", status: statusWith(killSwitch, map[string]any{"connected": false}), refusal: []string{"fuzevpn disconnect"}},
		{name: "another account", status: statusWith(prepared(map[string]any{"killSwitch": true, "ownedByAnotherUser": true}), nil), refusal: []string{"another account"}},
		{name: "another account, remote browser", status: statusWith(prepared(map[string]any{"killSwitch": true, "ownedByAnotherUser": true}), nil), remote: true, refusal: []string{"another account"}},
		{name: "browser on another computer", status: statusWith(killSwitch, nil), remote: true, note: []string{"fuzevpn disconnect"}},
		{name: "connected", status: statusWith(killSwitch, map[string]any{"connected": true})},
		{name: "WebRTC protection", status: statusWith(webRTC("exclude", false), nil), note: []string{"fuzevpn disconnect", "fuzevpn login --email ADDRESS"}},
		{name: "WebRTC protection, remote browser", status: statusWith(webRTC("exclude", false), nil), remote: true, note: []string{"fuzevpn disconnect"}},
		{name: "WebRTC protection, another account", status: statusWith(webRTC("exclude", true), nil), refusal: []string{"another account"}},
		{name: "WebRTC protection, connected", status: statusWith(webRTC("exclude", false), map[string]any{"connected": true})},
		{name: "WebRTC protection, inclusion", status: statusWith(webRTC("include", false), nil)},
		{name: "nothing blocked", status: statusWith(prepared(nil), nil)},
		{name: "no protection", status: statusWith(nil, nil)},
		{name: "unknown state", status: unreadable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DISPLAY", ":0")
			t.Setenv("SSH_CLIENT", "")
			t.Setenv("SSH_TTY", "")
			t.Setenv("SSH_CONNECTION", "")
			if tc.remote {
				t.Setenv("SSH_CONNECTION", "10.0.0.2 51000 10.0.0.1 22")
			}
			fake := signInAPI(t)
			d, base := startFakeDaemon(t)
			d.handle("system.status", tc.status)
			if tc.refusal != nil {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				err := base.login(ctx, []string{"--no-browser"})
				if err == nil || out(base) != "" {
					t.Fatalf("got %v, %q", err, out(base))
				}
				for _, remedy := range tc.refusal {
					if !strings.Contains(describe(err), remedy) {
						t.Errorf("%q missing from %q", remedy, describe(err))
					}
				}
				return
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s := startBrowserSignIn(t, ctx, base.daemon)
			said := s.err.String()
			if (said != "") != (tc.note != nil) {
				t.Errorf("said %q", said)
			}
			for _, remedy := range tc.note {
				if !strings.Contains(said, remedy) {
					t.Errorf("%q missing from %q", remedy, said)
				}
			}
			cancel()
			if err := s.result(t); err == nil || errors.Is(err, errNotLoggedIn) || len(fake.seen()) != 0 {
				t.Errorf("got %v, requests %v", err, fake.seen())
			}
		})
	}
}
