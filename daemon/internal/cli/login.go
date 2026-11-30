// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
)

// desktopClientID is the public desktop client registered by the API. PKCE,
// not this identifier, proves possession of the authorization.
const desktopClientID = "fuzevpn-windows"

const portalConnect = "https://app.fuzevpn.com/desktop/connect"

func randomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func (a *App) login(ctx context.Context, args []string) error {
	fs := newFlags("login")
	email := fs.String("email", "", "sign in with this e-mail address and a password")
	noBrowser := fs.Bool("no-browser", false, "print the sign-in address instead of opening a browser")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("usage: fuzevpn login [--email ADDRESS] [--no-browser]")
	}
	client, err := a.apiClient(ctx, false)
	if err != nil {
		return err
	}
	var session api.Session
	if *email != "" {
		session, err = a.passwordLogin(ctx, client, *email)
	} else {
		session, err = a.browserLogin(ctx, client, *noBrowser)
	}
	if err != nil {
		return err
	}
	if err := a.storeSession(ctx, session.AccessToken); err != nil {
		return err
	}
	client.Token = session.AccessToken
	if me, err := client.Me(ctx); err == nil {
		fmt.Fprintf(a.Out, "Signed in as %s.\n", me.Email)
	} else {
		fmt.Fprintln(a.Out, "Signed in.")
	}
	return nil
}

// storeSession saves a classic session, which replaces any renewable one,
// as SecureStore.saveToken does in the interface.
func (a *App) storeSession(ctx context.Context, token string) error {
	if err := a.deleteKey(ctx, "renewable_session"); err != nil {
		return err
	}
	return a.writeKey(ctx, "access_token", token)
}

func (a *App) passwordLogin(ctx context.Context, client *api.Client, email string) (api.Session, error) {
	fmt.Fprint(a.Err, "Password: ")
	var password string
	if term.IsTerminal(int(os.Stdin.Fd())) {
		raw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(a.Err)
		if err != nil {
			return api.Session{}, err
		}
		password = string(raw)
	} else {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return api.Session{}, err
		}
		password = strings.TrimRight(line, "\r\n")
	}
	if password == "" {
		return api.Session{}, errors.New("empty password")
	}
	return client.Login(ctx, strings.TrimSpace(email), password)
}

// browserLogin follows RFC 8252: a loopback receiver on 127.0.0.1 with an
// ephemeral port, a random state and a PKCE S256 challenge.
func (a *App) browserLogin(ctx context.Context, client *api.Client, noBrowser bool) (api.Session, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return api.Session{}, err
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	redirect := fmt.Sprintf("http://127.0.0.1:%d/auth/callback", port)
	state, err := randomToken()
	if err != nil {
		return api.Session{}, err
	}
	verifier, err := randomToken()
	if err != nil {
		return api.Session{}, err
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	query := url.Values{
		"client_id":             {desktopClientID},
		"redirect_uri":          {redirect},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	authorize := portalConnect + "?" + query.Encode()

	type outcome struct {
		code string
		err  error
	}
	results := make(chan outcome, 1)
	page := func(w http.ResponseWriter, title, message string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>FuzeVPN</title></head><body style="font-family:sans-serif;margin:3em"><h1>%s</h1><p>%s</p></body></html>`, html.EscapeString(title), html.EscapeString(message))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		values := r.URL.Query()
		single := func(key string) string {
			if len(values[key]) != 1 {
				return ""
			}
			return values[key][0]
		}
		// A request without the exact state never ends the attempt.
		if r.Method != http.MethodGet || subtle.ConstantTimeCompare([]byte(single("state")), []byte(state)) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			page(w, "Invalid request", "Start again from FuzeVPN.")
			return
		}
		if single("error") == "access_denied" {
			page(w, "Authorization denied", "The sign-in was cancelled in the browser.")
			select {
			case results <- outcome{err: errors.New("sign-in cancelled in the browser")}:
			default:
			}
			return
		}
		code := single("code")
		if code == "" {
			w.WriteHeader(http.StatusBadRequest)
			page(w, "Invalid request", "Start again from FuzeVPN.")
			return
		}
		page(w, "Authorization received", "Return to the terminal to finish signing in.")
		select {
		case results <- outcome{code: code}:
		default:
		}
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	fmt.Fprintln(a.Out, "Sign in to FuzeVPN in your browser:")
	fmt.Fprintln(a.Out, "  "+authorize)
	if !noBrowser {
		if err := exec.Command("xdg-open", authorize).Start(); err != nil {
			fmt.Fprintln(a.Out, "Open this address in a browser on this computer.")
		}
	}
	fmt.Fprintln(a.Out, "Waiting for the authorization (10 minutes at most)...")
	wait, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	select {
	case <-wait.Done():
		return api.Session{}, errors.New("the browser sign-in expired; run fuzevpn login again")
	case result := <-results:
		if result.err != nil {
			return api.Session{}, result.err
		}
		return client.ExchangeDesktopCode(wait, desktopClientID, result.code, redirect, verifier)
	}
}

func (a *App) logout(ctx context.Context) error {
	token, err := a.sessionToken(ctx)
	if err != nil && !errors.Is(err, errNotLoggedIn) {
		return err
	}
	// Disconnect first: the kill switch of this account must not outlive it.
	_ = a.daemon.Call(ctx, "wireguard", "disconnect", nil, nil)
	_ = a.daemon.Call(ctx, "openvpn", "disconnect", nil, nil)
	if token != "" {
		client, _ := a.apiClient(ctx, false)
		client.Token = token
		_ = client.Logout(ctx)
	}
	for _, key := range []string{"renewable_session", "access_token"} {
		if err := a.deleteKey(ctx, key); err != nil {
			return err
		}
	}
	fmt.Fprintln(a.Out, "Signed out.")
	return nil
}
