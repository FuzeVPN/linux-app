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
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// desktopClientID is the public client of the browser sign-in. PKCE, not this
// identifier, proves possession of the authorization.
//
// The window signs in as the same one: change desktopClientId in
// lib/brand_config.dart with it (test/desktop_client_id_test.dart refuses two
// different values). The API accepts "fuzevpn-linux" since its migration 073,
// but the website still refuses it: both lines take it once the website is
// updated, not before.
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
	var email string
	fs.Func("email", "sign in with this e-mail address and a password", func(value string) error {
		email = strings.TrimSpace(value)
		if email == "" || strings.HasPrefix(email, "--") {
			return errors.New("missing e-mail address")
		}
		return nil
	})
	noBrowser := fs.Bool("no-browser", false, "print the sign-in address instead of opening a browser")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return &usageError{synopsis: "login [--email ADDRESS] [--no-browser]"}
	}
	// Fails early when the service is unreachable or refuses this account:
	// the session the API would issue could not be stored.
	if _, _, err := a.readRenewable(ctx); err != nil {
		return err
	}
	if email == "" {
		if err := a.checkBrowserAccess(ctx); err != nil {
			return err
		}
	}
	client, err := a.apiClient(ctx, false)
	if err != nil {
		return err
	}
	var session api.Session
	if email != "" {
		session, err = a.passwordLogin(ctx, client, email)
	} else {
		session, err = a.browserLogin(ctx, client, *noBrowser)
	}
	if err != nil {
		return err
	}
	// The API client has already checked the form of the token: an empty or
	// malformed answer never replaces the stored session.
	if err := a.storeSession(ctx, session.AccessToken); err != nil {
		return err
	}
	client.Token = session.AccessToken
	me, err := client.Me(ctx)
	if err != nil {
		return fmt.Errorf("the new session is saved but the account could not be verified: %s", describe(err))
	}
	fmt.Fprintf(a.Out, "Signed in as %s.\n", me.Email)
	a.checkSignedInDevice(ctx, client, me.UserID)
	return nil
}

// checkSignedInDevice removes the binding of this computer to a device that
// the account does not list: the binding of another account, or of a device
// removed elsewhere. Nothing changes without a list read with success.
func (a *App) checkSignedInDevice(ctx context.Context, client *api.Client, userID string) {
	if a.readInitialDevice(ctx) != nil || a.enrollment.deviceID == "" {
		return
	}
	id := a.enrollment.deviceID
	list, err := client.Devices(ctx)
	if err != nil || list.Find(id).DeviceID != "" || a.confirmDevice(ctx, id) != nil || a.forgetDevice(ctx, userID) != nil {
		return
	}
	fmt.Fprintln(a.Out, "This computer is not registered in your account. fuzevpn connect adds it.")
}

// checkBrowserAccess refuses the browser sign-in when the protection keeps a
// browser of this computer from loading the page: it blocks DNS until a
// tunnel is connected, while the API stays reachable for the command itself.
// A browser on another computer (remoteOrHeadless) is not concerned. Without
// an answer of the service, the sign-in goes on. WebRTC protection alone drops
// UDP, so DNS too, except towards the ranges left outside the VPN: the
// resolver may be in one of them, which the status does not tell, so the
// command warns and goes on.
func (a *App) checkBrowserAccess(ctx context.Context) error {
	status, err := a.daemonStatus(ctx)
	if err != nil || (status.Tunnel != nil && status.Tunnel.Connected) {
		return nil
	}
	p := status.Protection
	blocked := status.ReleasePending || p != nil && (p.KillSwitch || p.DNSProtection)
	if !blocked && (p == nil || !p.WebRTCProtection || p.SplitTunnel == "include") {
		return nil
	}
	if p != nil && p.OwnedByAnotherUser {
		// The API is closed to this account too.
		return &ipc.Error{Code: "runtime_owned_by_another_user"}
	}
	if !blocked {
		fmt.Fprintln(a.Err, "The VPN protection may keep the browsers of this computer from loading the page. If so, run fuzevpn disconnect before signing in, or sign in here with: fuzevpn login --email ADDRESS")
		return nil
	}
	if remoteOrHeadless(os.Getenv) {
		fmt.Fprintln(a.Err, "The VPN protection blocks the browsers of this computer. To use one of them, first run: fuzevpn disconnect")
		return nil
	}
	return errors.New("the VPN protection blocks the browser while the VPN is not connected. Run fuzevpn disconnect before signing in, or sign in here with: fuzevpn login --email ADDRESS")
}

// storeSession saves a classic session, which replaces any renewable one.
// The renewable session stays in use until it is removed, so a store that
// refuses to write leaves it usable. It is then ended on the server, best
// effort, so that its refresh token does not stay valid.
func (a *App) storeSession(ctx context.Context, token string) error {
	if err := a.writeKey(ctx, "access_token", token); err != nil {
		return err
	}
	replaced, renewable, err := a.readRenewable(ctx)
	if err != nil {
		return err
	}
	if err := a.deleteKey(ctx, "renewable_session"); err != nil {
		return err
	}
	if renewable {
		if err := a.endRenewableSession(ctx, replaced); err != nil {
			fmt.Fprintf(a.Err, "The previous session could not be ended on the server (%s).\n", describe(err))
		}
	}
	return nil
}

// readPassword reads a password without echo. A signal during the prompt
// (Ctrl+C, terminal closed, termination) restores the terminal before the
// process ends: Go's default handling would exit with the echo still off.
func (a *App) readPassword(fd int) ([]byte, error) {
	state, err := term.GetState(fd)
	if err != nil {
		return nil, err
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	restore := func() {
		_ = term.Restore(fd, state)
		fmt.Fprintln(a.Err)
	}
	go restoreOnSignal(signals, done, restore, os.Exit)
	defer func() {
		signal.Stop(signals)
		close(done)
	}()
	return term.ReadPassword(fd)
}

// restoreOnSignal runs restore and exits with the shell status of the signal
// (130 for Ctrl+C) when one arrives before done is closed.
func restoreOnSignal(signals <-chan os.Signal, done <-chan struct{}, restore func(), exit func(int)) {
	select {
	case <-done:
	case sig := <-signals:
		restore()
		status := 130
		if s, ok := sig.(syscall.Signal); ok {
			status = 128 + int(s)
		}
		exit(status)
	}
}

var errNoPassword = errors.New("no password received: run the command in a terminal, or pipe the password on standard input")

func (a *App) passwordLogin(ctx context.Context, client *api.Client, email string) (api.Session, error) {
	var password string
	var err error
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		var raw []byte
		fmt.Fprint(a.Err, "Password: ")
		raw, err = a.readPassword(fd)
		fmt.Fprintln(a.Err)
		password = string(raw)
	} else {
		var line string
		line, err = bufio.NewReader(os.Stdin).ReadString('\n')
		password = strings.TrimRight(line, "\r\n")
		if line != "" {
			// The last line may end without a newline.
			err = nil
		}
	}
	switch {
	case errors.Is(err, io.EOF):
		return api.Session{}, errNoPassword
	case err != nil:
		return api.Session{}, err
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

	results := make(chan callbackOutcome, 1)
	foreign := make(chan struct{}, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/callback", callbackHandler(state, port, loopbackPeerOwnedByCurrentUser, results, foreign))
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer closeReceiver(server)

	// The authorization returns to 127.0.0.1 on this computer: a browser
	// elsewhere (SSH session, no graphical session) cannot deliver it.
	fmt.Fprintln(a.Out, "Sign in to FuzeVPN in a browser running on this computer:")
	fmt.Fprintln(a.Out, "  "+authorize)
	browserFailed := make(chan struct{}, 1)
	switch {
	case remoteOrHeadless(os.Getenv):
		fmt.Fprintln(a.Out, "This session has no local browser (SSH or no graphical session). A browser on another computer needs this tunnel first:")
		fmt.Fprintf(a.Out, "  ssh -L %d:127.0.0.1:%d USER@THIS-COMPUTER\n", port, port)
		fmt.Fprintln(a.Out, "Or press Ctrl+C and sign in with: fuzevpn login --email ADDRESS")
	case !noBrowser:
		opener := exec.Command("xdg-open", authorize)
		if err := opener.Start(); err != nil {
			browserFailed <- struct{}{}
		} else {
			// xdg-open starts even when it then finds no browser: its exit
			// status tells.
			go func() {
				if opener.Wait() != nil {
					browserFailed <- struct{}{}
				}
			}()
		}
	}
	fmt.Fprintln(a.Out, "Waiting for the authorization (10 minutes at most, Ctrl+C cancels)...")
	wait, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	foreignReported := false
	for {
		select {
		case <-foreign:
			// Once: any account able to read the address can cause it.
			if !foreignReported {
				foreignReported = true
				fmt.Fprintln(a.Err, "The answer of the browser did not come from the account running this command and was refused. Run fuzevpn login without sudo, from the account that uses the browser, or sign in with: fuzevpn login --email ADDRESS")
			}
		case <-wait.Done():
			return api.Session{}, errors.New("the browser sign-in expired; run fuzevpn login again (or fuzevpn login --email ADDRESS)")
		case <-browserFailed:
			fmt.Fprintln(a.Out, "No browser could be opened: open the address above in a browser on this computer.")
		case result := <-results:
			if result.err != nil {
				return api.Session{}, result.err
			}
			return client.ExchangeDesktopCode(wait, desktopClientID, result.code, redirect, verifier)
		}
	}
}

// closeReceiver ends the loopback receiver. The outcome arrives before its
// page has left: closing at once would show a connection error in the
// browser instead.
func closeReceiver(server *http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if server.Shutdown(ctx) != nil {
		server.Close()
	}
}

// callbackOutcome is what the browser delivered to the loopback receiver:
// an authorization code, or the cancellation of the sign-in.
type callbackOutcome struct {
	code string
	err  error
}

// callbackPage answers the browser with a short page.
func callbackPage(w http.ResponseWriter, status int, title, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>FuzeVPN</title></head><body style="font-family:sans-serif;margin:3em"><h1>%s</h1><p>%s</p></body></html>`, html.EscapeString(title), html.EscapeString(message))
}

// callbackHandler receives the browser's return to the loopback receiver on
// serverPort and sends the first valid outcome to results. A return refused
// for its account although it carries the exact state is told to foreign:
// the user most likely runs the command with sudo.
//
// Every local account can reach 127.0.0.1, and the state and PKCE challenge
// of the authorization address are readable by all in the browser's
// /proc/<pid>/cmdline (xdg-open passes it on its command line). Another
// account could then deliver a code obtained with its own FuzeVPN session,
// which the exchange would accept, or cancel the sign-in. So, as the
// interface does, only a socket of the account running the command may
// deliver the callback (owned); others are refused whatever they carry, and
// never end the attempt.
func callbackHandler(state string, serverPort int, owned func(peer netip.AddrPort, serverPort int) bool, results chan<- callbackOutcome, foreign chan<- struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		values := r.URL.Query()
		single := func(key string) string {
			if len(values[key]) != 1 {
				return ""
			}
			return values[key][0]
		}
		exact := r.Method == http.MethodGet && subtle.ConstantTimeCompare([]byte(single("state")), []byte(state)) == 1
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !owned(peer, serverPort) {
			if exact {
				select {
				case foreign <- struct{}{}:
				default:
				}
			}
			callbackPage(w, http.StatusForbidden, "Invalid request", "Start again from FuzeVPN.")
			return
		}
		// A request without the exact state never ends the attempt.
		if !exact {
			callbackPage(w, http.StatusBadRequest, "Invalid request", "Start again from FuzeVPN.")
			return
		}
		if single("error") == "access_denied" {
			callbackPage(w, http.StatusOK, "Authorization denied", "The sign-in was cancelled in the browser.")
			select {
			case results <- callbackOutcome{err: errors.New("sign-in cancelled in the browser")}:
			default:
			}
			return
		}
		code := single("code")
		if code == "" {
			callbackPage(w, http.StatusBadRequest, "Invalid request", "Start again from FuzeVPN.")
			return
		}
		callbackPage(w, http.StatusOK, "Authorization received", "Return to the terminal to finish signing in.")
		select {
		case results <- callbackOutcome{code: code}:
		default:
		}
	}
}

// remoteOrHeadless reports a session where a browser opened by the command
// cannot complete the sign-in: an SSH connection, or no graphical session.
func remoteOrHeadless(getenv func(string) string) bool {
	if getenv("SSH_CONNECTION") != "" || getenv("SSH_CLIENT") != "" || getenv("SSH_TTY") != "" {
		return true
	}
	return getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == ""
}

func (a *App) logout(ctx context.Context) error {
	// Fails early when the service is unreachable, before any change.
	if _, _, err := a.readRenewable(ctx); err != nil {
		return err
	}
	// Disconnect first: the kill switch of this account must not outlive it.
	left, wgErr, ovpnErr := a.stopOwnVPN(ctx)
	// The connection at startup of this account, its saved WireGuard
	// configuration and its reconnection data go with the session; a service
	// that predates system.forgetAccount answers not_implemented.
	forgetErr := a.daemon.Call(ctx, "system", "forgetAccount", nil, nil)
	var ipcErr *ipc.Error
	if errors.As(forgetErr, &ipcErr) && ipcErr.Code == "not_implemented" {
		forgetErr = nil
	}
	// A renewable session is ended on the server with its refresh token; a
	// classic one only exists here.
	session, renewable, revokeErr := a.readRenewable(ctx)
	if renewable {
		revokeErr = a.endRenewableSession(ctx, session)
	}
	var cleanupErr error
	sessionRemoved := true
	for _, key := range []string{"renewable_session", "access_token", "current_device_id", "wireguard_profile", "stealth_cache", "amneziawg_profile"} {
		if err := a.deleteKey(ctx, key); err != nil {
			// A service predating these optional records cannot have
			// stored them. An actual storage failure still needs attention.
			if (key == "wireguard_profile" || key == "stealth_cache" || key == "amneziawg_profile") && hasServiceCode(err, "invalid_argument", "not_implemented") {
				continue
			}
			if key == "renewable_session" || key == "access_token" {
				sessionRemoved = false
			}
			fmt.Fprintf(a.Err, "Local cleanup failed for %s (%s).\n", key, describe(err))
			cleanupErr = errors.Join(cleanupErr, err)
		}
	}
	if revokeErr != nil {
		fmt.Fprintf(a.Err, "The session could not be ended on the server (%s).\n", describe(revokeErr))
	}
	var disconnectErr error
	if !left {
		disconnectErr = a.confirmSignOutDisconnect(ctx, wgErr, ovpnErr)
	}
	switch {
	case !sessionRemoved:
		fmt.Fprintln(a.Err, "Local sign-out could not be confirmed. Retry fuzevpn logout.")
	case disconnectErr != nil || revokeErr != nil:
		fmt.Fprintln(a.Out, "Signed out of FuzeVPN on this computer.")
	default:
		fmt.Fprintln(a.Out, "Signed out.")
	}
	if disconnectErr != nil && !errors.Is(disconnectErr, errResolverPending) {
		fmt.Fprintln(a.Err, "VPN disconnection could not be confirmed. Check with `fuzevpn status` and retry `fuzevpn disconnect`.")
	} else if cleanupErr != nil && !left {
		fmt.Fprintln(a.Out, "VPN stop confirmed for this account.")
	}
	if forgetErr != nil {
		fmt.Fprintln(a.Err, "The connection at startup could not be turned off. Run: fuzevpn set autoconnect off")
	}
	return errors.Join(forgetErr, cleanupErr, disconnectErr, revokeErr)
}

// The second stop can finish a release that initially failed. Conversely,
// forgetting the account alone never stops a tunnel. Check the shared state
// after removing the session, without treating another account's VPN as ours.
func (a *App) confirmSignOutDisconnect(ctx context.Context, wgErr, ovpnErr error) error {
	return a.confirmDisconnect(ctx, wgErr, ovpnErr, true)
}

func (a *App) confirmDisconnect(ctx context.Context, wgErr, ovpnErr error, signingOut bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	status, err := a.daemonStatus(ctx)
	switch {
	case err != nil:
		return errors.Join(wgErr, ovpnErr, err)
	case status.ReleasePending:
		return errors.New("the protection " + releasePendingAdvice)
	case !status.connectionKnown:
		return errors.Join(wgErr, ovpnErr, errors.New("the service did not report the tunnel and protection state"))
	case signingOut && status.Protection != nil && status.Protection.OwnedByAnotherUser:
		fmt.Fprintln(a.Out, "The VPN of another account remains in place.")
		return nil
	case status.Tunnel != nil || status.Protection != nil:
		if err := errors.Join(wgErr, ovpnErr); err != nil {
			return err
		}
		return errors.New("a VPN connection or preparation is active after the stop. Check fuzevpn status before disconnecting again")
	}
	// releasePending only covers the firewall. The final stop can still
	// report a routing cleanup failure after clearing the tunnel and intent.
	if ovpnErr != nil {
		return errors.Join(wgErr, ovpnErr)
	}
	if status.ResolverPending {
		return errResolverPending
	}
	return nil
}
