// SPDX-License-Identifier: MPL-2.0

// Package api is the FuzeVPN API client of the command line tool. It runs
// unprivileged, with the account session of the user who runs it; the
// privileged service never receives that session.
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// BaseURL is the production API.
const BaseURL = "https://api.fuzevpn.com"

// Error is a stable API error.
type Error struct {
	Status        int
	Code          string
	RetryAfter    time.Duration
	HasRetryAfter bool // An explicit zero permits an immediate retry.
	Incomplete    bool // The HTTP status arrived but the body did not finish.
	operation     string
	attempts      int   // Requests sent, when a transient failure was repeated.
	cause         error // The transport failure that cut a successful answer.
}

func (e *Error) Error() string {
	message := fmt.Sprintf("HTTP %d", e.Status)
	switch {
	case e.cause != nil:
		message = "answer cut (" + message + "): " + e.cause.Error()
	case e.Code != "":
		message = e.Code + " (" + message + ")"
	}
	if e.operation != "" {
		message += " while " + e.operation
	}
	if e.attempts > 1 {
		message += fmt.Sprintf(", after %d attempts", e.attempts)
	}
	return message
}

func (e *Error) Unwrap() error { return e.cause }

// Interrupted reports a successful status whose body was cut by the
// network. It is a transport failure, but not one before any answer: the
// API may have carried the request out.
func (e *Error) Interrupted() bool { return e.cause != nil }

// Several profile requests can fail between the CLI's "Connecting to"
// and the first call to the tunnel. Never print the path (device ID),
// request fields or response details as part of a diagnostic.
func connectionOperation(method, path string) string {
	switch method + " " + path {
	case "GET /v1/me":
		return "checking the account"
	case "GET /v1/locations":
		return "listing locations"
	case "GET /v1/devices":
		return "listing devices"
	case "POST /v1/devices":
		return "registering the device"
	}
	if method == http.MethodPost && strings.HasPrefix(path, "/v1/devices/") {
		switch {
		case strings.HasSuffix(path, "/profiles/wireguard"):
			return "requesting the WireGuard profile"
		case strings.HasSuffix(path, "/profiles/openvpn"):
			return "requesting the OpenVPN profile"
		case strings.HasSuffix(path, "/profiles/openvpn/renew"):
			return "renewing the OpenVPN profile"
		}
	}
	if method == http.MethodGet && strings.HasPrefix(path, "/v1/devices/") && strings.Contains(path, "/location-migrations/") {
		return "following the location change"
	}
	return ""
}

// IsCode reports whether err is an API error with code.
func IsCode(err error, code string) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.Code == code
}

// IsUnauthorized reports a refused session: status 401 with the code
// "unauthorized". An intermediary's status or an inconsistent body never
// counts as one, as in the interface.
func IsUnauthorized(err error) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized && apiErr.Code == "unauthorized"
}

// stableCode is the form of the error codes the client acts upon. Anything
// else in the "error" field is dropped, never displayed.
var stableCode = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// maxRetryAfter caps a waiting time given by the API.
const maxRetryAfter = 86400 * time.Second

// retryAfterValue reads retry_after_seconds as the interface does: an
// integer, a string of digits or a finite whole number, capped.
func retryAfterValue(raw json.RawMessage) (time.Duration, bool) {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return 0, false
	}
	digits := func(text string) bool { return text != "" && strings.Trim(text, "0123456789") == "" }
	var text string
	switch v := value.(type) {
	case string:
		text = strings.TrimSpace(v)
		if !digits(text) {
			return 0, false
		}
	case json.Number:
		text = v.String()
	default:
		return 0, false
	}
	if digits(text) {
		seconds, err := strconv.ParseUint(text, 10, 64)
		if err != nil || seconds > uint64(maxRetryAfter/time.Second) {
			// Too many digits for an integer still means the longest wait.
			return maxRetryAfter, true
		}
		return time.Duration(seconds) * time.Second, true
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) || f < 0 || f != math.Trunc(f) {
		return 0, false
	}
	if f >= float64(maxRetryAfter/time.Second) {
		return maxRetryAfter, true
	}
	return time.Duration(f) * time.Second, true
}

// retryAfterHeader reads a Retry-After header: delay-seconds or an HTTP date.
func retryAfterHeader(value string, now time.Time) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if d, ok := retryAfterValue(json.RawMessage(strconv.Quote(value))); ok {
		return d, true
	}
	date, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}
	d := date.Sub(now)
	switch {
	case d <= 0:
		return 0, true
	case d > maxRetryAfter:
		return maxRetryAfter, true
	}
	// Rounded up, so that a fractional second never shortens the wait.
	return (d + time.Second - 1).Truncate(time.Second), true
}

// errorFromResponse decodes the error envelope field by field, so that a
// field of an unexpected type never hides the others.
func errorFromResponse(status int, header http.Header, data []byte) *Error {
	apiErr := &Error{Status: status}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(data, &envelope) == nil {
		var code string
		if raw, ok := envelope["error"]; ok && json.Unmarshal(raw, &code) == nil && stableCode.MatchString(code) {
			apiErr.Code = code
		}
		if raw := envelope["retry_after_seconds"]; raw != nil {
			apiErr.RetryAfter, apiErr.HasRetryAfter = retryAfterValue(raw)
		}
	}
	if d, ok := retryAfterHeader(header.Get("Retry-After"), time.Now()); ok {
		apiErr.RetryAfter, apiErr.HasRetryAfter = d, true
	}
	return apiErr
}

// errRedirect refuses every redirection: a request carrying a password, a
// bearer or a PKCE verifier is never sent anywhere else, as in the
// interface. The 3xx response itself becomes an API error.
func errRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Printable removes from an API string what a terminal could interpret:
// control characters (C0, DEL, C1), bidirectional controls, line and
// paragraph separators and invalid UTF-8.
func Printable(s string) string {
	clean := true
	for _, r := range s {
		if !printableRune(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if printableRune(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func printableRune(r rune) bool {
	return r != utf8.RuneError && !unicode.IsControl(r) && !unicode.Is(unicode.Bidi_Control, r) &&
		r != '\u2028' && r != '\u2029'
}

// Client calls the API.
type Client struct {
	BaseURL   string
	Token     string
	UserAgent string
	// Resolve returns the API addresses to dial while the FuzeVPN protection
	// blocks the system resolver, or nothing when normal DNS is safe.
	Resolve func(ctx context.Context) ([]string, error)
	// Renew is called once when the API refuses Token with 401
	// "unauthorized". It returns the token to send the request again with,
	// or "" to keep the refusal; its error replaces the refusal, so that a
	// temporary renewal failure never reads as an expired session.
	Renew func(ctx context.Context, rejected string) (string, error)
	// BeforeRetry revalidates the caller's preconditions after a transient
	// failure and its delay, immediately before sending another request.
	BeforeRetry func(ctx context.Context) error

	http *http.Client
	// tlsConfig is the TLS configuration of the connections to the API.
	tlsConfig *tls.Config
}

// Delays of a connection to the API. Variables for the tests.
var (
	// handshakeTimeout bounds the TLS handshake on one address.
	handshakeTimeout = 10 * time.Second
	// handshakeStagger is how long an address may take to complete its
	// TLS handshake before the next one is tried beside it.
	handshakeStagger = 1500 * time.Millisecond
)

// lookupHost resolves the API host with the system resolver. A variable for
// the tests.
var lookupHost = net.DefaultResolver.LookupHost

// New returns a client.
func New(token, userAgent string, resolve func(ctx context.Context) ([]string, error)) *Client {
	c := &Client{BaseURL: BaseURL, Token: token, UserAgent: userAgent, Resolve: resolve}
	// The protocols are offered here: the transport only adds them to a
	// handshake it makes itself.
	c.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy:             nil,
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, targets, err := c.dialTargets(ctx, address)
			if err != nil {
				return nil, err
			}
			if len(targets) == 0 {
				return dialer.DialContext(ctx, network, address)
			}
			var lastErr error
			for _, addr := range targets {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(addr, port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
		DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, targets, err := c.dialTargets(ctx, address)
			if err != nil {
				return nil, err
			}
			if len(targets) == 0 {
				// Nothing blocks DNS: the addresses of the system resolver,
				// in its order of preference.
				if targets, err = lookupHost(ctx, host); err != nil {
					return nil, err
				}
			}
			return c.dialFirstTLS(ctx, dialer, network, host, port, targets)
		},
	}
	c.http = &http.Client{Transport: transport, Timeout: 60 * time.Second, CheckRedirect: errRedirect}
	return c
}

// dialTargets checks that address is the API and returns its host and port
// and the addresses the service gives for it while the FuzeVPN protection
// blocks the system resolver (none when normal DNS is safe).
func (c *Client) dialTargets(ctx context.Context, address string) (host, port string, targets []string, err error) {
	// Only the API host is ever dialled.
	if err := c.checkDialAddress(address); err != nil {
		return "", "", nil, err
	}
	if host, port, err = net.SplitHostPort(address); err != nil {
		return "", "", nil, err
	}
	if c.Resolve == nil {
		return host, port, nil, nil
	}
	targets, err = c.Resolve(ctx)
	return host, port, targets, err
}

// handshakeTimeoutError is a TLS handshake that did not complete in time.
// It names the address, which tells an IPv6 route without a way out from an
// API that does not answer at all.
type handshakeTimeoutError struct{ address string }

func (e handshakeTimeoutError) Error() string { return "TLS handshake timeout with " + e.address }
func (handshakeTimeoutError) Timeout() bool   { return true }
func (handshakeTimeoutError) Temporary() bool { return true }

// dialFirstTLS connects to the API on the first of targets that completes
// its TLS handshake, and returns that connection.
//
// A network may accept a TCP connection it cannot carry: an IPv6 route
// announced without a way out, a gateway that answers for the destination.
// The connection opens, and the handshake never gets an answer. The dialer
// of the standard library falls back to the next address only while the TCP
// connection is not established, so the request used to wait for the whole
// handshake delay on that address and fail, although the next one, usually
// the IPv4 address, answered. Here the next address is tried beside the
// current one as soon as that one fails, or after handshakeStagger without
// a completed handshake; an address that answers at once is used alone.
//
// TLS verifies host on every address (SNI and certificate): only the
// address comes from the service or the resolver.
func (c *Client) dialFirstTLS(ctx context.Context, dialer *net.Dialer, network, host, port string, targets []string) (net.Conn, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("no address for the API")
	}
	config := c.tlsConfig.Clone()
	config.ServerName = host
	// Ends the attempts still running once one of them has won, or when
	// the caller gives up.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type attempt struct {
		conn      net.Conn
		err       error
		preferred bool // The first of targets.
	}
	// Room for every attempt: none blocks after the result is known.
	results := make(chan attempt, len(targets))
	start := func(index int) {
		go func() {
			preferred := index == 0
			address := net.JoinHostPort(targets[index], port)
			raw, err := dialer.DialContext(ctx, network, address)
			if err != nil {
				results <- attempt{err: err, preferred: preferred}
				return
			}
			conn := tls.Client(raw, config)
			handshake, done := context.WithTimeout(ctx, handshakeTimeout)
			err = conn.HandshakeContext(handshake)
			timedOut := handshake.Err() == context.DeadlineExceeded
			done()
			if err != nil {
				raw.Close()
				if timedOut {
					err = handshakeTimeoutError{address: address}
				}
				results <- attempt{err: err, preferred: preferred}
				return
			}
			results <- attempt{conn: conn}
		}()
	}
	start(0)
	next, running := 1, 1
	stagger := time.NewTimer(handshakeStagger)
	defer stagger.Stop()
	var firstErr error
	for running > 0 {
		var beside <-chan time.Time
		if next < len(targets) {
			beside = stagger.C
		}
		select {
		case result := <-results:
			running--
			if result.err == nil {
				if running > 0 {
					// Close what the attempts still running may bring.
					go func(left int) {
						for ; left > 0; left-- {
							if late := <-results; late.conn != nil {
								late.conn.Close()
							}
						}
					}(running)
				}
				return result.conn, nil
			}
			if result.preferred {
				firstErr = result.err
			}
			if next < len(targets) {
				start(next)
				next++
				running++
				stagger.Reset(handshakeStagger)
			}
		case <-beside:
			start(next)
			next++
			running++
			stagger.Reset(handshakeStagger)
		}
	}
	// The failure of the preferred address, whichever failed first; the
	// attempts all ended, on their own delay or with ctx.
	return nil, firstErr
}

// checkDialAddress refuses any host and port other than those of BaseURL.
func (c *Client) checkDialAddress(address string) error {
	base, err := url.Parse(c.BaseURL)
	if err != nil {
		return fmt.Errorf("invalid API address")
	}
	port := base.Port()
	if port == "" {
		port = "443"
		if base.Scheme == "http" {
			port = "80"
		}
	}
	host, dialPort, err := net.SplitHostPort(address)
	if err != nil || !strings.EqualFold(host, base.Hostname()) || dialPort != port {
		return fmt.Errorf("connection refused to a host other than the FuzeVPN API")
	}
	return nil
}

// DropConnections closes the idle connections, so the next request dials
// again with the addresses the FuzeVPN service allows.
func (c *Client) DropConnections() {
	c.http.CloseIdleConnections()
}

// Do sends a JSON request and decodes a JSON response into out. When the
// API refuses Token and Renew gives another one, the request is sent once
// more with it.
func (c *Client) Do(ctx context.Context, method, path string, body any, out any) (http.Header, error) {
	_, header, err := c.doWithRenewal(ctx, method, path, body, out)
	return header, err
}

// Keep the final status so each route can validate its successful response.
func (c *Client) doWithRenewal(ctx context.Context, method, path string, body any, out any) (int, http.Header, error) {
	return c.renewing(ctx, method, path, body, out, nil)
}

// doRepeatable is doWithRenewal for a request that may be sent again with
// the same body without changing its outcome: a read, or a write the API
// resolves to the same record when it is replayed.
func (c *Client) doRepeatable(ctx context.Context, method, path string, body any, out any) (int, http.Header, error) {
	return c.renewing(ctx, method, path, body, out, transientDelays)
}

// Bounds of the repetition of a transient failure. Variables for the tests.
var (
	// transientDelays are the waits before each new attempt: their number
	// is the number of repetitions.
	transientDelays = []time.Duration{250 * time.Millisecond, 750 * time.Millisecond}
	// Every transient retry must finish this long after the first request
	// started. The original request keeps its usual timeout.
	transientBudget = 8 * time.Second
	// maxTransientRetryAfter is the longest Retry-After waited for here. A
	// longer one is returned to the caller, who shows it.
	maxTransientRetryAfter = 2 * time.Second
)

// genericServerCodes are the codes of a 5xx that only says the request
// failed on the server. Any other code is a definite answer of the API
// (ipv6_unavailable, node_unavailable, capacity_unavailable...), which the
// caller acts upon.
var genericServerCodes = []string{"", "server_error", "internal_error"}

// transientWait reports whether err is a failure that a new attempt of the
// same request can clear, and how long to wait first at least: a 5xx without
// a definite code, a 429 or 5xx whose Retry-After is short, or a connection
// that failed, was reset or closed before the end of the answer.
func transientWait(err error) (time.Duration, bool) {
	var apiErr *Error
	if errors.As(err, &apiErr) {
		if apiErr.Interrupted() {
			// Only the transport cuts a body, whatever the type of its error
			// (HTTP/2 has its own); a delay that ran out stays final.
			return 0, !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
		}
		if apiErr.HasRetryAfter && apiErr.RetryAfter > maxTransientRetryAfter {
			return 0, false
		}
		switch apiErr.Status {
		case http.StatusTooManyRequests:
			// Without a delay, the limit is not waited for automatically.
			return apiErr.RetryAfter, apiErr.HasRetryAfter
		case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return apiErr.RetryAfter, slices.Contains(genericServerCodes, apiErr.Code)
		}
		return 0, false
	}
	return 0, transientTransport(err)
}

// transientTransport reports a request that failed before any answer for a
// network reason: the system resolver failed for now, or the connection was
// refused, reset, timed out during the TLS handshake or closed early. A name
// the resolver does not know, a refusal of the service (its resolver), a
// certificate refusal, a host other than the API and a cancellation are not
// transient.
func transientTransport(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return !dnsErr.IsNotFound && (dnsErr.IsTemporary || dnsErr.IsTimeout)
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return opErr.Net != "unix" && (opErr.Op == "dial" || opErr.Op == "read" || opErr.Op == "write")
	}
	var handshake handshakeTimeoutError
	if errors.As(err, &handshake) {
		return true
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// retriedTransport is a transport failure that persisted over attempts.
type retriedTransport struct {
	err      error
	attempts int
}

func (e *retriedTransport) Error() string {
	return fmt.Sprintf("%s (after %d attempts)", e.err.Error(), e.attempts)
}
func (e *retriedTransport) Unwrap() error { return e.err }

// unsettledWrite is the failure of a write the API may have carried out: one
// of its requests reached the API without a complete answer, or with one that
// only says the server failed. Its text is that of the failure returned.
type unsettledWrite struct{ error }

func (e *unsettledWrite) Unwrap() error { return e.error }

// Unsettled reports whether err leaves a doubt on what the API did with a
// write. Even a definite refusal does, when it answers the repetition of a
// request whose own answer was lost.
func Unsettled(err error) bool {
	var write *unsettledWrite
	return errors.As(err, &write)
}

// refusal reports a complete answer that tells the request was not carried
// out.
func refusal(err error) bool {
	var answer *Error
	return errors.As(err, &answer) && !answer.Incomplete && answer.Status >= 300 &&
		(answer.Status < 500 || !slices.Contains(genericServerCodes, answer.Code))
}

// A 401 can trigger one replay with the renewed token. It neither consumes
// nor replenishes the transient retries, which share one absolute deadline.
func (c *Client) renewing(ctx context.Context, method, path string, body any, out any, delays []time.Duration) (_ int, _ http.Header, failure error) {
	// A request that never got a connection was not sent.
	var sent, unsettled bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { sent = true }}
	defer func() {
		if failure != nil && unsettled {
			failure = &unsettledWrite{failure}
		}
	}()
	deadline := time.Now().Add(transientBudget)
	requestCtx := ctx
	var retryCtx context.Context
	renewed := false
	// The last refusal of the API that a new attempt could clear.
	var refused struct {
		status int
		header http.Header
		err    error
	}
	for attempt := 1; ; attempt++ {
		sent = false
		status, header, err := c.do(httptrace.WithClientTrace(requestCtx, trace), method, path, c.Token, body, out)
		if err == nil {
			return status, header, nil
		}
		unsettled = unsettled || method != http.MethodGet && sent && !refusal(err)
		if !renewed && c.Token != "" && c.Renew != nil && IsUnauthorized(err) {
			token, renewErr := c.Renew(ctx, c.Token)
			if renewErr != nil {
				return status, header, renewErr
			}
			if token != "" && token != c.Token {
				c.Token, renewed = token, true
				requestCtx, refused.err = ctx, nil
				continue
			}
		}
		if ctx.Err() != nil {
			return status, header, withAttempts(err, attempt)
		}
		minimum, transient := transientWait(err)
		var apiErr *Error
		answered := errors.As(err, &apiErr) && !apiErr.Interrupted()
		if answered {
			refused.status, refused.header, refused.err = status, header, err
		} else if refused.err != nil && (transient || errors.Is(err, context.DeadlineExceeded)) {
			// An attempt left without an answer does not undo the refusal the
			// API gave before it: the network reaches the API, which is the
			// one failing.
			status, header, err = refused.status, refused.header, refused.err
		}
		if !transient || len(delays) == 0 {
			return status, header, withAttempts(err, attempt)
		}
		wait := max(delays[0], minimum)
		delays = delays[1:]
		if retryCtx == nil {
			var cancel context.CancelFunc
			retryCtx, cancel = context.WithDeadline(ctx, deadline)
			defer cancel()
		}
		if end, _ := retryCtx.Deadline(); time.Until(end) <= wait {
			return status, header, withAttempts(err, attempt)
		}
		if !answered {
			// The next attempt dials again, with the addresses the service
			// allows at that time.
			c.http.CloseIdleConnections()
		}
		timer := time.NewTimer(wait)
		select {
		case <-retryCtx.Done():
			timer.Stop()
			return status, header, withAttempts(err, attempt)
		case <-timer.C:
		}
		if c.BeforeRetry != nil {
			if guardErr := c.BeforeRetry(retryCtx); guardErr != nil {
				return status, header, guardErr
			}
		}
		requestCtx = retryCtx
	}
}

// withAttempts records on err how many requests were sent, when more than
// one.
func withAttempts(err error, attempts int) error {
	if attempts < 2 {
		return err
	}
	var apiErr *Error
	if errors.As(err, &apiErr) {
		copied := *apiErr
		copied.attempts = attempts
		return &copied
	}
	return &retriedTransport{err: err, attempts: attempts}
}

// do sends one request with token (none when empty) and returns the status
// of the response. Any status outside 2xx, redirections included, is an
// *Error.
func (c *Client) do(ctx context.Context, method, path, token string, body any, out any) (int, http.Header, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// A transport error includes the complete request URL, including
		// any device identifier. Keep its type and cause for diagnosis.
		if failure, ok := err.(*url.Error); ok && strings.HasPrefix(path, "/v1/devices/") {
			safe := *failure
			safe.URL = c.BaseURL
			err = &safe
			if operation := connectionOperation(method, path); operation != "" {
				err = fmt.Errorf("%w while %s", err, operation)
			}
		}
		return 0, nil, err
	}
	defer resp.Body.Close()
	const maxBody = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	tooLong := len(data) > maxBody
	// A short body does not undo a refusal or the server's retry delay.
	// A complete JSON envelope can still describe a pending operation.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		refusal := errorFromResponse(resp.StatusCode, resp.Header, data)
		refusal.Incomplete = err != nil || tooLong
		if resp.StatusCode >= 500 && resp.StatusCode < 600 {
			refusal.operation = connectionOperation(method, path)
		}
		return resp.StatusCode, resp.Header, refusal
	}
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		cut := invalidResponse(resp.StatusCode)
		cut.Incomplete, cut.operation, cut.cause = true, connectionOperation(method, path), err
		return resp.StatusCode, resp.Header, cut
	}
	if tooLong {
		return resp.StatusCode, resp.Header, invalidResponse(resp.StatusCode)
	}
	if out != nil {
		data = bytes.TrimSpace(data)
		if len(data) == 0 || bytes.Equal(data, []byte("null")) {
			return resp.StatusCode, resp.Header, invalidResponse(resp.StatusCode)
		}
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, resp.Header, invalidResponse(resp.StatusCode)
		}
	}
	return resp.StatusCode, resp.Header, nil
}

// Session is a login response.
type Session struct {
	AccessToken string `json:"access_token"`
	ExpiresAt   string `json:"expires_at"`
}

// SessionTokens is the token pair of a renewable session, as the upgrade and
// refresh routes return it.
type SessionTokens struct {
	AccessToken      string
	ExpiresAt        time.Time
	RefreshToken     string
	RefreshExpiresAt time.Time
}

// invalidResponse reports a successful status whose body is unusable.
func invalidResponse(status int) *Error {
	return &Error{Status: status, Code: "invalid_api_response"}
}

// IsSessionToken reports whether value has the form of a session token the
// interface accepts: 1 to 8192 printable ASCII characters.
func IsSessionToken(value string) bool {
	if len(value) == 0 || len(value) > 8192 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

// SessionDate parses an API UTC instant: an RFC 3339 date with its zone.
func SessionDate(value string) (time.Time, bool) {
	if len(value) > 64 {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// ParseSessionTokens validates the four fields of a token pair.
func ParseSessionTokens(accessToken, expiresAt, refreshToken, refreshExpiresAt string) (SessionTokens, bool) {
	expires, ok1 := SessionDate(expiresAt)
	refreshExpires, ok2 := SessionDate(refreshExpiresAt)
	if !ok1 || !ok2 || !IsSessionToken(accessToken) || !IsSessionToken(refreshToken) {
		return SessionTokens{}, false
	}
	return SessionTokens{AccessToken: accessToken, ExpiresAt: expires, RefreshToken: refreshToken, RefreshExpiresAt: refreshExpires}, true
}

// Profile is the account returned by GET /v1/me.
type Profile struct {
	UserID        string `json:"user_id"`
	Email         string `json:"email"`
	FirstName     string `json:"first_name"`
	EmailVerified bool   `json:"email_verified"`
}

// Location is a VPN location.
type Location struct {
	ID                  string   `json:"id"`
	City                string   `json:"city"`
	CountryCode         string   `json:"country_code"`
	DisplayName         string   `json:"display_name"`
	SupportedProtocols  []string `json:"supported_protocols"`
	SupportedIPFamilies []string `json:"supported_ip_families"`
	P2PAllowed          bool     `json:"p2p_allowed"`
}

// Supports reports whether the location offers protocol ("wireguard" when
// the list is absent or empty, as in older API versions).
func (l Location) Supports(protocol string) bool {
	if len(l.SupportedProtocols) == 0 {
		return protocol == "wireguard"
	}
	for _, p := range l.SupportedProtocols {
		if p == protocol {
			return true
		}
	}
	return false
}

// SupportsIPv6 reports whether the location offers dual stack.
func (l Location) SupportsIPv6() bool {
	for _, f := range l.SupportedIPFamilies {
		if f == "ipv6" {
			return true
		}
	}
	return false
}

// DeviceConfiguration is the activation returned by both WireGuard routes.
type DeviceConfiguration struct {
	DeviceID        string   `json:"device_id"`
	Address         string   `json:"address"`
	Addresses       []string `json:"addresses"`
	IPFamilies      []string `json:"ip_families"`
	DNS             []string `json:"dns"`
	ServerPublicKey string   `json:"server_public_key"`
	Endpoint        string   `json:"endpoint"`
	AllowedIPs      []string `json:"allowed_ips"`
}

// OpenVPNActivation is the response of the OpenVPN profile routes.
type OpenVPNActivation struct {
	DeviceID            string   `json:"device_id"`
	Protocol            string   `json:"protocol"`
	Address             string   `json:"address"`
	Addresses           []string `json:"addresses"`
	IPFamilies          []string `json:"ip_families"`
	AllowedIPs          []string `json:"allowed_ips"`
	DNS                 []string `json:"dns"`
	Endpoint            string   `json:"endpoint"`
	ServerName          string   `json:"server_name"`
	RemoteCertTLSServer bool     `json:"remote_cert_tls_server"`
	Ciphers             []string `json:"ciphers"`
	CACertificatePEM    string   `json:"ca_certificate_pem"`
	CertificatePEM      string   `json:"certificate_pem"`
	NotAfter            string   `json:"not_after"`
	TLSCryptV2ClientKey string   `json:"tls_crypt_v2_client_key"`
}

// DeviceProfile is metadata only. In particular AmneziaWG has no created_at.
type DeviceProfile struct {
	Protocol string `json:"protocol"`
	Status   string `json:"status"`
}

// Device is one entry of GET /v1/devices.
type Device struct {
	DeviceID string `json:"device_id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Location *struct {
		ID          string `json:"id"`
		DisplayName string `json:"display_name"`
		City        string `json:"city"`
		CountryCode string `json:"country_code"`
	} `json:"location"`
	CreatedAt string          `json:"created_at"`
	Profiles  []DeviceProfile `json:"profiles,omitempty"`
}

// HasActiveProfile ignores protocols unknown to this client.
func (d Device) HasActiveProfile(protocol string) bool {
	for _, profile := range d.Profiles {
		if profile.Protocol == protocol && profile.Status == "active" {
			return true
		}
	}
	return false
}

// DeviceList is GET /v1/devices.
type DeviceList struct {
	Limit   int      `json:"limit"`
	Devices []Device `json:"devices"`
}

// Find returns the matching device or a zero value for a missing ID.
func (list DeviceList) Find(id string) Device {
	for _, d := range list.Devices {
		if d.DeviceID == id {
			return d
		}
	}
	return Device{}
}

// Subscription is GET /v1/billing/subscription.
type Subscription struct {
	Status              string `json:"status"`
	HasAccess           bool   `json:"has_access"`
	OfferID             string `json:"offer_id"`
	ExpiresAt           string `json:"expires_at"`
	NextChargeAt        string `json:"next_charge_at"`
	RenewsAutomatically bool   `json:"renews_automatically"`
	CancelAtPeriodEnd   bool   `json:"cancel_at_period_end"`
}

// printable cleans every string the command line may display, in place.
func printable(fields ...*string) {
	for _, field := range fields {
		*field = Printable(*field)
	}
}

// Login signs in with an e-mail address and a password.
func (c *Client) Login(ctx context.Context, email, password string) (Session, error) {
	var s Session
	status, _, err := c.do(ctx, http.MethodPost, "/v1/auth/login", "", map[string]string{"email": email, "password": password}, &s)
	if err != nil {
		return Session{}, err
	}
	if !IsSessionToken(s.AccessToken) {
		return Session{}, invalidResponse(status)
	}
	return s, nil
}

// ExchangeDesktopCode exchanges a browser authorization code (PKCE). Like
// the interface, it requires 201 Created and a dated session.
func (c *Client) ExchangeDesktopCode(ctx context.Context, clientID, code, redirectURI, verifier string) (Session, error) {
	var s Session
	status, _, err := c.do(ctx, http.MethodPost, "/v1/auth/desktop/token", "", map[string]string{
		"client_id": clientID, "code": code, "redirect_uri": redirectURI, "code_verifier": verifier,
	}, &s)
	if err != nil {
		return Session{}, err
	}
	if _, dated := SessionDate(s.ExpiresAt); status != http.StatusCreated || !dated || !IsSessionToken(s.AccessToken) {
		return Session{}, invalidResponse(status)
	}
	return s, nil
}

// RotateSession converts a classic session (upgrade, with its access token)
// or renews a renewable one (with its refresh token). Every retry of one
// operation sends the same requestID. A refusal is returned as it is: Renew
// is never involved.
func (c *Client) RotateSession(ctx context.Context, upgrade bool, token, requestID string) (SessionTokens, error) {
	path := "/v1/auth/session/refresh"
	if upgrade {
		path = "/v1/auth/session/upgrade"
	}
	var body struct {
		AccessToken      string `json:"access_token"`
		ExpiresAt        string `json:"expires_at"`
		RefreshToken     string `json:"refresh_token"`
		RefreshExpiresAt string `json:"refresh_expires_at"`
	}
	status, _, err := c.do(ctx, http.MethodPost, path, token, map[string]string{"request_id": requestID}, &body)
	if err != nil {
		return SessionTokens{}, err
	}
	tokens, ok := ParseSessionTokens(body.AccessToken, body.ExpiresAt, body.RefreshToken, body.RefreshExpiresAt)
	if !ok {
		return SessionTokens{}, invalidResponse(status)
	}
	return tokens, nil
}

// Logout ends a renewable session server-side with its refresh token: no
// body, idempotent. A classic session has nothing to end on the server.
func (c *Client) Logout(ctx context.Context, refreshToken string) error {
	_, _, err := c.do(ctx, http.MethodPost, "/v1/auth/logout", refreshToken, nil, nil)
	return err
}

// Me returns the account profile.
func (c *Client) Me(ctx context.Context) (Profile, error) {
	var p Profile
	status, _, err := c.doRepeatable(ctx, http.MethodGet, "/v1/me", nil, &p)
	if err != nil {
		return Profile{}, err
	}
	if strings.TrimSpace(p.UserID) == "" {
		return Profile{}, invalidResponse(status)
	}
	printable(&p.Email, &p.FirstName)
	return p, nil
}

// Subscription returns the account subscription.
func (c *Client) Subscription(ctx context.Context) (Subscription, error) {
	// A missing access flag must not be presented as a definite refusal.
	var body struct {
		Subscription
		HasAccess *bool `json:"has_access"`
	}
	status, _, err := c.doRepeatable(ctx, http.MethodGet, "/v1/billing/subscription", nil, &body)
	if err != nil {
		return Subscription{}, err
	}
	s := body.Subscription
	printable(&s.Status, &s.OfferID, &s.ExpiresAt, &s.NextChargeAt)
	if strings.TrimSpace(s.Status) == "" || body.HasAccess == nil {
		return Subscription{}, invalidResponse(status)
	}
	s.HasAccess = *body.HasAccess
	return s, nil
}

// Locations returns the location catalogue.
func (c *Client) Locations(ctx context.Context) ([]Location, error) {
	var body struct {
		Locations []Location `json:"locations"`
	}
	status, _, err := c.doRepeatable(ctx, http.MethodGet, "/v1/locations", nil, &body)
	if err != nil {
		return nil, err
	}
	if body.Locations == nil {
		return nil, invalidResponse(status)
	}
	for i := range body.Locations {
		l := &body.Locations[i]
		printable(&l.ID, &l.City, &l.CountryCode, &l.DisplayName)
		if strings.TrimSpace(l.ID) == "" {
			return nil, invalidResponse(status)
		}
		for j := range l.SupportedProtocols {
			printable(&l.SupportedProtocols[j])
		}
	}
	return body.Locations, nil
}

// Devices lists the account devices.
func (c *Client) Devices(ctx context.Context) (DeviceList, error) {
	var list DeviceList
	status, _, err := c.doRepeatable(ctx, http.MethodGet, "/v1/devices", nil, &list)
	if err != nil {
		return DeviceList{}, err
	}
	if status != http.StatusOK || list.Limit <= 0 || list.Devices == nil {
		return DeviceList{}, invalidResponse(status)
	}
	for i := range list.Devices {
		d := &list.Devices[i]
		printable(&d.DeviceID, &d.Name, &d.Kind, &d.CreatedAt)
		if strings.TrimSpace(d.DeviceID) == "" {
			return DeviceList{}, invalidResponse(status)
		}
		if l := d.Location; l != nil {
			printable(&l.ID, &l.DisplayName, &l.City, &l.CountryCode)
		}
		for i := range d.Profiles {
			printable(&d.Profiles[i].Protocol, &d.Profiles[i].Status)
		}
	}
	return list, nil
}

// RegisterDevice creates or updates the WireGuard device. The API finds
// the device by its WireGuard key, which belongs to one device only
// (device_exists): sending the same body again, as every connection of this
// computer does, returns that device and never takes a second place in the
// quota. A transient failure is therefore repeated.
func (c *Client) RegisterDevice(ctx context.Context, name, publicKey, locationID string, ipFamilies []string) (DeviceConfiguration, error) {
	body := map[string]any{"name": name, "public_key": publicKey, "location_id": locationID}
	if len(ipFamilies) > 0 {
		body["ip_families"] = ipFamilies
	}
	var cfg DeviceConfiguration
	status, _, err := c.doRepeatable(ctx, http.MethodPost, "/v1/devices", body, &cfg)
	if err != nil {
		return DeviceConfiguration{}, err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return DeviceConfiguration{}, invalidResponse(status)
	}
	return cfg, nil
}

// AttachWireGuardProfile creates or retrieves WireGuard at the device's
// current location. This route cannot rename, move or create a device, and
// it answers 200 with the same profile when the key is already attached: a
// transient failure is repeated.
func (c *Client) AttachWireGuardProfile(ctx context.Context, deviceID, publicKey string, ipFamilies []string) (DeviceConfiguration, error) {
	if !ValidDeviceID(deviceID) {
		return DeviceConfiguration{}, ErrInvalidDeviceID
	}
	body := map[string]any{"public_key": publicKey}
	if len(ipFamilies) > 0 {
		body["ip_families"] = ipFamilies
	}
	var cfg DeviceConfiguration
	status, _, err := c.doRepeatable(ctx, http.MethodPost, "/v1/devices/"+escape(deviceID)+"/profiles/wireguard", body, &cfg)
	if err != nil {
		return DeviceConfiguration{}, err
	}
	if (status != http.StatusOK && status != http.StatusCreated) || cfg.DeviceID != deviceID {
		return DeviceConfiguration{}, invalidResponse(status)
	}
	return cfg, nil
}

// deviceIDPattern is the form of the device identifiers the interface
// accepts.
var deviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// ValidDeviceID reports whether the API accepts id as a device identifier.
func ValidDeviceID(id string) bool { return deviceIDPattern.MatchString(id) }

// ErrInvalidDeviceID is returned, before any request, for a malformed
// device identifier.
var ErrInvalidDeviceID = errors.New("invalid device identifier: letters, digits, - and _ only")

// RevokeDevice removes a device of the account.
func (c *Client) RevokeDevice(ctx context.Context, deviceID string) error {
	if !ValidDeviceID(deviceID) {
		return ErrInvalidDeviceID
	}
	_, err := c.Do(ctx, http.MethodDelete, "/v1/devices/"+escape(deviceID), nil, nil)
	return err
}

// RevokeOpenVPNProfile releases the OpenVPN profile of a device.
func (c *Client) RevokeOpenVPNProfile(ctx context.Context, deviceID string) error {
	if !ValidDeviceID(deviceID) {
		return ErrInvalidDeviceID
	}
	status, _, err := c.doWithRenewal(ctx, http.MethodDelete, "/v1/devices/"+escape(deviceID)+"/profiles/openvpn", nil, nil)
	if err == nil && status != http.StatusNoContent {
		return invalidResponse(status)
	}
	return err
}

// RevokeAmneziaWGProfile releases the AmneziaWG profile of a device, and the
// device with it when it has no other profile. A profile already released is
// not an error.
func (c *Client) RevokeAmneziaWGProfile(ctx context.Context, deviceID string) error {
	if !ValidDeviceID(deviceID) {
		return ErrInvalidDeviceID
	}
	status, _, err := c.doRepeatable(ctx, http.MethodDelete, "/v1/devices/"+escape(deviceID)+"/profiles/amneziawg", nil, nil)
	if err == nil && status != http.StatusNoContent {
		return invalidResponse(status)
	}
	return err
}

// OpenVPNProfile creates (renew=false) or renews the OpenVPN profile.
func (c *Client) OpenVPNProfile(ctx context.Context, deviceID, csrPEM string, ipFamilies []string, renew bool) (OpenVPNActivation, error) {
	if !ValidDeviceID(deviceID) {
		return OpenVPNActivation{}, ErrInvalidDeviceID
	}
	path := "/v1/devices/" + escape(deviceID) + "/profiles/openvpn"
	if renew {
		path += "/renew"
	}
	body := map[string]any{"csr_pem": csrPEM}
	if len(ipFamilies) > 0 {
		body["ip_families"] = ipFamilies
	}
	var activation OpenVPNActivation
	status, _, err := c.doWithRenewal(ctx, http.MethodPost, path, body, &activation)
	if err != nil {
		return OpenVPNActivation{}, err
	}
	if status != http.StatusCreated || activation.DeviceID != deviceID || activation.Protocol != "openvpn" ||
		!activation.matchesFamilies(ipFamilies) {
		return OpenVPNActivation{}, invalidResponse(status)
	}
	return activation, nil
}

// Omitting the families lets the API replay an existing profile, including
// a legacy IPv4 profile. A dual-stack request must never silently downgrade.
func (a OpenVPNActivation) matchesFamilies(requested []string) bool {
	ipv4, err := netip.ParsePrefix(a.Address)
	if err != nil || !ipv4.Addr().Is4() {
		return false
	}
	if len(requested) != 0 && !slices.Equal(requested, a.IPFamilies) {
		return false
	}
	if a.IPFamilies == nil && a.Addresses == nil {
		return true
	}
	if len(a.Addresses) != len(a.IPFamilies) || len(a.Addresses) == 0 || a.Addresses[0] != a.Address {
		return false
	}
	if slices.Equal(a.IPFamilies, []string{"ipv4"}) {
		return true
	}
	if !slices.Equal(a.IPFamilies, []string{"ipv4", "ipv6"}) {
		return false
	}
	ipv6, err := netip.ParsePrefix(a.Addresses[1])
	return err == nil && ipv6.Addr().Is6() && !ipv6.Addr().Is4In6() && ipv6.Bits() == 128
}

// escape percent-encodes one path segment byte by byte (UTF-8), keeping only
// the unreserved characters of RFC 3986.
func escape(segment string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}
