// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/api"
)

// The command line follows the session renewal contract of the interface
// (lib/core/session_renewal.dart) on the same stored record, so that either
// one renews the session the other uses:
//
//   - an access token that expires within five minutes, or that the API has
//     just refused, is renewed with the refresh token;
//   - the request is stored with its route, presented token and request ID
//     before it is sent and, until it is answered, only that same request is
//     sent again: a refresh token a rotation may have retired is never
//     presented with a new request ID, which the server would treat as a
//     replay and answer by revoking the session;
//   - the answer replaces the token pair and drops the request in one write.
//
// The command never converts a classic session (the interface does it when
// it opens), but it completes a conversion the interface left pending.
//
// The store has no compare-and-swap. After storing its request, the command
// reads the record again and adopts a request another client stored in the
// meantime for the same refresh token, so two clients renewing at the same
// moment send one request ID. Two writes interleaved within one store round
// trip can still send two; the interface has the same limit between its own
// instances.

// apiBaseURL is the API the command calls (replaced by tests).
var apiBaseURL = api.BaseURL

// renewalMargin: an access token that expires within it is renewed first.
const renewalMargin = 5 * time.Minute

// Waits between the attempts of one request without a usable Retry-After.
var renewalDelays = []time.Duration{time.Second, 3 * time.Second}

// renewalLongestWait: a longer Retry-After leaves the request stored, to be
// sent again by a later command.
const renewalLongestWait = 30 * time.Second

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// isAPIToken reports the form of the API's access tokens (32 bytes in
// base64url). A stored token of another form is a classic session the
// interface neither converts nor renews, and neither does the command.
func isAPIToken(value string) bool { return requestIDPattern.MatchString(value) }

// pendingRequest is a conversion (Upgrade) or renewal that may have reached
// the server without its answer.
type pendingRequest struct {
	Upgrade   bool
	Token     string
	RequestID string
}

// renewableSession mirrors RenewableSession of the interface. Tokens is nil
// only while the first conversion is pending, when the classic token is
// still the access token.
type renewableSession struct {
	Tokens  *api.SessionTokens
	Pending *pendingRequest
}

func (s renewableSession) accessToken() string {
	if s.Tokens != nil {
		return s.Tokens.AccessToken
	}
	return s.Pending.Token
}

// sessionDateLayout is how the interface writes the instants (Dart
// toIso8601String in UTC).
const sessionDateLayout = "2006-01-02T15:04:05.000Z"

func (s renewableSession) encode() (string, error) {
	record := map[string]any{"version": 1}
	if t := s.Tokens; t != nil {
		record["access_token"] = t.AccessToken
		record["expires_at"] = t.ExpiresAt.UTC().Format(sessionDateLayout)
		record["refresh_token"] = t.RefreshToken
		record["refresh_expires_at"] = t.RefreshExpiresAt.UTC().Format(sessionDateLayout)
	}
	if p := s.Pending; p != nil {
		route := "refresh"
		if p.Upgrade {
			route = "upgrade"
		}
		record["pending"] = map[string]string{"route": route, "token": p.Token, "request_id": p.RequestID}
	}
	data, err := json.Marshal(record)
	return string(data), err
}

// decodeRenewable applies the checks of RenewableSession.decode.
func decodeRenewable(raw string) (renewableSession, bool) {
	var record map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &record) != nil {
		return renewableSession{}, false
	}
	var version float64
	if json.Unmarshal(record["version"], &version) != nil || version != 1 {
		return renewableSession{}, false
	}
	var session renewableSession
	if stored, ok := record["pending"]; ok && string(stored) != "null" {
		var p struct {
			Route     *string `json:"route"`
			Token     *string `json:"token"`
			RequestID *string `json:"request_id"`
		}
		if json.Unmarshal(stored, &p) != nil || p.Route == nil || p.Token == nil || p.RequestID == nil {
			return renewableSession{}, false
		}
		pending := &pendingRequest{Token: *p.Token, RequestID: *p.RequestID}
		switch *p.Route {
		case "upgrade":
			pending.Upgrade = true
		case "refresh":
		default:
			return renewableSession{}, false
		}
		if !api.IsSessionToken(pending.Token) || !requestIDPattern.MatchString(pending.RequestID) {
			return renewableSession{}, false
		}
		session.Pending = pending
	}
	if _, ok := record["access_token"]; ok {
		var fields struct {
			AccessToken      string `json:"access_token"`
			ExpiresAt        string `json:"expires_at"`
			RefreshToken     string `json:"refresh_token"`
			RefreshExpiresAt string `json:"refresh_expires_at"`
		}
		if json.Unmarshal([]byte(raw), &fields) != nil {
			return renewableSession{}, false
		}
		tokens, ok := api.ParseSessionTokens(fields.AccessToken, fields.ExpiresAt, fields.RefreshToken, fields.RefreshExpiresAt)
		if !ok {
			return renewableSession{}, false
		}
		session.Tokens = &tokens
	}
	if session.Tokens == nil && (session.Pending == nil || !session.Pending.Upgrade) {
		return renewableSession{}, false
	}
	return session, true
}

// sessionRenewal is the state of the renewal for one command run.
type sessionRenewal struct {
	now    func() time.Time
	wait   func(ctx context.Context, d time.Duration) error
	random io.Reader
	// A presented token the server refused in this run.
	refused string
	// The access token of a pair this run received that the clock already
	// called due on arrival: a clock ahead of the server's, or a lifetime
	// within the margin. The clock does not renew it again in this run; the
	// API's refusal does.
	clockAhead string
	// The failure that stopped the requests of this run: a later use in the
	// same run does not send the stored request again.
	unavailable error
}

func (a *App) renewal() *sessionRenewal {
	if a.sessions == nil {
		a.sessions = &sessionRenewal{now: time.Now, wait: sleep, random: rand.Reader}
	}
	return a.sessions
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// due applies the clock to tokens, except to the pair it already called due
// when this run received it: every use would otherwise rotate again, each
// rotation retiring a token that the interface may still be using.
func (r *sessionRenewal) due(tokens *api.SessionTokens) bool {
	return tokens.AccessToken != r.clockAhead && r.dueByClock(tokens.ExpiresAt)
}

func (r *sessionRenewal) dueByClock(expiresAt time.Time) bool {
	return !r.now().Before(expiresAt.Add(-renewalMargin))
}

func (r *sessionRenewal) requestID() (string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(r.random, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// readRenewable returns the stored renewable session. An unreadable record
// counts as none: the classic session is used, as before this contract.
func (a *App) readRenewable(ctx context.Context) (renewableSession, bool, error) {
	raw, ok, err := a.readKey(ctx, "renewable_session")
	if err != nil || !ok {
		return renewableSession{}, false, err
	}
	session, valid := decodeRenewable(raw)
	return session, valid, nil
}

func (a *App) writeRenewable(ctx context.Context, session renewableSession) error {
	encoded, err := session.encode()
	if err != nil {
		return err
	}
	return a.writeKey(ctx, "renewable_session", encoded)
}

func (a *App) classicToken(ctx context.Context) (string, error) {
	token, ok, err := a.readKey(ctx, "access_token")
	if err != nil {
		return "", err
	}
	if !ok || token == "" {
		return "", errNotLoggedIn
	}
	return token, nil
}

type renewalAnswer int

const (
	answerRenewed renewalAnswer = iota
	answerRefused
	answerUpgradeConflict
	answerUpgradeUnknown
	answerUnavailable
)

// send presents pending, retrying a failure that may or may not have been
// committed with the same request.
func (r *sessionRenewal) send(ctx context.Context, client *api.Client, pending pendingRequest) (renewalAnswer, api.SessionTokens, error) {
	if r.unavailable != nil {
		return answerUnavailable, api.SessionTokens{}, r.unavailable
	}
	for attempt := 0; ; attempt++ {
		tokens, err := client.RotateSession(ctx, pending.Upgrade, pending.Token, pending.RequestID)
		if err == nil {
			return answerRenewed, tokens, nil
		}
		var retryAfter time.Duration
		var apiErr *api.Error
		if errors.As(err, &apiErr) {
			switch {
			case api.IsUnauthorized(err):
				return answerRefused, api.SessionTokens{}, nil
			case pending.Upgrade && apiErr.Status == 404:
				return answerUpgradeUnknown, api.SessionTokens{}, nil
			case pending.Upgrade && apiErr.Status == 409 && apiErr.Code == "session_upgrade_conflict":
				return answerUpgradeConflict, api.SessionTokens{}, nil
			}
			// 409 session_transition, 429, 5xx or an invalid answer.
			retryAfter = apiErr.RetryAfter
		}
		delay := retryAfter
		if delay <= 0 {
			delay = renewalDelays[min(attempt, len(renewalDelays)-1)]
		}
		if attempt == len(renewalDelays) || delay > renewalLongestWait || ctx.Err() != nil {
			r.unavailable = err
			return answerUnavailable, api.SessionTokens{}, err
		}
		if r.wait(ctx, delay) != nil {
			r.unavailable = err
			return answerUnavailable, api.SessionTokens{}, err
		}
	}
}

// settleSession answers a stored pending request and renews the access when
// it is due or, with expired, when the API has just refused that token while
// it is still the stored one. It returns the access token to use and the
// failure, if any, that left the stored session as it was.
func (a *App) settleSession(ctx context.Context, expired string) (string, error) {
	r := a.renewal()
	session, ok, err := a.readRenewable(ctx)
	if err != nil {
		return "", err
	}
	if !ok {
		// A classic session: the command never converts it.
		return a.classicToken(ctx)
	}
	client, err := a.apiClient(ctx, false)
	if err != nil {
		return "", err
	}
	// A pending request found in storage may restore an access that has
	// expired since: then, and only then, one new request follows at once.
	rotations := 1
	if session.Pending != nil {
		rotations = 2
	}
	var failure error
rotate:
	for rotation := 0; rotation < rotations && ok; rotation++ {
		pending := session.Pending
		// A request found in storage may have been committed long ago: only
		// the answer to one made now dates the pair it carries.
		fresh := pending == nil
		if pending == nil {
			tokens := session.Tokens
			refused := rotation == 0 && tokens.AccessToken == expired
			if (!r.due(tokens) && !refused) || tokens.RefreshToken == r.refused {
				break
			}
			id, err := r.requestID()
			if err != nil {
				failure = err
				break
			}
			next := renewableSession{Tokens: tokens, Pending: &pendingRequest{Token: tokens.RefreshToken, RequestID: id}}
			// Stored before it is sent: the server may commit it and its
			// answer be lost, and only this same request can then recover
			// the result. Unstored, it is not sent.
			if err := a.writeRenewable(ctx, next); err != nil {
				failure = err
				break
			}
			latest, latestOK, err := a.readRenewable(ctx)
			if err != nil {
				failure = err
				break
			}
			switch {
			case latestOK && latest.Pending != nil && latest.Pending.RequestID == id:
				session = next
			case latestOK && latest.Pending != nil && latest.Pending.Token == tokens.RefreshToken:
				// Another client stored its request for the same token
				// meanwhile: that request is the one sent.
				session = latest
			default:
				// Answered or replaced meanwhile: nothing is sent.
				session, ok = latest, latestOK
				continue
			}
			pending = session.Pending
		} else if pending.Token == r.refused {
			break
		}
		answer, renewed, err := r.send(ctx, client, *pending)
		switch answer {
		case answerRenewed:
			session = renewableSession{Tokens: &renewed}
			r.clockAhead = ""
			if fresh && r.dueByClock(renewed.ExpiresAt) {
				// Just issued, and already due by this clock.
				r.clockAhead = renewed.AccessToken
			}
			// One replacement stores the pair and drops the answered request.
			if err := a.writeRenewable(ctx, session); err != nil {
				failure = err
				break rotate
			}
		case answerRefused, answerUpgradeConflict:
			// Another client may have stored a newer result meanwhile.
			latest, latestOK, err := a.readRenewable(ctx)
			if err != nil {
				failure = err
				break rotate
			}
			if latestOK && latest.Pending == nil && latest.accessToken() != session.accessToken() {
				session = latest
				continue
			}
			if answer == answerRefused {
				// Sign-in again follows from the refusal of the account call.
				r.refused = pending.Token
				break rotate
			}
			if err := a.deleteKey(ctx, "renewable_session"); err != nil {
				failure = err
				break rotate
			}
			ok = false
		case answerUpgradeUnknown:
			// The server does not know the contract yet: back to the classic
			// session, whose token stays stored.
			if err := a.deleteKey(ctx, "renewable_session"); err != nil {
				failure = err
				break rotate
			}
			ok = false
		default:
			// The request stays stored, to be sent again as it is.
			failure = err
			break rotate
		}
	}
	if ok {
		return session.accessToken(), failure
	}
	token, err := a.classicToken(ctx)
	if failure == nil {
		failure = err
	}
	return token, failure
}

// renewalFailure is a temporary failure to renew the session. Its cause is
// named by transportCause: for a refused certificate a fixed sentence, never
// the text of the error, which quotes what the server presented.
func renewalFailure(err error) error {
	return fmt.Errorf("the session could not be renewed now (%s); it is kept, try again later", transportCause(err))
}

// renewAfterUnauthorized is the api.Client Renew hook: after the API refused
// rejected, the token for a single retry when the stored session was renewed
// meanwhile or renewing it now succeeds. A temporary renewal failure is
// returned instead of the refusal, so that the user is not sent to sign in
// again (which would discard a session that is still renewable).
func (a *App) renewAfterUnauthorized(ctx context.Context, rejected string) (string, error) {
	if !isAPIToken(rejected) {
		return "", nil
	}
	token, err := a.settleSession(ctx, rejected)
	if errors.Is(err, errNotLoggedIn) {
		return "", nil
	}
	if err != nil {
		return "", renewalFailure(err)
	}
	if token != "" && token != rejected {
		return token, nil
	}
	return "", nil
}

// endRenewableSession ends the stored renewable session on the server with
// its refresh token, as SessionRenewal.signOut does in the interface. ended
// is false when there is nothing to end: no renewable session, or a classic
// one, which only exists locally.
func (a *App) endRenewableSession(ctx context.Context) (ended bool, err error) {
	session, ok, err := a.readRenewable(ctx)
	if err != nil || !ok || session.Tokens == nil || !isAPIToken(session.accessToken()) {
		return false, err
	}
	client, err := a.apiClient(ctx, false)
	if err != nil {
		return true, err
	}
	return true, client.Logout(ctx, session.Tokens.RefreshToken)
}
