// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/stealth"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// The Stealth transport of WireGuard.
//
// wireguard.connectStealth connects the same WireGuard tunnel as connect, but
// its endpoint is a loopback UDP port where an Xray engine (package stealth)
// listens: the engine wraps the packets in VLESS + REALITY, over raw TCP or
// XHTTP, to a stealth entry, which unwraps them to the WireGuard endpoint of
// the node (the endpoint of the arguments). An entry is the node itself or a
// relay: the API ranks the node first, and the attempts follow its order
// only, at every connection. The entries are tried in order, each with its
// raw transport, then its XHTTP one, each transport on the IPv4 address of
// the entry, then on its IPv6 address when this network routes IPv6, all on
// the same local port, until WireGuard completes a handshake and carries
// return traffic. The sockets of the engine carry the
// tunnel mark: the firewall (step 1) and routing rule 5260 send them out of
// the tunnel. Only WireGuard, whose packets carry the mark too, may send to
// the local port (firewall.Policy.StealthPort), and only the service may
// listen on it: a stealth.Reservation holds it from before the first engine
// until the tunnel stops, through every change of engine.

var (
	// errStealthExpired: validUntil of the entries is past. No tunnel is
	// started; the clients ask the API for new entries.
	errStealthExpired = &ipc.Error{Code: "stealth_entries_expired", Message: "The stealth entries have expired."}
	// errStealthFailed: no entry carried a working WireGuard tunnel.
	errStealthFailed = &ipc.Error{Code: "stealth_entries_failed", Message: "No stealth entry could be reached."}
)

// Limits of the stealth connections, variables for the tests.
var (
	// Each (entry, transport, address family) waits up to this long for a
	// handshake. WireGuard retries every 5 s.
	stealthAttemptBudget = handshakeTimeout
	// Up to three entries, two transports and two address families, with
	// room for a handshake, a stalled data path and a switch on each. The
	// interface waits six minutes including setup and failure checks.
	stealthOperationBudget = maxStealthEntries * 2 * 2 * (handshakeTimeout + initialTrafficTimeout + 2*time.Second)
	// stealthProbeInterval is how often an attempt looks for a handshake
	// and sends traffic into the tunnel, as waitHandshake does.
	stealthProbeInterval = 500 * time.Millisecond
	// stealthSwitchSettle is how long a change of engine waits, once the
	// engine of the failed attempt is stopped, before it reads the last
	// handshake: kernel WireGuard handles a handshake response on a work
	// queue, after the engine delivered it.
	stealthSwitchSettle = 100 * time.Millisecond
	// stealthNow is the clock validUntil is compared with.
	stealthNow         = time.Now
	stealthRouteSource = stealth.RouteSource
)

// Limits of the stealth arguments (wireguard.connectStealth).
const (
	maxStealthEntries    = 3
	maxStealthTransports = 8
	maxStealthEntryID    = 80
	// defaultStealthKeepalive is the WireGuard keepalive when the API gives
	// none: it keeps the UDP association of the entry (120 s) open.
	defaultStealthKeepalive = 25
)

// stealthArgs is the "stealth" object of wireguard.connectStealth. It is part
// of wgConnectArgs, so it is kept with them wherever they are: the
// reconnection cache, wireguard-last.json and resume.json. The uuid, public
// key and short id of the transports are credentials of the account.
type stealthArgs struct {
	Entries                []stealthEntryArgs `json:"entries"`
	PersistentKeepalive    int                `json:"persistentKeepalive"`
	MaxParallelConnections int                `json:"maxParallelConnections"`
	ValidUntil             string             `json:"validUntil"`
}

type stealthEntryArgs struct {
	EntryID     string `json:"entryId"`
	Address     string `json:"address"`
	AddressIPv6 string `json:"addressIpv6,omitempty"`
	Port        int    `json:"port"`
	// Transports are decoded one by one (plan): a transport type this
	// version does not know is skipped, whatever its fields.
	Transports []json.RawMessage `json:"transports"`
}

// stealthPlan is the validated form of stealthArgs.
type stealthPlan struct {
	// attempts are the (entry, transport) pairs in the order they are
	// tried.
	attempts       []stealth.Attempt
	keepalive      time.Duration
	maxConnections int
	validUntil     time.Time
}

// plan validates the arguments. An expired configuration is valid: expired
// tells the caller, which answers stealth_entries_expired.
func (a *stealthArgs) plan() (p stealthPlan, ok bool) {
	if a == nil || len(a.Entries) == 0 || len(a.Entries) > maxStealthEntries {
		return p, false
	}
	switch keepalive := a.PersistentKeepalive; {
	case keepalive == 0:
		p.keepalive = defaultStealthKeepalive * time.Second
	case keepalive >= 10 && keepalive <= 120:
		p.keepalive = time.Duration(keepalive) * time.Second
	default:
		return p, false
	}
	switch connections := a.MaxParallelConnections; {
	case connections == 0:
		p.maxConnections = stealth.DefaultMaxConnections
	case connections >= 1 && connections <= stealth.DefaultMaxConnections:
		p.maxConnections = connections
	default:
		return p, false
	}
	validUntil, err := time.Parse(time.RFC3339, a.ValidUntil)
	if err != nil {
		return p, false
	}
	p.validUntil = validUntil
	for _, entry := range a.Entries {
		attempts, ok := entry.attempts()
		if !ok {
			return stealthPlan{}, false
		}
		p.attempts = append(p.attempts, attempts...)
	}
	// Every transport may be of a type this version does not know.
	return p, len(p.attempts) > 0
}

// attempts validates one entry and returns its attempts: raw first, then
// XHTTP, one of each type per entry, each transport
// on the IPv4 address of the entry, then on its IPv6 address if it has one.
// An entry left without a known transport has none, which is not an error.
func (a stealthEntryArgs) attempts() ([]stealth.Attempt, bool) {
	if !validEntryID(a.EntryID) || a.Port < 1 || a.Port > 65535 {
		return nil, false
	}
	// The addresses of an entry are public literals, under the rule of the
	// WireGuard endpoint: an IPv4 one, and an optional IPv6 one. The node of
	// the endpoint may be the entry.
	address, err := netip.ParseAddr(a.Address)
	if err != nil || !address.Is4() || !publicEndpoint(address) {
		return nil, false
	}
	addresses := []netip.Addr{address}
	if a.AddressIPv6 != "" {
		v6, err := netip.ParseAddr(a.AddressIPv6)
		if err != nil || !v6.Is6() || v6.Is4In6() || !publicEndpoint(v6) {
			return nil, false
		}
		addresses = append(addresses, v6)
	}
	if len(a.Transports) == 0 || len(a.Transports) > maxStealthTransports {
		return nil, false
	}
	var known []stealth.Transport
	seen := make(map[string]bool)
	for _, raw := range a.Transports {
		var kind struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(raw, &kind) != nil {
			return nil, false
		}
		if !stealth.KnownTransport(kind.Type) {
			continue
		}
		if seen[kind.Type] {
			return nil, false
		}
		seen[kind.Type] = true
		var transport stealth.Transport
		if json.Unmarshal(raw, &transport) != nil {
			return nil, false
		}
		normalized, err := transport.Normalized()
		if err != nil {
			return nil, false
		}
		known = append(known, normalized)
	}
	var attempts []stealth.Attempt
	for _, kind := range stealth.Transports() {
		for _, transport := range known {
			if transport.Type != kind {
				continue
			}
			for _, address := range addresses {
				entry := stealth.Entry{ID: a.EntryID, Address: address, Port: uint16(a.Port), Transports: known}
				attempts = append(attempts, stealth.Attempt{Entry: entry, Transport: transport})
			}
		}
	}
	return attempts, true
}

// usable keeps the attempts whose address this network can use: the marked
// sockets of the engine have a route to it (an IPv6 address needs IPv6 on
// the physical network). When none has one, all are kept: the computer is
// likely offline, the attempts fail at once, and the failure tells it. The
// caller looks the routes up once no tunnel of the service is up.
func (p stealthPlan) usable(mark uint32) stealthPlan {
	routable := make(map[netip.AddrPort]bool)
	var kept, skipped []stealth.Attempt
	for _, attempt := range p.attempts {
		to := netip.AddrPortFrom(attempt.Entry.Address, attempt.Entry.Port)
		ok, seen := routable[to]
		if !seen {
			_, ok = stealthRouteSource(to, mark)
			routable[to] = ok
		}
		if ok {
			kept = append(kept, attempt)
		} else {
			skipped = append(skipped, attempt)
		}
	}
	if len(kept) == 0 {
		slog.Info("no route to any stealth entry: every attempt is kept")
		return p
	}
	for _, attempt := range skipped {
		slog.Info("stealth attempt skipped: no route to the entry", stealthAttemptAttrs(attempt)...)
	}
	p.attempts = kept
	return p
}

// entries returns the addresses the attempts connect to.
func (p stealthPlan) entries() []netip.AddrPort {
	var entries []netip.AddrPort
	for _, attempt := range p.attempts {
		if to := netip.AddrPortFrom(attempt.Entry.Address, attempt.Entry.Port); !slices.Contains(entries, to) {
			entries = append(entries, to)
		}
	}
	return entries
}

// stealthAttemptAttrs names an attempt in the log: its entry, transport and
// address family, never the address.
func stealthAttemptAttrs(attempt stealth.Attempt) []any {
	family := "ipv4"
	if attempt.Entry.Address.Is6() {
		family = "ipv6"
	}
	return []any{"entry", attempt.Entry.ID, "transport", attempt.Transport.Type, "family", family}
}

// validEntryID accepts the identifier of an entry (ent_… from the API): 1 to
// 80 letters, digits, "_" and "-". It reaches the clients and the log.
func validEntryID(id string) bool {
	if len(id) == 0 || len(id) > maxStealthEntryID {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// expired reports whether the entries may no longer be used.
func (p stealthPlan) expired(now time.Time) bool {
	return !now.Before(p.validUntil)
}

// renewEntries returns args with the entries of renewed when both are Stealth
// connections of the same account, device, server and endpoint and those of
// renewed expire later. args is not modified: other copies share its entries.
func renewEntries(account string, args wgConnectArgs, renewedAccount string, renewed wgConnectArgs) (wgConnectArgs, bool) {
	if args.Stealth == nil || renewed.Stealth == nil || account != renewedAccount || args.DeviceID != renewed.DeviceID ||
		args.ServerPublicKey != renewed.ServerPublicKey || args.Endpoint != renewed.Endpoint {
		return args, false
	}
	old, ok := args.Stealth.plan()
	latest, valid := renewed.Stealth.plan()
	if !ok || !valid || !old.validUntil.Before(latest.validUntil) {
		return args, false
	}
	args.Stealth = renewed.Stealth
	return args, true
}

// savedEntries returns args, which a replayed connection read before it had
// the engine lock, with the entries of wireguard-last.json when a renewal
// (updateStealthEntries) took the lock first: recording args as they are
// would put the older entries back. The engine lock is held; nothing is
// waited for.
func (e *Engine) savedEntries(uid uint32, account string, args wgConnectArgs) wgConnectArgs {
	var last lastWireGuard
	if args.Stealth == nil || e.vault.Known().ReadJSON(uid, lastWireGuardRecord, &last) != nil {
		return args
	}
	args, _ = renewEntries(account, args, last.AccountID, last.Args)
	return args
}

// updateStealthEntries is wireguard.updateStealthEntries: the window renewed
// the entries of a Stealth connection of caller. They replace the older ones
// wherever the service keeps them to connect without a client: the last
// configuration, the reconnection cache and the run in progress. Nothing else
// changes: the tunnel in place and an attempt in progress go on with the
// entries they started with, and the next attempt uses the new ones. The
// answer tells whether anything was renewed.
func (e *Engine) updateStealthEntries(ctx context.Context, caller ipc.Caller, raw json.RawMessage) (any, *ipc.Error) {
	var args struct {
		AccountID string `json:"accountId"`
		wgConnectArgs
	}
	if !decode(raw, &args) || !identity.ValidAccountID(args.AccountID) || args.DeviceID == "" || args.ServerPublicKey == "" || args.Endpoint == "" {
		return nil, errInvalidConfig
	}
	if plan, ok := args.Stealth.plan(); !ok || plan.expired(stealthNow()) {
		return nil, errInvalidConfig
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkContinuation(ctx); err != nil {
		return nil, err
	}
	renewed := false
	e.state.Lock()
	if cache := e.wgReconnect; cache != nil && cache.uid == caller.UID {
		if entries, ok := renewEntries(cache.account, cache.args, args.AccountID, args.wgConnectArgs); ok {
			latest := *cache
			latest.args = entries
			e.wgReconnect, renewed = &latest, true
		}
	}
	e.state.Unlock()
	e.bootMu.Lock()
	run := e.boot
	e.bootMu.Unlock()
	if run != nil && run.uid == caller.UID && run.renew(args.AccountID, args.wgConnectArgs) {
		e.keepResumeRecord(run)
		renewed = true
	}
	// The time of the last connection stays: a reconnection knows the record
	// by it, and the clock is checked against it.
	var last lastWireGuard
	switch err := e.vault.ReadJSON(caller.UID, lastWireGuardRecord, &last); {
	case errors.Is(err, vault.ErrNotFound):
	case err != nil:
		slog.Warn("Stealth entries of the last configuration not renewed", "error", err)
		return nil, errStorage
	default:
		entries, ok := renewEntries(last.AccountID, last.Args, args.AccountID, args.wgConnectArgs)
		if !ok {
			break
		}
		last.Args = entries
		if err := e.writeLastWireGuard(caller.UID, last); err != nil {
			slog.Warn("Stealth entries of the last configuration not renewed", "error", err)
			return nil, errStorage
		}
		renewed = true
	}
	return renewed, nil
}

// stealthEngine is a running engine of package stealth.
type stealthEngine interface {
	Close() error
	// DropStale closes the connections the address of this computer has
	// changed under, and returns their number.
	DropStale() int
}

// startStealth starts the engine of one attempt. A variable for the tests,
// which run without the engine.
var startStealth = func(ctx context.Context, cfg stealth.StartConfig) (stealthEngine, error) {
	engine, err := stealth.Start(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return engine, nil
}

// stealthListen reserves the loopback UDP port every engine of a connection
// listens on, and WireGuard sends to, until the reservation is closed. A
// variable for the tests.
var stealthListen = func() (netip.AddrPort, io.Closer, error) {
	reservation, err := stealth.ReservePort(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
	if err != nil {
		return netip.AddrPort{}, nil, err
	}
	return reservation.Addr(), reservation, nil
}

var (
	// errStealthPortLost: an engine could not listen on the local port of
	// the connection. WireGuard sends there: the tunnel stops at once
	// rather than leave its endpoint to a socket the service does not own.
	errStealthPortLost = errors.New("stealth engine: local port in use")
	// errStealthNoHandshake: no attempt carried a handshake.
	errStealthNoHandshake = errors.New("stealth engine: no handshake")
)

// stealthPortLost reports an engine start that failed because its local
// port is taken.
func stealthPortLost(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}

// stealthTunnel is the Stealth transport of the WireGuard tunnel, kept with
// it in the engine state and stopped with it (stopWireGuardLocked).
type stealthTunnel struct {
	// listen is the endpoint of WireGuard, on the loopback.
	listen netip.AddrPort
	// reservation holds listen from before the first engine until the
	// tunnel stops (stealthListen); nil in tests.
	reservation io.Closer
	// entries are the addresses the attempts connect to
	// (firewall.Policy.StealthEntries).
	entries []netip.AddrPort
	// engine runs the attempt below; nil between two attempts.
	engine    stealthEngine
	entryID   string
	transport string
}

// stealthResult is the answer of wireguard.connectStealth: which entry and
// transport carry the tunnel. No address, no credential.
type stealthResult struct {
	EntryID   string `json:"entryId"`
	Transport string `json:"transport"`
}

// handshakeWatch is how the attempts see the tunnel: last returns the time of
// its last handshake (zero without one), probe sends traffic into it,
// confirm waits for IP traffic and restart discards a stalled session.
type handshakeWatch struct {
	last    func() time.Time
	probe   func()
	confirm func(context.Context) (bool, error)
	restart func() error
}

// stealthTry is the engine of one attempt.
type stealthTry struct {
	attempt stealth.Attempt
	// before is the last handshake when the attempt began, read once the
	// engine of the previous attempt was stopped: only a newer one counts
	// for it.
	before time.Time
	// connected is set once a connection to the entry succeeded; failed is
	// signalled by every failed one.
	connected atomic.Bool
	failed    chan struct{}
}

// startStealthLocked starts the engine of attempt on base.Listen and records
// it in the stealth state of the tunnel, after closing the engine of the
// previous attempt.
func (e *Engine) startStealthLocked(ctx context.Context, base stealth.StartConfig, attempt stealth.Attempt, before time.Time) (*stealthTry, error) {
	e.closeStealthEngineLocked()
	try := &stealthTry{attempt: attempt, before: before, failed: make(chan struct{}, 1)}
	cfg := base
	cfg.Attempt = attempt
	// Called on a goroutine of the engine: it never blocks.
	cfg.OnDial = func(err error) {
		if err == nil {
			try.connected.Store(true)
			return
		}
		select {
		case try.failed <- struct{}{}:
		default:
		}
	}
	engine, err := startStealth(ctx, cfg)
	if err != nil {
		return nil, err
	}
	e.state.Lock()
	if e.wgStealth != nil {
		e.wgStealth.engine = engine
		e.wgStealth.entryID = attempt.Entry.ID
		e.wgStealth.transport = attempt.Transport.Type
	}
	e.state.Unlock()
	return try, nil
}

// closeStealthEngineLocked stops the engine of the current attempt, if any.
func (e *Engine) closeStealthEngineLocked() {
	e.state.Lock()
	var engine stealthEngine
	if e.wgStealth != nil {
		engine = e.wgStealth.engine
		e.wgStealth.engine = nil
	}
	e.state.Unlock()
	if engine != nil {
		if err := engine.Close(); err != nil {
			slog.Warn("stealth engine not stopped cleanly", "error", err)
		}
	}
}

// handshake reports a handshake of the tunnel newer than the start of try.
func (try *stealthTry) handshake(w handshakeWatch) bool {
	last := w.last()
	return !last.IsZero() && !last.Equal(try.before)
}

// stopStealthLocked stops the Stealth transport of the tunnel, then frees
// its local port: the caller stopped WireGuard before.
func (e *Engine) stopStealthLocked() {
	e.closeStealthEngineLocked()
	e.state.Lock()
	var reservation io.Closer
	if e.wgStealth != nil {
		reservation = e.wgStealth.reservation
	}
	e.wgStealth = nil
	e.state.Unlock()
	if reservation != nil {
		if err := reservation.Close(); err != nil {
			slog.Warn("stealth port not released cleanly", "error", err)
		}
	}
}

// runStealthAttemptsLocked tries the attempts of plan in order until one
// carries a working WireGuard session, and returns it. first is the engine of the
// first attempt when it already runs (nil otherwise). Each attempt has
// stealthAttemptBudget, cut short when its connection to the entry fails
// before any succeeded; all of them stealthOperationBudget. The error is
// errStealthNoHandshake when no attempt carried return data, errStealthPortLost
// when an engine could not listen on the local port: the caller then stops
// the tunnel, whose engine of the last attempt may still run.
func (e *Engine) runStealthAttemptsLocked(ctx context.Context, plan stealthPlan, base stealth.StartConfig, first *stealthTry, w handshakeWatch) (stealth.Attempt, error) {
	deadline := time.Now().Add(stealthOperationBudget)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	// A handshake may be observed while the engine is stopping. Confirm
	// the data path in both cases and never credit a stalled attempt's
	// handshake to the next transport.
	stalled := false
	// failed is the attempt that ran last and saw no handshake.
	var failed *stealthTry
	for i, attempt := range plan.attempts {
		if ctx.Err() != nil || time.Until(deadline) <= 0 {
			break
		}
		if plan.expired(stealthNow()) {
			return stealth.Attempt{}, errStealthExpired
		}
		try := first
		if i > 0 || try == nil {
			// The engine of the failed attempt stops before the start of this
			// one is read: a handshake it carried until then is its own, and
			// never one of this attempt.
			e.closeStealthEngineLocked()
			if failed != nil {
				settle := min(stealthSwitchSettle, time.Until(deadline))
				if !sleepContext(ctx, settle) || time.Until(deadline) <= 0 {
					break
				}
				if failed.handshake(w) {
					// Its response came while the engine stopped: that attempt
					// reached the node, and runs again.
					if plan.expired(stealthNow()) {
						return stealth.Attempt{}, errStealthExpired
					}
					restarted, err := e.startStealthLocked(ctx, base, failed.attempt, failed.before)
					if err == nil {
						slog.Info("stealth attempt carried a handshake while it stopped", stealthAttemptAttrs(failed.attempt)...)
						if ok, err := w.confirm(ctx); err != nil {
							return stealth.Attempt{}, err
						} else if ok {
							return restarted.attempt, nil
						}
					} else if stealthPortLost(err) {
						slog.Error("stealth engine cannot listen on its local port", "error", err)
						return stealth.Attempt{}, errStealthPortLost
					} else {
						slog.Warn("stealth attempt failed: engine not restarted", append(stealthAttemptAttrs(failed.attempt), "error", err)...)
					}
					stalled = true
				}
			}
			failed = nil
			if ctx.Err() != nil || time.Until(deadline) <= 0 {
				break
			}
			if plan.expired(stealthNow()) {
				return stealth.Attempt{}, errStealthExpired
			}
			var err error
			if try, err = e.startStealthLocked(ctx, base, attempt, w.last()); err != nil {
				if stealthPortLost(err) {
					slog.Error("stealth engine cannot listen on its local port", "error", err)
					return stealth.Attempt{}, errStealthPortLost
				}
				slog.Warn("stealth attempt failed: engine not started", append(stealthAttemptAttrs(attempt), "error", err)...)
				continue
			}
			if stalled {
				if err := w.restart(); err != nil {
					return stealth.Attempt{}, err
				}
				stalled = false
			}
		}
		// Closing, settling and starting the engine cost time as well.
		left := time.Until(deadline)
		if ctx.Err() != nil || left <= 0 {
			break
		}
		if waitStealthHandshake(ctx, try, min(stealthAttemptBudget, left), w) {
			if ok, err := w.confirm(ctx); err != nil {
				return stealth.Attempt{}, err
			} else if ok {
				return attempt, nil
			}
			slog.Info("stealth attempt stalled after handshake", stealthAttemptAttrs(attempt)...)
			stalled = true
			continue
		}
		failed = try
	}
	return stealth.Attempt{}, errStealthNoHandshake
}

// sleepContext waits for d, or less when ctx ends: it reports whether d
// passed.
func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// waitStealthHandshake sends traffic into the tunnel until a handshake newer
// than the start of try, for at most budget. A failed connection to the entry
// ends the wait at once unless one succeeded: the entry is unreachable from
// this network (refused, or no answer within the connect timeout of the
// engine), and the next attempt need not wait. The handshake is read again
// when the wait ends: one completed since the last look counts.
func waitStealthHandshake(ctx context.Context, try *stealthTry, budget time.Duration, w handshakeWatch) bool {
	timer := time.NewTimer(budget)
	defer timer.Stop()
	ticker := time.NewTicker(stealthProbeInterval)
	defer ticker.Stop()
	attrs := stealthAttemptAttrs(try.attempt)
	for {
		if try.handshake(w) {
			return true
		}
		w.probe()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			if try.handshake(w) {
				return true
			}
			slog.Info("stealth attempt failed: no handshake", attrs...)
			return false
		case <-try.failed:
			// Not the error itself: it names the address of the entry.
			if !try.connected.Load() {
				if try.handshake(w) {
					return true
				}
				slog.Info("stealth attempt failed: the entry cannot be reached", attrs...)
				return false
			}
		case <-ticker.C:
		}
	}
}

// stealthFailure is the error of a stealth connection of uid whose attempts
// all failed, once it is back in its prepared phase: the order of
// handshakeFailure (captive_portal_suspected, then clock_unsynchronized),
// then network_unavailable when this computer is offline, else
// stealth_entries_failed.
func (e *Engine) stealthFailure(ctx context.Context, uid uint32) *ipc.Error {
	return e.handshakeFailure(ctx, uid, errStealthFailed)
}

// tunnelTransport is wireguard.tunnelTransport: whether the WireGuard tunnel
// goes through the Stealth engine, with its entry and transport, or runs on
// the AmneziaWG engine ("amneziawg": true). Any account may ask: it holds no
// address and no credential.
func (e *Engine) tunnelTransport() map[string]any {
	e.state.RLock()
	defer e.state.RUnlock()
	if e.wgTunnel != nil && e.wgAmnezia {
		return map[string]any{"stealth": false, "amneziawg": true}
	}
	if e.wgTunnel == nil || e.wgStealth == nil {
		return map[string]any{"stealth": false}
	}
	return map[string]any{"stealth": true, "entryId": e.wgStealth.entryID, "transport": e.wgStealth.transport}
}

// stealthHello is the stealth object of system.hello: the engine the clients
// ask the API entries for. A client that does not find it does not offer
// Stealth.
func stealthHello() map[string]any {
	return map[string]any{"engine": "xray-core", "version": stealth.Version(), "transports": stealth.Transports()}
}
