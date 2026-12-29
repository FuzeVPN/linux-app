// SPDX-License-Identifier: MPL-2.0

package engine

// AmneziaWG direct (contract docs/amneziawg-api.md of the control plane).
//
// AmneziaWG is a tunnel of the WireGuard channel, like Stealth: one peer,
// the same addresses, routes, DNS and handshake checks, the same protection
// owner (WireGuard) and the same interface name, so that disconnecting,
// suspending, reconnecting and the ownership rules apply unchanged. What
// differs is the engine (amneziawg-go, embedded, userspace only), its key
// pair (a vault record of its own, amneziawg.json, never the WireGuard one)
// and the obfuscation parameters of the profile, which the clients receive
// from the API and pass under the "amneziawg" object of
// wireguard.connectAmneziaWG.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/identity"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

const (
	// The MTU of the tunnel interface: the server imposes 1280, and above
	// 1420 an IPv4 path of 1500 bytes no longer holds the paddings.
	amneziaMinMTU = 1280
	amneziaMaxMTU = 1420
	// Header protection takes its nonce from the paddings, which must then
	// be at least 12 bytes long (the engine refuses less). The server
	// imposes 16.
	amneziaMinPadding = 12
	amneziaMaxPadding = 128
	// A full packet of the tunnel leaves as MTU + S4 + 60 bytes over IPv4
	// (IPv4 20, UDP 8, WireGuard transport header and tag 32). The two
	// bounds above do not keep it inside a path of 1500 bytes on their own
	// (1420 + 128 + 60): plan checks the sum, so a profile never makes the
	// engine fragment what it sends. At the MTU the server imposes, every
	// padding fits.
	amneziaTransportOverhead = 60
	amneziaPathMTU           = 1500
)

// amneziaArgs is the "amneziawg" object of wireguard.connectAmneziaWG. It
// is part of the WireGuard arguments, so the reconnection cache,
// wireguard-last.json (vault of the account, root, 0600) and resume.json
// (0600) keep it with them, as the contract asks of the profile: the header
// protection key is a secret shared by the profiles of the node. It is
// never logged.
type amneziaArgs struct {
	ProtocolVersion     string          `json:"protocolVersion"`
	MTU                 int             `json:"mtu,omitempty"`
	PersistentKeepalive int             `json:"persistentKeepalive,omitempty"`
	Parameters          json.RawMessage `json:"parameters"`
}

// amneziaParameterNames are the parameters of a profile, with the names of
// the AmneziaWG format the API uses. Every one is required, and a parameter
// this version does not know refuses the profile: the contract asks the
// client to refuse parameters it does not understand rather than connect
// without them. Names are compared exactly (encoding/json alone would take
// "s1" for "S1").
var amneziaParameterNames = []string{
	"S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4",
	"HeaderProtectionKey", "RandomTrailers", "DisableCookies",
}

// amneziaPlan is the validated AmneziaWG part of a connection.
type amneziaPlan struct {
	params    wg.AmneziaParams
	mtu       int
	keepalive time.Duration
}

// headerRange is a message type of the profile: a value or a range.
type headerRange struct{ lo, hi uint64 }

func (r headerRange) overlaps(o headerRange) bool { return r.lo <= o.hi && o.lo <= r.hi }

// parseHeaderRange reads "a" or "a-b" (decimal, without sign, spaces or
// leading zeros, 1 <= a <= b < 2^32) and returns its canonical text.
func parseHeaderRange(value string) (headerRange, string, bool) {
	number := func(text string) (uint64, bool) {
		if text == "" || len(text) > 10 || (len(text) > 1 && text[0] == '0') {
			return 0, false
		}
		for _, c := range text {
			if c < '0' || c > '9' {
				return 0, false
			}
		}
		n, err := strconv.ParseUint(text, 10, 32)
		return n, err == nil && n >= 1
	}
	loText, hiText, isRange := strings.Cut(value, "-")
	lo, ok := number(loText)
	if !ok {
		return headerRange{}, "", false
	}
	hi := lo
	if isRange {
		if hi, ok = number(hiText); !ok || hi < lo {
			return headerRange{}, "", false
		}
	}
	if hi == lo {
		return headerRange{lo, hi}, strconv.FormatUint(lo, 10), true
	}
	return headerRange{lo, hi}, strconv.FormatUint(lo, 10) + "-" + strconv.FormatUint(hi, 10), true
}

// amneziaInvalid logs which field of an AmneziaWG configuration was refused,
// never its value, and returns the refusal.
func amneziaInvalid(field string) (amneziaPlan, bool) {
	slog.Warn("AmneziaWG configuration refused", "field", field)
	return amneziaPlan{}, false
}

// plan validates a. The tunnel part (addresses, endpoint, routes) is
// validated by wgConnectArgs.plan; this one adds what AmneziaWG requires of
// it (amneziaTunnelPlan).
func (a *amneziaArgs) plan() (amneziaPlan, bool) {
	if !slices.Contains(wg.AmneziaProtocolVersions, a.ProtocolVersion) {
		return amneziaInvalid("protocolVersion")
	}
	p := amneziaPlan{mtu: a.MTU, keepalive: 25 * time.Second}
	if p.mtu == 0 {
		p.mtu = amneziaMinMTU
	}
	if p.mtu < amneziaMinMTU || p.mtu > amneziaMaxMTU {
		return amneziaInvalid("mtu")
	}
	switch k := a.PersistentKeepalive; {
	case k == 0:
	case k >= 10 && k <= 120:
		p.keepalive = time.Duration(k) * time.Second
	default:
		return amneziaInvalid("persistentKeepalive")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(a.Parameters, &fields) != nil || fields == nil {
		return amneziaInvalid("parameters")
	}
	for name := range fields {
		if !slices.Contains(amneziaParameterNames, name) {
			return amneziaInvalid("parameters")
		}
	}
	// field decodes the parameter name into out, with its JSON type: a
	// number for a padding, a string for a message type or the key, a
	// boolean for a switch. null is no value: encoding/json would decode
	// it into anything without an error, and a switch would read false.
	field := func(name string, out any) bool {
		raw, ok := fields[name]
		return ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) && json.Unmarshal(raw, out) == nil
	}
	for i := range p.params.S {
		name := "S" + strconv.Itoa(i+1)
		var s int
		if !field(name, &s) || s < amneziaMinPadding || s > amneziaMaxPadding {
			return amneziaInvalid(name)
		}
		p.params.S[i] = uint16(s)
	}
	// S4 pads every transport packet (amneziaTransportOverhead).
	if p.mtu+int(p.params.S[3])+amneziaTransportOverhead > amneziaPathMTU {
		return amneziaInvalid("S4")
	}
	var ranges []headerRange
	for i := range p.params.H {
		name := "H" + strconv.Itoa(i+1)
		var h string
		if !field(name, &h) {
			return amneziaInvalid(name)
		}
		r, canonical, ok := parseHeaderRange(h)
		// The engine refuses message types that overlap.
		if !ok || slices.ContainsFunc(ranges, r.overlaps) {
			return amneziaInvalid(name)
		}
		ranges = append(ranges, r)
		p.params.H[i] = canonical
	}
	var encoded string
	if !field("HeaderProtectionKey", &encoded) {
		return amneziaInvalid("HeaderProtectionKey")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
		return amneziaInvalid("HeaderProtectionKey")
	}
	copy(p.params.HeaderProtectionKey[:], key)
	if !field("RandomTrailers", &p.params.RandomTrailers) {
		return amneziaInvalid("RandomTrailers")
	}
	if !field("DisableCookies", &p.params.DisableCookies) {
		return amneziaInvalid("DisableCookies")
	}
	return p, true
}

// amneziaTunnelPlan checks what AmneziaWG asks of the tunnel part of a
// connection: the endpoint is the IPv4 literal of the node, which the
// clients contact directly, and the profile is IPv4 or dual stack. An IPv4
// profile carries IPv4 only (IPv6 stays blocked by the protection, the
// tunnel not carrying it); a dual-stack one adds an IPv6 address and IPv6
// routes, both or neither, so a half IPv6 profile never connects.
func amneziaTunnelPlan(plan wgPlan) bool {
	endpoint, err := netip.ParseAddr(plan.host)
	if err != nil || !endpoint.Is4() {
		slog.Warn("AmneziaWG configuration refused", "field", "endpoint")
		return false
	}
	has := func(list []netip.Prefix, v6 bool) bool {
		for _, prefix := range list {
			if prefix.Addr().Is6() == v6 {
				return true
			}
		}
		return false
	}
	if !has(plan.addresses, false) || !has(plan.allowed, false) ||
		has(plan.addresses, true) != has(plan.allowed, true) {
		slog.Warn("AmneziaWG configuration refused", "field", "ipFamilies")
		return false
	}
	return true
}

// idsFor returns the identity store of the tunnel args describe: the
// AmneziaWG key pair for an AmneziaWG tunnel, the WireGuard one otherwise.
func (e *Engine) idsFor(args wgConnectArgs) identity.WireGuardStore {
	if args.AmneziaWG != nil {
		return e.awgIDs
	}
	return e.wgIDs
}

// amneziaWGIdentity serves the identity methods of AmneziaWG. Like the
// WireGuard ones, the private key never leaves the service: the clients only
// receive the public key they enroll with the API.
//
//   - getOrCreateAmneziaWGPublicKey creates the pair when it is missing or
//     damaged and refuses one bound to another FuzeVPN account (the WireGuard
//     prepareIdentityForAccount, which the clients call first, removes it,
//     whichever account the WireGuard pair is bound to);
//   - recreateAmneziaWGIdentity replaces it (a revoked key is never enrolled
//     again) and returns the new public key.
func (e *Engine) amneziaWGIdentity(ctx context.Context, caller ipc.Caller, method, account string) (any, *ipc.Error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkContinuation(ctx); err != nil {
		return nil, err
	}
	current, err := e.awgIDs.Load(caller.UID)
	if errors.Is(err, vault.ErrAccountUnverified) {
		slog.Warn("AmneziaWG identity unavailable", "error", err)
		return nil, errStorage
	}
	exists := err == nil
	damaged := err != nil && !errors.Is(err, vault.ErrNotFound)
	replace := func() (identity.WireGuardIdentity, *ipc.Error) {
		e.forgetAmneziaWGLocked(ctx, caller.UID)
		created, err := e.awgIDs.Create(caller.UID, account)
		if err != nil {
			slog.Error("AmneziaWG identity not stored", "error", err)
			return identity.WireGuardIdentity{}, errStorage
		}
		return created, nil
	}
	if method == "recreateAmneziaWGIdentity" {
		created, ipcErr := replace()
		if ipcErr != nil {
			return nil, ipcErr
		}
		current = created
	} else {
		if exists && current.AccountID != account {
			return nil, errKeyUnavailable
		}
		if !exists || damaged {
			created, ipcErr := replace()
			if ipcErr != nil {
				return nil, ipcErr
			}
			current = created
		}
	}
	public, err := current.PublicKey()
	if err != nil {
		return nil, errKeyUnavailable
	}
	return public, nil
}

// resetAmneziaWGIdentity stops the AmneziaWG tunnel of caller and erases its
// key pair, leaving the WireGuard identity alone. The interface calls it
// when it removes this computer's device (the contract closes the tunnel and
// deletes the key); resetIdentity, which every client sends then, does the
// same on its own (resetWireGuardIdentity).
func (e *Engine) resetAmneziaWGIdentity(ctx context.Context, caller ipc.Caller) *ipc.Error {
	e.cancelOwnOperations(caller.UID)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.forgetAmneziaWGLocked(ctx, caller.UID)
	if err := e.awgIDs.Delete(caller.UID); err != nil {
		return errStorage
	}
	return nil
}

// forgetAmneziaWGLocked stops the AmneziaWG tunnel of uid and forgets the
// configurations bound to its AmneziaWG key: its reconnection cache and its
// last configuration when they are AmneziaWG ones. A WireGuard or Stealth
// tunnel, and the state of another account, are left alone.
func (e *Engine) forgetAmneziaWGLocked(ctx context.Context, uid uint32) {
	e.state.RLock()
	running := e.wgTunnel != nil && e.wgAmnezia && e.wgOwner == uid
	e.state.RUnlock()
	if running {
		e.stopWireGuardLocked()
		e.lowerToPreparedLocked(ctx)
	}
	e.state.Lock()
	if e.wgReconnect != nil && e.wgReconnect.uid == uid && e.wgReconnect.args.AmneziaWG != nil {
		e.wgReconnect = nil
	}
	e.state.Unlock()
	var last lastWireGuard
	if err := e.vault.ReadJSON(uid, lastWireGuardRecord, &last); err == nil && last.Args.AmneziaWG != nil {
		if err := e.vault.Delete(uid, lastWireGuardRecord); err != nil {
			slog.Warn("last AmneziaWG configuration not removed", "error", err)
		}
	}
}

// amneziaHello is the amneziawg object of system.hello: the engine and the
// protocol versions the clients ask the API profiles for. A client that does
// not find it does not offer AmneziaWG.
func amneziaHello() map[string]any {
	return map[string]any{
		"engine":           wg.AmneziaEngine,
		"version":          wg.AmneziaVersion,
		"protocolVersions": wg.AmneziaProtocolVersions,
	}
}
