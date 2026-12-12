// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/sysbus"
)

// PolkitAction is the action declared by
// /usr/share/polkit-1/actions/com.fuzevpn.policy.
const PolkitAction = "com.fuzevpn.control"

// PolkitOwnAction, declared in the same file, lets a user of an inactive
// local session keep up what already belongs to them: their own tunnel and
// protection, their own per-account data (see Engine.ownScope).
const PolkitOwnAction = "com.fuzevpn.control-own"

// ControlGroup lets its members control the VPN without polkit (servers,
// SSH sessions).
const ControlGroup = "fuzevpn"

var errPermissionDenied = &ipc.Error{
	Code:    "permission_denied",
	Message: "This account is not allowed to control FuzeVPN. Use it from the active desktop session, or ask an administrator to add it to the fuzevpn group.",
}

// Service accounts that NSS resolves although they are nobody's login: the
// uids systemd hands out to DynamicUser= services, and nobody (65534), just
// above that range and excluded on its own.
const (
	dynamicUIDMin = 61184
	dynamicUIDMax = 65519
	nobodyUID     = 65534
)

// Ranges systemd assigns to processes that are nobody's login. The foreign
// range (0x7FFE0000-0x7FFEFFFF, which nss-systemd resolves) holds only
// foreign-owned files and processes; no directory allocates there (SSSD and
// FreeIPA ranges end at 2000200000). The container range
// (0x00080000-0x6FFFFFFF) overlaps the id mapping of directory accounts
// (SSSD, FreeIPA), so it cannot be refused as a whole: only the accounts
// machined synthesizes for container uids ("vu-<machine>-<uid>") are told
// apart, by their name.
const (
	foreignUIDMin   = 0x7FFE0000
	foreignUIDMax   = 0x7FFEFFFF
	containerUIDMin = 0x00080000
	containerUIDMax = 0x6FFFFFFF
)

// containerAccount reports whether acct is a container uid that machined
// resolves for the host: a subordinate uid, which never gets a connection
// quota of its own.
func containerAccount(acct account) bool {
	return acct.uid >= containerUIDMin && acct.uid <= containerUIDMax && strings.HasPrefix(acct.name, "vu-")
}

const (
	// authorizeTimeout bounds one authorization, lookups and polkit
	// included: a stuck polkitd or directory refuses instead of holding the
	// request, its connection slot and the shutdown of the service.
	authorizeTimeout = 5 * time.Second
	// presenceTimeout bounds the logind query of ownerAway, which may run
	// under the engine lock.
	presenceTimeout = 2 * time.Second

	allowedTTL        = time.Minute
	deniedTTL         = 5 * time.Second
	accountTTL        = 5 * time.Minute
	missingAccountTTL = 30 * time.Second
	groupTTL          = time.Minute
	presenceTTL       = 5 * time.Second
)

var (
	errNoAccount = errors.New("no such account")
	errNoGroup   = errors.New("no such group")
	// errNotLoggedIn is logind's NoSuchUser: the account has no session
	// and does not linger.
	errNotLoggedIn = errors.New("no session")
)

// account is the NSS entry of a uid.
type account struct {
	name   string
	uid    uint32
	gid    uint32   // primary group
	groups []uint32 // supplementary groups (initgroups)
}

// accessControl decides which local accounts may change the VPN. The VPN is
// machine-wide (routes, DNS, kill switch), so the rule follows
// NetworkManager's: root, the members of the fuzevpn group, or a user of an
// active local session (polkit allow_active). Callers must be accounts that
// NSS resolves; system accounts (below UID_MIN, systemd dynamic users,
// nobody, the overflow uid) and uids without an account, such as the
// subordinate uids of user namespaces, are refused.
type accessControl struct {
	uidMin      uint32
	uidMax      uint32
	overflowUID uint32

	mu    sync.Mutex
	cache map[accessKey]accessDecision
	group groupEntry

	accounts accountCache
	presence presenceEntry
	// subuid holds the subordinate ranges of /etc/subuid; nil: none is read.
	subuid *subuidFile

	// Lookups, replaced by the tests.
	lookupAccount func(ctx context.Context, uid uint32) (account, error)
	lookupGroup   func(ctx context.Context, name string) (uint32, error)
	polkit        func(ctx context.Context, caller ipc.Caller, startTime uint64, action string) (bool, error)
	userState     func(ctx context.Context, uid uint32) (string, error)
}

type accessKey struct {
	uid       uint32
	pid       int32
	startTime uint64
	action    string
}

type accessDecision struct {
	allowed bool
	expires time.Time
}

// groupEntry caches the gid of ControlGroup.
type groupEntry struct {
	gid     uint32
	found   bool
	looked  time.Time
	expires time.Time
}

// presenceEntry caches the last ownerAway answer.
type presenceEntry struct {
	owner   uint32
	away    bool
	expires time.Time
}

func newAccessControl() *accessControl {
	uidMin, uidMax := loginUIDRange()
	a := newAccessControlFor(uidMin, uidMax, overflowUID())
	a.subuid = &subuidFile{path: accessSubuidFile}
	a.lookupAccount = nssAccount
	a.lookupGroup = nssGroup
	a.polkit = polkitCheck
	a.userState = logindUserState
	return a
}

func newAccessControlFor(uidMin, uidMax, overflow uint32) *accessControl {
	return &accessControl{
		uidMin:      uidMin,
		uidMax:      uidMax,
		overflowUID: overflow,
		cache:       map[accessKey]accessDecision{},
		accounts:    accountCache{known: map[uint32]accountEntry{}, missing: map[uint32]time.Time{}, warming: map[uint32]bool{}},
	}
}

// eligible reports whether uid may be a person's account at all: the
// [UID_MIN, UID_MAX] range of login.defs is only where useradd allocates,
// and directory accounts (SSSD, FreeIPA, AD) or systemd-homed live above
// UID_MAX.
func (a *accessControl) eligible(uid uint32) bool {
	switch {
	case uid < a.uidMin, uid == nobodyUID, uid == a.overflowUID, uid == ownerAnyone:
		return false
	case uid >= dynamicUIDMin && uid <= dynamicUIDMax:
		return false
	case uid >= foreignUIDMin && uid <= foreignUIDMax:
		return false
	}
	return true
}

// IsLoginUID reports whether uid is a login account, for the connection
// quotas of the control socket (ipc.WithLoginUIDs). It never blocks: see
// isLoginUID.
func (e *Engine) IsLoginUID(uid uint32) bool {
	return e.access.isLoginUID(uid)
}

// isLoginUID is true for the [UID_MIN, UID_MAX] range of login.defs, and
// outside it for an uid that NSS has already resolved to an account. A
// subordinate uid has no account, or one that machined synthesizes for a
// container (containerAccount), so it never gets a quota of its own; an uid
// of the range that /etc/subuid hands out as a subordinate uid is treated
// like one above UID_MAX. The lookup of such an uid starts in the
// background, at most maxWarming at a time: the connection that triggers it
// is counted with the other uids, the following ones with the login
// accounts.
//
// An account stays one once resolved: when its entry is too old to
// authorize anything, it still names the pool, and it is looked up again in
// the background, in slots of its own (maxRefreshing) that the uids without
// an account cannot fill. Only NSS answering that the account does not exist
// takes its quota away.
func (a *accessControl) isLoginUID(uid uint32) bool {
	if !a.eligible(uid) {
		return false
	}
	if uid <= a.uidMax && !a.subuid.contains(uid) {
		return true
	}
	entry, state := a.accounts.lookup(uid, time.Now())
	switch state {
	case accountFresh:
	case accountStale:
		a.warm(uid, true)
	case accountMissing:
		return false
	default:
		a.warm(uid, false)
		return false
	}
	return !containerAccount(entry.acct)
}

// warm looks uid up in the background. resolved says that NSS has already
// resolved it: its lookup does not wait behind those of unknown uids.
func (a *accessControl) warm(uid uint32, resolved bool) {
	if !a.accounts.startWarming(uid, resolved) {
		return
	}
	go func() {
		defer a.accounts.doneWarming(uid)
		ctx, cancel := context.WithTimeout(context.Background(), authorizeTimeout)
		defer cancel()
		_, _ = a.lookupAccountNow(ctx, uid)
	}()
}

// authorize returns nil when caller may change the VPN. own says that the
// request concerns only what already belongs to caller (Engine.ownScope):
// polkit is then also asked for PolkitOwnAction, which an inactive local
// session obtains.
//
// The decision is bound to the process that opened the connection
// (ipc.Peer), checked before and after the lookups and polkit: if the pid
// went to another process meanwhile, the request is refused and nothing is
// cached. polkit receives the start time recorded at accept, so it checks
// the same process.
func (a *accessControl) authorize(ctx context.Context, caller ipc.Caller, own bool) *ipc.Error {
	_, err := a.authorizeScope(ctx, caller, own)
	return err
}

// authorizeScope is authorize, and also reports whether only
// PolkitOwnAction allowed the request: caller may then act only on what it
// still holds once the request gets the engine lock (Engine.lockOwned).
func (a *accessControl) authorizeScope(ctx context.Context, caller ipc.Caller, own bool) (ownOnly bool, err *ipc.Error) {
	if caller.IsRoot() {
		return false, nil
	}
	if !a.eligible(caller.UID) || caller.Process == nil {
		return false, errPermissionDenied
	}
	startTime, ok := caller.Process.StartTime()
	if !ok || !caller.Process.Current(caller.UID) {
		return false, errPermissionDenied
	}
	ctx, cancel := context.WithTimeout(ctx, authorizeTimeout)
	defer cancel()
	if a.allowed(ctx, caller, startTime, PolkitAction) {
		return false, nil
	}
	if own && a.allowed(ctx, caller, startTime, PolkitOwnAction) {
		return true, nil
	}
	return false, errPermissionDenied
}

func (a *accessControl) allowed(ctx context.Context, caller ipc.Caller, startTime uint64, action string) bool {
	key := accessKey{uid: caller.UID, pid: caller.PID, startTime: startTime, action: action}
	now := time.Now()
	a.mu.Lock()
	decision, hit := a.cache[key]
	a.mu.Unlock()
	if hit && now.Before(decision.expires) {
		return decision.allowed && caller.Process.Current(caller.UID)
	}
	allowed, settled, until := a.decide(ctx, caller, startTime, action)
	if !caller.Process.Current(caller.UID) {
		return false
	}
	if !settled {
		// A timeout or a failed lookup refuses this request only.
		return false
	}
	a.mu.Lock()
	if len(a.cache) > 256 {
		a.cache = map[accessKey]accessDecision{}
	}
	// A refusal is kept for the process that got it only: another process
	// of the account is decided on its own (see decide for what that costs).
	expires := now.Add(deniedTTL)
	if allowed {
		expires = now.Add(allowedTTL)
		if !until.IsZero() && until.Before(expires) {
			expires = until
		}
	}
	a.cache[key] = accessDecision{allowed: allowed, expires: expires}
	a.mu.Unlock()
	return allowed
}

// decide makes one decision for action. settled is false when it could not
// be made (timeout, lookup or D-Bus failure), so that it is not cached. until,
// when set, is when an acceptance stops being valid.
//
// An acceptance through ControlGroup rests on an NSS answer at most
// allowedTTL old and ends allowedTTL after that answer: an account removed
// from the group is refused within allowedTTL, whatever was cached.
func (a *accessControl) decide(ctx context.Context, caller ipc.Caller, startTime uint64, action string) (allowed, settled bool, until time.Time) {
	acct, fetched, err := a.cachedAccount(ctx, caller.UID)
	if errors.Is(err, errNoAccount) {
		return false, true, time.Time{}
	}
	if err != nil {
		slog.Warn("account lookup failed", "uid", caller.UID, "error", err)
		return false, false, time.Time{}
	}
	groupKnown := true
	if action == PolkitAction {
		member, err := a.inControlGroup(ctx, acct, false)
		if member && time.Since(fetched) >= allowedTTL {
			// Too old to accept on: the account may have left the group.
			acct, err = a.lookupAccountNow(ctx, caller.UID)
			fetched = time.Now()
			switch {
			case errors.Is(err, errNoAccount):
				return false, true, time.Time{}
			case err != nil:
				member = false
			default:
				member, err = a.inControlGroup(ctx, acct, false)
			}
		}
		if err != nil {
			slog.Warn("group lookup failed", "group", ControlGroup, "uid", caller.UID, "error", err)
			groupKnown = false
		}
		if member {
			return true, true, fetched.Add(allowedTTL)
		}
	}
	ok, polkitErr := a.polkit(ctx, caller, startTime, action)
	if ok {
		return true, true, time.Time{}
	}
	if polkitErr != nil {
		slog.Warn("polkit check failed", "action", action, "uid", caller.UID, "error", polkitErr)
	}
	if action == PolkitAction && a.accounts.recheck(caller.UID, time.Now()) {
		// About to refuse on cached groups, which may predate
		// `usermod -aG fuzevpn`: look the account and the group up again,
		// so that a new member is accepted without signing in again. Once
		// per account and per deniedTTL, whatever the number of processes
		// that are refused: these lookups run as root, in the service.
		member, err := a.freshMembership(ctx, caller)
		if err != nil {
			slog.Warn("group lookup failed", "group", ControlGroup, "uid", caller.UID, "error", err)
			groupKnown = false
		}
		if member {
			return true, true, time.Time{}
		}
	}
	if polkitErr != nil {
		return false, false, time.Time{}
	}
	return false, groupKnown, time.Time{}
}

// freshMembership is inControlGroup on an account and a group looked up
// again, bypassing the caches.
func (a *accessControl) freshMembership(ctx context.Context, caller ipc.Caller) (bool, error) {
	acct, err := a.lookupAccountNow(ctx, caller.UID)
	if errors.Is(err, errNoAccount) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return a.inControlGroup(ctx, acct, true)
}

// inControlGroup reports whether acct belongs to ControlGroup, as its
// primary or supplementary group in NSS (what getgrouplist returns). Nothing
// the process carries counts: neither its supplementary groups, which belong
// to whichever process holds the pid when the request arrives, nor the
// effective gid of the connection, which a setgid file or a shell kept open
// since before `gpasswd -d` would keep for ever. fresh looks the group up
// again when the cache says it does not exist.
func (a *accessControl) inControlGroup(ctx context.Context, acct account, fresh bool) (bool, error) {
	gid, found, err := a.controlGID(ctx, fresh)
	if err != nil || !found {
		return false, err
	}
	if acct.gid == gid {
		return true, nil
	}
	for _, g := range acct.groups {
		if g == gid {
			return true, nil
		}
	}
	return false, nil
}

func (a *accessControl) controlGID(ctx context.Context, fresh bool) (uint32, bool, error) {
	now := time.Now()
	a.mu.Lock()
	entry := a.group
	a.mu.Unlock()
	if now.Before(entry.expires) && (entry.found || !fresh || now.Sub(entry.looked) < deniedTTL) {
		return entry.gid, entry.found, nil
	}
	gid, err := a.lookupGroup(ctx, ControlGroup)
	if err != nil && !errors.Is(err, errNoGroup) {
		return 0, false, err
	}
	entry = groupEntry{gid: gid, found: err == nil, looked: now, expires: now.Add(groupTTL)}
	a.mu.Lock()
	a.group = entry
	a.mu.Unlock()
	return entry.gid, entry.found, nil
}

// account returns the NSS entry of uid, cached.
func (a *accessControl) account(ctx context.Context, uid uint32) (account, error) {
	acct, _, err := a.cachedAccount(ctx, uid)
	return acct, err
}

// cachedAccount is account, and also reports when NSS gave the answer.
func (a *accessControl) cachedAccount(ctx context.Context, uid uint32) (acct account, fetched time.Time, err error) {
	switch entry, state := a.accounts.lookup(uid, time.Now()); state {
	case accountFresh:
		return entry.acct, entry.fetched, nil
	case accountMissing:
		return account{}, entry.fetched, errNoAccount
	}
	acct, err = a.lookupAccountNow(ctx, uid)
	return acct, time.Now(), err
}

// lookupAccountNow asks NSS for uid and refreshes the cache with a definite
// answer.
func (a *accessControl) lookupAccountNow(ctx context.Context, uid uint32) (account, error) {
	acct, err := a.lookupAccount(ctx, uid)
	if err == nil && acct.uid != uid {
		err = errNoAccount
	}
	if err == nil || errors.Is(err, errNoAccount) {
		a.accounts.put(uid, acct, err == nil, time.Now())
	}
	return acct, err
}

// ownerAway reports whether owner, who holds the protection, is no longer
// there to act on it: the account has no active session (logind User.State
// other than "active"; a session without a seat, such as SSH, is always
// active), or no longer exists. Any authorized account may then release or
// replace the protection, as the user of the active local session would
// with NetworkManager. A protection held by root stays root's.
func (a *accessControl) ownerAway(owner uint32) bool {
	if owner == 0 || owner == ownerAnyone {
		return false
	}
	now := time.Now()
	a.mu.Lock()
	entry := a.presence
	a.mu.Unlock()
	if entry.owner == owner && now.Before(entry.expires) {
		return entry.away
	}
	ctx, cancel := context.WithTimeout(context.Background(), presenceTimeout)
	defer cancel()
	away := false
	state, err := a.userState(ctx, owner)
	switch {
	case errors.Is(err, errNotLoggedIn):
		away = true
	case err != nil:
		// logind cannot tell: only a deleted account counts as away.
		_, lookupErr := a.account(ctx, owner)
		away = errors.Is(lookupErr, errNoAccount)
	default:
		switch state {
		case "offline", "lingering", "online", "closing":
			away = true
		}
	}
	a.mu.Lock()
	a.presence = presenceEntry{owner: owner, away: away, expires: now.Add(presenceTTL)}
	a.mu.Unlock()
	return away
}

// accountCache keeps the NSS answers per uid. Accounts that do not exist
// are kept apart, in a map emptied when it grows: one person may own
// thousands of subordinate uids, and they must not evict real accounts.
//
// An entry of known authorizes for accountTTL. It is kept after that, until
// NSS answers that the account does not exist: it still tells the connection
// pool of its uid (isLoginUID).
type accountCache struct {
	mu      sync.Mutex
	known   map[uint32]accountEntry
	missing map[uint32]time.Time
	// warming holds the uids being looked up in the background, and whether
	// each one was already resolved.
	warming map[uint32]bool
}

type accountEntry struct {
	acct account
	// fetched is when NSS gave the answer.
	fetched time.Time
	expires time.Time
	// rechecked is when a refusal last had the account looked up again.
	rechecked time.Time
}

const (
	maxKnownAccounts   = 4096
	maxMissingAccounts = 1024
	// Background lookups at a time: of uids NSS has not resolved, and of
	// accounts it has. Counted apart, so that a person connecting from many
	// subordinate uids cannot hold back the lookup of a real account.
	maxWarming    = 2
	maxRefreshing = 2
)

type accountState int

const (
	accountUnknown accountState = iota
	accountFresh                // resolved less than accountTTL ago
	accountStale                // resolved, too long ago to authorize
	accountMissing              // NSS answered that it does not exist
)

// lookup returns what the cache holds for uid.
func (c *accountCache) lookup(uid uint32, now time.Time) (accountEntry, accountState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, ok := c.known[uid]; ok {
		if now.Before(entry.expires) {
			return entry, accountFresh
		}
		return entry, accountStale
	}
	if expires, ok := c.missing[uid]; ok && now.Before(expires) {
		return accountEntry{fetched: expires.Add(-missingAccountTTL)}, accountMissing
	}
	return accountEntry{}, accountUnknown
}

// get returns the cached answer for uid: its account, or errNoAccount.
func (c *accountCache) get(uid uint32, now time.Time) (acct account, known bool, err error) {
	switch entry, state := c.lookup(uid, now); state {
	case accountFresh:
		return entry.acct, true, nil
	case accountMissing:
		return account{}, true, errNoAccount
	}
	return account{}, false, nil
}

// recheck reports whether a refusal may have uid looked up again: its entry
// is at least deniedTTL old, and no refusal did so for deniedTTL. It counts
// the lookup as done.
func (c *accountCache) recheck(uid uint32, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.known[uid]
	if !ok || now.Sub(entry.fetched) < deniedTTL || now.Sub(entry.rechecked) < deniedTTL {
		return false
	}
	entry.rechecked = now
	c.known[uid] = entry
	return true
}

func (c *accountCache) put(uid uint32, acct account, exists bool, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if exists {
		delete(c.missing, uid)
		previous, replaced := c.known[uid]
		if !replaced && len(c.known) >= maxKnownAccounts {
			for k, entry := range c.known {
				if !now.Before(entry.expires) {
					delete(c.known, k)
				}
			}
			if len(c.known) >= maxKnownAccounts {
				c.known = map[uint32]accountEntry{}
			}
		}
		c.known[uid] = accountEntry{acct: acct, fetched: now, expires: now.Add(accountTTL), rechecked: previous.rechecked}
		return
	}
	delete(c.known, uid)
	if len(c.missing) >= maxMissingAccounts {
		c.missing = map[uint32]time.Time{}
	}
	c.missing[uid] = now.Add(missingAccountTTL)
}

// startWarming reserves a background lookup of uid: one of maxRefreshing
// for an account already resolved, one of maxWarming otherwise.
func (c *accountCache) startWarming(uid uint32, resolved bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, running := c.warming[uid]; running {
		return false
	}
	same, limit := 0, maxWarming
	if resolved {
		limit = maxRefreshing
	}
	for _, r := range c.warming {
		if r == resolved {
			same++
		}
	}
	if same >= limit {
		return false
	}
	c.warming[uid] = resolved
	return true
}

func (c *accountCache) doneWarming(uid uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.warming, uid)
}

// subuidFile reads the subordinate uid ranges of /etc/subuid, again when the
// file changes. A nil *subuidFile holds none.
type subuidFile struct {
	path string

	mu      sync.Mutex
	size    int64
	modTime time.Time
	ranges  [][2]uint32 // first and last uid of each range
}

// contains reports whether uid is in a subordinate range. It only reads a
// local file, and only when it changed: it is called for every connection.
func (f *subuidFile) contains(uid uint32) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	info, err := os.Stat(f.path)
	switch {
	case err != nil:
		f.size, f.modTime, f.ranges = 0, time.Time{}, nil
	case info.Size() != f.size || !info.ModTime().Equal(f.modTime):
		f.size, f.modTime, f.ranges = info.Size(), info.ModTime(), nil
		if data, err := os.ReadFile(f.path); err == nil {
			f.ranges = parseSubuid(data)
		}
	}
	for _, r := range f.ranges {
		if uid >= r[0] && uid <= r[1] {
			return true
		}
	}
	return false
}

// parseSubuid parses the "owner:first:count" lines of subuid(5).
func parseSubuid(data []byte) [][2]uint32 {
	var ranges [][2]uint32
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) != 3 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		first, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			continue
		}
		count, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil || count == 0 {
			continue
		}
		last := first + count - 1
		if last > 0xFFFFFFFF {
			last = 0xFFFFFFFF
		}
		ranges = append(ranges, [2]uint32{uint32(first), uint32(last)})
	}
	return ranges
}

// The account databases the access control reads, and the NSS lookup tool.
// Variables for the tests.
var (
	accessLoginDefsFile = "/etc/login.defs"
	accessPasswdFile    = "/etc/passwd"
	accessGroupFile     = "/etc/group"
	accessSubuidFile    = "/etc/subuid"
	accessGetent        = "getent"
)

// loginUIDRange reads UID_MIN and UID_MAX from /etc/login.defs.
func loginUIDRange() (uint32, uint32) {
	uidMin, uidMax := uint32(1000), uint32(60000)
	f, err := os.Open(accessLoginDefsFile)
	if err != nil {
		return uidMin, uidMax
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 {
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "UID_MIN":
			uidMin = uint32(value)
		case "UID_MAX":
			uidMax = uint32(value)
		}
	}
	return uidMin, uidMax
}

// overflowUID is the uid the kernel shows for an uid it cannot map.
func overflowUID() uint32 {
	data, err := os.ReadFile("/proc/sys/kernel/overflowuid")
	if err != nil {
		return nobodyUID
	}
	value, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32)
	if err != nil {
		return nobodyUID
	}
	return uint32(value)
}

// errNoEntry is the exit status 2 of getent: the key does not exist.
var errNoEntry = errors.New("no such entry")

// getent runs getent(1), which resolves through NSS like the rest of the
// system (files, systemd-homed, SSSD, LDAP...). fuzevpnd is built without
// cgo, so os/user would only read /etc/passwd and /etc/group, and a group or
// an account defined in a directory would not exist for it.
func getent(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, accessGetent, args...)
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 2 {
		return nil, errNoEntry
	}
	return out, err
}

// nssAccount looks uid up with getent, and in /etc/passwd and /etc/group
// when getent is not installed.
func nssAccount(ctx context.Context, uid uint32) (account, error) {
	out, err := getent(ctx, "passwd", strconv.FormatUint(uint64(uid), 10))
	if errors.Is(err, exec.ErrNotFound) {
		return filesAccount(uid)
	}
	if errors.Is(err, errNoEntry) {
		return account{}, errNoAccount
	}
	if err != nil {
		return account{}, err
	}
	acct, ok := parsePasswdLine(firstLine(out))
	if !ok || acct.uid != uid {
		return account{}, errNoAccount
	}
	// "--": an account name from a directory may begin with "-".
	out, err = getent(ctx, "initgroups", "--", acct.name)
	switch {
	case err == nil:
		acct.groups = parseInitgroups(firstLine(out), acct.name)
	case ctx.Err() != nil:
		return account{}, ctx.Err()
	default:
		// The primary group still counts.
		slog.Warn("supplementary groups unavailable", "uid", uid, "error", err)
	}
	return acct, nil
}

// nssGroup returns the gid of name, like nssAccount.
func nssGroup(ctx context.Context, name string) (uint32, error) {
	out, err := getent(ctx, "group", name)
	if errors.Is(err, exec.ErrNotFound) {
		return filesGroup(name)
	}
	if errors.Is(err, errNoEntry) {
		return 0, errNoGroup
	}
	if err != nil {
		return 0, err
	}
	gid, _, ok := parseGroupLine(firstLine(out), name)
	if !ok {
		return 0, errNoGroup
	}
	return gid, nil
}

func filesAccount(uid uint32) (account, error) {
	passwd, err := os.ReadFile(accessPasswdFile)
	if err != nil {
		return account{}, err
	}
	group, err := os.ReadFile(accessGroupFile)
	if err != nil {
		return account{}, err
	}
	return accountFromFiles(bytes.NewReader(passwd), bytes.NewReader(group), uid)
}

func filesGroup(name string) (uint32, error) {
	f, err := os.Open(accessGroupFile)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if gid, _, ok := parseGroupLine(scanner.Text(), name); ok {
			return gid, nil
		}
	}
	return 0, errNoGroup
}

// accountFromFiles finds uid in a passwd file and its supplementary groups
// in a group file.
func accountFromFiles(passwd, group io.Reader, uid uint32) (account, error) {
	var acct account
	found := false
	scanner := bufio.NewScanner(passwd)
	for scanner.Scan() {
		if entry, ok := parsePasswdLine(scanner.Text()); ok && entry.uid == uid {
			acct, found = entry, true
			break
		}
	}
	if !found {
		return account{}, errNoAccount
	}
	scanner = bufio.NewScanner(group)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) < 4 {
			continue
		}
		gid, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			continue
		}
		for _, member := range strings.Split(fields[3], ",") {
			if member == acct.name {
				acct.groups = append(acct.groups, uint32(gid))
				break
			}
		}
	}
	return acct, nil
}

// parsePasswdLine parses "name:password:uid:gid:gecos:home:shell".
func parsePasswdLine(line string) (account, bool) {
	fields := strings.Split(line, ":")
	if len(fields) < 4 || fields[0] == "" {
		return account{}, false
	}
	uid, err := strconv.ParseUint(fields[2], 10, 32)
	if err != nil {
		return account{}, false
	}
	gid, err := strconv.ParseUint(fields[3], 10, 32)
	if err != nil {
		return account{}, false
	}
	return account{name: fields[0], uid: uint32(uid), gid: uint32(gid)}, true
}

// parseGroupLine parses "name:password:gid:members" when it is about name.
func parseGroupLine(line, name string) (gid uint32, members []string, ok bool) {
	fields := strings.Split(line, ":")
	if len(fields) < 3 || fields[0] != name {
		return 0, nil, false
	}
	value, err := strconv.ParseUint(fields[2], 10, 32)
	if err != nil {
		return 0, nil, false
	}
	if len(fields) > 3 && fields[3] != "" {
		members = strings.Split(fields[3], ",")
	}
	return uint32(value), members, true
}

// parseInitgroups parses the "name gid gid..." line of getent initgroups.
// The name, which a directory may write with spaces, is cut off first.
func parseInitgroups(line, name string) []uint32 {
	rest, ok := strings.CutPrefix(line, name)
	if !ok {
		return nil
	}
	var groups []uint32
	for _, field := range strings.Fields(rest) {
		if value, err := strconv.ParseUint(field, 10, 32); err == nil {
			groups = append(groups, uint32(value))
		}
	}
	return groups
}

func firstLine(out []byte) string {
	line, _, _ := strings.Cut(string(out), "\n")
	return line
}

type polkitSubject struct {
	Kind    string
	Details map[string]dbus.Variant
}

type polkitResult struct {
	IsAuthorized bool
	IsChallenge  bool
	Details      map[string]string
}

// polkitCheck asks polkit, without interaction, whether the process may
// perform action. The call ends with ctx: a stuck polkitd refuses.
func polkitCheck(ctx context.Context, caller ipc.Caller, startTime uint64, action string) (bool, error) {
	conn, err := sysbus.Conn(ctx)
	if err != nil {
		return false, err
	}
	authority := conn.Object("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority")
	subject := polkitSubject{
		Kind: "unix-process",
		Details: map[string]dbus.Variant{
			"pid":        dbus.MakeVariant(uint32(caller.PID)),
			"start-time": dbus.MakeVariant(startTime),
			"uid":        dbus.MakeVariant(int32(caller.UID)),
		},
	}
	var result polkitResult
	err = authority.CallWithContext(ctx, "org.freedesktop.PolicyKit1.Authority.CheckAuthorization", 0,
		subject, action, map[string]string{}, uint32(0), "").Store(&result)
	if err != nil {
		return false, err
	}
	return result.IsAuthorized, nil
}

// logindUserState returns the State property of the logind user uid:
// "offline", "lingering", "online" (sessions, none active), "active" or
// "closing".
func logindUserState(ctx context.Context, uid uint32) (string, error) {
	conn, err := sysbus.Conn(ctx)
	if err != nil {
		return "", err
	}
	var path dbus.ObjectPath
	err = conn.Object(login1Name, "/org/freedesktop/login1").
		CallWithContext(ctx, login1Name+".Manager.GetUser", 0, uid).Store(&path)
	var dbusErr dbus.Error
	if errors.As(err, &dbusErr) && dbusErr.Name == login1Name+".NoSuchUser" {
		return "", errNotLoggedIn
	}
	if err != nil {
		return "", err
	}
	var state dbus.Variant
	err = conn.Object(login1Name, path).
		CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, login1Name+".User", "State").Store(&state)
	if errors.As(err, &dbusErr) && dbusErr.Name == "org.freedesktop.DBus.Error.UnknownObject" {
		// Logged out between the two calls.
		return "", errNotLoggedIn
	}
	if err != nil {
		return "", err
	}
	value, ok := state.Value().(string)
	if !ok {
		return "", fmt.Errorf("unexpected logind user state %v", state)
	}
	return value, nil
}
