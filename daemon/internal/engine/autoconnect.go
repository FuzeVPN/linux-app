// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/prefs"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// lastWireGuardRecord keeps the last WireGuard configuration that connected:
// addresses, DNS servers, the server public key and the endpoint, and for a
// Stealth connection its entries, whose credentials (uuid, REALITY public key
// and short id) are secrets of the account, or for an AmneziaWG connection
// its profile, whose header protection key is a secret shared by the
// profiles of the node. It is kept in the vault of the
// account (root only, 0600) beside the identity, as the API asks of them;
// the private key stays in the identity record.
const lastWireGuardRecord = "wireguard-last.json"

type lastWireGuard struct {
	AccountID string        `json:"account_id"`
	Args      wgConnectArgs `json:"args"`
	Options   Options       `json:"options"`
	SavedAt   time.Time     `json:"saved_at"`
	// MovedTo is the known city of the device (placement.go): another one
	// than that of Args makes the record unusable.
	MovedTo locationID `json:"moved_to,omitempty"`
}

// saveLastWireGuard runs under the engine lock after a successful
// handshake. Commit the configuration before making it resumable by
// the protection, so a failed save never points back to an old target.
func (e *Engine) saveLastWireGuard(uid uint32, args wgConnectArgs, opts Options) error {
	id, err := e.idsFor(args).Load(uid)
	if err != nil {
		return err
	}
	last := lastWireGuard{AccountID: id.AccountID, Args: args, Options: opts, SavedAt: time.Now().UTC()}
	if err := e.writeLastWireGuard(uid, last); err != nil {
		return err
	}
	if p := e.prot; p != nil && p.Owner == uid && p.Protocol == WireGuard && p.Phase == firewall.PhaseTunnel {
		if err := e.setWireGuardResumeLocked(true); err != nil {
			return err
		}
	}
	return nil
}

// settings are machine-wide daemon preferences, changed by root or by the
// account that enables them.
type settings struct {
	// AutoConnectUID is the account whose last WireGuard configuration is
	// reconnected when the service starts (at boot). Nil when disabled.
	AutoConnectUID *uint32 `json:"autoconnect_uid,omitempty"`
	// AutoConnectName is the user name of AutoConnectUID when the boot
	// connection was enabled. Linux gives the uid of a removed account to
	// the next one created: a uid that now carries another name is not the
	// account that enabled the boot connection.
	AutoConnectName string `json:"autoconnect_name,omitempty"`
	// AutoConnectGroup records that the account was a member of the
	// fuzevpn group when it enabled the boot connection: leaving the group
	// revokes it.
	AutoConnectGroup bool `json:"autoconnect_group,omitempty"`
	// AutoConnectSource records where the account was found when it
	// enabled the boot connection: bootSourceFiles (the passwd file) or
	// bootSourceNSS (getent only). glibc's getent answers "not found" both
	// for a missing account and for an unreachable directory, so only an
	// account of the passwd file is known to be gone when it is missing.
	AutoConnectSource string `json:"autoconnect_source,omitempty"`
}

func (e *Engine) settingsPath() string { return filepath.Join(e.cfg.StateDir, "settings.json") }

// Only a missing settings file means the default preferences. Never act on
// fields from a partially decoded file or replace it as if it were empty. A
// file that was read but does not decode gives vault.ErrDamaged.
func (e *Engine) readSettings() (settings, error) {
	data, err := os.ReadFile(e.settingsPath())
	if errors.Is(err, os.ErrNotExist) {
		return settings{}, nil
	}
	if err != nil {
		return settings{}, err
	}
	var s *settings
	if err := json.Unmarshal(data, &s); err != nil {
		return settings{}, fmt.Errorf("%w: %w", vault.ErrDamaged, err)
	}
	if s == nil {
		return settings{}, fmt.Errorf("%w: empty", vault.ErrDamaged)
	}
	return *s, nil
}

func (s settings) autoConnectEnabledFor(uid uint32) bool {
	return s.AutoConnectUID != nil && *s.AutoConnectUID == uid
}

func (e *Engine) saveSettings(s settings) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return vault.WriteFileAtomic(e.settingsPath(), data, 0o600)
}

// errAutoConnectOwned refuses to change the connection at startup of another
// account. It has its own code: the setting does not depend on who holds the
// VPN now, so what the clients say of errOwnedByAnotherUser would be wrong.
var errAutoConnectOwned = &ipc.Error{
	Code:    "autoconnect_owned_by_another_user",
	Message: "The connection at startup is set by another account of this computer.",
}

var errAutoConnectUnavailable = &ipc.Error{
	Code:    "autoconnect_unavailable",
	Message: "Connect once with WireGuard before enabling the connection at startup.",
}

var errAutoConnectAccount = &ipc.Error{
	Code:    "autoconnect_account_unavailable",
	Message: "This account cannot be checked at startup, so the connection at startup cannot be enabled for it.",
}

// errSettingsUnreadable refuses a change of settings that cannot be read:
// they may name another account, and root alone may replace its choice.
var errSettingsUnreadable = &ipc.Error{
	Code:    errStorage.Code,
	Message: "The setting of the connection at startup cannot be read: nothing connects at startup. An administrator can reset it with: sudo fuzevpn set autoconnect off",
}

// setAutoConnect enables or disables the boot connection for caller.
//
// Enabling it is a setting of the computer, kept across restarts: a caller
// that only PolkitOwnAction allowed (an inactive session, see Engine.ownScope)
// may keep up what it holds, not enable it. It may still disable its own.
//
// Root that disables it replaces settings that cannot be read, which are set
// aside. Nothing else does.
//
// Disabling it stops the attempt in progress at once, instead of waiting for
// it to end. A run stopped here, also when root enables the setting for itself
// in place of another account's, takes the protection its attempts armed with
// it: nothing would lift it afterwards. A kill switch that was there before
// them stays.
func (e *Engine) setAutoConnect(ctx context.Context, caller ipc.Caller, enabled bool) *ipc.Error {
	if only, _ := ctx.Value(ownScopeOnlyKey{}).(bool); only && enabled {
		return errPermissionDenied
	}
	var account bootCheck
	if enabled {
		// Outside the engine lock: the lookup may ask NSS (getent).
		account = e.checkBootAccount(context.Background(), caller.UID, "", "", false)
		if account.verdict != bootAllowed {
			slog.Warn("connection at startup refused", "uid", caller.UID, "reason", account.reason)
			return errAutoConnectAccount
		}
	}
	var stopped *bootRun
	if !enabled {
		stopped = e.cancelBoot(func(run *bootRun) bool {
			return run.kind == bootAutoConnect && (run.uid == caller.UID || caller.IsRoot())
		})
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	release := func(run *bootRun) {
		// Even if the client left meanwhile: its request stopped the run.
		if run != nil && e.releaseArmedLocked(context.WithoutCancel(ctx), run) {
			e.events.publish("statusChanged")
		}
	}
	release(stopped)
	if ctx.Err() != nil {
		return errCancelled
	}
	s, err := e.readSettings()
	if err != nil {
		if enabled || !caller.IsRoot() {
			return errSettingsUnreadable
		}
		aside, asideErr := vault.SetFileAside(e.settingsPath())
		if asideErr != nil {
			slog.Error("unreadable settings of the connection at startup not set aside", "error", asideErr)
			return errStorage
		}
		slog.Warn("unreadable settings of the connection at startup set aside", "file", aside, "error", err)
	}
	if s.AutoConnectUID != nil && *s.AutoConnectUID != caller.UID && !caller.IsRoot() {
		return errAutoConnectOwned
	}
	if enabled {
		var last lastWireGuard
		ready, ok := e.loadBootConnection(caller.UID, &last)
		if !ok {
			return errAutoConnectUnavailable
		}
		if !ready {
			return errAutoConnectAccount
		}
		fault, undecided := e.placementFault(e.records(), caller.UID, last.Args.placement())
		if fault != nil {
			slog.Warn("connection at startup refused", "uid", caller.UID, "reason", fault)
			return errAutoConnectUnavailable
		}
		if undecided {
			return errAutoConnectAccount
		}
		// The boot connection cannot refresh the entries itself. Do not
		// accept a setting that would already fail at the first attempt.
		if !stealthReplayable(last.Args) {
			return ipc.Errorf("autoconnect_stealth_unavailable", "The saved Stealth configuration is no longer usable. Reconnect in the app before enabling the connection at startup.")
		}
		uid := caller.UID
		s = settings{AutoConnectUID: &uid, AutoConnectName: account.name, AutoConnectGroup: account.inGroup && !caller.IsRoot(), AutoConnectSource: account.source}
	} else {
		s = settings{}
	}
	if err := e.saveSettings(s); err != nil {
		return errStorage
	}
	if enabled {
		e.forgetStopLocked()
	}
	// An autoconnect run never reads the settings again: stop it when they
	// no longer name its account, also when root enables the boot
	// connection for itself in place of another account's.
	release(e.cancelBoot(func(run *bootRun) bool {
		return run.kind == bootAutoConnect && (!enabled || run.uid != caller.UID)
	}))
	return nil
}

// forgetAccount is system.forgetAccount, sent by the clients when the
// account signs out: the boot connection of caller is disabled, its last
// WireGuard configuration deleted and its reconnection caches cleared, so
// nothing reconnects the account that signed out. It never touches the
// protection, a running tunnel or another account's data.
func (e *Engine) forgetAccount(caller ipc.Caller) *ipc.Error {
	e.cancelBoot(func(run *bootRun) bool { return run.uid == caller.UID })
	e.automatic.mu.Lock()
	delete(e.automatic.pending, caller.UID)
	e.automatic.mu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	// Again under the lock, for the run a resumption may have left its place
	// to meanwhile (replaceBoot).
	e.cancelBoot(func(run *bootRun) bool { return run.uid == caller.UID })
	failed := false
	if s, err := e.readSettings(); err != nil {
		slog.Warn("connection at startup settings unavailable", "error", err)
		// Damaged settings connect nobody, and only root replaces them: the
		// account can still sign out.
		failed = !errors.Is(err, vault.ErrDamaged)
	} else if s.autoConnectEnabledFor(caller.UID) {
		if err := e.saveSettings(settings{}); err != nil {
			slog.Warn("connection at startup not disabled", "error", err)
			failed = true
		}
	}
	if err := e.vault.Delete(caller.UID, lastWireGuardRecord); err != nil {
		slog.Warn("last WireGuard configuration not deleted", "error", err)
		failed = true
	}
	e.state.Lock()
	if e.wgReconnect != nil && e.wgReconnect.uid == caller.UID {
		e.wgReconnect = nil
	}
	if e.ovpnReconnect != nil && e.ovpnReconnect.uid == caller.UID {
		e.ovpnReconnect = nil
	}
	delete(e.knownCities, caller.UID)
	e.state.Unlock()
	if failed {
		return errStorage
	}
	return nil
}

// Account checks of the boot connection.
//
// A connection started without any client (the boot connection, or the one
// resumed after a service restart) has no caller to authorize. It is only
// started for an account that still exists under the same name, is not a
// system account, and has not left the fuzevpn group if that is how it was
// allowed. The account databases are variables for the tests.
var (
	bootPasswdFile    = "/etc/passwd"
	bootGroupFile     = "/etc/group"
	bootLoginDefsFile = "/etc/login.defs"
	bootGetent        = "getent"
)

// bootLookupTimeout bounds one getent call.
const bootLookupTimeout = 3 * time.Second

// bootOverflowUID is the uid of nobody, which several distributions place
// above UID_MAX with a passwd entry.
const bootOverflowUID = 65534

type bootVerdict int

const (
	bootAllowed bootVerdict = iota
	// bootRefused: the account no longer qualifies; its boot connection
	// is disabled.
	bootRefused
	// bootUndecided: the account databases could not be read; nothing is
	// armed and nothing is disabled, and the run waits for the account.
	bootUndecided
)

type bootCheck struct {
	verdict bootVerdict
	name    string
	inGroup bool
	// source is where the account was found: bootSourceFiles or
	// bootSourceNSS.
	source string
	reason string
}

// bootLookup is the outcome of an account database lookup.
type bootLookup int

const (
	// bootInFile: found in the local file.
	bootInFile bootLookup = iota
	// bootInNSS: found through getent only (systemd-homed, SSSD, LDAP).
	bootInNSS
	// bootAbsent: certainly absent. The local file is the whole database
	// (no getent, or nsswitch.conf names only local sources) and lacks it.
	bootAbsent
	// bootNotFound: absent from the file, and getent found nothing. glibc's
	// getent gives the same answer when an NSS source is unreachable (a
	// directory server down, SSSD offline without cache, systemd-homed not
	// started yet at boot): the entry may exist.
	bootNotFound
)

// Where an account was found, as recorded in the settings and the resume
// record.
const (
	bootSourceFiles = "files"
	bootSourceNSS   = "nss"
)

// bootDatabaseEntry returns the entry of database (passwd or group) whose
// field keyField equals key: from file first, then through getent, which
// also sees the accounts of NSS modules. err means the lookup failed.
func bootDatabaseEntry(ctx context.Context, file, database string, keyField int, key string) ([]string, bootLookup, error) {
	data, readErr := os.ReadFile(file)
	if readErr == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Split(line, ":")
			if !strings.HasPrefix(line, "#") && len(fields) > keyField && fields[keyField] == key {
				return fields, bootInFile, nil
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, bootLookupTimeout)
	defer cancel()
	out, runErr := exec.CommandContext(ctx, bootGetent, database, key).Output()
	var exit *exec.ExitError
	switch {
	case runErr == nil:
		line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
		fields := strings.Split(line, ":")
		if len(fields) > keyField && fields[keyField] == key {
			return fields, bootInNSS, nil
		}
		return nil, bootNotFound, fmt.Errorf("getent %s: unexpected answer", database)
	case errors.As(runErr, &exit) && exit.ExitCode() == 2:
		// getent's "not found", which is also its answer when a source
		// is unavailable: decisive only if every source is local.
		if readErr == nil && bootLocalSourcesOnly(database, key, data) {
			return nil, bootAbsent, nil
		}
		return nil, bootNotFound, nil
	case errors.Is(runErr, exec.ErrNotFound) && readErr == nil:
		// Without NSS tools the file is the whole database.
		return nil, bootAbsent, nil
	}
	if readErr != nil {
		return nil, bootNotFound, fmt.Errorf("%s: %w; getent: %w", file, readErr, runErr)
	}
	return nil, bootNotFound, fmt.Errorf("getent %s: %w", database, runErr)
}

// bootNSSwitchFile names the sources of each account database. A variable
// for the tests.
var bootNSSwitchFile = "/etc/nsswitch.conf"

// bootLocalSourcesOnly reports whether every NSS source of database answers
// for key from local data that is there at boot, so that "not found" means
// the entry does not exist. fileData is the content of the local file.
func bootLocalSourcesOnly(database, key string, fileData []byte) bool {
	conf, err := os.ReadFile(bootNSSwitchFile)
	if errors.Is(err, os.ErrNotExist) {
		// glibc's default for the account databases is "files".
		return true
	}
	if err != nil {
		return false
	}
	sources := []string{"files"}
	for _, line := range strings.Split(string(conf), "\n") {
		line, _, _ = strings.Cut(line, "#")
		name, rest, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(name) == database {
			sources = strings.Fields(rest)
		}
	}
	for _, source := range sources {
		switch {
		case strings.HasPrefix(source, "["):
			// An action such as [NOTFOUND=return].
		case source == "files" || source == "altfiles" || source == "extrausers":
		case source == "compat":
			// "+" lines pull entries from NIS.
			if strings.HasPrefix(string(fileData), "+") || strings.Contains(string(fileData), "\n+") {
				return false
			}
		case source == "systemd":
			// Local drop-ins and the dynamic users of the service manager,
			// except the accounts of systemd-homed (uids 60001-60513), which
			// may not be started yet, and of containers (from 524288).
			if database == "passwd" {
				if uid, err := strconv.ParseUint(key, 10, 32); err != nil || (uid >= 60001 && uid <= 60513) || uid >= 524288 {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// lookupBootAccount returns the user name and primary group of uid.
func lookupBootAccount(ctx context.Context, uid uint32) (name string, gid uint32, where bootLookup, err error) {
	fields, where, err := bootDatabaseEntry(ctx, bootPasswdFile, "passwd", 2, strconv.FormatUint(uint64(uid), 10))
	if err != nil || (where != bootInFile && where != bootInNSS) {
		return "", 0, where, err
	}
	if len(fields) < 4 || fields[0] == "" {
		return "", 0, where, errors.New("malformed passwd entry")
	}
	value, err := strconv.ParseUint(fields[3], 10, 32)
	if err != nil {
		return "", 0, where, errors.New("malformed passwd entry")
	}
	return fields[0], uint32(value), where, nil
}

// bootAccountInGroup reports whether the account (name, primary gid) is a
// member of group. where tells whether the group was found.
func bootAccountInGroup(ctx context.Context, name string, gid uint32, group string) (bool, bootLookup, error) {
	fields, where, err := bootDatabaseEntry(ctx, bootGroupFile, "group", 0, group)
	if err != nil || (where != bootInFile && where != bootInNSS) {
		return false, where, err
	}
	if len(fields) < 4 {
		return false, where, errors.New("malformed group entry")
	}
	if value, err := strconv.ParseUint(fields[2], 10, 32); err == nil && uint32(value) == gid {
		return true, where, nil
	}
	for _, member := range strings.Split(fields[3], ",") {
		if strings.TrimSpace(member) == name {
			return true, where, nil
		}
	}
	return false, where, nil
}

// bootLoginUIDMin returns UID_MIN of /etc/login.defs: below it, accounts are
// system accounts.
func bootLoginUIDMin() uint32 {
	uidMin := uint32(1000)
	f, err := os.Open(bootLoginDefsFile)
	if err != nil {
		return uidMin
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 2 && fields[0] == "UID_MIN" {
			if value, err := strconv.ParseUint(fields[1], 10, 32); err == nil {
				uidMin = uint32(value)
			}
		}
	}
	return uidMin
}

// checkBootAccount decides whether uid may own a connection started without
// any client. wantName is the user name recorded when the connection was
// allowed ("" when none was recorded), wantSource where that account was
// found then ("" when unknown), needGroup whether it was allowed as a member
// of the fuzevpn group. Only decisive evidence refuses (and so disables) a
// connection: an account of the passwd file that is no longer there, or a
// database known to be complete. An account that only a directory may know
// is left undecided when getent does not find it.
func (e *Engine) checkBootAccount(ctx context.Context, uid uint32, wantName, wantSource string, needGroup bool) bootCheck {
	if uid == 0 {
		return bootCheck{verdict: bootAllowed, name: "root", source: bootSourceFiles}
	}
	if uid < bootLoginUIDMin() || uid == bootOverflowUID {
		return bootCheck{verdict: bootRefused, reason: "system account"}
	}
	name, gid, where, err := lookupBootAccount(ctx, uid)
	switch {
	case err != nil:
		return bootCheck{verdict: bootUndecided, reason: err.Error()}
	case where == bootAbsent:
		return bootCheck{verdict: bootRefused, reason: "the account no longer exists"}
	case where == bootNotFound && wantSource == bootSourceFiles:
		return bootCheck{verdict: bootRefused, reason: "the account is no longer in " + bootPasswdFile}
	case where == bootNotFound:
		return bootCheck{verdict: bootUndecided, reason: "the account was not found; its directory may be unavailable"}
	}
	if wantName != "" && name != wantName {
		return bootCheck{verdict: bootRefused, reason: "the uid now belongs to another account"}
	}
	source := bootSourceFiles
	if where == bootInNSS {
		source = bootSourceNSS
	}
	inGroup, groupWhere, err := bootAccountInGroup(ctx, name, gid, ControlGroup)
	if err != nil {
		return bootCheck{verdict: bootUndecided, reason: err.Error()}
	}
	if needGroup && groupWhere == bootNotFound {
		return bootCheck{verdict: bootUndecided, reason: "the " + ControlGroup + " group was not found"}
	}
	if needGroup && !inGroup {
		return bootCheck{verdict: bootRefused, reason: "the account left the " + ControlGroup + " group"}
	}
	return bootCheck{verdict: bootAllowed, name: name, inGroup: inGroup, source: source}
}

// The boot connection.
//
// At startup the service reconnects WireGuard for one account: the one whose
// connection a service restart interrupted (resume record), or else the
// account that enabled the connection at startup. The attempts go on, with a
// growing delay, until one succeeds; a network change or the end of a suspend
// starts the next one at once and the delays over. They stop as soon as a
// client takes over. An account that a directory service (SSSD, LDAP,
// systemd-homed) does not know yet is waited for in the same way, with
// nothing armed.

// Retry delays of the boot connection: bootRetryFirst after the first
// failure, doubled after each one up to bootRetryMax. Variables for the
// tests.
var (
	bootRetryFirst = 10 * time.Second
	bootRetryMax   = 5 * time.Minute
)

// bootAttempted, when set (tests only), is called after each attempt.
var bootAttempted func(*ipc.Error)

// bootConnect makes one attempt of the boot connection. A variable for the
// tests.
var bootConnect = (*Engine).connectWireGuard

var (
	// errBootSuperseded stops a boot attempt that a client overtook while
	// it waited for the engine lock. Never sent to a client.
	errBootSuperseded = &ipc.Error{Code: "boot_connection_superseded", Message: "A client changed the VPN during the connection at startup."}
	// errShuttingDown refuses every operation once Shutdown has begun.
	errShuttingDown = &ipc.Error{Code: "service_stopping", Message: "The FuzeVPN service is stopping."}
)

type bootKind string

const (
	bootAutoConnect bootKind = "autoconnect"
	bootResume      bootKind = "resume"
)

// bootRun is one boot connection in progress.
type bootRun struct {
	kind bootKind
	uid  uint32
	// mu guards what the run brings back, which the goroutine of the run
	// completes once its account resolves and updateStealthEntries renews:
	// each attempt works on a copy (target). name and source are first those
	// recorded for the account, then those found.
	mu        sync.Mutex
	name      string
	source    string
	account   string
	publicKey string
	args      wgConnectArgs
	opts      Options
	// needGroup: the account was allowed as a member of the fuzevpn group.
	needGroup bool
	// restored: the protection in place at startup came from the previous
	// run (armed kill switch) and is never released by the boot connection.
	restored bool
	// unchecked: the account databases have not accepted the account yet.
	// unverified: the vault could not verify it yet (or no longer, when an
	// attempt could not read the identity), so account, args and opts are
	// unknown or stale. resolveBoot decides both again before each attempt;
	// only the goroutine of the run touches them once it is launched.
	unchecked, unverified bool
	// connect, when set, makes one attempt instead of bootConnect with the
	// target of the run: the recovery of a lost OpenVPN tunnel (recovery.go).
	connect func(ctx context.Context, caller ipc.Caller) *ipc.Error
	// at is the placement of the connection connect makes, instead of that
	// of args.
	at *placement
	// still, when set, tells under the engine lock whether the run still has
	// something to bring back: a recovery ends when the configuration it
	// replays was forgotten or replaced.
	still func() bool

	ctx    context.Context
	cancel context.CancelFunc
	// settled is set when the run ended by itself (connected, or abandoned
	// for good), not because a client or the service stopped it.
	settled atomic.Bool
	// stopped is set when a client action, a change of the setting or the
	// sign-out of the account stopped the run (stopBoot). Shutdown records
	// neither a stopped nor a settled run: a resume the user just ended by
	// disconnecting must not come back, with its kill switch, at the next
	// start.
	stopped atomic.Bool
	// dropped is set with the record of the resumption removed for good: the
	// run stays current for a moment, during which a client may renew its
	// entries. resumeMu guards it.
	dropped bool
}

// resumable reports whether Shutdown records the run, while it has not
// connected yet, for the next start of the service: a resume, or the
// recovery of a lost WireGuard tunnel. An OpenVPN recovery is not, as an
// OpenVPN connection is not.
func (run *bootRun) resumable() bool {
	return run.kind == bootResume || (run.kind == bootRecover && run.target().args.ServerPublicKey != "")
}

// target returns the connection the run brings back, as it is now.
func (run *bootRun) target() *wgReconnectCache {
	run.mu.Lock()
	defer run.mu.Unlock()
	return &wgReconnectCache{uid: run.uid, account: run.account, publicKey: run.publicKey, args: run.args, opts: run.opts}
}

// placement returns what the connection of the run is tied to (placement.go).
func (run *bootRun) placement() placement {
	if run.at != nil {
		return *run.at
	}
	return run.target().args.placement()
}

// renew gives the run the entries of renewed, a Stealth connection of
// account, if they renew its own (renewEntries).
func (run *bootRun) renew(account string, renewed wgConnectArgs) (ok bool) {
	run.mu.Lock()
	defer run.mu.Unlock()
	run.args, ok = renewEntries(run.account, run.args, account, renewed)
	return ok
}

// subject names the run in the journal.
func (run *bootRun) subject() string {
	if run.kind == bootRecover {
		return "tunnel recovery"
	}
	return "boot connection"
}

// bootSharedMethods change the VPN that every account shares. Another
// account allowed to use them at that moment takes over from the boot
// connection; other methods only act on the caller's own data.
var bootSharedMethods = map[string]bool{
	"prepareConnection": true, "connect": true, "connectStealth": true, "connectAmneziaWG": true, "importAndConnect": true, "reconnect": true,
	"disconnect": true, "disconnectAll": true, "suspendForMigration": true,
}

// connectionMethods prepare or start a connection: once Shutdown has
// begun, they are refused with service_stopping.
var connectionMethods = map[string]bool{"prepareConnection": true, "connect": true, "connectStealth": true, "connectAmneziaWG": true, "importAndConnect": true, "reconnect": true}

// supersedeBoot stops the boot connection when a client action of caller
// takes over from it: any tunnel action of the account of the boot
// connection, or an action on the shared VPN by another account that the
// ownership rules let through, root included. Root that resets its own
// identity only acts on its own data, as any account. A request the ownership
// check is about to refuse (an account that does not own the restored kill
// switch) changes nothing. An explicit release follows the release rule
// (lockForRelease): an
// authorized account that releases the protection of an owner who is away
// also ends that owner's boot connection, which would otherwise arm it
// again on its next attempt.
func (e *Engine) supersedeBoot(caller ipc.Caller, method string) {
	run := e.stoppableBoot()
	if run == nil {
		return
	}
	// Once Shutdown has begun, a connection is refused (service_stopping)
	// and changes nothing: it must not keep Shutdown from recording the
	// run for its resumption. A disconnect still takes effect, and stops it.
	if e.closing.Load() && connectionMethods[method] {
		return
	}
	if caller.UID == run.uid {
		e.stopBoot(run)
		return
	}
	if !bootSharedMethods[method] {
		return
	}
	owns := e.callerOwns(caller)
	if !owns && (method == "disconnect" || method == "disconnectAll" || method == "suspendForMigration") {
		owns = e.callerMayRelease(caller)
	}
	if owns {
		e.stopBoot(run)
	}
}

// cancelBoot stops the boot connection if match accepts it. It returns the run
// this call stopped, nil for one a client already did.
func (e *Engine) cancelBoot(match func(*bootRun) bool) *bootRun {
	if run := e.stoppableBoot(); run != nil && match(run) && e.stopBoot(run) {
		return run
	}
	return nil
}

// stoppableBoot returns the boot connection a client may stop: the one in
// progress or, once Shutdown has begun, the one Shutdown will record. The
// latter may already have cleared e.boot (beginShutdown cancels it) while a
// request the server accepted before the signal still runs.
func (e *Engine) stoppableBoot() *bootRun {
	e.bootMu.Lock()
	defer e.bootMu.Unlock()
	if e.boot != nil {
		return e.boot
	}
	return e.shutdownRun
}

// stopBoot stops run on behalf of a client, so that neither Shutdown nor the
// record of a resumption in progress brings it back at the next start. The
// record of a run that connected is not its own any more: it is the one of
// the tunnel, which Shutdown wrote. It reports whether run was not stopped
// yet.
func (e *Engine) stopBoot(run *bootRun) bool {
	first := !run.stopped.Swap(true)
	run.cancel()
	if run.resumable() && !run.settled.Load() {
		e.resumeMu.Lock()
		defer e.resumeMu.Unlock()
		e.removeResumeRecord()
	}
	return first
}

func (e *Engine) clearBoot(run *bootRun) {
	e.bootMu.Lock()
	if e.boot == run {
		e.boot = nil
	}
	e.bootMu.Unlock()
}

// startBootConnection runs once from Restore.
//
// interrupted is the protection of the WireGuard connection that the previous
// run of the service left without stopping (interruptedProtection), if any.
func (e *Engine) startBootConnection(ctx context.Context, interrupted *protection) {
	if intent := e.readResumeIntent(); intent != nil && e.startResume(ctx, intent) {
		return
	}
	if interrupted != nil && e.resumeInterrupted(ctx, interrupted) {
		return
	}
	e.autoConnect(ctx)
}

// autoConnect reconnects the configured account at startup with its last
// WireGuard configuration.
func (e *Engine) autoConnect(ctx context.Context) {
	if run := e.autoConnectRun(ctx); run != nil {
		e.launchBoot(ctx, run)
	}
}

// autoConnectRun returns the run of the connection at startup, or nil when
// there is nothing to connect. The run still waits for its account when it
// cannot be checked now (resolveBoot).
func (e *Engine) autoConnectRun(ctx context.Context) *bootRun {
	s, err := e.readSettings()
	if err != nil {
		slog.Warn("connection at startup skipped: settings unavailable", "error", err)
		return nil
	}
	if s.AutoConnectUID == nil {
		return nil
	}
	// The service starts more often than the computer: a disconnect holds
	// until the next start of the computer (stop.go).
	if e.stopped.Load().concerns(*s.AutoConnectUID) {
		slog.Info("connection at startup skipped: the VPN was disconnected since the computer started", "uid", *s.AutoConnectUID)
		return nil
	}
	run := &bootRun{
		kind: bootAutoConnect, uid: *s.AutoConnectUID, name: s.AutoConnectName, source: s.AutoConnectSource, needGroup: s.AutoConnectGroup,
		restored: e.protected(), unchecked: true,
	}
	if _, ok := e.resolveBoot(ctx, run); !ok {
		return nil
	}
	return run
}

// protected reports whether a protection is in place.
func (e *Engine) protected() bool {
	e.state.RLock()
	defer e.state.RUnlock()
	return e.prot != nil
}

// protectedForAnother reports whether the protection in place belongs to
// another account than uid. A connection the service makes at startup never
// replaces it, even for root.
func (e *Engine) protectedForAnother(uid uint32) bool {
	e.state.RLock()
	defer e.state.RUnlock()
	return e.prot != nil && e.prot.Owner != uid
}

// resolveBoot checks the account of a run of the startup, then reads what the
// run brings back, unless both are done. ready is false while the account
// databases or the vault cannot tell: a directory service (SSSD, LDAP,
// systemd-homed) may answer after this service at boot, and the run asks
// again before each attempt, with nothing armed meanwhile. ok is false when
// there is nothing to bring back, or no longer.
func (e *Engine) resolveBoot(ctx context.Context, run *bootRun) (ready, ok bool) {
	if run.unchecked {
		account := e.checkBootAccount(ctx, run.uid, run.name, run.source, run.needGroup)
		switch account.verdict {
		case bootRefused:
			if run.kind == bootAutoConnect {
				slog.Warn("connection at startup disabled", "uid", run.uid, "reason", account.reason)
				e.updateAutoConnect(run.uid, func(s *settings) { *s = settings{} })
			} else {
				slog.Warn("previous connection not resumed", "uid", run.uid, "reason", account.reason)
			}
			return false, false
		case bootUndecided:
			report := slog.Warn
			if run.ctx != nil {
				// Already reported before the run was launched.
				report = slog.Debug
			}
			report("the account of the boot connection cannot be checked now", "kind", string(run.kind), "uid", run.uid, "reason", account.reason)
			return false, true
		}
		if run.kind == bootAutoConnect && (run.name == "" || run.source == "") {
			// Enabled by an earlier version: bind it to the account now.
			e.updateAutoConnect(run.uid, func(s *settings) {
				if s.AutoConnectName == "" {
					s.AutoConnectName = account.name
					s.AutoConnectGroup = account.inGroup && run.uid != 0
				}
				s.AutoConnectSource = account.source
			})
		}
		run.mu.Lock()
		run.name, run.source = account.name, account.source
		run.mu.Unlock()
		run.unchecked, run.unverified = false, true
		if e.protectedForAnother(run.uid) {
			return false, false
		}
	}
	switch {
	case !run.unverified:
	case run.kind == bootResume:
		ready, ok := e.verifyResume(run)
		return ready, ok && (ready || !e.bootAccountGone(ctx, run))
	case !e.refreshBootConnection(ctx, run):
		return false, false
	}
	return !run.unverified, true
}

// updateAutoConnect changes the settings if the boot connection still
// belongs to uid.
func (e *Engine) updateAutoConnect(uid uint32, change func(*settings)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s, err := e.readSettings()
	if err != nil {
		slog.Warn("connection at startup settings unavailable", "error", err)
		return
	}
	if !s.autoConnectEnabledFor(uid) {
		return
	}
	change(&s)
	if err := e.saveSettings(s); err != nil {
		slog.Warn("settings not saved", "error", err)
	}
}

// launchBoot starts run in the background. The end of parent (the process
// context, which SIGTERM cancels) does not stop it: only a client, a change
// of the setting or Shutdown does, so that Shutdown still sees a resume that
// has not connected yet and records it again.
func (e *Engine) launchBoot(parent context.Context, run *bootRun) {
	run.ctx, run.cancel = context.WithCancel(context.WithoutCancel(parent))
	e.bootMu.Lock()
	previous := e.boot
	e.boot = run
	e.bootMu.Unlock()
	if previous != nil {
		previous.cancel()
	}
	if !e.goBackground(func() { e.runBoot(run) }) {
		run.cancel()
		e.clearBoot(run)
	}
}

// replaceBoot puts next, the connection at startup, in the place of run, a
// resumption that ended while it waited for its account. It reports false
// when a client acted meanwhile: next is then not wanted. The context of next
// derives from that of run, so a client that stops run also stops next.
func (e *Engine) replaceBoot(run, next *bootRun) bool {
	// Under the lock that a change of the setting holds: it finds next.
	e.mu.Lock()
	defer e.mu.Unlock()
	if s, err := e.readSettings(); err != nil || !s.autoConnectEnabledFor(next.uid) {
		return false
	}
	// A client may have renewed the entries since next read them.
	next.args = e.savedEntries(next.uid, next.account, next.args)
	next.ctx, next.cancel = context.WithCancel(run.ctx)
	e.bootMu.Lock()
	defer e.bootMu.Unlock()
	if e.boot != run || run.ctx.Err() != nil {
		next.cancel()
		return false
	}
	e.boot = next
	return true
}

// bootEnd tells how a run ended.
type bootEnd int

const (
	// bootFailed: without a connection, given up or stopped.
	bootFailed bootEnd = iota
	bootConnected
	// bootNothing: the wait for the account ended with nothing to bring back.
	bootNothing
	// bootReplaced: another run took its place (replaceBoot).
	bootReplaced
)

func (e *Engine) runBoot(run *bootRun) {
	// First, so it runs last: a panic ends the run, after the cleanup below,
	// instead of the service, which would hit it again at every start while
	// the setting or the resume record is there.
	defer logPanic("boot connection")
	end := bootFailed
	defer func() {
		e.dropResumeRecord(run)
		run.cancel()
		e.clearBoot(run)
		// The status said "reconnecting" until now.
		if (end == bootFailed || end == bootNothing) && !e.closing.Load() {
			e.events.publish("statusChanged")
		}
	}()
	end = e.attemptBoot(run)
	if end == bootNothing && run.kind == bootResume {
		// As when the record of the resumption does not apply at startup.
		e.dropResumeRecord(run)
		if next := e.autoConnectRun(run.ctx); next != nil && e.replaceBoot(run, next) {
			end = bootReplaced
			e.runBoot(next)
		}
	}
}

// attemptBoot makes the attempts of run until it ends.
func (e *Engine) attemptBoot(run *bootRun) bootEnd {
	wake := e.bootWakeups(run.ctx)
	// The guard runs once connectWireGuard holds the engine lock: a client
	// operation that took over while the attempt waited for the lock is
	// never undone.
	// The options of a protection in place win over those of the record
	// (armedOptions).
	ctx := withArmedOptions(withOperationGuard(run.ctx, func() *ipc.Error { return e.bootStillWanted(run) }))
	ctx = context.WithValue(ctx, armingRunKey{}, run)
	if run.kind == bootRecover {
		ctx = context.WithValue(ctx, recoveringKey{}, true)
	}
	caller := ipc.Caller{UID: run.uid}
	connect := run.connect
	if connect == nil {
		// The target is read at each attempt: its Stealth entries may have
		// been renewed, or its record read again, since the last one.
		connect = func(ctx context.Context, caller ipc.Caller) *ipc.Error {
			target := run.target()
			if err := e.wireGuardReplayable(target); err != nil {
				return err
			}
			return bootConnect(e, ctx, caller, target.args, target.opts)
		}
	}
	subject := run.subject()
	delay := bootRetryFirst
	// failure is the cause of the last failed attempt: the same one again is
	// not worth a line of the journal every five minutes for as long as it
	// lasts (a local network that covers a tunnel address).
	failure := ""
	for attempt := 1; ; attempt++ {
		if run.unchecked || run.unverified {
			slog.Info("boot connection waits for its account to resolve", "kind", string(run.kind), "uid", run.uid, "retry_in", delay.String())
			var ready, ok bool
			if delay, ok = e.bootPause(run, wake, delay); !ok {
				return bootFailed
			}
			if ready, ok = e.resolveBoot(run.ctx, run); !ok {
				// Abandoned for good. A run that went back to waiting after
				// an attempt (identity unreadable while the account could not
				// be verified) may have armed the protection meanwhile.
				run.settled.Store(true)
				e.releaseBootProtection(run)
				return bootNothing
			}
			if !ready {
				continue
			}
			// The pauses of the wait say nothing of the attempts.
			delay = bootRetryFirst
		}
		e.keepResumeRecord(run)
		err := connect(ctx, caller)
		if bootAttempted != nil {
			bootAttempted(err)
		}
		if err != nil && err.Code == errStealthExpired.Code && run.ctx.Err() == nil {
			if e.entriesUsable(run) {
				continue
			}
			if clockUnsynchronized() {
				// The entries are compared with a clock that a time daemon has
				// not corrected yet: they may still be valid.
				err = errClockUnsynchronized
			}
		}
		switch {
		case err == nil:
			run.settled.Store(true)
			slog.Info(subject+" established", "kind", string(run.kind), "attempt", attempt)
			return bootConnected
		case run.ctx.Err() != nil || err.Code == errBootSuperseded.Code || err.Code == errShuttingDown.Code || err == errNothingToResume:
			slog.Info(subject+" stopped: a client or the service took over", "kind", string(run.kind))
			return bootFailed
		case err.Code == errOwnedByAnotherUser.Code:
			run.settled.Store(true)
			slog.Info(subject+" stopped: another account controls the VPN", "kind", string(run.kind))
			return bootFailed
		case err.Code == errKeyUnavailable.Code && e.bootAccountUnverified(run.uid) && !e.bootAccountGone(run.ctx, run):
			// The identity was not readable because the vault cannot verify
			// the account now (directory service not answering), not because
			// it is missing: the run goes on instead of giving up for good.
			// An autoconnect run waits for the account and reads its record
			// again, as one that starts unverified does; a resume keeps the
			// configuration it recorded and retries below.
			if run.kind == bootAutoConnect {
				run.unverified = true
				continue
			}
		case networkConflict(err):
			// Refused because of the network of the moment (a subnet that
			// covers a tunnel address, the answer of a resolver): another
			// network may accept it. The attempts go on, and the protection
			// an earlier attempt armed stays: giving up here would let any
			// network that announces such a subnet lift the kill switch.
		case bootFinalCodes[err.Code], err.Code == errStorage.Code && e.bootAccountGone(run.ctx, run):
			// The second case is the identity of an account removed meanwhile,
			// which the vault reports as one it cannot verify.
			run.settled.Store(true)
			slog.Warn(subject+" abandoned", "kind", string(run.kind), "code", err.Code)
			e.releaseBootProtection(run)
			return bootFailed
		}
		cause := err.Code
		if networkConflict(err) {
			cause = "network_conflict"
		}
		switch {
		case cause == failure:
			slog.Debug(subject+" attempt failed again", "kind", string(run.kind), "attempt", attempt, "code", err.Code, "retry_in", delay.String())
		case err.Code == errClockUnsynchronized.Code:
			// The clock may synchronize meanwhile (the protection lets the
			// time daemons reach servers given by address): the attempts
			// go on.
			slog.Warn(subject+" attempt failed: the server did not confirm the handshake, or its Stealth entries have expired, and the clock seems wrong",
				"kind", string(run.kind), "attempt", attempt, "code", err.Code, "retry_in", delay.String())
		case networkConflict(err):
			slog.Warn(subject+" attempt failed: a tunnel address lies in a local network of this computer, or the name of the server resolves to a DNS server of the VPN; "+
				"the attempts go on, and an armed protection keeps blocking until a disconnect",
				"kind", string(run.kind), "attempt", attempt, "retry_in", delay.String())
		default:
			slog.Info(subject+" attempt failed", "kind", string(run.kind), "attempt", attempt, "code", err.Code, "retry_in", delay.String())
		}
		failure = cause
		var ok bool
		if delay, ok = e.bootPause(run, wake, delay); !ok {
			return bootFailed
		}
	}
}

// bootFinalCodes are the failures that end a run: the same attempt would fail
// the same way until a client acts. Expired Stealth entries, a refused
// configuration, an identity the account no longer holds, an OpenVPN profile
// the service or the installed OpenVPN refuses, a certificate the server
// refuses, a device that moved or changed since. The other final failures of
// OpenVPN (ovpn.FinalFailure) may come from this computer or its network at
// that moment.
var bootFinalCodes = map[string]bool{
	errMisplaced.Code: true, errInvalidConfig.Code: true, errKeyUnavailable.Code: true, errStealthExpired.Code: true, errProfileRejected: true,
	"openvpn_client_certificate_rejected": true, "openvpn_dco_profile_incompatible": true,
}

// networkConflict reports whether err refuses a configuration because of the
// network of the moment, whatever the protocol.
func networkConflict(err *ipc.Error) bool {
	return err == errNetworkConflict || err == errOpenVPNNetworkConflict
}

// entriesUsable reports whether the Stealth entries of run, which an attempt
// found expired, can be used after all: a client renewed them meanwhile, or a
// time daemon corrected the clock. A renewal in progress holds the engine
// lock.
func (e *Engine) entriesUsable(run *bootRun) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	args := run.target().args
	return args.Stealth != nil && stealthReplayable(args)
}

// bootPause waits delay, or less when the network comes back or the computer
// wakes up. It returns the delay of the next pause: twice this one, or the
// first one again after such an event, since the failures before it say
// nothing about what follows. ok is false when the run was stopped meanwhile.
func (e *Engine) bootPause(run *bootRun, wake <-chan struct{}, delay time.Duration) (next time.Duration, ok bool) {
	e.keepResumeRecord(run)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-run.ctx.Done():
		return 0, false
	case <-wake:
		return bootRetryFirst, true
	case <-timer.C:
		return min(delay*2, bootRetryMax), true
	}
}

// refreshBootConnection reads again the record of a run whose account the
// vault could not verify yet (a directory-service account that resolves
// after this service at boot). It reports false when there is no usable
// boot connection any more, also because the device moved or changed since, or
// no such account; run stays unverified while the account is still unverified.
func (e *Engine) refreshBootConnection(ctx context.Context, run *bootRun) bool {
	var last lastWireGuard
	ready, ok := e.loadBootConnection(run.uid, &last)
	if !ok {
		slog.Info("boot connection abandoned: no usable configuration", "uid", run.uid)
		return false
	}
	if ready {
		fault, undecided := e.placementFault(e.records(), run.uid, last.Args.placement())
		if fault != nil {
			slog.Warn("boot connection abandoned: it needs a new WireGuard connection first", "uid", run.uid, "reason", fault)
			return false
		}
		ready = !undecided && e.withSavedSettings(run.uid, &last)
	}
	if ready {
		e.takeLastConnection(run, last)
		run.mu.Lock()
		run.opts = last.Options
		run.mu.Unlock()
		run.unverified = false
		return true
	}
	return !e.bootAccountGone(ctx, run)
}

// bootAccountGone reports whether the account of run no longer qualifies,
// although it did when the run was launched. The vault alone cannot tell: it
// answers the same for a removed account, whose records are erased, and for
// one whose directory service does not answer. Only decisive evidence counts
// (checkBootAccount). A recovery never went through that check, which refuses
// system accounts, and keeps its protection however it ends: it goes on.
func (e *Engine) bootAccountGone(ctx context.Context, run *bootRun) bool {
	if run.kind == bootRecover {
		return false
	}
	account := e.checkBootAccount(ctx, run.uid, run.name, run.source, false)
	if account.verdict != bootRefused {
		return false
	}
	slog.Warn(run.subject()+": the account no longer qualifies", "uid", run.uid, "reason", account.reason)
	return true
}

// withSavedSettings gives last, the connection at startup of uid, the settings
// that its account has saved since that connection was made: the protections,
// the split tunnel and the automatic reconnection. Each of the two records
// that is absent or unreadable leaves what last says instead. A protection in
// place keeps its own options (armedOptions), not the automatic reconnection,
// which is no part of it. It reports false, and changes nothing, while the
// vault cannot verify the account.
func (e *Engine) withSavedSettings(uid uint32, last *lastWireGuard) bool {
	unverified := false
	read := func(key string) string {
		text, _, err := e.store.Read(uid, key)
		if errors.Is(err, vault.ErrAccountUnverified) {
			unverified = true
		} else if err != nil {
			slog.Warn("saved settings unreadable: the connection at startup keeps those of the last connection", "key", key, "error", err)
		}
		return text
	}
	securityText, splitText := read(prefs.SecurityKey), read(prefs.SplitKey)
	if unverified {
		return false
	}
	if security, ok := prefs.ParseSecurity(securityText); ok {
		last.Options.KillSwitch, last.Options.DNSProtection, last.Options.WebRTCProtection = security.KillSwitch, security.DNSProtection, security.WebRTCProtection
		last.Args.AutoReconnect = &security.AutoReconnect
	}
	if split, ok := prefs.ParseSplit(splitText); ok {
		mode, ranges, lan := split.Effective()
		last.Options.SplitMode, last.Options.SplitRanges, last.Options.SplitLAN = firewall.SplitMode(mode), ranges, lan
	}
	return true
}

// takeLastConnection gives run the connection of last, which it read from
// wireguard-last.json. Looking its account up may have taken a while since,
// without the engine lock: the Stealth entries a client renewed meanwhile
// replace those of last.
func (e *Engine) takeLastConnection(run *bootRun, last lastWireGuard) {
	e.mu.Lock()
	defer e.mu.Unlock()
	args := e.savedEntries(run.uid, last.AccountID, last.Args)
	run.mu.Lock()
	defer run.mu.Unlock()
	run.account, run.args = last.AccountID, args
}

// bootAccountUnverified reports whether the vault cannot verify the account
// of uid now (loadBootConnection: not ready, but still usable).
func (e *Engine) bootAccountUnverified(uid uint32) bool {
	var last lastWireGuard
	ready, ok := e.loadBootConnection(uid, &last)
	return !ready && ok
}

// bootStillWanted runs under the engine lock before each attempt.
func (e *Engine) bootStillWanted(run *bootRun) *ipc.Error {
	if run.ctx.Err() != nil {
		return errBootSuperseded
	}
	if run.still != nil && !run.still() {
		return errBootSuperseded
	}
	if run.kind == bootAutoConnect && e.stopped.Load().concerns(run.uid) {
		return errBootSuperseded
	}
	// Checked again after a wait for the account. The ownership rules do not
	// say it: they let root act on the protection of every account.
	if run.kind != bootRecover && e.protectedForAnother(run.uid) {
		return errOwnedByAnotherUser
	}
	e.state.RLock()
	busy := e.wgTunnel != nil || e.ovpnProc != nil
	e.state.RUnlock()
	if busy {
		return errBootSuperseded
	}
	// Last, as the connection itself is then the only question left.
	fault, undecided := e.placementFault(e.records(), run.uid, run.placement())
	if fault != nil {
		slog.Warn(run.subject()+" cannot use its connection any more", "kind", string(run.kind), "uid", run.uid, "reason", fault)
		return errMisplaced
	}
	if undecided && run.kind != bootRecover {
		// A recovery brings back the tunnel this run of the service made
		// itself; what comes from a record waits until it can be judged.
		return errStorage
	}
	return nil
}

// bootWakeups signals the network coming back (link up, new address) and
// the end of a suspend, until ctx ends.
func (e *Engine) bootWakeups(ctx context.Context) <-chan struct{} {
	wake := make(chan struct{}, 1)
	go func() {
		// Without it, the attempts still follow their delays.
		defer logPanic("boot wakeups")
		// Each wait resumes after the last event seen, so an event
		// published while the previous one was being handled is not lost.
		var after *int64
		for ctx.Err() == nil {
			ev := e.events.wait(ctx, after, e.events.epoch)
			seq := ev.Seq
			after = &seq
			switch ev.Name {
			case "networkAvailable", "systemResumed":
				select {
				case wake <- struct{}{}:
				default:
				}
			}
		}
	}()
	return wake
}

// releaseBootProtection removes the protection that the attempts of an
// abandoned boot connection installed, so the network is not left blocked
// for an account that cannot connect. A kill switch restored from the
// previous run stays, as does anything a client changed since.
func (e *Engine) releaseBootProtection(run *bootRun) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if run.ctx.Err() == nil {
		e.releaseArmedLocked(run.ctx, run)
	}
}

type armingRunKey struct{}

// armingRun returns the run whose attempt ctx belongs to, nil for a client.
func armingRun(ctx context.Context) *bootRun {
	run, _ := ctx.Value(armingRunKey{}).(*bootRun)
	return run
}

// releaseArmedLocked removes the protection that the attempts of run armed,
// if it is still in place and carries no tunnel, and reports whether it did.
// The engine lock is held.
func (e *Engine) releaseArmedLocked(ctx context.Context, run *bootRun) bool {
	e.state.RLock()
	p := e.prot
	busy := e.wgTunnel != nil || e.ovpnProc != nil
	e.state.RUnlock()
	if e.closing.Load() || run.restored || p == nil || p.armedBy != run || busy {
		return false
	}
	if err := e.releaseLocked(ctx); err != nil {
		slog.Warn("protection of the abandoned boot connection not released", "code", err.Code)
		return true
	}
	slog.Info("protection of the abandoned boot connection released")
	return true
}

// Resuming after a service restart.
//
// A package upgrade restarts the service (systemctl try-restart), and
// Shutdown removes the tunnels. The WireGuard connection that was up is
// recorded at Shutdown and resumed by the next start of the same boot, for
// the same account, whatever the setting of the connection at startup. A
// reboot changes the boot id and discards the record. OpenVPN is not
// resumed: its tls-crypt-v2 client key is never written to disk.
//
// The record stays, its date kept recent, for as long as the resumption
// lasts: a service killed meanwhile takes it up again at its next start. It
// goes with the end of the run, and at once when a client stops it.

// resumeRecord is the connection to resume, in the state directory (root
// only, 0600). Like wireguard-last.json it holds the credentials of the
// Stealth entries of a Stealth connection, or the header protection key of
// the profile of an AmneziaWG connection, and no other secret.
const resumeRecord = "resume.json"

// resumeMaxAge bounds the stop of the service that a resume may follow.
const resumeMaxAge = 10 * time.Minute

// bootIDFile identifies the current boot. A variable for the tests.
var bootIDFile = "/proc/sys/kernel/random/boot_id"

type resumeIntent struct {
	UID       uint32 `json:"uid"`
	Name      string `json:"name,omitempty"`
	Source    string `json:"source,omitempty"`
	BootID    string `json:"boot_id"`
	AccountID string `json:"account_id"`
	PublicKey string `json:"public_key"`
	// Args are empty while the connection is still to be read from
	// wireguard-last.json (verifyResume): the service ended without Shutdown,
	// and the account has not resolved since.
	Args    wgConnectArgs `json:"args"`
	Options Options       `json:"options"`
	SavedAt time.Time     `json:"saved_at"`
}

func (e *Engine) resumePath() string { return filepath.Join(e.cfg.StateDir, resumeRecord) }

// ForgetResume removes the connection recorded for the next start of the
// service. The administrator recovery (fuzevpnd --recover-network) calls it,
// so that a start after the recovery does not reconnect, and re-arm, what
// the administrator just removed.
func ForgetResume(cfg Config) error {
	path := filepath.Join(cfg.StateDir, resumeRecord)
	// On a read-only file system, removing fails even when there is nothing
	// to remove.
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return os.Remove(path)
}

func currentBootID() string {
	data, err := os.ReadFile(bootIDFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// optionsInForce returns the options of the protection in place when it
// belongs to uid, or fallback. A preparation may have changed them since the
// connection that fallback comes from succeeded.
func (e *Engine) optionsInForce(uid uint32, fallback Options) Options {
	e.state.RLock()
	defer e.state.RUnlock()
	if e.prot != nil && e.prot.Owner == uid {
		return e.prot.Options
	}
	return fallback
}

// resumeIntentOf returns what brings connection back at the next start, for
// the account recorded as name, found in source.
func (e *Engine) resumeIntentOf(connection *wgReconnectCache, name, source string) *resumeIntent {
	return &resumeIntent{
		UID: connection.uid, Name: name, Source: source, AccountID: connection.account, PublicKey: connection.publicKey,
		Args: connection.args, Options: e.optionsInForce(connection.uid, connection.opts),
	}
}

// saveResumeLocked records, during Shutdown, the WireGuard connection about
// to be removed, or the resume still being attempted (run) unless a client
// stopped it, so that the next start of this boot reconnects it. Any other
// record is removed.
func (e *Engine) saveResumeLocked(ctx context.Context, run *bootRun) {
	var intent *resumeIntent
	e.state.RLock()
	cache := e.wgReconnect
	if e.wgTunnel == nil || cache == nil || cache.uid != e.wgOwner {
		cache = nil
	}
	openVPN := e.ovpnProc != nil
	e.state.RUnlock()
	stopped := func() bool { return false }
	switch {
	case cache != nil:
		intent = e.resumeIntentOf(cache, "", "")
	case run != nil && run.resumable() && !run.settled.Load():
		intent, stopped = e.resumeIntentOfRun(run), func() bool { return run.stopped.Load() || run.dropped }
	}
	if intent != nil && intent.Name == "" {
		if intent.UID == 0 {
			intent.Name, intent.Source = "root", bootSourceFiles
		} else if name, _, where, err := lookupBootAccount(ctx, intent.UID); err == nil && (where == bootInFile || where == bootInNSS) {
			intent.Name, intent.Source = name, bootSourceFiles
			if where == bootInNSS {
				intent.Source = bootSourceNSS
			}
		}
	}
	// A client that stops the run from now on removes the record itself
	// (stopBoot). A run that ended before has removed it (dropResumeRecord).
	e.resumeMu.Lock()
	defer e.resumeMu.Unlock()
	if intent == nil || stopped() {
		if openVPN {
			slog.Warn("the OpenVPN connection is not resumed after the service restarts")
		}
		e.removeResumeRecord()
		return
	}
	if err := e.writeResumeRecord(intent); err != nil {
		slog.Warn("connection not recorded for the service restart", "error", err)
		return
	}
	slog.Info("connection recorded for the next start of the service")
}

func (e *Engine) resumeIntentOfRun(run *bootRun) *resumeIntent {
	target := run.target()
	run.mu.Lock()
	name, source := run.name, run.source
	run.mu.Unlock()
	return e.resumeIntentOf(target, name, source)
}

// keepResumeRecord dates the record of a resumption in progress again.
func (e *Engine) keepResumeRecord(run *bootRun) {
	if run.kind != bootResume {
		return
	}
	e.resumeMu.Lock()
	defer e.resumeMu.Unlock()
	if run.ctx.Err() != nil || run.dropped || e.closing.Load() {
		return
	}
	if err := e.writeResumeRecord(e.resumeIntentOfRun(run)); err != nil {
		slog.Warn("the resumption in progress is not recorded: it does not survive the end of the service", "error", err)
	}
}

// dropResumeRecord removes the record of a resumption that ended. Once
// Shutdown has begun, the record is its own.
func (e *Engine) dropResumeRecord(run *bootRun) {
	if run.kind != bootResume {
		return
	}
	e.resumeMu.Lock()
	defer e.resumeMu.Unlock()
	if !e.closing.Load() {
		run.dropped = true
		e.removeResumeRecord()
	}
}

// writeResumeRecord dates intent and writes it. resumeMu is held.
func (e *Engine) writeResumeRecord(intent *resumeIntent) error {
	if intent.BootID = currentBootID(); intent.BootID == "" {
		e.removeResumeRecord()
		return errors.New("boot id unavailable")
	}
	intent.SavedAt = time.Now().UTC()
	data, err := json.Marshal(intent)
	if err != nil {
		return err
	}
	return vault.WriteFileAtomic(e.resumePath(), data, 0o600)
}

// removeResumeRecord removes the record. resumeMu is held, or no run and no
// client exist yet.
func (e *Engine) removeResumeRecord() {
	if err := os.Remove(e.resumePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("resume record not removed", "error", err)
	}
}

// readResumeIntent reads the resume record. It returns nil, and removes the
// record, unless it was written during this boot, less than resumeMaxAge ago.
func (e *Engine) readResumeIntent() (intent *resumeIntent) {
	data, err := os.ReadFile(e.resumePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	defer func() {
		if intent == nil {
			e.removeResumeRecord()
		}
	}()
	if err != nil {
		slog.Warn("resume record unreadable", "error", err)
		return nil
	}
	var saved resumeIntent
	if err := json.Unmarshal(data, &saved); err != nil {
		slog.Warn("resume record damaged", "error", err)
		return nil
	}
	if boot := currentBootID(); boot == "" || saved.BootID != boot {
		// The computer restarted: only the connection at startup applies.
		return nil
	}
	if age := time.Since(saved.SavedAt); age < 0 || age > resumeMaxAge {
		slog.Info("previous connection not resumed: the service was stopped too long ago")
		return nil
	}
	return &saved
}

// startResume starts reconnecting intent. It reports false, and removes the
// record, when the intent no longer applies.
func (e *Engine) startResume(ctx context.Context, intent *resumeIntent) bool {
	run := &bootRun{
		kind: bootResume, uid: intent.UID, name: intent.Name, source: intent.Source, account: intent.AccountID, publicKey: intent.PublicKey,
		args: intent.Args, opts: intent.Options, restored: e.protected(), unchecked: true,
	}
	if _, ok := e.resolveBoot(ctx, run); !ok {
		e.removeResumeRecord()
		return false
	}
	e.launchBoot(ctx, run)
	return true
}

// verifyResume checks that the connection of a resume run whose account
// resolves is still one of the identity of that account: another one cannot
// carry it. The connection is read from wireguard-last.json when the previous
// run of the service ended without recording it. ready and ok are those of
// resolveBoot.
func (e *Engine) verifyResume(run *bootRun) (ready, ok bool) {
	target := run.target()
	unrecorded := target.args.ServerPublicKey == ""
	var last lastWireGuard
	if unrecorded {
		if ready, ok := e.loadBootConnection(run.uid, &last); !ready {
			return false, ok
		}
		if !recoveryWanted(last.Args.AutoReconnect) {
			slog.Info("interrupted connection not resumed: automatic reconnection is off for this connection", "uid", run.uid)
			return false, false
		}
		target.account, target.args = last.AccountID, last.Args
	}
	id, err := e.idsFor(target.args).Load(run.uid)
	if err != nil {
		return false, errors.Is(err, vault.ErrAccountUnverified)
	}
	public, err := id.PublicKey()
	if err != nil || id.AccountID != target.account || (!unrecorded && public != target.publicKey) {
		return false, false
	}
	if unrecorded {
		e.takeLastConnection(run, last)
	}
	run.mu.Lock()
	run.publicKey = public
	run.mu.Unlock()
	run.unverified = false
	slog.Info("resuming the connection interrupted by the end of the service", "uid", run.uid, "recorded", !unrecorded)
	return true, true
}

// A service that ended without Shutdown.
//
// Killed or crashed, the service writes no resume record, and systemd starts
// it again. The kill switch is restored from protection.json, and the window
// reconnects when it is open (reconnect resumes wireguard-last.json). Without
// it, the computer stayed blocked. The protection record therefore names the
// boot during which its WireGuard connection was last made (ResumeBoot), and
// Shutdown clears it: a start that still finds the current boot there
// resumes that connection itself, as after a restart of the service. OpenVPN
// is not resumed, here either: its tls-crypt-v2 client key is never written
// to disk.

// interruptedProtection returns the protection of a WireGuard connection that
// was wanted when the previous run of the service ended without Shutdown
// during this boot, or nil. It reads the record itself: one without a kill
// switch is not restored, yet its connection is resumed too, under the same
// options.
func (e *Engine) interruptedProtection() *protection {
	data, err := os.ReadFile(e.protectionPath())
	if err != nil {
		return nil
	}
	var saved protection
	if json.Unmarshal(data, &saved) != nil || saved.Protocol != WireGuard || !saved.ResumeWireGuard || saved.Owner == ownerAnyone {
		return nil
	}
	if boot := currentBootID(); boot == "" || saved.ResumeBoot != boot {
		return nil
	}
	return &saved
}

// endResumeBootLocked ends, during Shutdown, the resumption reserved to a
// service that ended without it: after a Shutdown only the resume record
// decides. The engine lock is held.
func (e *Engine) endResumeBootLocked() {
	p := e.prot
	if p == nil || p.ResumeBoot == "" {
		return
	}
	updated := *p
	updated.ResumeBoot = ""
	if err := e.persistProtection(&updated); err != nil {
		slog.Warn("WireGuard resumption state not saved", "error", err)
		return
	}
	e.state.Lock()
	p.ResumeBoot = ""
	e.state.Unlock()
}

// resumeInterrupted starts reconnecting the last WireGuard configuration of
// the owner of interrupted, under its options, after a run of the service
// that ended without Shutdown. It reports false when there is nothing to
// resume: the account turned the automatic reconnection off, its record or
// identity is gone, or the restored kill switch belongs to another account.
func (e *Engine) resumeInterrupted(ctx context.Context, interrupted *protection) bool {
	return e.startResume(ctx, &resumeIntent{UID: interrupted.Owner, Options: interrupted.Options})
}

// adoptOrphanProtection makes a restored kill switch whose owner account no
// longer exists releasable by any authorized account. Only a certain absence
// counts: an account that getent does not find may belong to a directory
// that is not reachable yet, and keeps its kill switch.
func (e *Engine) adoptOrphanProtection(ctx context.Context, saved *protection) {
	if saved.Owner == 0 || saved.Owner == ownerAnyone {
		return
	}
	if _, _, where, err := lookupBootAccount(ctx, saved.Owner); err != nil || where != bootAbsent {
		return
	}
	slog.Warn("the restored kill switch belonged to a removed account: any authorized account may release it", "uid", saved.Owner)
	// saved may already be the protection in place (Restore).
	e.state.Lock()
	saved.Owner = ownerAnyone
	saved.ResumeWireGuard = false
	saved.ResumeBoot = ""
	e.wgResumeLast = false
	e.state.Unlock()
	if err := e.persistProtection(saved); err != nil {
		slog.Warn("protection intent not persisted", "error", err)
	}
}

// Background work and shutdown.

type operationGuardKey struct{}

// withOperationGuard returns ctx carrying guard, which beginOperation runs
// once the engine lock is held: an error from it ends the operation before
// it changes anything.
func withOperationGuard(ctx context.Context, guard func() *ipc.Error) context.Context {
	return context.WithValue(ctx, operationGuardKey{}, guard)
}

func operationGuard(ctx context.Context) func() *ipc.Error {
	guard, _ := ctx.Value(operationGuardKey{}).(func() *ipc.Error)
	return guard
}

// goBackground runs fn in a goroutine that Shutdown waits for. It reports
// false, without running fn, once Shutdown has begun. A panic fn does not
// recover itself ends fn, not the service.
func (e *Engine) goBackground(fn func()) bool {
	e.bgMu.Lock()
	defer e.bgMu.Unlock()
	if e.bgClosed {
		return false
	}
	e.bg.Add(1)
	go func() {
		defer e.bg.Done()
		defer logPanic("background task")
		fn()
	}()
	return true
}

// waitBackground waits at most limit for the goroutines of goBackground.
func (e *Engine) waitBackground(limit time.Duration) bool {
	done := make(chan struct{})
	go func() {
		e.bg.Wait()
		close(done)
	}()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// BeginShutdown starts the shutdown as soon as the service is asked to
// stop, before the control socket waits for the requests in progress: the
// operation holding the engine lock is cancelled, even a detached one whose
// request context the server no longer cancels, and the operations waiting
// for the lock give up once they get it. Without it, a detached connection
// would keep the server, and so Shutdown, waiting until systemd kills the
// service. It may be called more than once; Shutdown calls it too.
func (e *Engine) BeginShutdown() {
	e.beginShutdown()
}

// beginShutdown refuses every later operation and background goroutine and
// stops the boot connection. It returns the boot connection that was in
// progress when it was first called, if any.
func (e *Engine) beginShutdown() *bootRun {
	e.closing.Store(true)
	// The operation holding mu stops now, even a detached one; see
	// beginOperation for the one about to register.
	e.opMu.Lock()
	if e.opCancel != nil {
		e.opCancel()
	}
	e.opMu.Unlock()
	e.bgMu.Lock()
	e.bgClosed = true
	e.bgMu.Unlock()
	e.bootMu.Lock()
	if !e.shutdownBegun {
		// The cancelled run clears e.boot when it ends: keep it for the
		// resume record of Shutdown.
		e.shutdownBegun = true
		e.shutdownRun = e.boot
	}
	run := e.shutdownRun
	e.bootMu.Unlock()
	if run != nil {
		run.cancel()
	}
	return run
}

// loadBootConnection reads the last WireGuard configuration of uid into
// last. ready is false and ok true while the vault cannot verify the
// account yet; ok is false when there is no usable boot connection.
func (e *Engine) loadBootConnection(uid uint32, last *lastWireGuard) (ready, ok bool) {
	ready, ok, err := e.readBootConnection(e.records(), uid, last)
	if err != nil {
		slog.Warn("boot connection unavailable", "error", err)
	}
	return ready, ok
}

// readBootConnection is loadBootConnection through records. The error is that
// of a record that exists and cannot be used.
func (e *Engine) readBootConnection(records accountRecords, uid uint32, last *lastWireGuard) (ready, ok bool, _ error) {
	var saved lastWireGuard
	switch err := records.ReadJSON(uid, lastWireGuardRecord, &saved); {
	case errors.Is(err, vault.ErrAccountUnverified):
		return false, true, nil
	case errors.Is(err, vault.ErrNotFound):
		return false, false, nil
	case err != nil:
		return false, false, err
	}
	// Reading the identity checks the account again. An unavailable
	// directory at either lookup must keep the same retry policy.
	id, err := e.idsFor(saved.Args).LoadFrom(records, uid)
	if err != nil {
		return false, errors.Is(err, vault.ErrAccountUnverified), nil
	}
	if id.AccountID != saved.AccountID {
		return false, false, nil
	}
	// A damaged but still decodable record can omit connection fields.
	// Leave Stealth lifetime checks to the caller for its specific error.
	plan, valid := saved.Args.plan()
	if !valid {
		return false, false, nil
	}
	if awg := saved.Args.AmneziaWG; awg != nil {
		if _, valid := awg.plan(); !valid || saved.Args.Stealth != nil || !amneziaTunnelPlan(plan) {
			return false, false, nil
		}
	}
	*last = saved
	return true, true, nil
}
