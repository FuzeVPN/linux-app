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
	"sync/atomic"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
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
	if err := e.vault.WriteJSON(uid, lastWireGuardRecord, last); err != nil {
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
// fields from a partially decoded file or replace it as if it were empty.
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
		return settings{}, err
	}
	if s == nil {
		return settings{}, errors.New("empty settings record")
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

var errAutoConnectAccount = &ipc.Error{
	Code:    "autoconnect_account_unavailable",
	Message: "This account cannot be checked at startup, so the connection at startup cannot be enabled for it.",
}

// setAutoConnect enables or disables the boot connection for caller.
//
// Enabling it is a setting of the computer, kept across restarts: a caller
// that only PolkitOwnAction allowed (an inactive session that holds the
// protection or a tunnel, see Engine.ownScope) may keep up what it holds, not
// enable it. It may still disable its own.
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
	e.mu.Lock()
	defer e.mu.Unlock()
	s, err := e.readSettings()
	if err != nil {
		return errStorage
	}
	if s.AutoConnectUID != nil && *s.AutoConnectUID != caller.UID && !caller.IsRoot() {
		return errOwnedByAnotherUser
	}
	if enabled {
		var last lastWireGuard
		ready, ok := e.loadBootConnection(caller.UID, &last)
		if !ok {
			return &ipc.Error{Code: "autoconnect_unavailable", Message: "Connect once with WireGuard before enabling the connection at startup."}
		}
		if !ready {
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
	// An autoconnect run never reads the settings again: stop it when they
	// no longer name its account, also when root enables the boot
	// connection for itself in place of another account's.
	e.cancelBoot(func(run *bootRun) bool {
		return run.kind == bootAutoConnect && (!enabled || run.uid != caller.UID)
	})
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
	failed := false
	if s, err := e.readSettings(); err != nil {
		slog.Warn("connection at startup settings unavailable", "error", err)
		failed = true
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
	// started, and nothing is disabled either.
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
// starts the next one at once. They stop as soon as a client takes over.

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
	kind      bootKind
	uid       uint32
	name      string
	source    string
	account   string
	publicKey string
	args      wgConnectArgs
	opts      Options
	// restored: the protection in place at startup came from the previous
	// run (armed kill switch) and is never released by the boot connection.
	restored bool
	// unverified: the vault could not verify the account yet (or no longer,
	// when an attempt could not read the identity), so account, args and
	// opts are unknown or stale. runBoot reads the record again before
	// each attempt; only that goroutine touches these fields of an
	// autoconnect run (saveResumeLocked reads them for a resume only).
	unverified bool
	// connect, when set, makes one attempt instead of bootConnect with args
	// and opts: the recovery of a lost tunnel, which may be an OpenVPN one
	// (recovery.go).
	connect func(ctx context.Context, caller ipc.Caller) *ipc.Error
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
}

// resumable reports whether Shutdown records the run, while it has not
// connected yet, for the next start of the service: a resume, or the
// recovery of a lost WireGuard tunnel. An OpenVPN recovery is not, as an
// OpenVPN connection is not.
func (run *bootRun) resumable() bool {
	return run.kind == bootResume || (run.kind == bootRecover && run.args.ServerPublicKey != "")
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
// takes over from it: any tunnel action of root or of the account of the
// boot connection, or an action on the shared VPN by another account that
// the ownership rules let through. A request the ownership check is about to
// refuse (an account that does not own the restored kill switch) changes
// nothing. An explicit release follows the release rule (lockForRelease): an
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
	if caller.IsRoot() || caller.UID == run.uid {
		stopBoot(run)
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
		stopBoot(run)
	}
}

// cancelBoot stops the boot connection if match accepts it.
func (e *Engine) cancelBoot(match func(*bootRun) bool) {
	if run := e.stoppableBoot(); run != nil && match(run) {
		stopBoot(run)
	}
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

// stopBoot stops run on behalf of a client, so that Shutdown does not record
// it for the next start.
func stopBoot(run *bootRun) {
	run.stopped.Store(true)
	run.cancel()
}

func (e *Engine) clearBoot(run *bootRun) {
	e.bootMu.Lock()
	if e.boot == run {
		e.boot = nil
	}
	e.bootMu.Unlock()
}

// startBootConnection runs once from Restore. ownerHint is the owner of a
// restored kill switch; another account's boot connection never replaces it.
//
// interrupted is the account whose WireGuard connection the previous run of
// the service left without stopping (interruptedOwner), if any.
func (e *Engine) startBootConnection(ctx context.Context, ownerHint uint32, interrupted *uint32) {
	if intent := e.takeResumeIntent(); intent != nil && e.startResume(ctx, intent, ownerHint) {
		return
	}
	if interrupted != nil && e.resumeInterrupted(ctx, *interrupted, ownerHint) {
		return
	}
	e.autoConnect(ctx, ownerHint)
}

// autoConnect reconnects the configured account at startup with its last
// WireGuard configuration.
func (e *Engine) autoConnect(ctx context.Context, ownerHint uint32) {
	s, err := e.readSettings()
	if err != nil {
		slog.Warn("connection at startup skipped: settings unavailable", "error", err)
		return
	}
	if s.AutoConnectUID == nil {
		return
	}
	uid := *s.AutoConnectUID
	account := e.checkBootAccount(ctx, uid, s.AutoConnectName, s.AutoConnectSource, s.AutoConnectGroup)
	switch account.verdict {
	case bootRefused:
		slog.Warn("connection at startup disabled", "uid", uid, "reason", account.reason)
		e.updateAutoConnect(uid, func(s *settings) { *s = settings{} })
		return
	case bootUndecided:
		slog.Warn("connection at startup skipped: the account could not be checked", "uid", uid, "error", account.reason)
		return
	}
	if s.AutoConnectName == "" || s.AutoConnectSource == "" {
		// Enabled by an earlier version: bind it to the account now.
		e.updateAutoConnect(uid, func(s *settings) {
			if s.AutoConnectName == "" {
				s.AutoConnectName = account.name
				s.AutoConnectGroup = account.inGroup && uid != 0
			}
			s.AutoConnectSource = account.source
		})
	}
	e.state.RLock()
	restored := e.prot != nil
	e.state.RUnlock()
	if restored && ownerHint != uid {
		return
	}
	var last lastWireGuard
	// The vault serves the records of a directory-service account (SSSD,
	// LDAP, systemd-homed) only once the account resolves, which may come
	// after this service at boot: the record is then read again with each
	// connection attempt below.
	ready, ok := e.loadBootConnection(uid, &last)
	if !ok {
		return
	}
	e.launchBoot(ctx, &bootRun{
		kind: bootAutoConnect, uid: uid, name: account.name, source: account.source, account: last.AccountID,
		args: last.Args, opts: last.Options, restored: restored, unverified: !ready,
	})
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

func (e *Engine) runBoot(run *bootRun) {
	// First, so it runs last: a panic ends the run, after the cleanup below,
	// instead of the service, which would hit it again at every start while
	// the setting or the resume record is there.
	defer logPanic("boot connection")
	defer func() {
		run.cancel()
		e.clearBoot(run)
	}()
	wake := e.bootWakeups(run.ctx)
	// The guard runs once connectWireGuard holds the engine lock: a client
	// operation that took over while the attempt waited for the lock is
	// never undone.
	// The options of a protection in place win over those of the record
	// (armedOptions).
	ctx := withArmedOptions(withOperationGuard(run.ctx, func() *ipc.Error { return e.bootStillWanted(run) }))
	if run.kind == bootRecover {
		ctx = context.WithValue(ctx, recoveringKey{}, true)
	}
	caller := ipc.Caller{UID: run.uid}
	connect := run.connect
	if connect == nil {
		// args and opts are read at each attempt: an autoconnect run reads
		// its record again while its account is unverified.
		connect = func(ctx context.Context, caller ipc.Caller) *ipc.Error {
			return bootConnect(e, ctx, caller, run.args, run.opts)
		}
	}
	subject := run.subject()
	delay := bootRetryFirst
	// failure is the cause of the last failed attempt: the same one again is
	// not worth a line of the journal every five minutes for as long as it
	// lasts (a local network that covers a tunnel address).
	failure := ""
	for attempt := 1; ; attempt++ {
		if run.unverified && !e.refreshBootConnection(run) {
			// Abandoned for good. A run that went back to waiting after an
			// attempt (identity unreadable while the account could not be
			// verified) may have armed the protection meanwhile.
			run.settled.Store(true)
			e.releaseBootProtection(run)
			return
		}
		if run.unverified {
			slog.Info("boot connection waits for its account to resolve", "uid", run.uid, "retry_in", delay.String())
			if !e.bootPause(run, wake, delay) {
				return
			}
			delay = min(delay*2, bootRetryMax)
			continue
		}
		err := connect(ctx, caller)
		if bootAttempted != nil {
			bootAttempted(err)
		}
		switch {
		case err == nil:
			run.settled.Store(true)
			slog.Info(subject+" established", "kind", string(run.kind), "attempt", attempt)
			return
		case run.ctx.Err() != nil || err.Code == errBootSuperseded.Code || err.Code == errShuttingDown.Code || err == errNothingToResume:
			slog.Info(subject+" stopped: a client or the service took over", "kind", string(run.kind))
			return
		case err.Code == errOwnedByAnotherUser.Code:
			run.settled.Store(true)
			slog.Info(subject+" stopped: another account controls the VPN", "kind", string(run.kind))
			return
		case err.Code == errKeyUnavailable.Code && e.bootAccountUnverified(run.uid):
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
		case err == errNetworkConflict:
			// Refused because of the network of the moment (a subnet that
			// covers a tunnel address, the answer of a resolver): another
			// network may accept it. The attempts go on, and the protection
			// an earlier attempt armed stays: giving up here would let any
			// network that announces such a subnet lift the kill switch.
		case err.Code == errInvalidConfig.Code || err.Code == errKeyUnavailable.Code || err.Code == errStealthExpired.Code || err.Code == errProfileRejected:
			// Expired Stealth entries never come back: only a client can
			// ask the API for new ones. Likewise for an OpenVPN profile the
			// service refuses, or whose key the account no longer holds.
			run.settled.Store(true)
			slog.Warn(subject+" abandoned", "kind", string(run.kind), "code", err.Code)
			e.releaseBootProtection(run)
			return
		}
		cause := err.Code
		if err == errNetworkConflict {
			cause = "network_conflict"
		}
		switch {
		case cause == failure:
			slog.Debug(subject+" attempt failed again", "kind", string(run.kind), "attempt", attempt, "code", err.Code, "retry_in", delay.String())
		case err.Code == errClockUnsynchronized.Code:
			// The clock may synchronize meanwhile (the protection lets the
			// time daemons reach servers given by address): the attempts
			// go on.
			slog.Warn(subject+" attempt failed: the server did not confirm the handshake and the clock seems wrong",
				"kind", string(run.kind), "attempt", attempt, "code", err.Code, "retry_in", delay.String())
		case err == errNetworkConflict:
			slog.Warn(subject+" attempt failed: a tunnel address lies in a local network of this computer, or the name of the server resolves to a DNS server of the VPN; "+
				"the attempts go on, and an armed protection keeps blocking until a disconnect",
				"kind", string(run.kind), "attempt", attempt, "retry_in", delay.String())
		default:
			slog.Info(subject+" attempt failed", "kind", string(run.kind), "attempt", attempt, "code", err.Code, "retry_in", delay.String())
		}
		failure = cause
		if !e.bootPause(run, wake, delay) {
			return
		}
		delay = min(delay*2, bootRetryMax)
	}
}

// bootPause waits delay, or less when the network comes back. It reports
// false when the run was stopped meanwhile.
func (e *Engine) bootPause(run *bootRun, wake <-chan struct{}, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-run.ctx.Done():
		return false
	case <-wake:
	case <-timer.C:
	}
	return true
}

// refreshBootConnection reads again the record of a run whose account the
// vault could not verify yet (a directory-service account that resolves
// after this service at boot). It reports false when there is no usable
// boot connection any more; run stays unverified while the account is still
// unverified.
func (e *Engine) refreshBootConnection(run *bootRun) bool {
	var last lastWireGuard
	ready, ok := e.loadBootConnection(run.uid, &last)
	if !ok {
		slog.Info("boot connection abandoned: no usable configuration", "uid", run.uid)
		return false
	}
	if ready {
		run.account, run.args, run.opts = last.AccountID, last.Args, last.Options
		run.unverified = false
	}
	return true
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
	e.state.RLock()
	busy := e.wgTunnel != nil || e.ovpnProc != nil
	e.state.RUnlock()
	if busy {
		return errBootSuperseded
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
	if run.restored {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closing.Load() || run.ctx.Err() != nil {
		return
	}
	e.state.RLock()
	p := e.prot
	busy := e.wgTunnel != nil || e.ovpnProc != nil
	e.state.RUnlock()
	if p == nil || p.Owner != run.uid || busy {
		return
	}
	if err := e.releaseLocked(run.ctx); err != nil {
		slog.Warn("protection of the abandoned boot connection not released", "code", err.Code)
		return
	}
	slog.Info("protection of the abandoned boot connection released")
}

// Resuming after a service restart.
//
// A package upgrade restarts the service (systemctl try-restart), and
// Shutdown removes the tunnels. The WireGuard connection that was up is
// recorded at Shutdown and resumed by the next start of the same boot, for
// the same account, whatever the setting of the connection at startup. A
// reboot changes the boot id and discards the record. OpenVPN is not
// resumed: its tls-crypt-v2 client key is never written to disk.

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
	UID       uint32        `json:"uid"`
	Name      string        `json:"name,omitempty"`
	Source    string        `json:"source,omitempty"`
	BootID    string        `json:"boot_id"`
	AccountID string        `json:"account_id"`
	PublicKey string        `json:"public_key"`
	Args      wgConnectArgs `json:"args"`
	Options   Options       `json:"options"`
	SavedAt   time.Time     `json:"saved_at"`
}

func (e *Engine) resumePath() string { return filepath.Join(e.cfg.StateDir, resumeRecord) }

// ForgetResume removes the connection recorded for the next start of the
// service. The administrator recovery (fuzevpnd --recover-network) calls it,
// so that a start after the recovery does not reconnect, and re-arm, what
// the administrator just removed.
func ForgetResume(cfg Config) error {
	err := os.Remove(filepath.Join(cfg.StateDir, resumeRecord))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func currentBootID() string {
	data, err := os.ReadFile(bootIDFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// saveResumeLocked records, during Shutdown, the WireGuard connection about
// to be removed, or the resume still being attempted (run) unless a client
// stopped it, so that the next start of this boot reconnects it. Any other
// record is removed.
func (e *Engine) saveResumeLocked(ctx context.Context, run *bootRun) {
	var intent *resumeIntent
	e.state.RLock()
	if cache := e.wgReconnect; e.wgTunnel != nil && cache != nil && cache.uid == e.wgOwner {
		intent = &resumeIntent{UID: cache.uid, AccountID: cache.account, PublicKey: cache.publicKey, Args: cache.args, Options: cache.opts}
	}
	openVPN := e.ovpnProc != nil
	e.state.RUnlock()
	if intent == nil && run != nil && run.resumable() && !run.settled.Load() && !run.stopped.Load() {
		intent = &resumeIntent{UID: run.uid, Name: run.name, Source: run.source, AccountID: run.account, PublicKey: run.publicKey, Args: run.args, Options: run.opts}
	}
	if intent == nil {
		if openVPN {
			slog.Warn("the OpenVPN connection is not resumed after the service restarts")
		}
		if err := os.Remove(e.resumePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("resume record not removed", "error", err)
		}
		return
	}
	if intent.BootID = currentBootID(); intent.BootID == "" {
		slog.Warn("the connection is not resumed after the service restarts: boot id unavailable")
		_ = os.Remove(e.resumePath())
		return
	}
	if intent.Name == "" {
		if intent.UID == 0 {
			intent.Name, intent.Source = "root", bootSourceFiles
		} else if name, _, where, err := lookupBootAccount(ctx, intent.UID); err == nil && (where == bootInFile || where == bootInNSS) {
			intent.Name, intent.Source = name, bootSourceFiles
			if where == bootInNSS {
				intent.Source = bootSourceNSS
			}
		}
	}
	intent.SavedAt = time.Now().UTC()
	data, err := json.Marshal(intent)
	if err == nil {
		err = vault.WriteFileAtomic(e.resumePath(), data, 0o600)
	}
	if err != nil {
		slog.Warn("connection not recorded for the service restart", "error", err)
		return
	}
	slog.Info("connection recorded for the next start of the service")
}

// takeResumeIntent reads and removes the resume record. It returns nil
// unless the record comes from a stop of the service during this boot, less
// than resumeMaxAge ago.
func (e *Engine) takeResumeIntent() *resumeIntent {
	data, err := os.ReadFile(e.resumePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if removeErr := os.Remove(e.resumePath()); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		slog.Warn("resume record not removed", "error", removeErr)
	}
	if err != nil {
		slog.Warn("resume record unreadable", "error", err)
		return nil
	}
	var intent resumeIntent
	if err := json.Unmarshal(data, &intent); err != nil {
		slog.Warn("resume record damaged", "error", err)
		return nil
	}
	if boot := currentBootID(); boot == "" || intent.BootID != boot {
		// The computer restarted: only the connection at startup applies.
		return nil
	}
	if age := time.Since(intent.SavedAt); age < 0 || age > resumeMaxAge {
		slog.Info("previous connection not resumed: the service was stopped too long ago")
		return nil
	}
	return &intent
}

// startResume starts reconnecting intent. It reports false when the intent no
// longer applies.
func (e *Engine) startResume(ctx context.Context, intent *resumeIntent, ownerHint uint32) bool {
	e.state.RLock()
	restored := e.prot != nil
	e.state.RUnlock()
	if restored && ownerHint != intent.UID {
		return false
	}
	account := e.checkBootAccount(ctx, intent.UID, intent.Name, intent.Source, false)
	if account.verdict != bootAllowed {
		slog.Warn("previous connection not resumed", "uid", intent.UID, "reason", account.reason)
		return false
	}
	id, err := e.idsFor(intent.Args).Load(intent.UID)
	if err != nil {
		return false
	}
	// The identity must still be the one that connected.
	if public, err := id.PublicKey(); err != nil || id.AccountID != intent.AccountID || public != intent.PublicKey {
		return false
	}
	slog.Info("resuming the connection interrupted by the service restart", "uid", intent.UID)
	e.launchBoot(ctx, &bootRun{
		kind: bootResume, uid: intent.UID, name: account.name, source: account.source, account: intent.AccountID, publicKey: intent.PublicKey,
		args: intent.Args, opts: intent.Options, restored: restored,
	})
	return true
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

// interruptedOwner returns the account whose WireGuard connection was wanted
// when the previous run of the service ended without Shutdown during this
// boot, or nil. It reads the record itself: one without a kill switch is not
// restored, yet its connection is resumed too.
func (e *Engine) interruptedOwner() *uint32 {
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
	return &saved.Owner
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
// uid after a run of the service that ended without Shutdown. It reports
// false when there is nothing to resume: the account turned the automatic
// reconnection off, its record or identity is not readable now, or the
// restored kill switch belongs to another account.
func (e *Engine) resumeInterrupted(ctx context.Context, uid, ownerHint uint32) bool {
	e.state.RLock()
	restored := e.prot != nil
	e.state.RUnlock()
	if restored && ownerHint != uid {
		return false
	}
	var last lastWireGuard
	if ready, _ := e.loadBootConnection(uid, &last); !ready {
		return false
	}
	if !recoveryWanted(last.Args.AutoReconnect) {
		slog.Info("interrupted connection not resumed: automatic reconnection is off for this connection", "uid", uid)
		return false
	}
	account := e.checkBootAccount(ctx, uid, "", "", false)
	if account.verdict != bootAllowed {
		slog.Warn("interrupted connection not resumed", "uid", uid, "reason", account.reason)
		return false
	}
	id, err := e.idsFor(last.Args).Load(uid)
	if err != nil {
		return false
	}
	public, err := id.PublicKey()
	if err != nil {
		return false
	}
	slog.Info("resuming the connection interrupted when the service ended without stopping", "uid", uid)
	e.launchBoot(ctx, &bootRun{
		kind: bootResume, uid: uid, name: account.name, source: account.source, account: last.AccountID, publicKey: public,
		args: last.Args, opts: last.Options, restored: restored,
	})
	return true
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
	var saved lastWireGuard
	err := e.vault.ReadJSON(uid, lastWireGuardRecord, &saved)
	if err != nil {
		if errors.Is(err, vault.ErrAccountUnverified) {
			return false, true
		}
		if !errors.Is(err, vault.ErrNotFound) {
			slog.Warn("boot connection unavailable", "error", err)
		}
		return false, false
	}
	// Reading the identity checks the account again. An unavailable
	// directory at either lookup must keep the same retry policy.
	id, err := e.idsFor(saved.Args).Load(uid)
	if err != nil {
		return false, errors.Is(err, vault.ErrAccountUnverified)
	}
	if id.AccountID != saved.AccountID {
		return false, false
	}
	// A damaged but still decodable record can omit connection fields.
	// Leave Stealth lifetime checks to the caller for its specific error.
	plan, valid := saved.Args.plan()
	if !valid {
		return false, false
	}
	if awg := saved.Args.AmneziaWG; awg != nil {
		if _, valid := awg.plan(); !valid || saved.Args.Stealth != nil || !amneziaTunnelPlan(plan) {
			return false, false
		}
	}
	*last = saved
	return true, true
}
