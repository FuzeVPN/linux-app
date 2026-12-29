// SPDX-License-Identifier: MPL-2.0

// Package vault keeps small per-account records in root-owned files.
//
// Each local Unix account has its own directory, readable by root only. A
// client can only reach the records of the account it runs under: the daemon
// derives the directory from the connection's peer credentials. This gives the
// Linux client the same boundary as the Windows protected store (another local
// account cannot read the session or the VPN identities).
//
// Unlike a Windows SID, a uid is reused: useradd hands the uid of a removed
// account to the next one. Each directory therefore records the name of the
// account it was created for (owner.json). A directory whose account no
// longer matches is erased before anything reads it, and the service purges
// the directories of removed accounts when it starts (PurgeRemovedAccounts).
//
// A removed account may also come back under the same name and the same uid
// (userdel -r, then useradd): nothing in the account databases tells the two
// apart. For an account of /etc/passwd, owner.json therefore also records
// which home directory the account had (homeMark). A directory whose account
// now has a home directory created since is erased like the one of another
// account. This is a heuristic: it sees nothing when the home directory was
// kept (userdel without -r), cannot be read, or lies on a file system
// without creation times, and it takes a home directory created again for
// its owner (restored from a backup, moved to another file system) for a new
// account.
package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("record not found")

// ErrDamaged is returned when a record exists but cannot be decoded.
var ErrDamaged = errors.New("damaged record")

// ErrAccountUnverified is returned when the account of a uid cannot be
// checked against its directory (unreachable directory service): the records
// are kept but not served until it can.
var ErrAccountUnverified = errors.New("account cannot be verified")

// ownerRecord holds the identity of the account a directory belongs to.
const ownerRecord = "owner.json"

// tempPrefix starts the name of the temporary files of WriteFileAtomic.
const tempPrefix = ".tmp-"

// damagedSuffix follows the record name of a damaged record set aside.
const damagedSuffix = ".damaged-"

// owner is the content of ownerRecord.
//
// Pending marks a directory created before owners were recorded whose uid
// did not resolve when it was first checked: its account may be a removed
// one or one of a directory service that was not answering yet (at boot,
// getent reports every account of SSSD, LDAP or systemd-homed as missing
// until their daemon runs). It is kept but not served; a local account that
// gets the uid (useradd) has it erased, an account of a directory service
// adopts it. An empty Name, which earlier versions recorded for a uid that
// did not resolve at its first access, is the same case.
//
// Home and Since tell a local account from a later one of the same name and
// uid: Home is the home directory the account had at Since (Unix
// nanoseconds), when this record was written. Home is nil when the account
// is not a local one or its home directory could not be read.
type owner struct {
	Name    string    `json:"name"`
	Local   bool      `json:"local,omitempty"`
	Pending bool      `json:"pending,omitempty"`
	Home    *homeMark `json:"home,omitempty"`
	Since   int64     `json:"since,omitempty"`
}

// homeMark identifies one home directory: its inode and its creation time
// (Unix nanoseconds). A directory removed and created again has another one,
// even when the file system gives it the same inode.
type homeMark struct {
	Inode uint64 `json:"inode"`
	Born  int64  `json:"born"`
}

// Vault is the root of the per-user directories.
type Vault struct {
	root   string
	lookup AccountLookup
	// known is lookup without any wait (Known).
	known AccountLookup
	// home returns the mark of a home directory, false when it cannot tell.
	home func(path string) (homeMark, bool)
	mu   sync.Mutex
}

// Option configures a Vault.
type Option func(*Vault)

// WithAccountLookup replaces the system account lookup (tests).
func WithAccountLookup(lookup AccountLookup) Option {
	return func(v *Vault) { v.lookup, v.known = lookup, lookup }
}

// New returns a vault rooted at dir (normally /var/lib/fuzevpn/users). It
// runs before the daemon serves requests and removes the temporary files of
// writes a crash interrupted, which may hold a copy of a secret. It resolves
// no account: the early-boot kill switch creates a vault too, before any
// directory service runs.
func New(root string, opts ...Option) (*Vault, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	// Nothing is written when nothing changes: on a file system mounted
	// read-only, the early-boot kill switch must still be applied.
	if info.Mode().Perm() != 0o700 {
		if err := os.Chmod(root, 0o700); err != nil {
			return nil, err
		}
	}
	accounts := newSystemAccounts()
	v := &Vault{root: root, lookup: accounts.lookup, known: accounts.known, home: (&homeProbe{stat: statHome}).mark}
	for _, opt := range opts {
		opt(v)
	}
	for _, uid := range v.uids() {
		RemoveTemporaries(v.dir(uid))
	}
	return v, nil
}

// uids lists the uid directories of the vault.
func (v *Vault) uids() []uint32 {
	entries, err := os.ReadDir(v.root)
	if err != nil {
		slog.Warn("account records not listed", "error", err)
		return nil
	}
	var uids []uint32
	for _, entry := range entries {
		uid, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil || !entry.IsDir() || strconv.FormatUint(uid, 10) != entry.Name() {
			continue
		}
		uids = append(uids, uint32(uid))
	}
	return uids
}

func (v *Vault) dir(uid uint32) string {
	return filepath.Join(v.root, strconv.FormatUint(uint64(uid), 10))
}

// PurgeRemovedAccounts erases the directories of removed accounts and of
// uids now held by another account. The service calls it once at startup,
// never from the early-boot kill switch, which runs before name services.
// Each directory is judged under v.mu, so requests may run meanwhile. An
// account that cannot be verified keeps its directory; once the name
// service fails, lookups fail at once for a while (systemAccounts), so a
// hung directory service delays the pass by one lookup timeout only.
func (v *Vault) PurgeRemovedAccounts() {
	for _, uid := range v.uids() {
		current, err := v.identify(uid)
		if err != nil {
			slog.Warn("account records not checked", "uid", uid, "error", err)
			continue
		}
		v.mu.Lock()
		v.purgeLocked(uid, current)
		v.mu.Unlock()
	}
}

func (v *Vault) purgeLocked(uid uint32, current owner) {
	dir := v.dir(uid)
	recorded, err := readOwner(dir)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil && !errors.Is(err, ErrDamaged) {
		slog.Warn("account records not checked", "uid", uid, "error", err)
		return
	}
	verdict := judge(recorded, err != nil, holdsRecords(dir), current)
	switch {
	case verdict == erase || (verdict == record && current.Name == ""):
		// Nothing may outlive the account: its records go, and a later
		// account with the same uid starts from an empty directory. So does
		// an empty directory that belongs to nobody.
		if err := os.RemoveAll(dir); err != nil {
			slog.Error("records of a removed account not erased", "uid", uid, "error", err)
		} else {
			slog.Info("records of a removed account erased", "uid", uid, "previous", previousName(recorded))
		}
	case verdict == record:
		if err := writeOwner(dir, current); err != nil {
			slog.Warn("account of a record directory not stored", "uid", uid, "error", err)
		}
	case verdict == pend:
		if err := writeOwner(dir, owner{Pending: true}); err != nil {
			slog.Warn("account of a record directory not stored", "uid", uid, "error", err)
		} else {
			slog.Info("records of an account that does not resolve kept", "uid", uid)
		}
	}
}

func previousName(recorded *owner) string {
	if recorded == nil {
		return ""
	}
	return recorded.Name
}

// identify returns the owner a directory of uid must record now, or an error
// when the system cannot tell.
func (v *Vault) identify(uid uint32) (owner, error) {
	current, home, err := identifyWith(v.lookup, uid)
	if err == nil && current.Local && strings.HasPrefix(home, "/") {
		if mark, ok := v.home(home); ok {
			current.Home, current.Since = &mark, time.Now().UnixNano()
		}
	}
	return current, err
}

// identifyWith returns the owner lookup names for uid, without its home
// directory mark, and the path of that directory.
func identifyWith(lookup AccountLookup, uid uint32) (current owner, home string, err error) {
	account, err := lookup(uid)
	if errors.Is(err, ErrNoAccount) {
		return owner{}, "", nil
	}
	if err != nil {
		return owner{}, "", fmt.Errorf("%w: %w", ErrAccountUnverified, err)
	}
	if account.Name == "" {
		return owner{}, "", fmt.Errorf("%w: account without a name", ErrAccountUnverified)
	}
	return owner{Name: account.Name, Local: account.Local}, account.Home, nil
}

// recreated reports whether current, which has the name and the uid of
// recorded, is a later account: its home directory is not the recorded one
// and was created after the record was written. A home directory that only
// looks different (a file system mounted over it at login, as for an
// encrypted home) is older than the record and proves nothing.
func recreated(recorded *owner, current owner) bool {
	return recorded.Local && current.Local &&
		recorded.Home != nil && current.Home != nil &&
		*recorded.Home != *current.Home && current.Home.Born > recorded.Since
}

type verdict int

const (
	keep       verdict = iota // the directory belongs to the account
	record                    // keep it, and (re)write ownerRecord
	erase                     // it belongs to another or a removed account
	unverified                // the account cannot be checked now
	pend                      // unverified, and mark the directory Pending
)

// judge compares the recorded owner of a directory (nil when none was
// recorded, damaged when unreadable) with the current account of its uid.
// filled tells whether the directory holds records.
func judge(recorded *owner, damaged, filled bool, current owner) verdict {
	switch {
	case damaged:
		return erase
	case recorded == nil && current.Name == "" && filled:
		// Created before owners were recorded, for an account that may be
		// a removed one or one of a directory service not answering yet:
		// "no such account" proves nothing here.
		return pend
	case recorded == nil:
		// A new directory, or one created before owners were recorded.
		return record
	case recorded.Pending || recorded.Name == "":
		switch {
		case current.Name == "":
			return unverified
		case current.Local:
			// useradd gave the uid to a new account.
			return erase
		default:
			return record
		}
	case recorded.Name == current.Name:
		switch {
		case recreated(recorded, current):
			// userdel -r then useradd gave the name and the uid to a new
			// account.
			return erase
		case recorded.Local != current.Local, recorded.Home == nil && current.Home != nil:
			return record
		}
		return keep
	case current.Name == "" && !recorded.Local:
		// An account of a directory service that does not resolve may only
		// be unreachable; a local account missing from /etc/passwd is gone.
		return unverified
	default:
		return erase
	}
}

// readOwner returns the recorded owner of dir, nil when none is recorded,
// and an error matching os.ErrNotExist when dir itself does not exist.
func readOwner(dir string) (*owner, error) {
	data, err := os.ReadFile(filepath.Join(dir, ownerRecord))
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Stat(dir); statErr != nil {
			return nil, statErr
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var o owner
	if err := json.Unmarshal(data, &o); err != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrDamaged, ownerRecord, err)
	}
	return &o, nil
}

// holdsRecords tells whether dir holds anything but its owner record and
// temporary files.
func holdsRecords(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	for _, entry := range entries {
		if entry.Name() != ownerRecord && !strings.HasPrefix(entry.Name(), tempPrefix) {
			return true
		}
	}
	return false
}

func writeOwner(dir string, o owner) error {
	data, err := json.Marshal(o)
	if err != nil {
		return err
	}
	return WriteFileAtomic(filepath.Join(dir, ownerRecord), data, 0o600)
}

// userDir returns the directory of uid after checking that it belongs to the
// current account of uid; current comes from identify, called before v.mu
// was taken. A directory of another or a removed account is erased and
// recreated empty. A uid that does not resolve gets none: its account may be
// one of a directory service that does not answer, and what it stored could
// not be told from the records of another account later. v.mu must be held.
func (v *Vault) userDir(uid uint32, current owner) (string, error) {
	dir := v.dir(uid)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	recorded, err := readOwner(dir)
	if err != nil && !errors.Is(err, ErrDamaged) {
		return "", err
	}
	unresolved := fmt.Errorf("%w: uid %d does not resolve", ErrAccountUnverified, uid)
	switch judge(recorded, err != nil, holdsRecords(dir), current) {
	case keep:
		return dir, nil
	case unverified:
		return "", unresolved
	case pend:
		if err := writeOwner(dir, owner{Pending: true}); err != nil {
			return "", err
		}
		return "", unresolved
	case erase:
		if err := os.RemoveAll(dir); err != nil {
			return "", err
		}
		slog.Warn("records of a previous account with the same uid erased", "uid", uid, "previous", previousName(recorded), "account", current.Name)
	}
	if current.Name == "" {
		// A directory just created, or erased above.
		if err := os.RemoveAll(dir); err != nil {
			return "", err
		}
		return "", unresolved
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := writeOwner(dir, current); err != nil {
		return "", err
	}
	return dir, nil
}

// open identifies the account of uid, then locks the vault and returns the
// checked directory. The lookup may take a while (directory services): it
// runs before the lock. On success the caller must unlock v.mu.
func (v *Vault) open(uid uint32, name string) (string, error) {
	if err := checkName(name); err != nil {
		return "", err
	}
	current, err := v.identify(uid)
	if err != nil {
		return "", err
	}
	v.mu.Lock()
	dir, err := v.userDir(uid, current)
	if err != nil {
		v.mu.Unlock()
		return "", err
	}
	return dir, nil
}

// ReadJSON decodes the named record of uid into out. A record that exists
// but cannot be decoded returns an error matching ErrDamaged.
func (v *Vault) ReadJSON(uid uint32, name string, out any) error {
	dir, err := v.open(uid, name)
	if err != nil {
		return err
	}
	defer v.mu.Unlock()
	return readRecord(dir, name, out)
}

func readRecord(dir, name string, out any) error {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w %s: %w", ErrDamaged, name, err)
	}
	return nil
}

// checkName refuses a record name that is not a plain file of the directory.
func checkName(name string) error {
	if name == "" || name == ownerRecord || strings.ContainsRune(name, '/') || strings.HasPrefix(name, ".") {
		return fmt.Errorf("invalid record name %q", name)
	}
	return nil
}

// Reader reads the records of the accounts, as Vault.ReadJSON does.
type Reader interface {
	ReadJSON(uid uint32, name string, out any) error
}

// Known returns the records of v for a reader that must answer at once, such
// as a status: it never starts getent nor reads a home directory. An account
// is the one of /etc/passwd or the last one the name service gave for its
// uid, whatever the age of that answer; without any, its records are
// unverified (ErrAccountUnverified). Nothing is written or erased.
func (v *Vault) Known() Reader { return knownRecords{v} }

type knownRecords struct{ vault *Vault }

func (k knownRecords) ReadJSON(uid uint32, name string, out any) error {
	if err := checkName(name); err != nil {
		return err
	}
	v := k.vault
	current, _, err := identifyWith(v.known, uid)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	dir := v.dir(uid)
	recorded, err := readOwner(dir)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil && !errors.Is(err, ErrDamaged) {
		return err
	}
	verdict := judge(recorded, err != nil, holdsRecords(dir), current)
	switch {
	case verdict == erase:
		// Of another account: the next access erases them.
		return ErrNotFound
	case verdict == unverified || verdict == pend || current.Name == "":
		return fmt.Errorf("%w: uid %d does not resolve", ErrAccountUnverified, uid)
	}
	return readRecord(dir, name, out)
}

// WriteJSON atomically replaces the named record of uid.
func (v *Vault) WriteJSON(uid uint32, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	dir, err := v.open(uid, name)
	if err != nil {
		return err
	}
	defer v.mu.Unlock()
	return WriteFileAtomic(filepath.Join(dir, name), data, 0o600)
}

// Delete removes the named record of uid. A missing record is not an error.
// It also removes the temporary files an interrupted write may have left in
// the directory, which can hold a copy of a deleted secret.
func (v *Vault) Delete(uid uint32, name string) error {
	dir, err := v.open(uid, name)
	if err != nil {
		return err
	}
	defer v.mu.Unlock()
	RemoveTemporaries(dir)
	err = os.Remove(filepath.Join(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// SetAside sets a damaged record of uid aside (SetFileAside), so the account
// can start again from an empty record, and returns its new name.
func (v *Vault) SetAside(uid uint32, name string) (string, error) {
	dir, err := v.open(uid, name)
	if err != nil {
		return "", err
	}
	defer v.mu.Unlock()
	aside, err := SetFileAside(filepath.Join(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	return aside, err
}

// SetFileAside renames the damaged record at path to <name>.damaged-<UTC time>
// (root only, 0600), and returns the new name. Only the latest copy set aside
// is kept: older ones, which may hold secrets too, are removed.
func SetFileAside(path string) (string, error) {
	dir, name := filepath.Split(path)
	if err := os.Chmod(path, 0o600); err != nil {
		return "", err
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), name+damagedSuffix) {
				_ = os.Remove(filepath.Join(dir, entry.Name()))
			}
		}
	}
	aside := name + damagedSuffix + time.Now().UTC().Format("20060102T150405Z")
	if err := os.Rename(path, filepath.Join(dir, aside)); err != nil {
		return "", err
	}
	syncDir(dir)
	return aside, nil
}

// RemoveTemporaries removes from dir what WriteFileAtomic leaves behind when
// the process dies between creating its temporary file and renaming it
// (SIGKILL, power loss), which may hold a copy of a secret. No write to dir
// may be in progress: writes into the vault are serialized by v.mu, and New
// runs before any write.
func RemoveTemporaries(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), tempPrefix) && entry.Type().IsRegular() {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// WriteFileAtomic writes data to a temporary file in the same directory,
// flushes it, then renames it over path.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	return WriteFileAtomicPrepared(path, data, mode, nil)
}

// WriteFileAtomicPrepared is WriteFileAtomic with prepare called on the
// temporary file before it is written, for an attribute that must be in
// place when the file replaces path (its SELinux context).
func WriteFileAtomicPrepared(path string, data []byte, mode os.FileMode, prepare func(*os.File)) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, tempPrefix+"*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() { _ = os.Remove(name) }
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if prepare != nil {
		prepare(tmp)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(name, path); err != nil {
		cleanup()
		return err
	}
	syncDir(dir)
	return nil
}
