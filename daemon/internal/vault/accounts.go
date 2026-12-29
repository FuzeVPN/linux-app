// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Account is what the system knows of the Unix account behind a uid.
type Account struct {
	// Name is the login name.
	Name string
	// Local is true when the account is listed in /etc/passwd. Its removal
	// is then certain once the uid is gone from that file; an account of a
	// directory service (SSSD, LDAP, systemd-homed) may only be unreachable.
	Local bool
	// Home is the home directory of a Local account, as /etc/passwd gives
	// it; empty otherwise.
	Home string
}

// ErrNoAccount means that no account has the uid.
var ErrNoAccount = errors.New("no account has this uid")

// AccountLookup resolves a uid. It returns ErrNoAccount when the system
// answers that no account has the uid, and any other error when it cannot
// tell.
type AccountLookup func(uid uint32) (Account, error)

// systemAccounts resolves uids without cgo: /etc/passwd first, then glibc's
// getent for the accounts of the other name services. The daemon is built
// with CGO_ENABLED=0, so os/user would only ever read /etc/passwd and take
// every directory-service account for a removed one.
type systemAccounts struct {
	passwd string
	getent string
	ttl    time.Duration
	// absentTTL is ttl for the answer that no account has the uid.
	absentTTL time.Duration
	hold      time.Duration

	mu    sync.Mutex
	cache map[uint32]cachedAccount
	// failure is the last failure of the name service, repeated without
	// asking it again until failedUntil.
	failure     error
	failedUntil time.Time
}

type cachedAccount struct {
	account Account
	err     error
	at      time.Time
}

// getentTimeout bounds a lookup through a slow directory service. Callers
// may hold the engine lock: a lookup must not stall the daemon for long.
const getentTimeout = 3 * time.Second

func newSystemAccounts() *systemAccounts {
	return &systemAccounts{
		passwd:    "/etc/passwd",
		getent:    "getent",
		ttl:       30 * time.Second,
		absentTTL: 2 * time.Second,
		hold:      15 * time.Second,
		cache:     map[uint32]cachedAccount{},
	}
}

// local looks for uid in /etc/passwd.
func (s *systemAccounts) local(uid uint32) (account Account, found bool, err error) {
	f, err := os.Open(s.passwd)
	if errors.Is(err, os.ErrNotExist) {
		return Account{}, false, nil
	}
	if err != nil {
		return Account{}, false, err
	}
	defer f.Close()
	name, home, found := findPasswdEntry(f, uid)
	return Account{Name: name, Local: found, Home: home}, found, nil
}

// known is lookup without getent: /etc/passwd, or the last answer the name
// service gave for uid, whatever its age.
func (s *systemAccounts) known(uid uint32) (Account, error) {
	account, found, err := s.local(uid)
	if found || err != nil {
		return account, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cached, ok := s.cache[uid]
	if !ok {
		return Account{}, errors.New("the name service has not answered for this uid yet")
	}
	return cached.account, cached.err
}

func (s *systemAccounts) lookup(uid uint32) (Account, error) {
	account, found, err := s.local(uid)
	if found || err != nil {
		return account, err
	}
	// Starting getent for every record access would be wasteful: its
	// answers are kept for a short while. Reusing a uid takes an
	// administrator far longer than that. "No such account" only holds for
	// an instant: it is also what getent answers until the directory
	// service runs (at boot), and the records of its accounts are refused
	// as long as it is believed.
	// A failing or hung name service fails every lookup at once for a
	// while: one timeout per window, whatever the number of accounts and
	// requests, instead of one per record access.
	s.mu.Lock()
	cached, ok := s.cache[uid]
	failure, failing := s.failure, time.Now().Before(s.failedUntil)
	s.mu.Unlock()
	ttl := s.ttl
	if cached.err != nil {
		ttl = s.absentTTL
	}
	if ok && time.Since(cached.at) < ttl {
		return cached.account, cached.err
	}
	if failing {
		return Account{}, failure
	}
	account, err = s.getentLookup(uid)
	s.mu.Lock()
	if err == nil || errors.Is(err, ErrNoAccount) {
		s.cache[uid] = cachedAccount{account: account, err: err, at: time.Now()}
	} else {
		s.failure, s.failedUntil = err, time.Now().Add(s.hold)
	}
	s.mu.Unlock()
	return account, err
}

// getentLookup asks the name service switch. getent exits with status 2
// when the key does not exist. Without getent, /etc/passwd is the only
// account database the system can have.
func (s *systemAccounts) getentLookup(uid uint32) (Account, error) {
	ctx, cancel := context.WithTimeout(context.Background(), getentTimeout)
	defer cancel()
	key := strconv.FormatUint(uint64(uid), 10)
	out, err := exec.CommandContext(ctx, s.getent, "passwd", key).Output()
	var exit *exec.ExitError
	switch {
	case errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist):
		return Account{}, ErrNoAccount
	case errors.As(err, &exit) && exit.ExitCode() == 2:
		return Account{}, ErrNoAccount
	case err != nil:
		return Account{}, fmt.Errorf("account lookup: %w", err)
	}
	name, found := findPasswdUID(bytes.NewReader(out), uid)
	if !found {
		return Account{}, errors.New("account lookup: unexpected getent answer")
	}
	return Account{Name: name}, nil
}

// findPasswdUID returns the name of the first passwd(5) entry with uid,
// as getpwuid does. NIS compat entries (+ and -) are skipped.
func findPasswdUID(r io.Reader, uid uint32) (string, bool) {
	name, _, found := findPasswdEntry(r, uid)
	return name, found
}

// findPasswdEntry is findPasswdUID, with the home directory of the entry.
func findPasswdEntry(r io.Reader, uid uint32) (name, home string, found bool) {
	want := strconv.FormatUint(uint64(uid), 10)
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || line[0] == '#' || line[0] == '+' || line[0] == '-' {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 || fields[0] == "" || fields[2] != want {
			continue
		}
		if len(fields) > 5 {
			home = fields[5]
		}
		return fields[0], home, true
	}
	return "", "", false
}
