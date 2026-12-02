// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// PolkitAction is the action declared by
// /usr/share/polkit-1/actions/com.fuzevpn.policy.
const PolkitAction = "com.fuzevpn.control"

// ControlGroup lets its members control the VPN without polkit (servers,
// SSH sessions).
const ControlGroup = "fuzevpn"

var errPermissionDenied = &ipc.Error{
	Code:    "permission_denied",
	Message: "This account is not allowed to control FuzeVPN. Sign in at the computer, or ask an administrator to add it to the fuzevpn group.",
}

// accessControl decides which local accounts may change the VPN. The VPN is
// machine-wide (routes, DNS, kill switch), so the rule follows
// NetworkManager's: root, the members of the fuzevpn group, or a user of an
// active local session (polkit allow_active). System accounts are refused.
type accessControl struct {
	mu     sync.Mutex
	cache  map[accessKey]accessDecision
	uidMin uint32
	uidMax uint32
}

type accessKey struct {
	uid       uint32
	pid       int32
	startTime uint64
}

type accessDecision struct {
	allowed bool
	expires time.Time
}

func newAccessControl() *accessControl {
	uidMin, uidMax := loginUIDRange()
	return &accessControl{cache: map[accessKey]accessDecision{}, uidMin: uidMin, uidMax: uidMax}
}

// IsLoginUID reports whether uid lies in the [UID_MIN, UID_MAX] range of
// login accounts, the only non-root uids authorize may ever accept. The range
// is read once at startup and never changes, so this is safe to call from any
// goroutine.
func (e *Engine) IsLoginUID(uid uint32) bool {
	return e.access.isLoginUID(uid)
}

// isLoginUID is the account range authorize requires of every caller but
// root; the connection quotas of the control socket use the same one.
func (a *accessControl) isLoginUID(uid uint32) bool {
	return uid >= a.uidMin && uid <= a.uidMax
}

// loginUIDRange reads UID_MIN and UID_MAX from /etc/login.defs.
func loginUIDRange() (uint32, uint32) {
	uidMin, uidMax := uint32(1000), uint32(60000)
	f, err := os.Open("/etc/login.defs")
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

// processStartTime returns field 22 of /proc/<pid>/stat, which identifies
// the process for polkit (a reused pid has another start time).
func processStartTime(pid int32) (uint64, bool) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/stat")
	if err != nil {
		return 0, false
	}
	// The command name (field 2) may contain spaces: count after its ")".
	text := string(data)
	end := strings.LastIndexByte(text, ')')
	if end < 0 {
		return 0, false
	}
	fields := strings.Fields(text[end+1:])
	// fields[0] is field 3 (state); start time is field 22.
	if len(fields) < 20 {
		return 0, false
	}
	value, err := strconv.ParseUint(fields[19], 10, 64)
	return value, err == nil
}

// groupID returns the gid of name from /etc/group.
func groupID(name string) (uint32, bool) {
	f, err := os.Open("/etc/group")
	if err != nil {
		return 0, false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) >= 3 && fields[0] == name {
			gid, err := strconv.ParseUint(fields[2], 10, 32)
			return uint32(gid), err == nil
		}
	}
	return 0, false
}

// processInGroup reports whether pid has gid as primary or supplementary
// group, from /proc/<pid>/status.
func processInGroup(caller ipc.Caller, gid uint32) bool {
	if caller.GID == gid {
		return true
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(int(caller.PID)) + "/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "Groups:") {
			continue
		}
		for _, field := range strings.Fields(strings.TrimPrefix(line, "Groups:")) {
			if value, err := strconv.ParseUint(field, 10, 32); err == nil && uint32(value) == gid {
				return true
			}
		}
	}
	return false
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

// polkitAllows asks polkit, without interaction, whether the process may
// perform PolkitAction.
func polkitAllows(caller ipc.Caller, startTime uint64) bool {
	conn, err := dbus.SystemBus()
	if err != nil {
		return false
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
	err = authority.Call("org.freedesktop.PolicyKit1.Authority.CheckAuthorization", 0,
		subject, PolkitAction, map[string]string{}, uint32(0), "").Store(&result)
	return err == nil && result.IsAuthorized
}

// authorize returns nil when caller may change the VPN.
func (a *accessControl) authorize(caller ipc.Caller) *ipc.Error {
	if caller.IsRoot() {
		return nil
	}
	if !a.isLoginUID(caller.UID) {
		return errPermissionDenied
	}
	startTime, ok := processStartTime(caller.PID)
	if !ok {
		return errPermissionDenied
	}
	key := accessKey{uid: caller.UID, pid: caller.PID, startTime: startTime}
	now := time.Now()
	a.mu.Lock()
	if decision, ok := a.cache[key]; ok && now.Before(decision.expires) {
		a.mu.Unlock()
		if decision.allowed {
			return nil
		}
		return errPermissionDenied
	}
	a.mu.Unlock()

	allowed := false
	if gid, ok := groupID(ControlGroup); ok && processInGroup(caller, gid) {
		allowed = true
	} else {
		allowed = polkitAllows(caller, startTime)
	}

	a.mu.Lock()
	if len(a.cache) > 256 {
		a.cache = map[accessKey]accessDecision{}
	}
	ttl := 5 * time.Second
	if allowed {
		ttl = time.Minute
	}
	a.cache[key] = accessDecision{allowed: allowed, expires: now.Add(ttl)}
	a.mu.Unlock()
	if !allowed {
		return errPermissionDenied
	}
	return nil
}
