// SPDX-License-Identifier: MPL-2.0

package ovpn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// AccountName is the system account OpenVPN runs as. The packages create it
// (packaging/scripts/core-postinstall.sh); nothing else runs under it, it
// owns no file outside the run directory of OpenVPN and it is not a member
// of the fuzevpn group.
//
// OpenVPN parses what a server chosen by any authorized account sends
// (tls-crypt-v2, TLS, X.509, pushed options, data channel). It is therefore
// never started as root when this account exists: it starts under the
// account, with CAP_NET_ADMIN as its only capability (interface creation,
// SO_MARK of the transport socket at each internal restart, DCO), and
// no_new_privs keeps it from gaining any other. Unlike the "user" and
// "group" options of OpenVPN, which drop root only once the server has
// answered, no part of OpenVPN ever runs as root, and nothing depends on the
// version of OpenVPN.
//
// Nothing of one session outlives it: every process of the account that the
// service started is killed before OpenVPN starts and once it has ended
// (sweep), so that a process left behind by an OpenVPN a server had taken over
// never meets the profile or the management socket of a later session.
const AccountName = "fuzevpn-openvpn"

// Account is the uid and gid a confined OpenVPN runs as.
type Account struct {
	UID uint32
	GID uint32
}

// confinementCapabilities are what the service must hold to start OpenVPN
// under another account and still own it: changing the uid and gid of the
// child, giving the run directory to the account and keeping its mode,
// writing the profile in a directory that is no longer its own, passing
// CAP_NET_ADMIN on, and signalling a process that is no longer its own uid.
// A service started by an older unit file lacks CAP_SETUID, CAP_SETGID and
// CAP_KILL.
var confinementCapabilities = []struct {
	bit  uint
	name string
}{
	{unix.CAP_SETUID, "CAP_SETUID"},
	{unix.CAP_SETGID, "CAP_SETGID"},
	{unix.CAP_KILL, "CAP_KILL"},
	{unix.CAP_CHOWN, "CAP_CHOWN"},
	{unix.CAP_FOWNER, "CAP_FOWNER"},
	{unix.CAP_DAC_OVERRIDE, "CAP_DAC_OVERRIDE"},
	{unix.CAP_NET_ADMIN, "CAP_NET_ADMIN"},
}

var (
	accountPasswdFile = "/etc/passwd"
	procDir           = "/proc"
	// tunDevicePath is the device of the classic TUN data path.
	tunDevicePath = "/dev/net/tun"
	// confinement returns the account OpenVPN is started under, or nil and
	// the reason why it keeps the account of the service.
	confinement = systemConfinement
	// effectiveCapabilities returns the effective capability set of the
	// service.
	effectiveCapabilities = readEffectiveCapabilities
	// noNewPrivileges sets no_new_privs on the service.
	noNewPrivileges = setNoNewPrivileges
	// sweepTimeout bounds the wait for the processes of the account to end.
	sweepTimeout = 2 * time.Second
)

// lookupAccount returns the uid and gid of name in the passwd file at path.
// A system account created by a package is always listed there, and the
// service is built without cgo. root is never an answer, nor is a uid that
// another account of the file shares: the processes of that uid are killed
// around each session (sweep).
func lookupAccount(path, name string) (*Account, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var account *Account
	uids := map[string]int{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		uids[strings.TrimLeft(fields[2], "0")]++
		if fields[0] != name || account != nil {
			continue
		}
		uid, uidErr := strconv.ParseUint(fields[2], 10, 32)
		gid, gidErr := strconv.ParseUint(fields[3], 10, 32)
		if uidErr != nil || gidErr != nil {
			return nil, fmt.Errorf("account %s: invalid uid or gid", name)
		}
		if uid == 0 || gid == 0 {
			return nil, fmt.Errorf("account %s is root", name)
		}
		account = &Account{UID: uint32(uid), GID: uint32(gid)}
	}
	if account == nil {
		return nil, fmt.Errorf("account %s does not exist", name)
	}
	if uids[strconv.FormatUint(uint64(account.UID), 10)] > 1 {
		return nil, fmt.Errorf("account %s shares its uid with another account", name)
	}
	return account, nil
}

func readEffectiveCapabilities() (uint64, error) {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return 0, err
	}
	return uint64(data[0].Effective) | uint64(data[1].Effective)<<32, nil
}

// setNoNewPrivileges sets no_new_privs on every thread of the service, as
// NoNewPrivileges= of the unit does: OpenVPN inherits it, and can then gain
// nothing from a setuid program or from file capabilities. The service is
// root and executes nothing that depends on them. It matters where the
// service does not run under its unit, or under a unit changed by a drop-in.
func setNoNewPrivileges() error {
	if set, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err == nil && set == 1 {
		return nil
	}
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// reachable reports whether account may use the file at path with the
// permission bits want (4 read, 2 write, 1 execute), going by its owner, its
// group and its mode. A file that cannot be examined is reported reachable:
// OpenVPN then fails on it the same way under any account.
func reachable(path string, account *Account, want uint32) bool {
	info, err := os.Stat(path)
	if err != nil {
		return true
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	mode := uint32(info.Mode().Perm())
	switch {
	case stat.Uid == account.UID:
		mode >>= 6
	case stat.Gid == account.GID:
		mode >>= 3
	}
	return mode&want == want
}

// systemConfinement is confinement for the running system. OpenVPN keeps the
// account of the service, as before the confinement existed, where the
// account is missing (binary installed without its package), where the
// service cannot start and stop a process of another account (unit file
// older than the service, capabilities removed by a drop-in), or where the
// account could not use what root can (a /dev/net/tun or an OpenVPN binary
// that is not for everyone): a tunnel under root is what such an
// installation already had, and it is said in the log.
func systemConfinement() (*Account, string) {
	account, err := lookupAccount(accountPasswdFile, AccountName)
	if err != nil {
		return nil, err.Error()
	}
	held, err := effectiveCapabilities()
	if err != nil {
		return nil, "capabilities of the service: " + err.Error()
	}
	var missing []string
	for _, capability := range confinementCapabilities {
		if held&(1<<capability.bit) == 0 {
			missing = append(missing, capability.name)
		}
	}
	if len(missing) > 0 {
		return nil, "the service lacks " + strings.Join(missing, ", ")
	}
	if !reachable(tunDevicePath, account, 6) {
		return nil, tunDevicePath + " cannot be opened by the account " + AccountName
	}
	if binary, err := Binary(); err == nil && !reachable(binary, account, 5) {
		return nil, binary + " cannot be run by the account " + AccountName
	}
	if err := noNewPrivileges(); err != nil {
		return nil, "no_new_privs cannot be set: " + err.Error()
	}
	return account, ""
}

// statusRunsAs reports whether the process whose /proc status is given has
// uid as its real, effective, saved or filesystem user id.
func statusRunsAs(status string, uid uint32) bool {
	want := strconv.FormatUint(uint64(uid), 10)
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		for _, field := range strings.Fields(line)[1:] {
			if field == want {
				return true
			}
		}
	}
	return false
}

// runsAs reports whether the process pid runs as uid, and still runs: a
// process that has ended and only waits for its parent runs nothing. One
// whose first thread has ended while others live on is still running.
func runsAs(pid int, uid uint32) bool {
	dir := procDir + "/" + strconv.Itoa(pid)
	status, err := os.ReadFile(dir + "/status")
	if err != nil || !statusRunsAs(string(status), uid) {
		return false
	}
	if !strings.Contains(string(status), "\nState:\tZ") {
		return true
	}
	threads, err := os.ReadDir(dir + "/task")
	return err == nil && len(threads) > 1
}

// cgroupPath returns the control group that systemd tracks a process by, from
// the content of its /proc cgroup file: that of the systemd hierarchy where
// there is one (cgroup v1), or the unified one. It is empty when neither is
// there.
func cgroupPath(content string) string {
	unified := ""
	for _, line := range strings.Split(content, "\n") {
		// Hierarchy, controllers and path; the path may hold a colon.
		fields := strings.SplitN(line, ":", 3)
		switch {
		case len(fields) != 3:
		case fields[1] == "name=systemd":
			return fields[2]
		case fields[1] == "":
			unified = fields[2]
		}
	}
	return unified
}

// startedByService reports whether the process pid is in the control group of
// the service, or in one below it, where everything the service starts is and
// stays: leaving it needs rights that OpenVPN does not have. The uid alone is
// not enough: a container may run a program of its own under the same number.
//
// Where control groups cannot be read, the uid decides alone.
func startedByService(pid int) bool {
	own, err := os.ReadFile(procDir + "/self/cgroup")
	if err != nil {
		return true
	}
	other, err := os.ReadFile(procDir + "/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return true
	}
	service, path := cgroupPath(string(own)), cgroupPath(string(other))
	// "/..": outside the control group namespace of the service.
	return service == "" || path == "" || path == service ||
		strings.HasPrefix(path, strings.TrimSuffix(service, "/")+"/") && !strings.HasPrefix(path, "/..")
}

// ofSession reports whether pid is a process of the account uid that the
// service started, and still runs.
func ofSession(pid int, uid uint32) bool {
	return runsAs(pid, uid) && startedByService(pid)
}

// accountProcesses returns the processes of the account uid that the service
// started.
func accountProcesses(uid uint32) ([]int, error) {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if ofSession(pid, uid) {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// sweep kills every process of the account that the service started and returns
// once none is left.
// A process that was sent SIGKILL can no longer create another one, so each
// pass only meets what was created before the previous one ended. A process
// is signalled through a descriptor opened before its uid and its control group
// are read again:
// the number of a process that has ended, given to a process of another
// account in between, is never signalled.
func (a *Account) sweep() error {
	if a == nil {
		return nil
	}
	deadline := time.Now().Add(sweepTimeout)
	for {
		pids, err := accountProcesses(a.UID)
		if err != nil {
			return err
		}
		if len(pids) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d processes of the account %s do not end", len(pids), AccountName)
		}
		var ended []unix.PollFd
		for _, pid := range pids {
			fd, err := unix.PidfdOpen(pid, 0)
			if err != nil {
				// No descriptor (kernel before 5.3, system call filtered):
				// by number, right after they were read.
				if !errors.Is(err, unix.ESRCH) && ofSession(pid, a.UID) {
					_ = unix.Kill(pid, unix.SIGKILL)
				}
				continue
			}
			if ofSession(pid, a.UID) {
				_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
			}
			ended = append(ended, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
		}
		waitEnded(ended, 100*time.Millisecond)
		for _, fd := range ended {
			_ = unix.Close(int(fd.Fd))
		}
	}
}

// waitEnded waits until every process of fds has ended (its descriptor is
// then readable), for at most timeout.
func waitEnded(fds []unix.PollFd, timeout time.Duration) {
	if len(fds) == 0 {
		time.Sleep(10 * time.Millisecond)
		return
	}
	deadline := time.Now().Add(timeout)
	pending := append([]unix.PollFd(nil), fds...)
	for len(pending) > 0 {
		left := time.Until(deadline)
		if left <= 0 {
			return
		}
		if _, err := unix.Poll(pending, int(left/time.Millisecond)+1); err != nil && !errors.Is(err, unix.EINTR) {
			return
		}
		running := pending[:0]
		for _, fd := range pending {
			if fd.Revents == 0 {
				running = append(running, fd)
			}
		}
		pending = running
	}
}

// checkPeer verifies that the other end of the management connection was
// opened by the process pid, running as uid: the socket lives in a directory
// that the account of OpenVPN can write to.
func checkPeer(conn net.Conn, pid int, uid uint32) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("the management connection is not a Unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return err
	}
	var peer *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if peerErr != nil {
		return peerErr
	}
	if int(peer.Pid) != pid || peer.Uid != uid {
		return fmt.Errorf("the management socket belongs to process %d of uid %d, not to OpenVPN (process %d of uid %d)", peer.Pid, peer.Uid, pid, uid)
	}
	return nil
}

// attributes are the process attributes of an OpenVPN started under a: its
// uid and gid, no supplementary group, and CAP_NET_ADMIN as an ambient
// capability, the only way for a capability to cross the execve of a process
// that is not root. Its permitted, effective and inheritable sets then hold
// CAP_NET_ADMIN and nothing else.
func (a *Account) attributes() *syscall.SysProcAttr {
	if a == nil {
		return nil
	}
	return &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: a.UID, Gid: a.GID},
		AmbientCaps: []uintptr{unix.CAP_NET_ADMIN},
	}
}

// owner returns the uid and gid that own the run directory and the profile:
// those of a, or of the service itself when OpenVPN is not confined.
func (a *Account) owner() (uid, gid int) {
	if a == nil {
		return os.Geteuid(), os.Getegid()
	}
	return int(a.UID), int(a.GID)
}

// prepareRunDir creates the directory of the profile, which holds a private
// key, and of the management socket, for the account OpenVPN runs as only
// (root, which the service is, still enters it); also when the directory was
// already there with another owner or mode. Its parent belongs to root: the
// account can neither replace the directory nor move it.
func prepareRunDir(dir string, account *Account) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("the OpenVPN run directory is not a directory")
	}
	uid, gid := account.owner()
	if err := os.Lchown(dir, uid, gid); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// writeProfile creates the profile file, readable by the account OpenVPN
// runs as only. The directory is writable by that account, so by an OpenVPN
// that a server would have taken over: the file is created under a name that
// cannot be guessed, never through a link (O_EXCL), and given to the account
// through its descriptor, never by path.
func writeProfile(path, config string, account *Account) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	uid, gid := account.owner()
	err = f.Chown(uid, gid)
	if err == nil {
		_, err = f.WriteString(config)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}
