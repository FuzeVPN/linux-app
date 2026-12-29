// SPDX-License-Identifier: MPL-2.0

package ipc

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// peerProcess implements Peer for a connection accepted by the server.
//
// SO_PEERCRED gives the pid of the process that called connect(), but the
// kernel does not reserve that number: the process may exit while a child
// keeps the descriptor, and the number may go to another process before the
// first request arrives. A pidfd designates the process itself, never its
// successor, and tells when it has exited.
type peerProcess struct {
	pid       int32
	startTime uint64
	known     bool // startTime belongs to the process that connected

	mu     sync.Mutex
	pidfd  int // -1 when the kernel gave none
	closed bool
}

// newPeerProcess binds pid to the process that opened the connection.
// peerPidfd returns the pidfd of the peer (SO_PEERPIDFD, Linux 6.5). Only
// when the kernel does not know that option does pidfd_open (Linux 5.3)
// take its place: right after accept, pid still designates the process that
// connected, unless the whole pid space was cycled in between. Any other
// failure of SO_PEERPIDFD means that the peer is already gone, and pid is
// not trusted at all. The start time is read once the pidfd exists and kept only if the
// process is still alive afterwards, so it belongs to that process.
func newPeerProcess(peerPidfd func() (int, error), pid int32) *peerProcess {
	p := &peerProcess{pid: pid, pidfd: -1}
	if pid <= 0 {
		return p
	}
	pidfd, err := peerPidfd()
	if errors.Is(err, unix.ENOPROTOOPT) {
		pidfd, err = unix.PidfdOpen(int(pid), 0)
		if err != nil && !errors.Is(err, unix.ESRCH) {
			// No pidfd at all (ENOSYS, a seccomp filter): the start time
			// and the uid checks of Current remain.
			pidfd, err = -1, nil
		}
	}
	if err != nil {
		return p
	}
	if pidfd >= 0 {
		unix.CloseOnExec(pidfd)
		p.pidfd = pidfd
	}
	start, ok := processStartTime(pid)
	p.mu.Lock()
	alive := p.aliveLocked()
	p.mu.Unlock()
	if ok && alive {
		p.startTime, p.known = start, true
	}
	if !ok && alive && p.pidfd >= 0 && !hiddenProcLogged.Swap(true) {
		slog.Warn("/proc hides the processes of the clients from the service (hidepid mount option): "+
			"every account but root is refused, members of the group fuzevpn included; "+
			"give fuzevpnd.service the group of the gid= option of that mount (SupplementaryGroups=)", "pid", pid)
	}
	return p
}

// hiddenProcLogged is set once the service has logged that /proc hides the
// processes of its clients: every one of their requests meets it.
var hiddenProcLogged atomic.Bool

// procRoot is /proc, replaced by the tests.
var procRoot = "/proc"

// socketPidfd returns the pidfd of the peer of the socket fd.
func socketPidfd(fd int) func() (int, error) {
	return func() (int, error) {
		return unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	}
}

func (p *peerProcess) StartTime() (uint64, bool) {
	return p.startTime, p.known
}

// Current reads /proc first and checks the pidfd last: a process does not
// come back to life, so if it is still alive now, its pid was never reused
// and what was read belongs to it.
func (p *peerProcess) Current(uid uint32) bool {
	if !p.known {
		return false
	}
	start, ok := processStartTime(p.pid)
	if !ok || start != p.startTime || !processHasUID(p.pid, uid) {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.closed && p.aliveLocked()
}

// aliveLocked reports whether the pidfd still designates a live process
// (a zombie keeps its pid too). Without a pidfd it cannot tell, and says so.
func (p *peerProcess) aliveLocked() bool {
	if p.pidfd < 0 {
		return true
	}
	// Signal 0 only checks: ESRCH once the process has exited. EPERM
	// (missing CAP_KILL) still proves that it exists.
	err := unix.PidfdSendSignal(p.pidfd, 0, nil, 0)
	return err == nil || errors.Is(err, unix.EPERM)
}

// Close releases the pidfd; Current is false from then on.
func (p *peerProcess) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pidfd >= 0 {
		_ = unix.Close(p.pidfd)
		p.pidfd = -1
	}
	p.closed = true
}

// closePeer releases what peerCredentials holds for caller.
func closePeer(caller Caller) {
	if p, ok := caller.Process.(*peerProcess); ok {
		p.Close()
	}
}

// processStartTime returns field 22 of /proc/<pid>/stat, which identifies
// the process for polkit (a reused pid has another start time).
func processStartTime(pid int32) (uint64, bool) {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(int(pid)), "stat"))
	if err != nil {
		return 0, false
	}
	return parseStartTime(string(data))
}

// ProcessAlive reports whether pid still is the process of uid that started at
// startTime (Peer.StartTime), and has not exited: a zombie keeps its pid and
// its start time until its parent collects it, but does nothing any more. Unlike
// Peer.Current it needs no connection of that process, which may be between
// two requests. What /proc does not show is not alive.
func ProcessAlive(pid int32, startTime uint64, uid uint32) bool {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(int(pid)), "stat"))
	if err != nil {
		return false
	}
	text := string(data)
	if start, ok := parseStartTime(text); !ok || start != startTime {
		return false
	}
	// The state is field 3, the first one after the name (parseStartTime).
	state := strings.Fields(text[strings.LastIndexByte(text, ')')+1:])[0]
	return state != "Z" && state != "X" && processHasUID(pid, uid)
}

// parseStartTime returns field 22 (starttime) of the text of a
// /proc/<pid>/stat file. Field 2, the command name between parentheses, is
// chosen by the process itself (PR_SET_NAME) and may hold spaces, newlines
// and parentheses: the fields are counted after its last ")", none of the
// following ones can hold one.
func parseStartTime(text string) (uint64, bool) {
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

// processHasUID reports whether the real and effective uids of pid, from
// /proc/<pid>/status, are both uid.
func processHasUID(pid int32, uid uint32) bool {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(int(pid)), "status"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		rest, ok := strings.CutPrefix(line, "Uid:")
		if !ok {
			continue
		}
		// Real, effective, saved set and filesystem uids.
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			return false
		}
		want := strconv.FormatUint(uint64(uid), 10)
		return fields[0] == want && fields[1] == want
	}
	return false
}
