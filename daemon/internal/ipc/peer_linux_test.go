// SPDX-License-Identifier: MPL-2.0

package ipc

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// peerHelperEnv makes the test binary connect to the socket it names and
// hold the connection until it is killed.
const peerHelperEnv = "FUZEVPN_IPC_PEER_HELPER"

// heldHelperEnv makes the test binary live until its standard input closes.
const heldHelperEnv = "FUZEVPN_IPC_HELD_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(heldHelperEnv) != "" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	if path := os.Getenv(peerHelperEnv); path != "" {
		conn, err := net.Dial("unix", path)
		if err != nil {
			os.Exit(2)
		}
		time.Sleep(time.Minute)
		conn.Close()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// acceptFromHelper starts a helper process that connects to a fresh socket
// and returns the accepted connection.
func acceptFromHelper(t *testing.T) (*exec.Cmd, *net.UnixConn) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "peer.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), peerHelperEnv+"="+path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	_ = listener.SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return cmd, conn
}

// F049: the caller is bound to the process that connected; once it has
// exited, its pid no longer authorizes anything, even while another process
// (here, none) could hold the connection.
func TestPeerProcessFollowsTheConnectingProcess(t *testing.T) {
	cmd, conn := acceptFromHelper(t)
	caller, err := peerCredentials(conn)
	if err != nil {
		t.Fatal(err)
	}
	defer closePeer(caller)
	if int(caller.PID) != cmd.Process.Pid {
		t.Fatalf("peer pid %d, want %d", caller.PID, cmd.Process.Pid)
	}
	peer, ok := caller.Process.(*peerProcess)
	if !ok {
		t.Fatalf("Process = %T, want *peerProcess", caller.Process)
	}
	start, ok := peer.StartTime()
	if want, _ := processStartTime(caller.PID); !ok || start != want {
		t.Fatalf("StartTime = %d, %v; want %d", start, ok, want)
	}
	uid := uint32(os.Getuid())
	if !peer.Current(uid) {
		t.Fatal("live connecting process not current")
	}
	if peer.Current(uid + 1) {
		t.Fatal("process current for another uid")
	}
	t.Logf("pidfd held: %v", peer.pidfd >= 0)

	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if peer.Current(uid) {
		t.Fatal("process that exited still current")
	}
}

// Without SO_PEERPIDFD (kernels before 6.5), pidfd_open takes its place;
// any other failure of SO_PEERPIDFD means that the peer is gone.
func TestPeerProcessFallbacks(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skip("sleep unavailable:", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	pid := int32(cmd.Process.Pid)
	uid := uint32(os.Getuid())

	old := newPeerProcess(func() (int, error) { return -1, unix.ENOPROTOOPT }, pid)
	defer old.Close()
	if _, ok := old.StartTime(); !ok || !old.Current(uid) {
		t.Fatal("process not identified through pidfd_open")
	}

	gone := newPeerProcess(func() (int, error) { return -1, unix.EINVAL }, pid)
	defer gone.Close()
	if _, ok := gone.StartTime(); ok || gone.Current(uid) {
		t.Fatal("pid trusted although SO_PEERPIDFD said the peer was gone")
	}

	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if old.Current(uid) {
		t.Fatal("process that exited still current")
	}

	closed := newPeerProcess(func() (int, error) { return -1, unix.ENOPROTOOPT }, int32(os.Getpid()))
	closed.Close()
	if closed.Current(uid) {
		t.Fatal("closed peer still current")
	}
}

func TestProcessHasUID(t *testing.T) {
	self := int32(os.Getpid())
	uid := uint32(os.Getuid())
	if !processHasUID(self, uid) {
		t.Fatal("own uid not recognized")
	}
	if processHasUID(self, uid+1) {
		t.Fatal("another uid recognized")
	}
}

// A process is told from a later one with its pid by its start time, and from
// one of another account by its uid. Once it has exited it is not alive, even
// while its parent has not collected it, nor when /proc does not show it.
func TestProcessAlive(t *testing.T) {
	uid := uint32(os.Getuid())
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skip("sleep unavailable:", err)
	}
	collected := false
	defer func() {
		_ = cmd.Process.Kill()
		if !collected {
			_ = cmd.Wait()
		}
	}()
	pid := int32(cmd.Process.Pid)
	start, ok := processStartTime(pid)
	if !ok || !ProcessAlive(pid, start, uid) {
		t.Fatal("a live process is not alive")
	}
	if ProcessAlive(pid, start+1, uid) || ProcessAlive(pid, start, uid+1) || ProcessAlive(0, start, uid) {
		t.Fatal("another process taken for this one")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	// Not collected yet: a zombie, which keeps its pid and its start time.
	for deadline := time.Now().Add(10 * time.Second); ProcessAlive(pid, start, uid); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a zombie is alive")
		}
	}
	if again, ok := processStartTime(pid); !ok || again != start {
		t.Fatalf("the process is not a zombie: %d %v", again, ok)
	}
	_ = cmd.Wait()
	collected = true
	if ProcessAlive(pid, start, uid) {
		t.Fatal("a process that is gone is alive")
	}

	self := int32(os.Getpid())
	start, _ = processStartTime(self)
	saved := procRoot
	defer func() { procRoot = saved }()
	procRoot = t.TempDir()
	if ProcessAlive(self, start, uid) {
		t.Fatal("a process /proc does not show is alive")
	}
}

// With /proc mounted with hidepid, the process of a client is alive and its
// entry cannot be read: the client is not identified, and the journal says
// why, once. A client that has exited is not such a case.
func TestHiddenProcIsLoggedOnce(t *testing.T) {
	var journal bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&journal, nil)))
	saved := procRoot
	hiddenProcLogged.Store(false)
	t.Cleanup(func() {
		slog.SetDefault(previous)
		procRoot = saved
		hiddenProcLogged.Store(false)
	})
	pidfd := func(pid int) func() (int, error) {
		return func() (int, error) { return unix.PidfdOpen(pid, 0) }
	}
	if fd, err := pidfd(os.Getpid())(); err != nil {
		t.Skipf("no pidfd: %v", err)
	} else {
		unix.Close(fd)
	}
	procRoot = t.TempDir()

	pid, stop := startHeldHelper(t)
	gone, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	exited := newPeerProcess(func() (int, error) { return gone, nil }, pid)
	defer exited.Close()
	if _, ok := exited.StartTime(); ok || journal.Len() != 0 {
		t.Fatalf("a client that has exited: identified %v, journal %q", ok, &journal)
	}

	for range 2 {
		hidden := newPeerProcess(pidfd(os.Getpid()), int32(os.Getpid()))
		defer hidden.Close()
		if _, ok := hidden.StartTime(); ok || hidden.Current(uint32(os.Getuid())) {
			t.Fatal("a process whose entry cannot be read was identified")
		}
	}
	if n := strings.Count(journal.String(), "hidepid"); n != 1 {
		t.Fatalf("the cause was logged %d times, want once: %q", n, &journal)
	}
}
