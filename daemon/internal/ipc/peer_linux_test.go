// SPDX-License-Identifier: MPL-2.0

package ipc

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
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
