// SPDX-License-Identifier: MPL-2.0

package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Handler answers one request. It returns a JSON-encodable value or an error.
type Handler func(ctx context.Context, caller Caller, req Request) (any, *Error)

// Server accepts local connections and dispatches them to a Handler.
type Server struct {
	path     string
	handler  Handler
	listener *net.UnixListener
	wg       sync.WaitGroup

	// Open connections per account and in total, so one local account
	// cannot exhaust the memory of the service.
	slotsMu sync.Mutex
	perUID  map[uint32]int
	total   int
}

const (
	maxConnectionsPerUID = 16
	maxConnections       = 128
)

func (s *Server) acquire(uid uint32) bool {
	s.slotsMu.Lock()
	defer s.slotsMu.Unlock()
	if s.perUID == nil {
		s.perUID = map[uint32]int{}
	}
	if s.total >= maxConnections || (uid != 0 && s.perUID[uid] >= maxConnectionsPerUID) {
		return false
	}
	s.perUID[uid]++
	s.total++
	return true
}

func (s *Server) release(uid uint32) {
	s.slotsMu.Lock()
	defer s.slotsMu.Unlock()
	s.perUID[uid]--
	if s.perUID[uid] <= 0 {
		delete(s.perUID, uid)
	}
	s.total--
}

// Listen creates the socket. Any local account may connect: authorization
// happens per request from the kernel-provided peer credentials.
func Listen(path string, handler Handler) (*Server, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	// A stale socket from a crashed instance would make bind fail.
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
	addr := &net.UnixAddr{Name: path, Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(true)
	if err := os.Chmod(path, 0o666); err != nil {
		listener.Close()
		return nil, err
	}
	return &Server{path: path, handler: handler, listener: listener}, nil
}

// Serve blocks until ctx is cancelled or the listener fails.
func (s *Server) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		s.listener.Close()
	}()
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				s.wg.Wait()
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.serveConn(ctx, conn)
		}()
	}
}

func peerCredentials(conn *net.UnixConn) (Caller, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return Caller{}, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return Caller{}, err
	}
	if credErr != nil {
		return Caller{}, credErr
	}
	return Caller{UID: cred.Uid, GID: cred.Gid, PID: cred.Pid}, nil
}

func (s *Server) serveConn(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()
	caller, err := peerCredentials(conn)
	if err != nil {
		slog.Warn("peer credentials unavailable", "error", err)
		return
	}
	if !s.acquire(caller.UID) {
		writeResponse(conn, Response{Error: Errorf("broker_busy", "too many requests")})
		return
	}
	defer s.release(caller.UID)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReaderSize(conn, 64*1024)
	line, err := readLine(reader, MaxMessageBytes)
	if err != nil {
		writeResponse(conn, Response{Error: Errorf("broker_protocol_error", "unreadable request")})
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	var req Request
	if err := json.Unmarshal(line, &req); err != nil || req.Channel == "" || req.Method == "" {
		writeResponse(conn, Response{Error: Errorf("broker_protocol_error", "invalid request")})
		return
	}
	if req.Version != ProtocolVersion {
		writeResponse(conn, Response{Error: Errorf("service_configuration_mismatch", "protocol version %d unsupported", req.Version)})
		return
	}
	// The request context ends when the client goes away, so abandoned
	// long-polls do not accumulate.
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		buf := make([]byte, 1)
		_, _ = conn.Read(buf)
		cancel()
	}()
	value, callErr := s.handler(reqCtx, caller, req)
	if callErr != nil {
		writeResponse(conn, Response{Error: callErr})
		return
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		writeResponse(conn, Response{Error: Errorf("broker_protocol_error", "unencodable result")})
		return
	}
	writeResponse(conn, Response{Result: encoded})
}

func writeResponse(conn net.Conn, resp Response) {
	encoded, err := json.Marshal(resp)
	if err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, _ = conn.Write(append(encoded, '\n'))
}
