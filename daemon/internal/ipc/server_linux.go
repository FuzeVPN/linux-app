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

	// isLoginUID reports whether a uid is a login account (see
	// WithLoginUIDs). Nil means that no uid is known to be one.
	isLoginUID func(uid uint32) bool

	// Open connections, counted before any authorization so that no local
	// account can exhaust the memory of the service, and no uid outside the
	// login range can starve root or the login accounts. The three pools are
	// disjoint:
	//   - root has its own pool, so it can always reach the service (the
	//     administrator's "sudo fuzevpn disconnect" under an armed kill
	//     switch);
	//   - login accounts have a quota each and a common ceiling;
	//   - every other uid (system accounts, subordinate uids of user
	//     namespaces, the overflow uid) shares one small pool: such callers
	//     may only use the read-only methods, and one person can own any
	//     number of these uids, so a quota per uid would not bound them.
	slotsMu      sync.Mutex
	rootConns    int
	foreignConns int
	loginConns   int
	perLoginUID  map[uint32]int
}

const (
	maxRootConnections    = 32
	maxForeignConnections = 8
	maxConnectionsPerUID  = 16
	maxLoginConnections   = 128
)

// slotPool names the pool a connection is counted in.
type slotPool int

const (
	rootPool slotPool = iota
	loginPool
	foreignPool
)

func (s *Server) poolOf(uid uint32) slotPool {
	switch {
	case uid == 0:
		return rootPool
	case s.isLoginUID != nil && s.isLoginUID(uid):
		return loginPool
	}
	return foreignPool
}

// acquire reserves a connection slot for uid. When it succeeds, the returned
// function gives the slot back; it must be called exactly once. The pool is
// chosen once here, so the release always matches the reservation.
func (s *Server) acquire(uid uint32) (release func(), ok bool) {
	pool := s.poolOf(uid)
	s.slotsMu.Lock()
	defer s.slotsMu.Unlock()
	switch pool {
	case rootPool:
		if s.rootConns >= maxRootConnections {
			return nil, false
		}
		s.rootConns++
	case loginPool:
		if s.loginConns >= maxLoginConnections || s.perLoginUID[uid] >= maxConnectionsPerUID {
			return nil, false
		}
		if s.perLoginUID == nil {
			s.perLoginUID = map[uint32]int{}
		}
		s.perLoginUID[uid]++
		s.loginConns++
	default:
		if s.foreignConns >= maxForeignConnections {
			return nil, false
		}
		s.foreignConns++
	}
	return func() { s.release(uid, pool) }, true
}

func (s *Server) release(uid uint32, pool slotPool) {
	s.slotsMu.Lock()
	defer s.slotsMu.Unlock()
	switch pool {
	case rootPool:
		s.rootConns--
	case loginPool:
		s.perLoginUID[uid]--
		if s.perLoginUID[uid] <= 0 {
			delete(s.perLoginUID, uid)
		}
		s.loginConns--
	default:
		s.foreignConns--
	}
}

// Option configures a Server.
type Option func(*Server)

// WithLoginUIDs tells the server which uids are login accounts: the
// [UID_MIN, UID_MAX] range of /etc/login.defs that the engine authorizes.
// Only those uids get a connection quota of their own. isLogin must be cheap
// and must not block; it is called once per connection.
//
// Without this option no uid is treated as a login account, and every
// account but root shares the small pool of the other uids. That default
// fails closed: a server that cannot tell a real account from a subordinate
// uid must not give each uid its own quota, which is exactly what lets one
// person holding many uids fill the service. Root keeps its own pool either
// way, so a missing option costs concurrency, never the recovery path.
func WithLoginUIDs(isLogin func(uid uint32) bool) Option {
	return func(s *Server) { s.isLoginUID = isLogin }
}

// Listen creates the socket. Any local account may connect: authorization
// happens per request from the kernel-provided peer credentials.
func Listen(path string, handler Handler, opts ...Option) (*Server, error) {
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
	s := &Server{path: path, handler: handler, listener: listener}
	for _, opt := range opts {
		opt(s)
	}
	return s, nil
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
	release, ok := s.acquire(caller.UID)
	if !ok {
		writeResponse(conn, Response{Error: Errorf("broker_busy", "too many requests")})
		return
	}
	defer release()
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
