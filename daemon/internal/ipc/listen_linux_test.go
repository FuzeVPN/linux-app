// SPDX-License-Identifier: MPL-2.0

package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func listenTestHandler(ctx context.Context, caller Caller, req Request) (any, *Error) {
	switch req.Method {
	case "boom":
		panic("handler failure")
	case "nilmap":
		var m map[string]int
		m["x"] = 1
	}
	return "ok", nil
}

// listenTestServe serves s until the test ends, and returns a function that
// stops it and waits for Serve to return.
func listenTestServe(t *testing.T, s *Server) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("Serve did not return")
		}
	}
	t.Cleanup(stop)
	return stop
}

func listenTestCall(t *testing.T, path, method string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out string
	err := Client{Path: path}.Call(ctx, "system", method, nil, &out)
	if err == nil && out != "ok" {
		t.Fatalf("%s answered %q", method, out)
	}
	return err
}

// A second instance must not take the socket of the running service: the
// service would keep running with no way for any client to reach it.
func TestListenRefusesASocketInUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	first, err := Listen(path, listenTestHandler)
	if err != nil {
		t.Fatal(err)
	}
	listenTestServe(t, first)
	if second, err := Listen(path, listenTestHandler); !errors.Is(err, ErrSocketInUse) {
		if second != nil {
			second.listener.Close()
		}
		t.Fatalf("second Listen: %v, want ErrSocketInUse", err)
	}
	if err := listenTestCall(t, path, "hello"); err != nil {
		t.Fatalf("running service unreachable after the refused Listen: %v", err)
	}
}

// The socket left by a crashed instance is replaced.
func TestListenReplacesAStaleSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close()
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("no stale socket to replace (%v)", err)
	}
	s, err := Listen(path, listenTestHandler)
	if err != nil {
		t.Fatalf("Listen over a stale socket: %v", err)
	}
	stop := listenTestServe(t, s)
	if err := listenTestCall(t, path, "hello"); err != nil {
		t.Fatal(err)
	}
	stop()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket left after the server stopped (%v)", err)
	}
}

// Anything but a socket at the path is left alone.
func TestListenKeepsAFileThatIsNotASocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := Listen(path, listenTestHandler); err == nil {
		s.listener.Close()
		t.Fatal("Listen replaced a regular file")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
		t.Fatalf("file changed: %q (%v)", data, err)
	}
}

// A server that stops does not remove a socket another process put at the
// same path meanwhile.
func TestStopKeepsASocketThatReplacedOurs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	first, err := Listen(path, listenTestHandler)
	if err != nil {
		t.Fatal(err)
	}
	stopFirst := listenTestServe(t, first)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	second, err := Listen(path, listenTestHandler)
	if err != nil {
		t.Fatal(err)
	}
	listenTestServe(t, second)
	stopFirst()
	if err := listenTestCall(t, path, "hello"); err != nil {
		t.Fatalf("the replacing server lost its socket: %v", err)
	}
}

// A panic in the handler answers internal_error and the service goes on.
func TestHandlerPanicAnswersInternalError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	s, err := Listen(path, listenTestHandler)
	if err != nil {
		t.Fatal(err)
	}
	listenTestServe(t, s)
	for _, method := range []string{"boom", "nilmap"} {
		err := listenTestCall(t, path, method)
		var ipcErr *Error
		if !errors.As(err, &ipcErr) || ipcErr.Code != "internal_error" {
			t.Fatalf("%s: %v, want internal_error", method, err)
		}
	}
	for range maxForeignConnections + 2 {
		if err := listenTestCall(t, path, "hello"); err != nil {
			t.Fatalf("service unusable after a panic: %v", err)
		}
	}
}

// rawExchange sends line as is on a new connection to path and returns the
// response. The server may stop reading before the end of line (it refuses
// a request larger than MaxMessageBytes and closes the connection): the
// write runs aside and its error is ignored.
func rawExchange(t *testing.T, path string, line []byte) Response {
	t.Helper()
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	written := make(chan struct{})
	go func() {
		defer close(written)
		_, _ = conn.Write(line)
	}()
	reply, err := readLine(bufio.NewReader(conn), MaxMessageBytes)
	if err != nil {
		t.Fatalf("no response: %v", err)
	}
	conn.Close()
	<-written
	var resp Response
	if err := json.Unmarshal(reply, &resp); err != nil {
		t.Fatalf("response %q: %v", reply, err)
	}
	return resp
}

// F107: a request of another protocol version, or larger than
// MaxMessageBytes, is refused with its own code, and the service goes on.
func TestServerRefusesOtherVersionAndOversizedRequest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	s, err := Listen(path, listenTestHandler)
	if err != nil {
		t.Fatal(err)
	}
	listenTestServe(t, s)

	resp := rawExchange(t, path, []byte(`{"v":2,"channel":"system","method":"hello"}`+"\n"))
	if resp.Error == nil || resp.Error.Code != "service_configuration_mismatch" || resp.Result != nil {
		t.Fatalf("other version: %+v", resp)
	}

	oversized := `{"v":1,"channel":"system","method":"hello","args":"` + strings.Repeat("a", MaxMessageBytes) + `"}` + "\n"
	resp = rawExchange(t, path, []byte(oversized))
	if resp.Error == nil || resp.Error.Code != "broker_protocol_error" || resp.Result != nil {
		t.Fatalf("oversized request: %+v", resp)
	}

	// A request just under the bound is served.
	fits := `{"v":1,"channel":"system","method":"hello","args":"`
	fits += strings.Repeat("a", MaxMessageBytes-len(fits)-2) + `"}` + "\n"
	resp = rawExchange(t, path, []byte(fits))
	if resp.Error != nil || string(resp.Result) != `"ok"` {
		t.Fatalf("request of MaxMessageBytes: %+v", resp)
	}

	if err := listenTestCall(t, path, "hello"); err != nil {
		t.Fatalf("service unusable after the refusals: %v", err)
	}
}

// lateTimer is a context whose own timer has not fired yet when its deadline
// passes, as a real one for an instant.
type lateTimer struct {
	context.Context
	deadline time.Time
}

func (c lateTimer) Deadline() (time.Time, bool) { return c.deadline, true }

// A service that does not answer before the deadline is reported as such,
// never as an unreadable answer, even when the deadline of the connection
// ends the read before the timer of the context has fired.
func TestSilentServiceIsATimeout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "silent.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	accepted := make(chan struct{})
	asked := make(chan struct{}, 3)
	go func() {
		defer close(accepted)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			held = append(held, conn)
			if _, err := readLine(conn, MaxMessageBytes); err == nil {
				asked <- struct{}{}
			}
		}
	}()
	defer func() {
		listener.Close()
		<-accepted
		for _, conn := range held {
			conn.Close()
		}
	}()
	expectTimeout := func(name string, ctx context.Context) {
		t.Helper()
		err := Client{Path: path}.Call(ctx, "system", "hello", nil, nil)
		var ipcErr *Error
		if !errors.As(err, &ipcErr) || ipcErr.Code != "broker_response_timeout" {
			t.Errorf("%s: got %v, want broker_response_timeout", name, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	expectTimeout("either first", ctx)
	expectTimeout("connection first", lateTimer{context.Background(), time.Now().Add(500 * time.Millisecond)})
	// A caller that gives up gets its own cancellation.
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		for range 3 {
			<-asked
		}
		cancel()
	}()
	if err := (Client{Path: path}).Call(ctx, "system", "hello", nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled call: %v", err)
	}
}

// A connection that sends nothing does not hold the stop of the service: any
// local account can open one. It learns that the service is stopping.
func TestStopDoesNotWaitForASilentConnection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	s, err := Listen(path, listenTestHandler)
	if err != nil {
		t.Fatal(err)
	}
	stop := listenTestServe(t, s)
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Accepted before the next one, which has been answered.
	if err := listenTestCall(t, path, "hello"); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	stop()
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("the stop waited %v for a silent connection", elapsed)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := readLine(bufio.NewReader(conn), MaxMessageBytes)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil || resp.Error == nil || resp.Error.Code != "broker_unavailable" {
		t.Fatalf("answer %s (%v), want broker_unavailable", line, err)
	}
}
