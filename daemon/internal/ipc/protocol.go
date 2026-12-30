// SPDX-License-Identifier: MPL-2.0

// Package ipc defines the local protocol between the unprivileged FuzeVPN
// clients (graphical interface and command line) and the privileged daemon.
//
// Transport: a Unix stream socket. Each connection carries exactly one
// request line and one response line, both JSON objects terminated by '\n'.
// The daemon authenticates the caller with SO_PEERCRED; nothing in the
// request can claim another identity.
package ipc

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// DefaultSocketPath is where fuzevpnd listens. The directory is created by
// systemd (RuntimeDirectory=fuzevpn).
const DefaultSocketPath = "/run/fuzevpn/daemon.sock"

// MaxMessageBytes bounds one request or response line. OpenVPN activations
// carry certificates and keys, so the bound is generous but finite.
const MaxMessageBytes = 512 * 1024

// ProtocolVersion is incremented on incompatible changes.
const ProtocolVersion = 1

// Request is one call to a channel method.
type Request struct {
	Version int             `json:"v"`
	Channel string          `json:"channel"`
	Method  string          `json:"method"`
	Args    json.RawMessage `json:"args,omitempty"`
}

// Response carries either a result or an error, never both.
type Response struct {
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
}

// Error mirrors a Flutter PlatformException: a stable code, a short message
// meant for logs and an optional allowlisted details map. Messages never
// contain keys, certificates, tokens or addresses.
type Error struct {
	Code    string         `json:"code"`
	Message string         `json:"message,omitempty"`
	Details map[string]any `json:"details,omitempty"`
}

func (e *Error) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Errorf builds a protocol error.
func Errorf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Caller identifies the peer process of a connection.
type Caller struct {
	UID uint32
	GID uint32
	PID int32
	// Process ties PID to the process that opened the connection. It is nil
	// for the requests the daemon makes on its own behalf.
	Process Peer
}

// Peer is the process at the other end of a connection, as identified when
// the connection was accepted. A pid alone names whichever process holds
// that number now: the process that connected may have exited, and its
// number may have been reused, while a child keeps the connection open.
type Peer interface {
	// StartTime returns the start time of the process recorded when the
	// connection was accepted (field 22 of /proc/<pid>/stat), and false when
	// the process could not be identified then.
	StartTime() (uint64, bool)
	// Current reports whether PID still designates that process, alive,
	// with uid as its real and effective uid.
	Current(uid uint32) bool
}

// IsRoot reports whether the caller runs as root.
func (c Caller) IsRoot() bool { return c.UID == 0 }

// readLine reads the only message on this side of the connection. A short
// line borrows the reader's buffer until the next read. Both callers decode
// it immediately and never reuse the buffered reader.
func readLine(src io.Reader, limit int) ([]byte, error) {
	reader := bufio.NewReader(src)
	var line []byte
	for {
		chunk, isPrefix, err := reader.ReadLine()
		if err != nil {
			return nil, err
		}
		if len(chunk) > limit-len(line) {
			return nil, errors.New("request too large")
		}
		if !isPrefix && line == nil {
			return chunk, nil
		}
		// Only fragmented messages need a second buffer. Start with one
		// store value (64 KiB), then double up to the protocol limit.
		if len(line)+len(chunk) > cap(line) {
			size := min(limit, max(64*1024, 2*cap(line)))
			line = append(make([]byte, 0, size), line...)
		}
		line = append(line, chunk...)
		if !isPrefix {
			return line, nil
		}
	}
}
