// SPDX-License-Identifier: MPL-2.0

package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"time"
)

// Client calls the daemon. It opens one connection per call.
type Client struct {
	Path string
}

// Call sends one request and decodes the result into out (which may be nil).
// Transport failures are reported with the same codes as the Windows broker,
// so both front ends present them identically.
func (c Client) Call(ctx context.Context, channel, method string, args any, out any) error {
	path := c.Path
	if path == "" {
		path = DefaultSocketPath
	}
	var raw json.RawMessage
	if args != nil {
		encoded, err := json.Marshal(args)
		if err != nil {
			return Errorf("broker_protocol_error", "unencodable arguments")
		}
		raw = encoded
	}
	request, err := json.Marshal(Request{Version: ProtocolVersion, Channel: channel, Method: method, Args: raw})
	if err != nil {
		return Errorf("broker_protocol_error", "unencodable request")
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return Errorf("broker_unavailable", "the FuzeVPN service is not running")
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if _, err := conn.Write(append(request, '\n')); err != nil {
		return Errorf("broker_write_failed", "request not delivered")
	}
	reader := bufio.NewReaderSize(conn, 64*1024)
	line, err := readLine(reader, MaxMessageBytes)
	if err != nil {
		// The deadline of the connection may end the read before the timer of
		// the context, set for the same instant, has fired.
		if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Errorf("broker_response_timeout", "no response from the FuzeVPN service")
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return Errorf("broker_protocol_error", "unreadable response")
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return Errorf("broker_protocol_error", "invalid response")
	}
	if resp.Error != nil {
		return resp.Error
	}
	if out != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return Errorf("broker_protocol_error", "unexpected result")
		}
	}
	return nil
}
