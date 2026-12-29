// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

// A connection still being opened, to an entry that drops the SYN, ends with
// its engine: XHTTP opens it with a context that does not.
func TestCloseEndsTheConnectionBeingOpened(t *testing.T) {
	// A listener whose queue is full drops the next SYN.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	name, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	entry := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(name.(*unix.SockaddrInet4).Port))
	full := false
	for range 8 {
		conn, err := net.DialTimeout("tcp", entry.String(), 300*time.Millisecond)
		if err != nil {
			full = true
			break
		}
		defer conn.Close()
	}
	if !full {
		t.Fatal("the entry still accepts connections: the test proves nothing")
	}

	e := startTest(t, StartConfig{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Destination: testDestination,
		Attempt: testAttempt(testXHTTP, entry), OnDial: func(err error) { t.Errorf("reported after Close: %v", err) },
	})
	ended := make(chan error, 1)
	go func() {
		dest := xnet.Destination{Network: xnet.Network_TCP, Address: xnet.IPAddress(entry.Addr().AsSlice()), Port: xnet.Port(entry.Port())}
		_, err := (dialHook{}).Dial(context.WithoutCancel(e.ctx), nil, dest, nil)
		ended <- err
	}()
	time.Sleep(200 * time.Millisecond)
	e.Close()
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("connected")
		}
	case <-time.After(dialTimeout / 4):
		t.Fatal("the connection goes on being opened once the engine is closed")
	}
}
