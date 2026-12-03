// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

const (
	tcpHeader  = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	tcp6Header = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
)

// tcpLine is one socket of a /proc/net/tcp or tcp6 table.
func tcpLine(local, remote, state string, uid int) string {
	return fmt.Sprintf("   0: %s %s %s 00000000:00000000 00:00000000 00000000 %5d        0 123456 1 0000000000000000 20 4 30 10 -1\n", local, remote, state, uid)
}

// Ports of the fixtures: the client socket on 54321 (D431), the receiver
// of the command on 8080 (1F90).
const (
	clientLE   = "0100007F:D431" // 127.0.0.1 on a little-endian host
	serverLE   = "0100007F:1F90"
	clientBE   = "7F000001:D431" // 127.0.0.1 on a big-endian host
	serverBE   = "7F000001:1F90"
	client6LE  = "0000000000000000FFFF00000100007F:D431" // ::ffff:127.0.0.1
	server6LE  = "0000000000000000FFFF00000100007F:1F90"
	client6BE  = "00000000000000000000FFFF7F000001:D431"
	server6BE  = "00000000000000000000FFFF7F000001:1F90"
	nativeV6   = "00000000000000000000000001000000:D431" // ::1
	otherHost  = "0200007F:D431"                         // 127.0.0.2
	listenLine = "0100007F:1F90 00000000:0000 0A"
)

func TestLoopbackSocketOwner(t *testing.T) {
	cases := []struct {
		name  string
		table string
		uid   int
		found bool
	}{
		{"client socket", tcpHeader + tcpLine(clientLE, serverLE, "01", 1000), 1000, true},
		{"big-endian host", tcpHeader + tcpLine(clientBE, serverBE, "01", 1001), 1001, true},
		{"IPv4-mapped in tcp6", tcp6Header + tcpLine(client6LE, server6LE, "01", 1002), 1002, true},
		{"IPv4-mapped in tcp6, big-endian", tcp6Header + tcpLine(client6BE, server6BE, "01", 1003), 1003, true},
		// The receiver's own end of the connection (local and remote
		// swapped) belongs to the command: it never stands for the client.
		{"server end only", tcpHeader + tcpLine(serverLE, clientLE, "01", 1000), 0, false},
		{"listening socket", tcpHeader + "   0: " + listenLine + " 00000000:00000000 00:00000000 00000000  1000 0 1 1\n", 0, false},
		// A closed connection kept in TIME_WAIT is listed as root's.
		{"time wait skipped", tcpHeader + tcpLine(clientLE, serverLE, "06", 0) + tcpLine(clientLE, serverLE, "01", 1004), 1004, true},
		{"other loopback address", tcpHeader + tcpLine(otherHost, serverLE, "01", 1000), 0, false},
		{"native IPv6", tcp6Header + tcpLine(nativeV6, server6LE, "01", 1000), 0, false},
		{"other port", tcpHeader + tcpLine("0100007F:D432", serverLE, "01", 1000), 0, false},
		{"truncated line", tcpHeader + "   0: " + clientLE + " " + serverLE + " 01\n", 0, false},
		{"empty", "", 0, false},
	}
	for _, c := range cases {
		uid, found := loopbackSocketOwner(c.table, 54321, 8080)
		if found != c.found || (found && uid != c.uid) {
			t.Errorf("%s: got %d %v, want %d %v", c.name, uid, found, c.uid, c.found)
		}
	}
}

// useTables points the check at fixture tables; an empty content leaves
// the table missing.
func useTables(t *testing.T, tcp, tcp6 string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if content != "" {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	previousTCP, previousTCP6 := procNetTCP, procNetTCP6
	procNetTCP, procNetTCP6 = write("tcp", tcp), write("tcp6", tcp6)
	t.Cleanup(func() { procNetTCP, procNetTCP6 = previousTCP, previousTCP6 })
}

func TestLoopbackPeerOwnedByCurrentUser(t *testing.T) {
	me := os.Getuid()
	peer := netip.MustParseAddrPort("127.0.0.1:54321")
	cases := []struct {
		name      string
		tcp, tcp6 string
		peer      netip.AddrPort
		want      bool
	}{
		{"own socket", tcpHeader + tcpLine(clientLE, serverLE, "01", me), tcp6Header, peer, true},
		{"another account", tcpHeader + tcpLine(clientLE, serverLE, "01", me+1), tcp6Header + tcpLine(client6LE, server6LE, "01", me), peer, false},
		{"dual-stack socket in tcp6", tcpHeader, tcp6Header + tcpLine(client6LE, server6LE, "01", me), peer, true},
		{"another account in tcp6", tcpHeader, tcp6Header + tcpLine(client6LE, server6LE, "01", me+1), peer, false},
		{"no entry", tcpHeader + tcpLine(serverLE, clientLE, "01", me), tcp6Header, peer, false},
		{"unreadable tcp", "", tcp6Header + tcpLine(client6LE, server6LE, "01", me), peer, false},
		{"unreadable tcp6", tcpHeader, "", peer, false},
		{"peer other than 127.0.0.1", tcpHeader + tcpLine(otherHost, serverLE, "01", me), tcp6Header, netip.MustParseAddrPort("127.0.0.2:54321"), false},
		{"IPv4-mapped peer", tcpHeader + tcpLine(clientLE, serverLE, "01", me), tcp6Header, netip.MustParseAddrPort("[::ffff:127.0.0.1]:54321"), true},
	}
	for _, c := range cases {
		useTables(t, c.tcp, c.tcp6)
		if got := loopbackPeerOwnedByCurrentUser(c.peer, 8080); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// The browser's return, sent by this account to a real receiver, passes
// the check that reads the kernel's tables.
func TestLoopbackReceiverAcceptsThisAccount(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	results := make(chan callbackOutcome, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/callback", callbackHandler("state-1", port, loopbackPeerOwnedByCurrentUser, results))
	server := &http.Server{Handler: mux}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Close() })

	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/auth/callback?state=state-1&code=code-1", port))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	select {
	case outcome := <-results:
		if outcome.code != "code-1" {
			t.Errorf("delivered %+v", outcome)
		}
	default:
		t.Fatal("not delivered")
	}
}
