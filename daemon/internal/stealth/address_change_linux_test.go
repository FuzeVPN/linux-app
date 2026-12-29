// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"

	// Test only: the server side, which the service never links.
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
)

// Roles of the processes of TestConnectionFollowsTheAddress: the computer, in
// a network of its own, and the entry, in another one, which receives the
// configuration of its server.
const (
	addressComputerEnv = "FUZEVPN_TEST_ADDRESS_COMPUTER"
	addressEntryEnv    = "FUZEVPN_TEST_ADDRESS_ENTRY"
	addressEntry       = "198.51.100.1"
)

// The address of the computer changes under an open connection to a real
// REALITY entry: another connection leaves from the new address and the
// answers come back, at once when the engine is told of the change, and after
// the time limit of TCP when it is not.
func TestConnectionFollowsTheAddress(t *testing.T) {
	if config := os.Getenv(addressEntryEnv); config != "" {
		runEntry(t, config)
		return
	}
	for name, c := range map[string]struct {
		transport string
		told      bool
		limit     time.Duration
	}{
		"raw, told":     {TransportRaw, true, 5 * time.Second},
		"xhttp, told":   {TransportXHTTP, true, 5 * time.Second},
		"raw, not told": {TransportRaw, false, 45 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			if os.Getenv(addressComputerEnv) != "" {
				followAddress(t, c.transport, c.told, c.limit)
				return
			}
			if os.Geteuid() != 0 {
				t.Skip("needs root")
			}
			t.Parallel()
			pattern := "^TestConnectionFollowsTheAddress$/^" + strings.ReplaceAll(name, " ", "_") + "$"
			cmd := exec.Command(os.Args[0], "-test.run="+pattern, "-test.count=1", "-test.v")
			cmd.Env = append(os.Environ(), addressComputerEnv+"=1")
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
		})
	}
}

func shell(t *testing.T, script string) {
	t.Helper()
	if out, err := exec.Command("sh", "-ec", script).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s\n%s", err, script, out)
	}
}

func followAddress(t *testing.T, transport string, told bool, limit time.Duration) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tr := testRaw
	if transport == TransportXHTTP {
		tr = testXHTTP
	}
	tr.PublicKey = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	startEntry(t, tr, base64.RawURLEncoding.EncodeToString(key.Bytes()))

	entry := netip.AddrPortFrom(netip.MustParseAddr(addressEntry), 443)
	dials := make(chan error, 64)
	e := startTest(t, StartConfig{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Destination: netip.AddrPortFrom(entry.Addr(), 51820),
		Attempt: testAttempt(tr, entry), Mark: tunnelMark, OnDial: func(err error) { dials <- err },
	})
	tunnel, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(e.Listen()))
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	round := 0
	// answered sends a new packet every 200 ms until one of them is answered.
	answered := func(limit time.Duration) (time.Duration, bool) {
		round++
		start := time.Now()
		for time.Since(start) < limit {
			_, _ = tunnel.Write(fmt.Appendf(nil, "round %d", round))
			_ = tunnel.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			buf := make([]byte, 64)
			for {
				n, err := tunnel.Read(buf)
				if err != nil {
					break
				}
				if string(buf[:n]) == fmt.Sprintf("round %d", round) {
					return time.Since(start), true
				}
			}
		}
		return limit, false
	}
	if _, ok := answered(15 * time.Second); !ok {
		t.Fatal("no answer through the entry: the test proves nothing")
	}
	// Nothing changed: nothing is closed.
	if n := e.DropStale(); n != 0 {
		t.Fatalf("%d connections closed without a change", n)
	}
	before := len(dials)
	// No network at all, then the first one again: the connection serves on.
	shell(t, "ip addr del 192.0.2.10/24 dev eth0")
	if n := e.DropStale(); n != 0 {
		t.Fatalf("%d connections closed without a route to the entry", n)
	}
	shell(t, "ip addr add 192.0.2.10/24 dev eth0; ip route replace default via 192.0.2.1 dev eth0")
	if n := e.DropStale(); n != 0 {
		t.Fatalf("%d connections closed when the same network came back", n)
	}
	if _, ok := answered(5 * time.Second); !ok || len(dials) != before {
		t.Fatalf("the same network came back: answered %v, %d new connections", ok, len(dials)-before)
	}

	shell(t, `ip addr del 192.0.2.10/24 dev eth0
		ip addr add 203.0.113.10/24 dev eth0
		ip route replace default via 203.0.113.1 dev eth0`)
	if told && e.DropStale() == 0 {
		t.Error("the connections of the former address stay open")
	}
	took, ok := answered(limit)
	if !ok {
		t.Fatalf("no answer %v after the change of address", limit)
	}
	t.Logf("answered %v after the change, %d new connections", took.Round(100*time.Millisecond), len(dials)-before)
	if len(dials) == before {
		t.Error("answered without a new connection")
	}
}

// startEntry runs the entry in another network, linked to this one.
func startEntry(t *testing.T, tr Transport, privateKey string) {
	t.Helper()
	stream := map[string]any{
		"network": "raw", "security": "reality",
		"realitySettings": map[string]any{
			"target": "127.0.0.1:8443", "serverNames": []string{tr.ServerName},
			"privateKey": privateKey, "shortIds": []string{tr.ShortID},
		},
	}
	if tr.Type == TransportXHTTP {
		stream["network"] = "xhttp"
		stream["xhttpSettings"] = map[string]any{"path": tr.Path}
	}
	config, err := json.Marshal(map[string]any{
		"log": map[string]any{"access": "none", "loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen": addressEntry, "port": 443, "protocol": "vless",
			"settings":       map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": tr.UUID}}},
			"streamSettings": stream,
		}},
		// The documentation addresses are refused without a rule.
		"outbounds": []any{map[string]any{"protocol": "freedom",
			"settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestConnectionFollowsTheAddress$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), addressEntryEnv+"="+string(config))
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	start, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	shell(t, fmt.Sprintf(`
		ip link set lo up
		ip link add eth0 type veth peer name up0 netns %d
		ip link set eth0 up
		ip addr add 192.0.2.10/24 dev eth0`, cmd.Process.Pid))
	fmt.Fprintln(start, "linked")
	ready := make(chan bool, 1)
	go func() {
		seen := false
		for lines := bufio.NewScanner(stdout); lines.Scan(); {
			if strings.Contains(lines.Text(), "entry ready") && !seen {
				seen = true
				ready <- true
			}
		}
		if !seen {
			ready <- false
		}
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("the entry did not start")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the entry is not ready")
	}
	shell(t, "ip route add default via 192.0.2.1 dev eth0")
}

// runEntry is the process of the entry: the server, the site it borrows its
// handshake from, and the WireGuard server behind it, which echoes.
func runEntry(t *testing.T, config string) {
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	shell(t, `
		ip link set lo up
		ip link set up0 up
		ip addr add `+addressEntry+`/32 dev lo
		ip addr add 192.0.2.1/24 dev up0
		ip addr add 203.0.113.1/24 dev up0`)
	site := httptest.NewUnstartedServer(http.NotFoundHandler())
	site.Config.ErrorLog = log.New(io.Discard, "", 0)
	site.Listener.Close()
	var err error
	if site.Listener, err = net.Listen("tcp", "127.0.0.1:8443"); err != nil {
		t.Fatal(err)
	}
	site.EnableHTTP2 = true
	site.StartTLS()
	defer site.Close()
	echo, err := net.ListenPacket("udp", addressEntry+":51820")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(buf[:n], from)
		}
	}()
	// The dialer of the service only knows the entry.
	internet.UseAlternativeSystemDialer(nil)
	var parsed conf.Config
	if err := json.Unmarshal([]byte(config), &parsed); err != nil {
		t.Fatal(err)
	}
	built, err := parsed.Build()
	if err != nil {
		t.Fatal(err)
	}
	server, err := core.NewWithContext(context.Background(), built)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	fmt.Println("entry ready")
	// Until the computer of the test ends.
	time.Sleep(2 * time.Minute)
}
