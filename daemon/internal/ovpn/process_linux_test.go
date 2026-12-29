// SPDX-License-Identifier: MPL-2.0

package ovpn

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testProcess returns a Process whose management interface is one end of a
// pipe, with readManagement running, the other end, and the commands the
// process sends to OpenVPN.
func testProcess(t *testing.T) (*Process, net.Conn, <-chan string) {
	t.Helper()
	client, server := net.Pipe()
	p := &Process{cmd: &exec.Cmd{}, mgmt: client, done: make(chan struct{}), stateChanged: make(chan struct{})}
	commands := make(chan string, 16)
	go func() {
		scanner := bufio.NewScanner(server)
		for scanner.Scan() {
			commands <- scanner.Text()
		}
	}()
	go p.readManagement()
	t.Cleanup(func() {
		close(p.done)
		server.Close()
		client.Close()
	})
	return p, server, commands
}

func send(t *testing.T, server net.Conn, line string) {
	t.Helper()
	_ = server.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprintf(server, "%s\n", line); err != nil {
		t.Fatalf("management write: %v", err)
	}
}

func waitStatus(t *testing.T, p *Process, timeout time.Duration, what string, ok func(Status) bool) Status {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		status := p.Snapshot()
		if ok(status) {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: last status %+v", what, status)
		}
		select {
		case <-status.Changed:
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Every CONNECTED state, after an internal restart of OpenVPN, is counted and
// brings its own addresses (OpenVPN 2.5+ reports the IPv6 one in the ninth
// field); the failures of the previous attempts are forgotten.
func TestManagementTracksEachConnection(t *testing.T) {
	p, server, _ := testProcess(t)
	send(t, server, ">STATE:1700000000,CONNECTING,,,,,,,")
	send(t, server, ">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.2,203.0.113.10,1194,198.51.100.7,40000,fd00:8::1000")
	first := waitStatus(t, p, 2*time.Second, "first connection", func(s Status) bool { return s.Connected })
	want := TunnelAddresses{IPv4: netip.MustParseAddr("10.8.0.2"), IPv6: netip.MustParseAddr("fd00:8::1000")}
	if first.Connections != 1 || first.Addresses != want {
		t.Fatalf("first connection: %+v", first)
	}

	send(t, server, ">STATE:1700000100,RECONNECTING,ping-restart,,,,,,")
	waitStatus(t, p, 2*time.Second, "reconnecting", func(s Status) bool { return !s.Connected })
	p.classifyLog("TLS Error: TLS key negotiation failed to occur within 60 seconds (check your network connectivity)")
	if failure := p.Snapshot().Failure; failure != "openvpn_tls_handshake_failed" {
		t.Fatalf("failure while reconnecting: %q", failure)
	}
	// The certificate is refused after the outage: the final failure
	// replaces the transport one, and is not replaced in turn.
	p.classifyLog("OpenSSL: error:0A000415:SSL routines::ssl/tls alert certificate expired:SSL alert number 45")
	p.classifyLog("TLS Error: TLS handshake failed")
	p.classifyLog("TLS Error: TLS key negotiation failed to occur within 60 seconds (check your network connectivity)")
	if failure := p.Snapshot().Failure; failure != "openvpn_client_certificate_rejected" {
		t.Fatalf("final failure after a transport one: %q", failure)
	}

	// Pulled options changed on restart: another address, no IPv6, and the
	// 2.4 format without the IPv6 field.
	send(t, server, ">STATE:1700000110,CONNECTED,SUCCESS,10.8.0.60,203.0.113.10,1194,198.51.100.7,40000")
	second := waitStatus(t, p, 2*time.Second, "second connection", func(s Status) bool { return s.Connected })
	if second.Connections != 2 || second.Addresses != (TunnelAddresses{IPv4: netip.MustParseAddr("10.8.0.60")}) || second.Failure != "" {
		t.Fatalf("second connection: %+v", second)
	}

	// A repeated CONNECTED state is not a new connection.
	send(t, server, ">STATE:1700000111,CONNECTED,SUCCESS,10.8.0.70,203.0.113.10,1194,,,")
	send(t, server, ">BYTECOUNT:1,2")
	if _, _, ok := waitCounters(t, p); !ok {
		t.Fatal("byte counters not read")
	}
	if status := p.Snapshot(); status.Connections != 2 || status.Addresses.IPv4 != netip.MustParseAddr("10.8.0.60") {
		t.Fatalf("repeated CONNECTED state counted: %+v", status)
	}
}

// A CONNECTED OpenVPN whose offloaded peer the kernel dropped is restarted
// once the peer has been missing for a few seconds, once per connection. A
// missing peer reported while reconnecting, or reports far apart, restart
// nothing.
func TestMissingOffloadPeerRestartsOpenVPN(t *testing.T) {
	p, server, commands := testProcess(t)
	var clock atomic.Int64
	p.mu.Lock()
	p.now = func() time.Time { return time.Unix(clock.Load(), 0) }
	p.mu.Unlock()
	missing := func(at int64) {
		t.Helper()
		clock.Store(at)
		p.classifyLog("2026-12-14 05:41:42 dco_get_peer_stats: netlink reports object not found, ovpn-dco unloaded?")
		p.classifyLog("2026-12-14 05:41:42 dco_get_peer_stats: failed to send netlink message: No such file or directory (-2)")
	}
	nothingSent := func(when string) {
		t.Helper()
		select {
		case command := <-commands:
			t.Fatalf("%s: %q sent", when, command)
		case <-time.After(200 * time.Millisecond):
		}
	}
	restarted := func(when string) {
		t.Helper()
		select {
		case command := <-commands:
			if command != "signal SIGUSR1" {
				t.Fatalf("%s: %q sent", when, command)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: OpenVPN not restarted", when)
		}
	}

	send(t, server, ">STATE:1700000000,WAIT,,,,,,,")
	waitStatus(t, p, 2*time.Second, "waiting", func(Status) bool { return p.State() == "WAIT" })
	for at := int64(0); at <= 6; at++ {
		missing(at)
	}
	nothingSent("not connected")

	send(t, server, ">STATE:1700000010,CONNECTED,SUCCESS,10.8.0.2,203.0.113.10,1194,,,")
	waitStatus(t, p, 2*time.Second, "connected", func(s Status) bool { return s.Connected })
	missing(10)
	missing(20)
	missing(21)
	missing(22)
	nothingSent("missing for two seconds")
	missing(23)
	restarted("missing for three seconds")
	missing(24)
	missing(30)
	nothingSent("restart already asked")

	send(t, server, ">STATE:1700000040,RECONNECTING,SIGUSR1,,,,,,")
	send(t, server, ">STATE:1700000041,CONNECTED,SUCCESS,10.8.0.2,203.0.113.10,1194,,,")
	waitStatus(t, p, 2*time.Second, "connected again", func(s Status) bool { return s.Connected && s.Connections == 2 })
	for at := int64(50); at <= 53; at++ {
		missing(at)
	}
	restarted("missing again after the next connection")
}

func waitCounters(t *testing.T, p *Process) (uint64, uint64, bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if received, sent, ok := p.Counters(); ok {
			return received, sent, ok
		}
		time.Sleep(10 * time.Millisecond)
	}
	return 0, 0, false
}

// OpenVPN holds again at each internal restart while the hold flag is set:
// every hold it reports is released, or the tunnel would never come back.
func TestManagementReleasesEveryHold(t *testing.T) {
	p, server, commands := testProcess(t)
	for i := 0; i < 2; i++ {
		send(t, server, ">HOLD:Waiting for hold release:0")
		select {
		case command := <-commands:
			if command != "hold release" {
				t.Fatalf("hold %d answered with %q", i, command)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("hold %d not released", i)
		}
	}
	_ = p
}

// floodedProcess returns a process whose OpenVPN has stopped reading its
// management interface, after it has reported the given number of holds.
func floodedProcess(t *testing.T, holds int) *Process {
	t.Helper()
	if os.Geteuid() == 0 && !ownNetworkNamespace() {
		t.Skip("refusing to touch the host network: run in a network namespace of its own (unshare -n)")
	}
	client, server := net.Pipe()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("sleep: %v", err)
	}
	p := &Process{cmd: cmd, mgmt: client, done: make(chan struct{}), stateChanged: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	go p.readManagement()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-p.done
		server.Close()
		client.Close()
	})
	before := runtime.NumGoroutine()
	for i := 0; i < holds; i++ {
		send(t, server, ">HOLD:Waiting for hold release:0")
	}
	// Nobody reads the releases: one write is pending, not one per line.
	if grown := runtime.NumGoroutine() - before; grown > 5 {
		t.Errorf("%d goroutines for %d holds", grown, holds)
	}
	return p
}

// Stop is called with the lock of the engine held: it never waits behind
// the writes to an OpenVPN that no longer reads.
func TestStopDoesNotWaitForAnOpenVPNThatNoLongerReads(t *testing.T) {
	// With writes already pending, and with its own write as the first.
	for _, holds := range []int{500, 0} {
		p := floodedProcess(t, holds)
		begin := time.Now()
		if err := p.Stop(3 * time.Second); err != nil {
			t.Errorf("%d holds: stop: %v", holds, err)
		}
		if elapsed := time.Since(begin); elapsed > 500*time.Millisecond {
			t.Errorf("%d holds: stop took %v", holds, elapsed)
		}
	}
}

func TestKillDoesNotWaitForAnOpenVPNThatNoLongerReads(t *testing.T) {
	p := floodedProcess(t, 500)
	begin := time.Now()
	p.Kill()
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		t.Error("the process was not killed")
	}
	if elapsed := time.Since(begin); elapsed > time.Second {
		t.Errorf("kill took %v", elapsed)
	}
	if err := p.command("state"); err == nil {
		t.Error("a command was written after the kill")
	}
}

func TestHoldTime(t *testing.T) {
	for line, want := range map[string]time.Duration{
		">HOLD:Waiting for hold release:0":   0,
		">HOLD:Waiting for hold release:10":  10 * time.Second,
		">HOLD:Waiting for hold release:600": time.Minute,
		">HOLD:Waiting for hold release":     0,
		">HOLD:Waiting for hold release:-3":  0,
	} {
		if got := holdTime(line); got != want {
			t.Errorf("%q: %v, want %v", line, got, want)
		}
	}
}

func TestClassifyLog(t *testing.T) {
	for line, want := range map[string]string{
		"net_addr_v6_add: fd00:8::1000/64 dev fuzevpn-ovpn":                                                           "",
		"Linux can't add IPv6 to interface fuzevpn-ovpn":                                                              "openvpn_network_configuration_failed",
		"Linux can't add IP to interface fuzevpn-ovpn":                                                                "openvpn_network_configuration_failed",
		"Linux can't bring fuzevpn-ovpn up":                                                                           "openvpn_network_configuration_failed",
		"Linux ip addr add failed: external program exited with error status: 2":                                      "openvpn_network_configuration_failed",
		"Options error: option 'nobind' cannot be used in this context ([PUSH-OPTIONS])":                              "",
		"Options error: Unrecognized option or missing or extra parameter(s) in [PUSH-OPTIONS]:3: x":                  "",
		"Options error: Unrecognized option or missing or extra parameter(s) in profile.conf:9: disable-dco (2.5.11)": "openvpn_dco_profile_incompatible",
		"Options error: --tls-crypt-v2 fails with 'x': No such file or directory":                                     "openvpn_client_config_failed",
		"VERIFY ERROR: depth=0, error=certificate has expired: CN=node-01":                                            "openvpn_certificate_validation_failed",
		"AUTH: Received control message: AUTH_FAILED":                                                                 "openvpn_client_certificate_rejected",
		"AUTH: Received control message: AUTH_FAILED,Session expired":                                                 "openvpn_client_certificate_rejected",
		"AUTH: Received control message: AUTH_FAILED,TEMP[backoff 42,advance no]:Server overloaded":                   "",
		"ERROR: Cannot open TUN/TAP dev /dev/net/tun: No such file or directory (errno=2)":                            "openvpn_adapter_failed",
	} {
		p := &Process{stateChanged: make(chan struct{})}
		p.classifyLog(line)
		if got := p.Snapshot().Failure; got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}

// Only a date refusal by the local verification of the server chain points
// at the clock of this computer (contract C8); a refusal by the server, or a
// certificate refused for another reason, does not.
func TestCertificateDateRefused(t *testing.T) {
	for _, c := range []struct {
		line string
		want bool
	}{
		{"2026-12-02 10:00:00 VERIFY ERROR: depth=1, error=certificate is not yet valid: CN=FuzeVPN CA, serial=1", true},
		{"VERIFY ERROR: depth=0, error=certificate has expired: CN=node-01, serial=2", true},
		{"VERIFY ERROR: depth=0, (flags=1) The certificate validity has expired", true},
		{"VERIFY ERROR: depth=0, (flags=200) The certificate validity starts in the future", true},
		{"VERIFY ERROR: depth=0, error=unable to get local issuer certificate: CN=node-01", false},
		{"VERIFY X509NAME ERROR: CN=node-01, must be node-02", false},
		{"OpenSSL: error:0A000415:SSL routines::ssl/tls alert certificate expired:SSL alert number 45", false},
		{"TLS Error: TLS handshake failed", false},
	} {
		if got := CertificateDateRefused([]string{"Initialization Sequence Started", c.line}); got != c.want {
			t.Errorf("%q: %v, want %v", c.line, got, c.want)
		}
	}
	if CertificateDateRefused(nil) {
		t.Error("empty log")
	}
}

// OpenVPN logs a refused pushed option as an "Options error" and goes on to
// CONNECTED: the wait must not give up on it.
func TestPushedOptionErrorDoesNotFailConnection(t *testing.T) {
	p, server, _ := testProcess(t)
	p.classifyLog("2026-12-02 10:00:00 Options error: option 'nobind' cannot be used in this context ([PUSH-OPTIONS])")
	// Even a configuration failure recorded meanwhile is not final.
	p.mu.Lock()
	p.failure = "openvpn_client_config_failed"
	p.mu.Unlock()
	result := make(chan error, 1)
	go func() {
		status, err := p.WaitConnected(context.Background(), 5*time.Second)
		if err == nil && status.Addresses.IPv4 != netip.MustParseAddr("10.8.0.2") {
			err = fmt.Errorf("addresses %+v", status.Addresses)
		}
		result <- err
	}()
	send(t, server, ">STATE:1700000000,ASSIGN_IP,,10.8.0.2,,,,,")
	select {
	case err := <-result:
		t.Fatalf("WaitConnected returned before CONNECTED: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	send(t, server, ">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.2,203.0.113.10,1194,,,")
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("WaitConnected did not return")
	}
}

// The fatal message of OpenVPN when IPv6 is disabled on the computer is a
// network configuration failure, final, not a transport failure.
func TestFatalNetworkConfigurationIsFinal(t *testing.T) {
	p, server, _ := testProcess(t)
	result := make(chan error, 1)
	go func() {
		_, err := p.WaitConnected(context.Background(), 10*time.Second)
		result <- err
	}()
	send(t, server, ">FATAL:Linux can't add IPv6 to interface fuzevpn-ovpn")
	select {
	case err := <-result:
		var failure *Failure
		if !errors.As(err, &failure) || failure.Code != "openvpn_network_configuration_failed" {
			t.Fatalf("got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a final failure did not end the wait")
	}
}

// The output of OpenVPN reaches the service log, so the cause of a failure
// code can be read in the journal.
func TestOutputGoesToServiceLog(t *testing.T) {
	var buffer bytes.Buffer
	// slog.SetDefault also redirects the log package, which restoring the
	// previous default logger does not undo.
	previous, writer, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buffer, nil)))
	defer func() {
		slog.SetDefault(previous)
		log.SetOutput(writer)
		log.SetFlags(flags)
	}()
	p := &Process{stateChanged: make(chan struct{})}
	p.drainOutput(strings.NewReader("OpenVPN 2.7.0 x86_64-pc-linux-gnu\nTLS Error: TLS handshake failed\n"))
	if !strings.Contains(buffer.String(), "TLS Error: TLS handshake failed") {
		t.Fatalf("service log: %q", buffer.String())
	}
	if lines := p.RecentLog(); len(lines) != 2 {
		t.Fatalf("recent log: %q", lines)
	}
}

// OpenVPN whose interface was deleted prints the same error without end. The
// service log takes it once, with their number, and the lines around it.
func TestRepeatedOutputIsCountedInTheServiceLog(t *testing.T) {
	var buffer bytes.Buffer
	previous, writer, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buffer, nil)))
	defer func() {
		slog.SetDefault(previous)
		log.SetOutput(writer)
		log.SetFlags(flags)
	}()
	const broken = "read from TUN/TAP  : File descriptor in bad state (fd=6,code=77)"
	var lines strings.Builder
	lines.WriteString("2026-01-01 10:00:00 Initialization Sequence Completed\n")
	for i := range 5000 {
		fmt.Fprintf(&lines, "2026-01-01 10:00:%02d %s\n", i/100, broken)
	}
	lines.WriteString("2026-01-01 10:00:59 [node-01] Inactivity timeout (--ping-restart), restarting\n")
	lines.WriteString("no date\nno date\n")
	p := &Process{stateChanged: make(chan struct{})}
	p.drainOutput(strings.NewReader(lines.String()))
	got := buffer.String()
	for text, want := range map[string]int{
		broken: 1, "times=4999": 1, "Initialization Sequence Completed": 1, "Inactivity timeout": 1, "no date": 1, "times=1": 1,
	} {
		if n := strings.Count(got, text); n != want {
			t.Errorf("%q %d times in the service log, want %d", text, n, want)
		}
	}
}

// A line of any length keeps its first 4 KiB, and the next one is whole.
func TestOverlongOutputLineIsCut(t *testing.T) {
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	defer slog.SetDefault(previous)
	p := &Process{stateChanged: make(chan struct{})}
	p.drainOutput(strings.NewReader(strings.Repeat("x", 200_000) + "\nTLS Error: TLS handshake failed\n"))
	lines := p.RecentLog()
	if len(lines) != 2 || lines[0] != strings.Repeat("x", 4096) || lines[1] != "TLS Error: TLS handshake failed" {
		t.Fatalf("%d lines, the first of %d bytes", len(lines), len(lines[0]))
	}
}

// A server that refuses the certificate of this client sends nothing: the
// connection that times out where the certificate was sent has its own code,
// which a later step of the negotiation, a new negotiation or a recorded
// failure replaces.
func TestTimeoutAfterTheCertificateWasSent(t *testing.T) {
	const (
		initial  = "TLS: Initial packet from [AF_INET]203.0.113.10:1194, sid=0a0b0c0d 01020304"
		verified = "VERIFY OK: depth=0, CN=node-01"
		peer     = "[node-01] Peer Connection Initiated with [AF_INET]203.0.113.10:1194"
	)
	for _, c := range []struct {
		name  string
		lines []string
		want  string
	}{
		{"no answer", nil, "openvpn_no_server_response"},
		{"certificate of the server not received", []string{initial}, "openvpn_connection_timeout"},
		{"authority verified only", []string{initial, "VERIFY OK: depth=1, CN=FuzeVPN CA"}, "openvpn_connection_timeout"},
		{"certificate sent", []string{initial, "VERIFY OK: depth=1, CN=FuzeVPN CA", verified}, "openvpn_client_certificate_unconfirmed"},
		{"negotiation confirmed", []string{initial, verified, peer}, "openvpn_connection_timeout"},
		{"new negotiation", []string{initial, verified, initial}, "openvpn_connection_timeout"},
		{"refusal reported", []string{initial, verified, "AUTH: Received control message: AUTH_FAILED"}, "openvpn_client_certificate_rejected"},
		{"negotiation failed", []string{initial, verified, "TLS Error: TLS key negotiation failed to occur within 60 seconds"}, "openvpn_tls_handshake_failed"},
	} {
		p := &Process{done: make(chan struct{}), stateChanged: make(chan struct{})}
		for _, line := range c.lines {
			p.classifyLog(line)
		}
		_, err := p.WaitConnected(context.Background(), 10*time.Millisecond)
		var failure *Failure
		if !errors.As(err, &failure) || failure.Code != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
	// An established tunnel is not removed on that sign alone.
	if FinalFailure("openvpn_client_certificate_unconfirmed") {
		t.Error("an unconfirmed certificate is a final failure")
	}
}

// F-13: the directory of the profile and of the management socket is for
// its owner only (the account OpenVPN runs as; here, without confinement,
// the caller), also when it was already there with another mode.
func TestPrepareRunDirIsPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "openvpn")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, filepath.Join(t.TempDir(), "new", "openvpn")} {
		if err := prepareRunDir(path, nil); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o700 {
			t.Fatalf("%s has mode %o, want 700", path, mode)
		}
	}
}

// An OpenVPN installed or updated after a refusal is used at once, or nearly:
// only the version of one that can be used is kept for a while.
func TestCachedVersionFollowsAnInstallation(t *testing.T) {
	dir := t.TempDir()
	binary, started := filepath.Join(dir, "openvpn"), filepath.Join(dir, "started")
	previous := openvpnPaths
	openvpnPaths = []string{binary}
	reset := func() {
		versionCache.Lock()
		defer versionCache.Unlock()
		versionCache.at, versionCache.keep, versionCache.err = time.Time{}, 0, nil
	}
	reset()
	t.Cleanup(func() { openvpnPaths = previous; reset() })
	install := func(output string) {
		t.Helper()
		script := "#!/bin/sh\necho >>'" + started + "'\necho '" + output + "'\nexit 1\n"
		if err := os.WriteFile(binary+".new", []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(binary+".new", binary); err != nil {
			t.Fatal(err)
		}
	}
	starts := func() int { data, _ := os.ReadFile(started); return len(data) }
	// later is d after now, for the cache.
	later := func(d time.Duration) {
		versionCache.Lock()
		defer versionCache.Unlock()
		versionCache.at = versionCache.at.Add(-d)
	}
	expect := func(when string, supported bool, started int) {
		t.Helper()
		for range 3 {
			if got := Supported(); got != supported {
				t.Fatalf("%s: supported = %v, want %v", when, got, supported)
			}
		}
		if starts() != started {
			t.Fatalf("%s: OpenVPN started %d times, want %d", when, starts(), started)
		}
	}
	expect("not installed", false, 0)
	install("broken")
	expect("version unknown", false, 1)
	install("OpenVPN 2.4.7 x86_64")
	later(2 * time.Second)
	expect("version too old", false, 2)
	install("OpenVPN 2.6.12 x86_64 [DCO]")
	later(2 * time.Second)
	expect("updated", true, 3)
	later(59 * time.Second)
	expect("a minute not elapsed", true, 3)
	later(time.Second)
	expect("a minute later", true, 4)
	if err := os.Remove(binary); err != nil {
		t.Fatal(err)
	}
	later(time.Minute)
	expect("removed", false, 4)
	install("OpenVPN 2.6.12 x86_64 [DCO]")
	expect("installed again", true, 5)
}
