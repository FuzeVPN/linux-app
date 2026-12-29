// SPDX-License-Identifier: MPL-2.0

package ovpn

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
)

var openvpnPaths = []string{"/usr/sbin/openvpn", "/sbin/openvpn", "/usr/bin/openvpn"}

// stopKillWait is how long Stop waits for the end of an OpenVPN it killed.
var stopKillWait = 2 * time.Second

// outputGrace is how long the last lines of an OpenVPN that has ended are
// waited for while another process keeps its output open.
var outputGrace = time.Second

// launchM orders what starts an OpenVPN and what cleans up after one: the
// processes of the account are only killed on behalf of the latest OpenVPN.
var (
	launchM sync.Mutex
	latest  *Process
)

var errNotInstalled = errors.New("openvpn not installed")

// Binary returns the OpenVPN executable path.
func Binary() (string, error) {
	for _, path := range openvpnPaths {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path, nil
		}
	}
	return "", errNotInstalled
}

var versionPattern = regexp.MustCompile(`OpenVPN (\d+)\.(\d+)\.(\d+)`)

// Version returns the installed OpenVPN version and whether the build
// advertises DCO support.
func Version() (major, minor, patch int, dcoBuild bool, err error) {
	path, err := Binary()
	if err != nil {
		return 0, 0, 0, false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// openvpn --version exits with status 1 on some versions.
	out, _ := exec.CommandContext(ctx, path, "--version").CombinedOutput()
	m := versionPattern.FindSubmatch(out)
	if m == nil {
		return 0, 0, 0, false, errors.New("unknown OpenVPN version")
	}
	major, _ = strconv.Atoi(string(m[1]))
	minor, _ = strconv.Atoi(string(m[2]))
	patch, _ = strconv.Atoi(string(m[3]))
	return major, minor, patch, strings.Contains(string(out), "[DCO]"), nil
}

var versionCache struct {
	sync.Mutex
	at                  time.Time
	keep                time.Duration
	major, minor, patch int
	dcoBuild            bool
	err                 error
}

// How long CachedVersion keeps the version of an OpenVPN the service can use,
// and any other answer: the user may be installing or updating it, and tries
// again at once.
const (
	versionKeep         = time.Minute
	versionKeepUnusable = 2 * time.Second
)

// CachedVersion is Version, whose answer is kept for a while (versionKeep). A
// missing binary, which takes no process to find out, is looked for again at
// each call.
func CachedVersion() (major, minor, patch int, dcoBuild bool, err error) {
	c := &versionCache
	c.Lock()
	defer c.Unlock()
	if c.at.IsZero() || time.Since(c.at) >= c.keep {
		c.major, c.minor, c.patch, c.dcoBuild, c.err = Version()
		c.at = time.Now()
		switch {
		case errors.Is(c.err, errNotInstalled):
			c.keep = 0
		case c.err != nil || !supported(c.major, c.minor):
			c.keep = versionKeepUnusable
		default:
			c.keep = versionKeep
		}
	}
	return c.major, c.minor, c.patch, c.dcoBuild, c.err
}

// supported reports whether a version of OpenVPN can use the product profile
// (tls-crypt-v2 and data-ciphers need 2.5 or later).
func supported(major, minor int) bool { return major > 2 || major == 2 && minor >= 5 }

// Supported reports whether the installed OpenVPN can use the product
// profile.
func Supported() bool {
	major, minor, _, _, err := CachedVersion()
	return err == nil && supported(major, minor)
}

// LoadDCOModule tries to load a DCO kernel module, unless one is loaded
// already. Failure only means OpenVPN will use the classic TUN data path.
// It ends with ctx and is bounded in time (netconf.LoadModule).
func LoadDCOModule(ctx context.Context) string {
	return netconf.LoadModule(ctx, "ovpn", "ovpn-dco-v2", "ovpn-dco")
}

// Failure is a classified OpenVPN failure code (see the Windows contract).
type Failure struct {
	Code string
}

func (f *Failure) Error() string { return f.Code }

// FinalFailure reports whether OpenVPN cannot recover from code by retrying:
// the server or this client is refused, the interface or its configuration
// failed, or the build cannot use the profile. Transport failures are not
// final; OpenVPN retries them itself (connect-retry).
func FinalFailure(code string) bool {
	switch code {
	case "openvpn_certificate_validation_failed", "openvpn_client_certificate_rejected",
		"openvpn_adapter_failed", "openvpn_network_configuration_failed", "openvpn_dco_profile_incompatible":
		return true
	}
	return false
}

// TunnelAddresses are the local tunnel addresses of a CONNECTED state. IPv6
// is the zero Addr when the server assigned none.
type TunnelAddresses struct {
	IPv4 netip.Addr
	IPv6 netip.Addr
}

// Status is a snapshot of the client.
type Status struct {
	// Connected is true while the last management state is CONNECTED and
	// the process runs.
	Connected bool
	// Connections counts the CONNECTED states reached since the start. It
	// grows at every internal restart of OpenVPN (ping-restart, restart
	// pushed by the server...), after which the interface may have been
	// recreated and the pushed addresses changed.
	Connections uint64
	// Addresses are those of the last CONNECTED state.
	Addresses TunnelAddresses
	// Failure is the first failure recorded since the last CONNECTED state,
	// or the first final one (see FinalFailure) that came after it.
	Failure string
	// Changed is closed at the next change of the above.
	Changed <-chan struct{}
}

// Process is one running OpenVPN client.
type Process struct {
	cmd    *exec.Cmd
	mgmt   net.Conn
	writeM sync.Mutex
	done   chan struct{}

	mu           sync.Mutex
	state        string
	addresses    TunnelAddresses
	connections  uint64
	received     uint64
	sent         uint64
	haveCounters bool
	failure      string
	serverSeen   bool
	// unconfirmed: the certificate of the server was accepted and the server
	// has not confirmed the negotiation since. A server that refuses the
	// certificate of this client during the negotiation leaves it there: it
	// drops the session and sends nothing.
	unconfirmed  bool
	connectedAt  time.Time
	stateChanged chan struct{}
	log          []string
	// account is the account the process runs as; nil: that of the service.
	account *Account
	// The kernel peer of a CONNECTED OpenVPN that uses data channel offload
	// has been reported missing since peerGoneSince, last at peerGoneLast;
	// restartAsked: the restart has been asked (see offloadPeerGone). Reset
	// at each change of state.
	peerGoneSince time.Time
	peerGoneLast  time.Time
	restartAsked  bool
	// now is time.Now, replaced by tests.
	now func() time.Time
}

// launch starts OpenVPN under account, in a run directory that holds nothing
// of an earlier session. The profile at the path it returns is to be removed
// by the caller.
func launch(binary, runDir, config, managementSocket string, account *Account) (*Process, *os.File, string, error) {
	launchM.Lock()
	defer launchM.Unlock()
	// What an earlier OpenVPN left behind would read the profile, which
	// holds a private key, and answer on the management socket.
	if err := account.sweep(); err != nil {
		slog.Error("OpenVPN is not started: processes of an earlier session remain", "error", err)
		return nil, nil, "", &Failure{Code: "openvpn_adapter_failed"}
	}
	if err := prepareRunDir(runDir, account); err != nil {
		return nil, nil, "", err
	}
	_ = os.Remove(managementSocket)
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return nil, nil, "", err
	}
	configPath := filepath.Join(runDir, "profile-"+hex.EncodeToString(suffix)+".conf")
	if err := writeProfile(configPath, config, account); err != nil {
		return nil, nil, "", err
	}
	_ = netconf.DeleteLink(InterfaceName)
	// A pipe of the service, not one of os/exec: Wait then returns when
	// OpenVPN ends, whoever still holds its output.
	output, input, err := os.Pipe()
	if err != nil {
		_ = os.Remove(configPath)
		return nil, nil, "", err
	}
	cmd := exec.Command(binary, "--config", configPath)
	cmd.SysProcAttr = account.attributes()
	cmd.Stdout, cmd.Stderr = input, input
	err = cmd.Start()
	_ = input.Close()
	if err != nil {
		slog.Warn("OpenVPN could not be started", "confined", account != nil, "error", err)
		_ = output.Close()
		_ = os.Remove(configPath)
		return nil, nil, "", &Failure{Code: "openvpn_adapter_failed"}
	}
	p := &Process{cmd: cmd, done: make(chan struct{}), stateChanged: make(chan struct{}), account: account}
	latest = p
	return p, output, configPath, nil
}

// Start launches OpenVPN with config and attaches to its management socket.
// OpenVPN runs under its own account, with CAP_NET_ADMIN only, whenever the
// system allows it (see AccountName).
func Start(ctx context.Context, runDir string, config string, managementSocket string) (*Process, error) {
	binary, err := Binary()
	if err != nil {
		return nil, &Failure{Code: "openvpn_adapter_failed"}
	}
	account, reason := confinement()
	if parent := filepath.Dir(runDir); account != nil && !reachable(parent, account, 1) {
		account, reason = nil, parent+" cannot be entered by the account "+AccountName
	}
	if account == nil {
		slog.Warn("OpenVPN is not confined: it runs under the account of the service", "reason", reason)
	}
	p, output, configPath, err := launch(binary, runDir, config, managementSocket, account)
	if err != nil {
		return nil, err
	}
	// The profile contains the private key: it only exists until OpenVPN has
	// parsed it (management-hold guarantees parsing is complete once the
	// management socket answers).
	defer os.Remove(configPath)
	cmd := p.cmd

	drained := make(chan struct{})
	go func() {
		p.drainOutput(output)
		close(drained)
	}()
	// Read here, not when OpenVPN ends: the wait below can outlive a Start
	// that failed.
	grace := outputGrace
	go func() {
		_ = cmd.Wait()
		// Whatever a confined OpenVPN left behind ends with it.
		launchM.Lock()
		if latest == p {
			if err := account.sweep(); err != nil {
				slog.Warn("OpenVPN has ended, processes of its account remain", "error", err)
			}
		}
		launchM.Unlock()
		// The last lines carry the reason of an early exit: they are read
		// before the end is announced, unless a process that could not be
		// killed (OpenVPN was not confined) keeps the output open.
		select {
		case <-drained:
		case <-time.After(grace):
		}
		_ = output.Close()
		<-drained
		close(p.done)
		p.notify()
	}()

	owner, _ := account.owner()
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.Dial("unix", managementSocket)
		if err == nil {
			if err := checkPeer(conn, cmd.Process.Pid, uint32(owner)); err != nil {
				slog.Warn("OpenVPN is stopped: its management socket is not its own", "error", err)
				_ = conn.Close()
				p.Kill()
				return nil, &Failure{Code: "openvpn_core_stalled"}
			}
			p.mgmt = conn
			break
		}
		select {
		case <-p.done:
			return nil, p.classifyExit()
		case <-ctx.Done():
			p.Kill()
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			p.Kill()
			return nil, &Failure{Code: "openvpn_client_config_failed"}
		}
	}
	go p.readManagement()
	// management-hold stops OpenVPN before its first connection, until the
	// profile has been read. "hold off" keeps it from holding again at each
	// internal restart (ping-restart, restart pushed by the server, server
	// poll timeout), so it reconnects by itself with its connect-retry
	// backoff; readManagement still releases any hold it reports.
	for _, command := range []string{"state on", "bytecount 1", "log on", "hold off", "hold release"} {
		if err := p.command(command); err != nil {
			p.Kill()
			return nil, &Failure{Code: "openvpn_core_stalled"}
		}
	}
	return p, nil
}

// command writes one line to the management interface. OpenVPN may have
// stopped reading it: one write waits five seconds at most, and one at a
// time.
func (p *Process) command(line string) error {
	if p.mgmt == nil {
		return errors.New("management closed")
	}
	p.writeM.Lock()
	defer p.writeM.Unlock()
	_ = p.mgmt.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(p.mgmt, line+"\n")
	return err
}

// askToStop asks OpenVPN to exit through the management interface too. Stop
// does not wait for it: the signal has already been sent.
func (p *Process) askToStop() {
	if p.mgmt == nil {
		return
	}
	p.writeM.Lock()
	defer p.writeM.Unlock()
	_ = p.mgmt.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = io.WriteString(p.mgmt, "signal SIGTERM\n")
}

func (p *Process) notify() {
	p.mu.Lock()
	close(p.stateChanged)
	p.stateChanged = make(chan struct{})
	p.mu.Unlock()
}

func (p *Process) appendLog(line string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.log = append(p.log, line)
	if len(p.log) > 200 {
		p.log = p.log[len(p.log)-200:]
	}
}

// maxOutputLine is how much of one line of OpenVPN's output is kept.
const maxOutputLine = 4096

// drainOutput reads OpenVPN's output until EOF. Overlong lines are
// truncated, never left unread: a blocked pipe would stall OpenVPN. Every
// line also goes to the service log, where an administrator finds the cause
// behind a failure code (TLS error, refused option, interface failure). At
// verb 3 OpenVPN writes no key material, and it redacts the auth tokens of
// the pushed options it logs.
func (p *Process) drainOutput(r io.Reader) {
	pid := 0
	if p.cmd != nil && p.cmd.Process != nil {
		pid = p.cmd.Process.Pid
	}
	// OpenVPN can print one line without end: tens of thousands a second when
	// another program deleted its interface. The service log takes the first
	// of a series, then how many followed.
	last, repeated := "", 0
	flush := func() {
		if repeated > 0 {
			slog.Info("openvpn: last line repeated", "pid", pid, "times", repeated)
			repeated = 0
		}
	}
	defer flush()
	output := func(text string) {
		if message := withoutTime(text); message == last {
			repeated++
		} else {
			flush()
			last = message
			slog.Info("openvpn", "pid", pid, "line", text)
		}
		p.appendLog(text)
		p.classifyLog(text)
	}
	reader := bufio.NewReaderSize(r, 16*1024)
	var line []byte
	for {
		chunk, isPrefix, err := reader.ReadLine()
		if room := maxOutputLine - len(line); room > 0 {
			line = append(line, chunk[:min(len(chunk), room)]...)
		}
		if err != nil {
			if len(line) > 0 {
				output(string(line))
			}
			return
		}
		if isPrefix {
			continue
		}
		text := string(line)
		line = line[:0]
		output(text)
	}
}

// withoutTime returns a line of OpenVPN without the date it starts with.
func withoutTime(line string) string {
	const layout = time.DateTime + " "
	if len(line) >= len(layout) {
		if _, err := time.Parse(layout, line[:len(layout)]); err == nil {
			return line[len(layout):]
		}
	}
	return line
}

// classifyLog derives a failure code from OpenVPN messages. Only the first
// meaningful failure since the last CONNECTED state is kept, except that a
// final failure replaces a recorded one that is not: a TLS error or an
// outage before the certificate is refused must not hide the refusal, which
// no retry recovers from.
//
// An option error about the pushed options ("[PUSH-OPTIONS]") is not a
// failure: OpenVPN ignores the option and goes on to CONNECTED. Errors in the
// profile itself make OpenVPN exit before its management socket answers,
// which Start reports.
//
// Nor is a refusal the server announces as temporary ("AUTH_FAILED,TEMP",
// OpenVPN 2.6): OpenVPN tries again by itself, with the same certificate.
func (p *Process) classifyLog(line string) {
	if strings.Contains(line, "dco_get_peer_stats") && strings.Contains(line, "object not found") {
		p.offloadPeerGone()
	}
	code := ""
	switch {
	case strings.Contains(line, "[PUSH-OPTIONS]") || strings.Contains(line, "AUTH_FAILED,TEMP"):
	case strings.Contains(line, "VERIFY ERROR") || strings.Contains(line, "VERIFY X509NAME ERROR") ||
		strings.Contains(line, "certificate verify failed"):
		code = "openvpn_certificate_validation_failed"
	case strings.Contains(line, "certificate revoked") || strings.Contains(line, "alert bad certificate") ||
		strings.Contains(line, "alert certificate expired") || strings.Contains(line, "AUTH_FAILED") ||
		strings.Contains(line, "alert unknown ca"):
		code = "openvpn_client_certificate_rejected"
	case strings.Contains(line, "tls-crypt") && strings.Contains(line, "unwrapping failed"):
		code = "openvpn_tls_handshake_failed"
	case strings.Contains(line, "TLS key negotiation failed"):
		code = "openvpn_tls_handshake_failed"
	case strings.Contains(line, "Cannot open TUN/TAP") || strings.Contains(line, "Cannot ioctl TUNSETIFF") ||
		strings.Contains(line, "ERROR: Cannot open TUN"):
		code = "openvpn_adapter_failed"
	case strings.Contains(line, "Unrecognized option") && strings.Contains(line, "dco"):
		code = "openvpn_dco_profile_incompatible"
	case strings.Contains(line, "Options error"):
		code = "openvpn_client_config_failed"
	case strings.Contains(line, "Linux route add command failed") || strings.Contains(line, "Linux ip addr add failed") ||
		strings.Contains(line, "net_addr_v4_add") && strings.Contains(line, "failed") ||
		// The fatal netlink (sitnl) messages of OpenVPN 2.5 and later:
		// "Linux can't add IP to interface", "Linux can't add IPv6 to
		// interface", "Linux can't bring <dev> up", "Linux can't set mtu".
		strings.Contains(line, "Linux can't add IP") || strings.Contains(line, "Linux can't bring") ||
		strings.Contains(line, "Linux can't set mtu"):
		code = "openvpn_network_configuration_failed"
	}
	switch {
	case strings.Contains(line, "Peer Connection Initiated") || strings.Contains(line, "TLS: Initial packet from"):
		p.mu.Lock()
		p.serverSeen, p.unconfirmed = true, false
		p.mu.Unlock()
	case strings.Contains(line, "VERIFY OK: depth=0"):
		p.mu.Lock()
		p.unconfirmed = true
		p.mu.Unlock()
	}
	if code == "" {
		return
	}
	p.mu.Lock()
	recorded := p.failure == "" || FinalFailure(code) && !FinalFailure(p.failure)
	if recorded {
		p.failure = code
	}
	p.mu.Unlock()
	if recorded {
		p.notify()
	}
}

// peerGoneRestart is how long a CONNECTED OpenVPN may go on without its
// kernel peer before the service restarts it; peerGoneGap is the longest
// pause between two reports of the missing peer that still continues the
// same outage (OpenVPN polls the counters every second, "bytecount 1").
const (
	peerGoneRestart = 3 * time.Second
	peerGoneGap     = 3 * time.Second
)

// offloadPeerGone handles OpenVPN reporting, when it polls the counters,
// that the data channel offload module no longer has its peer. The module
// removes the peer when the keepalive timeout expires, and OpenVPN is meant
// to restart then, as for ping-restart. After a first restart that kept the
// interface (persist-tun), OpenVPN 2.6.14 with ovpn-dco 0.0+git20231103
// (Debian 12) misses it: it stays CONNECTED without a tunnel and never
// reconnects. Once the peer has been missing for peerGoneRestart, the
// service asks OpenVPN for that restart itself, once per CONNECTED state.
func (p *Process) offloadPeerGone() {
	p.mu.Lock()
	now := time.Now()
	if p.now != nil {
		now = p.now()
	}
	restart := false
	switch {
	case p.state != "CONNECTED" || p.restartAsked:
	case p.peerGoneSince.IsZero() || now.Sub(p.peerGoneLast) > peerGoneGap:
		p.peerGoneSince = now
	case now.Sub(p.peerGoneSince) >= peerGoneRestart:
		p.restartAsked = true
		restart = true
	}
	p.peerGoneLast = now
	p.mu.Unlock()
	if restart {
		slog.Warn("OpenVPN stays connected although the kernel has dropped its peer: restarting it")
		// Not from the reader of OpenVPN's output, which must never wait.
		go func() { _ = p.command("signal SIGUSR1") }()
	}
}

// CertificateDateRefused reports whether log (RecentLog) shows that this
// computer refused a certificate of the server chain for its dates: not yet
// valid, or expired. That verification uses the local clock, so such a
// refusal usually means the clock is wrong. The messages are those of
// OpenSSL and of mbed TLS builds; a refusal by the server ("alert
// certificate expired") depends on its clock, not on ours, and does not
// count.
func CertificateDateRefused(log []string) bool {
	for _, line := range log {
		if !strings.Contains(line, "VERIFY ERROR") {
			continue
		}
		if strings.Contains(line, "certificate is not yet valid") || strings.Contains(line, "certificate has expired") ||
			strings.Contains(line, "validity starts in the future") || strings.Contains(line, "validity has expired") {
			return true
		}
	}
	return false
}

// parseTunnelAddress returns the address of a >STATE field, or the zero
// Addr when the field is empty or not an address.
func parseTunnelAddress(field string) netip.Addr {
	addr, err := netip.ParseAddr(strings.TrimSpace(field))
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// holdTime is the wait OpenVPN suggests in ">HOLD:Waiting for hold
// release:<seconds>", at most one minute.
func holdTime(line string) time.Duration {
	text := strings.TrimPrefix(line, ">HOLD:")
	seconds, err := strconv.Atoi(strings.TrimSpace(text[strings.LastIndex(text, ":")+1:]))
	if err != nil || seconds < 0 {
		return 0
	}
	return time.Duration(min(seconds, 60)) * time.Second
}

// releaseHold answers a hold that OpenVPN reports despite "hold off", after
// the wait it suggests (the connect-retry backoff it would apply itself).
// releaseHolds releases the holds OpenVPN reports, each after the wait it
// asked for. One goroutine does it for the whole life of the process, and
// holds reported while a release is on its way are answered by one more
// release: an OpenVPN that reports holds without end, or that no longer
// reads, costs one pending write, not one per line.
func (p *Process) releaseHolds(holds <-chan time.Duration) {
	for wait := range holds {
		select {
		case <-time.After(wait):
		case <-p.done:
			return
		}
		_ = p.command("hold release")
	}
}

func (p *Process) readManagement() {
	holds := make(chan time.Duration, 1)
	defer close(holds)
	go p.releaseHolds(holds)
	scanner := bufio.NewScanner(p.mgmt)
	scanner.Buffer(make([]byte, 64*1024), 64*1024)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, ">STATE:"):
			fields := strings.Split(strings.TrimPrefix(line, ">STATE:"), ",")
			if len(fields) >= 2 {
				p.mu.Lock()
				previous := p.state
				p.state = fields[1]
				if previous != p.state {
					p.peerGoneSince, p.peerGoneLast, p.restartAsked = time.Time{}, time.Time{}, false
				}
				if fields[1] == "CONNECTED" {
					// time,CONNECTED,detail,local tunnel IPv4,remote,
					// remote port,local,local port,local tunnel IPv6
					// (OpenVPN 2.5+). Recorded at each new connection:
					// a restart may bring other pushed addresses.
					if previous != "CONNECTED" {
						p.connections++
						p.failure = ""
						p.addresses = TunnelAddresses{}
						if len(fields) >= 4 {
							p.addresses.IPv4 = parseTunnelAddress(fields[3])
						}
						if len(fields) >= 9 {
							p.addresses.IPv6 = parseTunnelAddress(fields[8])
						}
					}
					if p.connectedAt.IsZero() {
						p.connectedAt = time.Now()
					}
					p.serverSeen = true
				}
				if fields[1] == "WAIT" || fields[1] == "AUTH" || fields[1] == "GET_CONFIG" {
					if fields[1] != "WAIT" {
						p.serverSeen = true
					}
				}
				p.mu.Unlock()
				p.notify()
			}
		case strings.HasPrefix(line, ">BYTECOUNT:"):
			parts := strings.Split(strings.TrimPrefix(line, ">BYTECOUNT:"), ",")
			if len(parts) == 2 {
				in, err1 := strconv.ParseUint(parts[0], 10, 64)
				out, err2 := strconv.ParseUint(parts[1], 10, 64)
				if err1 == nil && err2 == nil {
					p.mu.Lock()
					p.received, p.sent, p.haveCounters = in, out, true
					p.mu.Unlock()
				}
			}
		case strings.HasPrefix(line, ">LOG:"):
			parts := strings.SplitN(strings.TrimPrefix(line, ">LOG:"), ",", 3)
			if len(parts) == 3 {
				p.classifyLog(parts[2])
			}
		case strings.HasPrefix(line, ">HOLD:"):
			select {
			case holds <- holdTime(line):
			default:
			}
		case strings.HasPrefix(line, ">FATAL:"):
			p.classifyLog(line)
			p.mu.Lock()
			if p.failure == "" {
				p.failure = "openvpn_transport_failed"
			}
			p.mu.Unlock()
			p.notify()
		}
	}
	// Closed, never forgotten: mgmt is set once, before this goroutine
	// starts, and read without a lock by Kill and by the writers, which get
	// an error from a closed connection.
	_ = p.mgmt.Close()
}

func (p *Process) classifyExit() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failure != "" {
		return &Failure{Code: p.failure}
	}
	return &Failure{Code: "openvpn_transport_failed"}
}

// WaitConnected blocks until OpenVPN reports CONNECTED and returns the
// status of that connection, with the assigned addresses, or a classified
// failure.
//
// openvpn_client_certificate_unconfirmed is a timeout after the server was
// sent the certificate of this client: it may have refused it, which it tells
// nobody but its own log, or the network was cut at that instant. It is no
// proof, so it is not a FinalFailure and never ends an established tunnel.
func (p *Process) WaitConnected(ctx context.Context, timeout time.Duration) (Status, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		status := p.Snapshot()
		p.mu.Lock()
		seen, unconfirmed := p.serverSeen, p.unconfirmed
		p.mu.Unlock()
		if status.Connected {
			return status, nil
		}
		// A final failure ends the wait; transport errors are retried by
		// OpenVPN itself (connect-retry, no hold after the first) until the
		// timeout.
		if FinalFailure(status.Failure) {
			return Status{}, &Failure{Code: status.Failure}
		}
		select {
		case <-p.done:
			return Status{}, p.classifyExit()
		case <-ctx.Done():
			return Status{}, ctx.Err()
		case <-timer.C:
			switch {
			case status.Failure != "":
				return Status{}, &Failure{Code: status.Failure}
			case !seen:
				return Status{}, &Failure{Code: "openvpn_no_server_response"}
			case unconfirmed:
				return Status{}, &Failure{Code: "openvpn_client_certificate_unconfirmed"}
			default:
				return Status{}, &Failure{Code: "openvpn_connection_timeout"}
			}
		case <-status.Changed:
		case <-time.After(time.Second):
		}
	}
}

// Snapshot returns the current status of the client.
func (p *Process) Snapshot() Status {
	alive := p.Alive()
	p.mu.Lock()
	defer p.mu.Unlock()
	return Status{
		Connected:   alive && p.state == "CONNECTED",
		Connections: p.connections,
		Addresses:   p.addresses,
		Failure:     p.failure,
		Changed:     p.stateChanged,
	}
}

// Connected reports whether the process is alive and connected.
func (p *Process) Connected() bool {
	select {
	case <-p.done:
		return false
	default:
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state == "CONNECTED"
}

// Alive reports whether the process still runs.
func (p *Process) Alive() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

// State returns the last management state.
func (p *Process) State() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state
}

// Counters returns the transport byte counters when OpenVPN reports them.
func (p *Process) Counters() (received, sent uint64, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.received, p.sent, p.haveCounters
}

// ConnectedAt returns when the tunnel first connected.
func (p *Process) ConnectedAt() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.connectedAt
}

// Confined reports whether the process runs under the account of OpenVPN
// (AccountName) rather than under the account of the service.
func (p *Process) Confined() bool { return p.account != nil }

// Done is closed when the process exits.
func (p *Process) Done() <-chan struct{} { return p.done }

// Stop asks OpenVPN to exit and kills it after a grace period. The interface
// is removed in every case, also when the end of OpenVPN is not seen. Stop
// never waits for an OpenVPN that no longer reads its management interface:
// the engine calls it with its lock held.
func (p *Process) Stop(timeout time.Duration) error {
	defer func() { _ = netconf.DeleteLink(InterfaceName) }()
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(os.Interrupt)
	}
	go p.askToStop()
	select {
	case <-p.done:
	case <-time.After(timeout):
		p.Kill()
		select {
		case <-p.done:
		case <-time.After(stopKillWait):
			return &Failure{Code: "openvpn_stop_timeout"}
		}
	}
	return nil
}

// Kill terminates the process immediately. The management connection is
// closed without waiting for a write in progress, which it ends.
func (p *Process) Kill() {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	if p.mgmt != nil {
		_ = p.mgmt.Close()
	}
}

// ConfigureInterface assigns addresses to the OpenVPN interface as host
// addresses (/32, /128), sets TunnelMTU and brings it up, which OpenVPN
// leaves to the service (ifconfig-noexec; a pushed tun-mtu is ignored on
// purpose, see Profile.Config). The VPN subnet is reached through the tunnel
// routing table: no route of the main table points at the tunnel, whatever
// netmask, topology or IPv6 prefix the server pushes. Assigning addresses
// the interface already has changes nothing, so this also restores the
// configuration after OpenVPN recreated the interface on a restart.
func ConfigureInterface(addresses []netip.Addr) error {
	prefixes := make([]netip.Prefix, 0, len(addresses))
	for _, addr := range addresses {
		addr = addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	if err := netconf.AddAddresses(InterfaceName, prefixes); err != nil {
		return err
	}
	link, err := netlink.LinkByName(InterfaceName)
	if err != nil {
		return err
	}
	if link.Attrs().MTU != TunnelMTU {
		if err := netlink.LinkSetMTU(link, TunnelMTU); err != nil {
			return fmt.Errorf("mtu: %w", err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("link up: %w", err)
	}
	return nil
}

// RecentLog returns the last OpenVPN output lines for local diagnostics.
func (p *Process) RecentLog() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.log...)
}

// String describes the process for logs.
func (p *Process) String() string {
	if p.cmd.Process == nil {
		return "openvpn"
	}
	return fmt.Sprintf("openvpn[%d]", p.cmd.Process.Pid)
}
