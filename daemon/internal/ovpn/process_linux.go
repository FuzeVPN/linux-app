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
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
)

var openvpnPaths = []string{"/usr/sbin/openvpn", "/sbin/openvpn", "/usr/bin/openvpn"}

// Binary returns the OpenVPN executable path.
func Binary() (string, error) {
	for _, path := range openvpnPaths {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path, nil
		}
	}
	return "", errors.New("openvpn not installed")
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
	major, minor, patch int
	dcoBuild            bool
	err                 error
}

// CachedVersion is Version, run at most once a minute.
func CachedVersion() (major, minor, patch int, dcoBuild bool, err error) {
	versionCache.Lock()
	defer versionCache.Unlock()
	if versionCache.at.IsZero() || time.Since(versionCache.at) > time.Minute {
		versionCache.major, versionCache.minor, versionCache.patch, versionCache.dcoBuild, versionCache.err = Version()
		versionCache.at = time.Now()
	}
	return versionCache.major, versionCache.minor, versionCache.patch, versionCache.dcoBuild, versionCache.err
}

// Supported reports whether the installed OpenVPN can use the product
// profile (tls-crypt-v2 and data-ciphers need 2.5 or later).
func Supported() bool {
	major, minor, _, _, err := CachedVersion()
	return err == nil && (major > 2 || major == 2 && minor >= 5)
}

// LoadDCOModule tries to load a DCO kernel module. Failure only means OpenVPN
// will use the classic TUN data path.
func LoadDCOModule() string {
	for _, module := range []string{"ovpn", "ovpn-dco-v2", "ovpn-dco"} {
		if exec.Command("modprobe", "-q", module).Run() == nil {
			return module
		}
	}
	return ""
}

// Failure is a classified OpenVPN failure code (see the Windows contract).
type Failure struct {
	Code string
}

func (f *Failure) Error() string { return f.Code }

// Process is one running OpenVPN client.
type Process struct {
	cmd    *exec.Cmd
	mgmt   net.Conn
	writeM sync.Mutex
	done   chan struct{}

	mu           sync.Mutex
	state        string
	localIP      string
	received     uint64
	sent         uint64
	haveCounters bool
	failure      string
	serverSeen   bool
	connectedAt  time.Time
	stateChanged chan struct{}
	log          []string
}

// Start launches OpenVPN with config and attaches to its management socket.
func Start(ctx context.Context, runDir string, config string, managementSocket string) (*Process, error) {
	binary, err := Binary()
	if err != nil {
		return nil, &Failure{Code: "openvpn_adapter_failed"}
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(managementSocket)
	suffix := make([]byte, 8)
	_, _ = rand.Read(suffix)
	configPath := filepath.Join(runDir, "profile-"+hex.EncodeToString(suffix)+".conf")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		return nil, err
	}
	// The profile contains the private key: it only exists until OpenVPN has
	// parsed it (management-hold guarantees parsing is complete once the
	// management socket answers).
	defer os.Remove(configPath)

	_ = netconf.DeleteLink(InterfaceName)
	cmd := exec.Command(binary, "--config", configPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return nil, &Failure{Code: "openvpn_adapter_failed"}
	}
	p := &Process{cmd: cmd, done: make(chan struct{}), stateChanged: make(chan struct{})}
	drained := make(chan struct{})
	go func() {
		p.drainOutput(stdout)
		close(drained)
	}()
	go func() {
		// Read the whole output before Wait (os/exec requirement): the last
		// lines carry the reason of an early exit.
		<-drained
		_ = cmd.Wait()
		close(p.done)
		p.notify()
	}()

	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.Dial("unix", managementSocket)
		if err == nil {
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
	for _, command := range []string{"state on", "bytecount 1", "log on", "hold release"} {
		if err := p.command(command); err != nil {
			p.Kill()
			return nil, &Failure{Code: "openvpn_core_stalled"}
		}
	}
	return p, nil
}

func (p *Process) command(line string) error {
	p.writeM.Lock()
	defer p.writeM.Unlock()
	if p.mgmt == nil {
		return errors.New("management closed")
	}
	_ = p.mgmt.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(p.mgmt, line+"\n")
	return err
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

// drainOutput reads OpenVPN's output until EOF. Overlong lines are
// truncated, never left unread: a blocked pipe would stall OpenVPN.
func (p *Process) drainOutput(r io.Reader) {
	reader := bufio.NewReaderSize(r, 16*1024)
	var line []byte
	for {
		chunk, isPrefix, err := reader.ReadLine()
		if len(line) < 4096 {
			line = append(line, chunk...)
		}
		if err != nil {
			if len(line) > 0 {
				p.appendLog(string(line))
				p.classifyLog(string(line))
			}
			return
		}
		if isPrefix {
			continue
		}
		text := string(line)
		line = line[:0]
		p.appendLog(text)
		p.classifyLog(text)
	}
}

// classifyLog derives a failure code from OpenVPN messages. Only the first
// meaningful failure is kept.
func (p *Process) classifyLog(line string) {
	code := ""
	switch {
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
	case strings.Contains(line, "Options error"):
		code = "openvpn_client_config_failed"
	case strings.Contains(line, "Linux route add command failed") || strings.Contains(line, "Linux ip addr add failed") ||
		strings.Contains(line, "net_addr_v4_add") && strings.Contains(line, "failed"):
		code = "openvpn_network_configuration_failed"
	case strings.Contains(line, "Unrecognized option") && strings.Contains(line, "dco"):
		code = "openvpn_dco_profile_incompatible"
	}
	if strings.Contains(line, "Peer Connection Initiated") || strings.Contains(line, "TLS: Initial packet from") {
		p.mu.Lock()
		p.serverSeen = true
		p.mu.Unlock()
	}
	if code == "" {
		return
	}
	p.mu.Lock()
	if p.failure == "" {
		p.failure = code
	}
	p.mu.Unlock()
}

func (p *Process) readManagement() {
	scanner := bufio.NewScanner(p.mgmt)
	scanner.Buffer(make([]byte, 64*1024), 64*1024)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, ">STATE:"):
			fields := strings.Split(strings.TrimPrefix(line, ">STATE:"), ",")
			if len(fields) >= 2 {
				p.mu.Lock()
				p.state = fields[1]
				if fields[1] == "CONNECTED" {
					if len(fields) >= 4 {
						p.localIP = fields[3]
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
	p.writeM.Lock()
	if p.mgmt != nil {
		p.mgmt.Close()
		p.mgmt = nil
	}
	p.writeM.Unlock()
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
// assigned IPv4 address, or a classified failure.
func (p *Process) WaitConnected(ctx context.Context, timeout time.Duration) (localIP string, err error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		p.mu.Lock()
		state, local, failure, seen := p.state, p.localIP, p.failure, p.serverSeen
		changed := p.stateChanged
		p.mu.Unlock()
		if state == "CONNECTED" {
			return local, nil
		}
		// A certificate failure is final; transport errors are retried by
		// OpenVPN itself until the timeout.
		if failure == "openvpn_certificate_validation_failed" || failure == "openvpn_client_certificate_rejected" ||
			failure == "openvpn_client_config_failed" || failure == "openvpn_adapter_failed" ||
			failure == "openvpn_dco_profile_incompatible" {
			return "", &Failure{Code: failure}
		}
		select {
		case <-p.done:
			return "", p.classifyExit()
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
			switch {
			case failure != "":
				return "", &Failure{Code: failure}
			case !seen:
				return "", &Failure{Code: "openvpn_no_server_response"}
			default:
				return "", &Failure{Code: "openvpn_connection_timeout"}
			}
		case <-changed:
		case <-time.After(time.Second):
		}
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

// Done is closed when the process exits.
func (p *Process) Done() <-chan struct{} { return p.done }

// Stop asks OpenVPN to exit and kills it after a grace period.
func (p *Process) Stop(timeout time.Duration) error {
	_ = p.command("signal SIGTERM")
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(os.Interrupt)
	}
	select {
	case <-p.done:
	case <-time.After(timeout):
		p.Kill()
		select {
		case <-p.done:
		case <-time.After(2 * time.Second):
			return &Failure{Code: "openvpn_stop_timeout"}
		}
	}
	_ = netconf.DeleteLink(InterfaceName)
	return nil
}

// Kill terminates the process immediately.
func (p *Process) Kill() {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	p.writeM.Lock()
	if p.mgmt != nil {
		p.mgmt.Close()
		p.mgmt = nil
	}
	p.writeM.Unlock()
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
