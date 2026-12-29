// SPDX-License-Identifier: MPL-2.0

package ovpn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
)

// TestClientAgainstLocalServer runs the generated profile against a real
// OpenVPN server in a network namespace of its own. It needs root, a network
// namespace of its own for the test binary, the openvpn, ip and nsenter
// commands, and the tun driver:
//
//	sudo unshare -n ./ovpn.test -test.v -test.run TestClientAgainstLocalServer
//
// It checks that OpenVPN reports the pushed addresses but configures none
// (ifconfig-noexec), that it ignores the pushed MTU, routes and DNS server
// (pull-filter), that the service's host addresses leave the main table
// alone and carry traffic, and that the client reconnects by itself after
// the server restarts, also when the restart changes the pushed options.
//
// F-03: the client runs under the account of OpenVPN, never as root, with
// CAP_NET_ADMIN only, from its start to its last reconnection; and every
// packet of its transport carries the mark of the profile, also on the
// socket it recreates at each restart: an nftables rule drops any other
// packet to the server. With data channel offload, the data packets that
// the kernel sends are the exception (see markedTransportOnly).
func TestClientAgainstLocalServer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, in a network namespace of its own (unshare -n)")
	}
	self, selfErr := os.Readlink("/proc/self/ns/net")
	host, hostErr := os.Readlink("/proc/1/ns/net")
	if selfErr != nil || hostErr != nil || self == host {
		t.Skip("refusing to change the host network: run in a network namespace of its own (unshare -n)")
	}
	binary, err := Binary()
	if err != nil || !Supported() {
		t.Skip("OpenVPN 2.5 or later is not installed")
	}
	for _, command := range []string{"ip", "nsenter", "sleep", "nft"} {
		if _, err := exec.LookPath(command); err != nil {
			t.Skipf("%s is not installed", command)
		}
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("no tun driver")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	dir := t.TempDir()
	// The account of OpenVPN traverses the directories above its own, as it
	// does /run/fuzevpn.
	for parent := dir; parent != filepath.Clean(os.TempDir()) && parent != filepath.Dir(parent); parent = filepath.Dir(parent) {
		if err := os.Chmod(parent, 0o711); err != nil {
			t.Fatal(err)
		}
	}
	withConfinement(t, testPasswd, nil)
	if account, reason := confinement(); account == nil {
		t.Skipf("this root cannot confine a process: %s", reason)
	}
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
		}
	}

	// Server namespace, held by a sleeping process, linked to this one by a
	// veth pair: 203.0.113.1 here, 203.0.113.10 for the server.
	holder := exec.Command("sleep", "infinity")
	holder.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	if err := holder.Start(); err != nil {
		t.Fatalf("server namespace: %v", err)
	}
	t.Cleanup(func() {
		_ = holder.Process.Kill()
		_ = holder.Wait()
	})
	pid := strconv.Itoa(holder.Process.Pid)
	inServer := func(args ...string) []string { return append([]string{"--target", pid, "--net", "--"}, args...) }
	run("ip", "link", "add", "fvt-c", "type", "veth", "peer", "name", "fvt-s")
	t.Cleanup(func() { _ = netconf.DeleteLink("fvt-c") })
	run("ip", "link", "set", "fvt-s", "netns", pid)
	run("ip", "addr", "add", "203.0.113.1/24", "dev", "fvt-c")
	run("ip", "link", "set", "fvt-c", "up")
	run("nsenter", inServer("ip", "link", "set", "lo", "up")...)
	run("nsenter", inServer("ip", "addr", "add", "203.0.113.10/24", "dev", "fvt-s")...)
	run("nsenter", inServer("ip", "link", "set", "fvt-s", "up")...)

	pki := newTestPKI(t, dir)
	serverTLSCrypt := filepath.Join(dir, "tls-crypt-v2-server.key")
	clientTLSCrypt := filepath.Join(dir, "tls-crypt-v2-client.key")
	run(binary, "--genkey", "tls-crypt-v2-server", serverTLSCrypt)
	run(binary, "--tls-crypt-v2", serverTLSCrypt, "--genkey", "tls-crypt-v2-client", clientTLSCrypt)
	clientKey, err := os.ReadFile(clientTLSCrypt)
	if err != nil {
		t.Fatal(err)
	}

	serverConfig := func(name, subnet string) string {
		path := filepath.Join(dir, name+".conf")
		config := strings.Join([]string{
			"dev fvt-srv", "dev-type tun", "proto udp4", "port 1194",
			"topology subnet", "server " + subnet + " 255.255.255.0", "server-ipv6 fd00:8::/64",
			"keepalive 1 5", "dh none", "data-ciphers AES-256-GCM:CHACHA20-POLY1305",
			"ca " + pki.caPath, "cert " + pki.serverCertPath, "key " + pki.serverKeyPath,
			"tls-crypt-v2 " + serverTLSCrypt, `push "tun-mtu 1400"`,
			// What a hostile or misconfigured server would push to take
			// the routing or the name resolution of the client.
			`push "route 198.51.100.0 255.255.255.0"`, `push "redirect-gateway def1"`,
			`push "dhcp-option DNS 10.8.0.53"`, "verb 3", "",
		}, "\n")
		if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	firstConfig := serverConfig("server-a", "10.8.0.0")
	changedConfig := serverConfig("server-b", "10.9.0.0")
	var server *exec.Cmd
	startServer := func(config string) {
		t.Helper()
		logFile, err := os.OpenFile(filepath.Join(dir, "server.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer logFile.Close()
		server = exec.Command("nsenter", inServer(binary, "--config", config)...)
		server.Stdout, server.Stderr = logFile, logFile
		if err := server.Start(); err != nil {
			t.Fatalf("server: %v", err)
		}
	}
	// stopServer lets OpenVPN remove its interface: with data channel
	// offload, the interface of a killed server stays, holds the UDP port,
	// and the next server cannot bind it.
	stopServer := func() {
		stopping := server
		if stopping == nil || stopping.Process == nil {
			return
		}
		server = nil
		_ = stopping.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() {
			_ = stopping.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = stopping.Process.Kill()
			<-done
		}
		// What a killed server left behind; usually nothing.
		_ = exec.Command("nsenter", inServer("ip", "link", "del", "fvt-srv")...).Run()
	}
	t.Cleanup(stopServer)
	defer func() {
		if t.Failed() {
			log, _ := os.ReadFile(filepath.Join(dir, "server.log"))
			t.Logf("server log:\n%s", log)
		}
	}()
	startServer(firstConfig)

	profile := Profile{
		Endpoint:         netip.MustParseAddr("203.0.113.10"),
		ServerName:       "node-01.openvpn.test",
		Ciphers:          []string{"AES-256-GCM", "CHACHA20-POLY1305"},
		CACertificates:   pki.caPEM,
		Certificate:      pki.clientCertPEM,
		PrivateKey:       pki.clientKeyPEM,
		TLSCryptV2Key:    string(clientKey),
		IPv6:             true,
		ManagementSocket: "/run/fuzevpn/openvpn/management.sock",
		Mark:             0x6675,
	}
	config, err := profile.Config()
	if err != nil {
		t.Fatal(err)
	}
	// The test never writes to /run: same profile, management socket in the
	// run directory of the client, as in the service.
	runDir := filepath.Join(dir, "client")
	socket := filepath.Join(runDir, "management.sock")
	config = strings.Replace(config, "management "+profile.ManagementSocket+" unix", "management "+socket+" unix", 1)
	// Only marked packets reach the server.
	markedTransportOnly(t, profile.Mark)
	// The rule does drop: an unmarked datagram to the server is refused.
	if probe, err := net.Dial("udp4", fmt.Sprintf("203.0.113.10:%d", Port)); err != nil {
		t.Fatal(err)
	} else {
		_, err := probe.Write([]byte("unmarked"))
		probe.Close()
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("an unmarked packet to the server was not dropped: %v", err)
		}
	}
	proc, err := Start(ctx, runDir, config, socket)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	// confined checks who the client runs as.
	confined := func(when string) {
		t.Helper()
		if !proc.Confined() {
			t.Fatalf("%s: OpenVPN is not confined", when)
		}
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", proc.cmd.Process.Pid))
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		uid, gid := fmt.Sprint(testAccount.UID), fmt.Sprint(testAccount.GID)
		for name, want := range map[string]string{
			"Uid":        strings.Join([]string{uid, uid, uid, uid}, " "),
			"Gid":        strings.Join([]string{gid, gid, gid, gid}, " "),
			"Groups":     "",
			"CapInh":     "0000000000001000",
			"CapPrm":     "0000000000001000",
			"CapEff":     "0000000000001000",
			"CapAmb":     "0000000000001000",
			"NoNewPrivs": "1",
		} {
			if got := statusField(string(status), name); got != want {
				t.Errorf("%s: %s of OpenVPN is %q, want %q", when, name, got, want)
			}
		}
	}
	defer func() {
		if t.Failed() {
			t.Logf("client log:\n%s", strings.Join(proc.RecentLog(), "\n"))
		}
		_ = proc.Stop(5 * time.Second)
	}()
	confined("at start")

	status, err := proc.WaitConnected(ctx, 40*time.Second)
	if err != nil {
		t.Fatalf("first connection: %v", err)
	}
	first := TunnelAddresses{IPv4: netip.MustParseAddr("10.8.0.2"), IPv6: netip.MustParseAddr("fd00:8::1000")}
	if status.Addresses != first {
		t.Fatalf("reported addresses %+v, want %+v", status.Addresses, first)
	}
	confined("once connected")
	// The profile, which holds the private key, is gone, and the directory
	// belongs to the account alone.
	if left, _ := filepath.Glob(filepath.Join(runDir, "profile-*")); len(left) != 0 {
		t.Errorf("profile left behind: %v", left)
	}
	if info, err := os.Lstat(runDir); err != nil {
		t.Fatal(err)
	} else if stat := info.Sys().(*syscall.Stat_t); info.Mode().Perm() != 0o700 || stat.Uid != testAccount.UID {
		t.Errorf("run directory: mode %o, owner %d", info.Mode().Perm(), stat.Uid)
	}
	// The pushed tun-mtu is ignored: OpenVPN frames for the MTU that
	// ConfigureInterface sets.
	if !waitLog(proc, 5*time.Second, "removed by filter", "tun-mtu 1400") {
		t.Fatal("the pushed tun-mtu was not ignored")
	}
	// So are the pushed routes and DNS server: the service alone decides
	// what is routed into the tunnel and which resolvers are used.
	for _, option := range []string{"route 198.51.100.0 255.255.255.0", "redirect-gateway def1", "dhcp-option DNS 10.8.0.53"} {
		if !waitLog(proc, 5*time.Second, "removed by filter", option) {
			t.Fatalf("the pushed %q was not ignored", option)
		}
	}
	// ifconfig-noexec: the pushed /24 and /64 are nowhere on the interface.
	if addrs := globalAddresses(t); len(addrs) != 0 {
		t.Fatalf("OpenVPN configured the interface itself: %v", addrs)
	}
	if err := ConfigureInterface([]netip.Addr{first.IPv4, first.IPv6}); err != nil {
		t.Fatalf("interface: %v", err)
	}
	want := []string{"10.8.0.2/32", "fd00:8::1000/128"}
	if addrs := globalAddresses(t); strings.Join(addrs, " ") != strings.Join(want, " ") {
		t.Fatalf("interface addresses %v, want %v", addrs, want)
	}
	if link, err := netlink.LinkByName(InterfaceName); err != nil || link.Attrs().MTU != TunnelMTU {
		t.Fatalf("interface MTU: %v %v", link, err)
	}
	assertNoMainRoutes(t, first)
	// The host address carries traffic through the tunnel (a route added
	// only for this check).
	if _, err := exec.LookPath("ping"); err == nil {
		run("ip", "route", "add", "10.8.0.1/32", "dev", InterfaceName)
		run("ping", "-c", "1", "-W", "5", "10.8.0.1")
		run("ip", "route", "del", "10.8.0.1/32", "dev", InterfaceName)
	}

	// The server restarts: OpenVPN restarts on ping-restart and reconnects
	// by itself instead of waiting for a hold release.
	stopServer()
	startServer(firstConfig)
	status = waitStatus(t, proc, 90*time.Second, "reconnection after a server restart", func(s Status) bool {
		return s.Connected && s.Connections >= 2
	})
	if status.Addresses != first {
		t.Fatalf("addresses after the restart %+v", status.Addresses)
	}

	// The server restarts with another subnet: OpenVPN reconnects with the
	// new address, which the service must check again. With data channel
	// offload, OpenVPN 2.6.14 misses this second timeout, and the service
	// restarts it (offloadPeerGone).
	stopServer()
	startServer(changedConfig)
	status = waitStatus(t, proc, 90*time.Second, "reconnection with changed options", func(s Status) bool {
		return s.Connected && s.Connections >= 3
	})
	if status.Addresses.IPv4 != netip.MustParseAddr("10.9.0.2") {
		t.Fatalf("addresses after the change %+v", status.Addresses)
	}
	confined("after two reconnections")
	// Without offload OpenVPN sends every packet itself, from sockets that
	// carry the mark, the ones recreated at each restart included.
	if unmarked := unmarkedDataPackets(t); dataChannelOffload() {
		t.Logf("data channel offload: %d data packets sent by the kernel without the mark", unmarked)
	} else if unmarked != 0 {
		t.Errorf("%d data packets reached the server without the mark", unmarked)
	}
	// The service, which is root, still stops a process of another account.
	client := proc.cmd.Process.Pid
	if err := proc.Stop(5 * time.Second); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", client)); err == nil {
		t.Fatal("OpenVPN still runs after Stop")
	}
	if _, err := netlink.LinkByName(InterfaceName); err == nil {
		t.Fatal("the interface of OpenVPN is still there after Stop")
	}
}

// waitLog waits up to timeout for a line of the client output that contains
// every fragment. The output and CONNECTED (management socket) are read by
// two goroutines: a line printed before CONNECTED can be read after it.
func waitLog(proc *Process, timeout time.Duration, fragments ...string) bool {
	deadline := time.Now().Add(timeout)
	for !logContains(proc, fragments...) {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

// markedTransportOnly drops the packets to the test server (203.0.113.10)
// that do not carry mark, as a kill switch that trusts the mark would. With
// data channel offload the kernel sends the data packets itself, without the
// mark of the socket, and the kill switch of the service allows the server
// address and port for OpenVPN instead (EndpointsMarked in package
// firewall): unmarked data packets (P_DATA_V2, opcode 9 in the first byte
// after the UDP header) are let through and counted, see
// unmarkedDataPackets. Control packets, sent by OpenVPN, must carry the mark
// in every mode.
func markedTransportOnly(t *testing.T, mark uint32) {
	t.Helper()
	rules := fmt.Sprintf(`table inet fvtmark {
	counter unmarked_data {
	}
	chain output {
		type filter hook output priority 0; policy accept;
		ip daddr 203.0.113.10 udp dport %[1]d meta mark != 0x%[2]x @th,64,8 & 0xf8 == 0x48 counter name "unmarked_data" accept
		ip daddr 203.0.113.10 udp dport %[1]d meta mark != 0x%[2]x counter drop
	}
}
`, Port, mark)
	nft := exec.Command("nft", "-f", "-")
	nft.Stdin = strings.NewReader(rules)
	if out, err := nft.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", "fvtmark").Run() })
}

// unmarkedDataPackets is the number of data packets that reached the test
// server without the mark since markedTransportOnly.
func unmarkedDataPackets(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("nft", "list", "counter", "inet", "fvtmark", "unmarked_data").CombinedOutput()
	if err != nil {
		t.Fatalf("nft list counter: %v: %s", err, out)
	}
	m := regexp.MustCompile(`packets ([0-9]+)`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("nft list counter: %s", out)
	}
	n, err := strconv.Atoi(string(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// dataChannelOffload reports whether the OpenVPN interface is a DCO device
// (ovpn-dco-v2, or ovpn from Linux 6.16), as the engine tells them apart.
func dataChannelOffload() bool {
	kind := netconf.LinkKind(InterfaceName)
	return kind == "ovpn-dco" || kind == "ovpn"
}

// logContains reports whether one line of the client output contains every
// fragment.
func logContains(proc *Process, fragments ...string) bool {
	for _, line := range proc.RecentLog() {
		found := true
		for _, fragment := range fragments {
			found = found && strings.Contains(line, fragment)
		}
		if found {
			return true
		}
	}
	return false
}

// globalAddresses lists the addresses of the OpenVPN interface, link-local
// ones excepted.
func globalAddresses(t *testing.T) []string {
	t.Helper()
	link, err := netlink.LinkByName(InterfaceName)
	if err != nil {
		t.Fatalf("interface: %v", err)
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, addr := range addrs {
		if !addr.IP.IsLinkLocalUnicast() {
			out = append(out, addr.IPNet.String())
		}
	}
	return out
}

// assertNoMainRoutes fails when a route of the main table points at the
// OpenVPN interface, other than link-local and multicast ones and the host
// routes of its own addresses.
func assertNoMainRoutes(t *testing.T, own TunnelAddresses) {
	t.Helper()
	link, err := netlink.LinkByName(InterfaceName)
	if err != nil {
		t.Fatalf("interface: %v", err)
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{LinkIndex: link.Attrs().Index, Table: unix.RT_TABLE_MAIN},
			netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
		if err != nil {
			t.Fatal(err)
		}
		for _, route := range routes {
			if route.Dst == nil {
				t.Errorf("default route of the main table through the tunnel: %v", route)
				continue
			}
			ones, bits := route.Dst.Mask.Size()
			dst, _ := netip.AddrFromSlice(route.Dst.IP)
			dst = dst.Unmap()
			if dst.IsLinkLocalUnicast() || dst.IsMulticast() || (ones == bits && (dst == own.IPv4 || dst == own.IPv6)) {
				continue
			}
			t.Errorf("route of the main table through the tunnel: %v", route.Dst)
		}
	}
}

type testPKI struct {
	caPEM, clientCertPEM, clientKeyPEM    string
	caPath, serverCertPath, serverKeyPath string
}

// newTestPKI creates a CA, a server certificate for node-01.openvpn.test
// (written to dir for the server) and a client certificate.
func newTestPKI(t *testing.T, dir string) testPKI {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	keyPEM := func(key *ecdsa.PrivateKey) string {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	now := time.Now()
	caKey := newKey()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "FuzeVPN test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, name string, usage x509.ExtKeyUsage) (certPEM, privatePEM string) {
		key := newKey()
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), keyPEM(key)
	}
	pki := testPKI{caPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))}
	serverCert, serverKey := issue(2, "node-01.openvpn.test", x509.ExtKeyUsageServerAuth)
	pki.clientCertPEM, pki.clientKeyPEM = issue(3, "fuzevpn-test-client", x509.ExtKeyUsageClientAuth)
	pki.caPath = filepath.Join(dir, "ca.pem")
	pki.serverCertPath = filepath.Join(dir, "server.pem")
	pki.serverKeyPath = filepath.Join(dir, "server.key")
	for path, content := range map[string]string{pki.caPath: pki.caPEM, pki.serverCertPath: serverCert, pki.serverKeyPath: serverKey} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return pki
}

// TestConfinedClientConnectsInOneNamespace connects the confined client to a
// server of its own network namespace, reached at a public address held by a
// dummy interface. Unlike TestClientAgainstLocalServer it creates no
// namespace, so it needs no capability beyond those of the service
// (CAP_NET_ADMIN for the interfaces and nftables, and what confines
// OpenVPN): it also runs inside the sandbox of
// packaging/systemd/fuzevpnd.service, where it shows that the service still
// starts OpenVPN under its account, that this OpenVPN opens its management
// socket, marks its transport, opens /dev/net/tun and connects, and that
// the service stops it. Both ends being local, the data path is left to
// TestClientAgainstLocalServer.
func TestConfinedClientConnectsInOneNamespace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, in a network namespace of its own (unshare -n)")
	}
	if !ownNetworkNamespace() {
		t.Skip("refusing to change the host network: run in a network namespace of its own (unshare -n)")
	}
	binary, err := Binary()
	if err != nil || !Supported() {
		t.Skip("OpenVPN 2.5 or later is not installed")
	}
	for _, command := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(command); err != nil {
			t.Skipf("%s is not installed", command)
		}
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("no tun driver")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir := t.TempDir()
	for parent := dir; parent != filepath.Clean(os.TempDir()) && parent != filepath.Dir(parent); parent = filepath.Dir(parent) {
		if err := os.Chmod(parent, 0o711); err != nil {
			t.Fatal(err)
		}
	}
	withConfinement(t, testPasswd, nil)
	if account, reason := confinement(); account == nil {
		t.Skipf("this root cannot confine a process: %s", reason)
	}
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
		}
	}
	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "fvt-d", "type", "dummy")
	t.Cleanup(func() { _ = netconf.DeleteLink("fvt-d") })
	run("ip", "addr", "add", "203.0.113.10/32", "dev", "fvt-d")
	run("ip", "link", "set", "fvt-d", "up")

	pki := newTestPKI(t, dir)
	serverTLSCrypt := filepath.Join(dir, "tls-crypt-v2-server.key")
	clientTLSCrypt := filepath.Join(dir, "tls-crypt-v2-client.key")
	run(binary, "--genkey", "tls-crypt-v2-server", serverTLSCrypt)
	run(binary, "--tls-crypt-v2", serverTLSCrypt, "--genkey", "tls-crypt-v2-client", clientTLSCrypt)
	clientKey, err := os.ReadFile(clientTLSCrypt)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := filepath.Join(dir, "server.conf")
	if err := os.WriteFile(serverConfig, []byte(strings.Join([]string{
		"dev fvt-srv", "dev-type tun", "proto udp4", "local 203.0.113.10", "port 1194",
		"topology subnet", "server 10.8.0.0 255.255.255.0",
		"keepalive 1 5", "dh none", "data-ciphers AES-256-GCM:CHACHA20-POLY1305",
		"ca " + pki.caPath, "cert " + pki.serverCertPath, "key " + pki.serverKeyPath,
		"tls-crypt-v2 " + serverTLSCrypt, "verb 3", "",
	}, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	serverLog, err := os.OpenFile(filepath.Join(dir, "server.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer serverLog.Close()
	server := exec.Command(binary, "--config", serverConfig)
	server.Stdout, server.Stderr = serverLog, serverLog
	if err := server.Start(); err != nil {
		t.Fatalf("server: %v", err)
	}
	t.Cleanup(func() {
		_ = server.Process.Kill()
		_ = server.Wait()
		_ = netconf.DeleteLink("fvt-srv")
	})
	defer func() {
		if t.Failed() {
			log, _ := os.ReadFile(filepath.Join(dir, "server.log"))
			t.Logf("server log:\n%s", log)
		}
	}()

	profile := Profile{
		Endpoint:         netip.MustParseAddr("203.0.113.10"),
		ServerName:       "node-01.openvpn.test",
		Ciphers:          []string{"AES-256-GCM", "CHACHA20-POLY1305"},
		CACertificates:   pki.caPEM,
		Certificate:      pki.clientCertPEM,
		PrivateKey:       pki.clientKeyPEM,
		TLSCryptV2Key:    string(clientKey),
		ManagementSocket: "/run/fuzevpn/openvpn/management.sock",
		Mark:             0x6675,
	}
	config, err := profile.Config()
	if err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(dir, "client")
	socket := filepath.Join(runDir, "management.sock")
	config = strings.Replace(config, "management "+profile.ManagementSocket+" unix", "management "+socket+" unix", 1)
	// Only marked packets reach the server.
	markedTransportOnly(t, profile.Mark)

	proc, err := Start(ctx, runDir, config, socket)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() {
		if t.Failed() {
			t.Logf("client log:\n%s", strings.Join(proc.RecentLog(), "\n"))
		}
		_ = proc.Stop(5 * time.Second)
	}()
	status, err := proc.WaitConnected(ctx, 40*time.Second)
	if err != nil {
		t.Fatalf("connection: %v", err)
	}
	if status.Addresses.IPv4 != netip.MustParseAddr("10.8.0.2") {
		t.Fatalf("reported addresses %+v", status.Addresses)
	}
	if !proc.Confined() {
		t.Fatal("OpenVPN is not confined")
	}
	text, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", proc.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := fmt.Sprint(testAccount.UID), fmt.Sprint(testAccount.GID)
	for name, want := range map[string]string{
		"Uid":    strings.Join([]string{uid, uid, uid, uid}, " "),
		"Gid":    strings.Join([]string{gid, gid, gid, gid}, " "),
		"Groups": "",
		"CapInh": "0000000000001000",
		"CapPrm": "0000000000001000",
		"CapEff": "0000000000001000",
		"CapAmb": "0000000000001000",
	} {
		if got := statusField(string(text), name); got != want {
			t.Errorf("%s of OpenVPN is %q, want %q", name, got, want)
		}
	}
	if err := ConfigureInterface([]netip.Addr{status.Addresses.IPv4}); err != nil {
		t.Fatalf("interface: %v", err)
	}
	client := proc.cmd.Process.Pid
	if err := proc.Stop(5 * time.Second); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", client)); err == nil {
		t.Fatal("OpenVPN still runs after Stop")
	}
	if _, err := netlink.LinkByName(InterfaceName); err == nil {
		t.Fatal("the interface of OpenVPN is still there after Stop")
	}
}

// TestServerRefusingTheClientCertificate connects to a real server that does
// not accept the authority of the client certificate: it drops the session
// during the negotiation, without a word to the client. Server and client
// share the network namespace of the test, and the client is not confined.
func TestServerRefusingTheClientCertificate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, in a network namespace of its own (unshare -n)")
	}
	if !ownNetworkNamespace() {
		t.Skip("refusing to change the host network: run in a network namespace of its own (unshare -n)")
	}
	binary, err := Binary()
	if err != nil || !Supported() {
		t.Skip("OpenVPN 2.5 or later is not installed")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("ip is not installed")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("no tun driver")
	}
	previous := confinement
	confinement = func() (*Account, string) { return nil, "test" }
	t.Cleanup(func() { confinement = previous })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir := t.TempDir()
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
		}
	}
	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "fvt-r", "type", "dummy")
	t.Cleanup(func() { _ = netconf.DeleteLink("fvt-r") })
	run("ip", "addr", "add", "203.0.113.20/32", "dev", "fvt-r")
	run("ip", "link", "set", "fvt-r", "up")

	pki := newTestPKI(t, dir)
	other := t.TempDir()
	unknown := newTestPKI(t, other)
	serverTLSCrypt := filepath.Join(dir, "tls-crypt-v2-server.key")
	clientTLSCrypt := filepath.Join(dir, "tls-crypt-v2-client.key")
	run(binary, "--genkey", "tls-crypt-v2-server", serverTLSCrypt)
	run(binary, "--tls-crypt-v2", serverTLSCrypt, "--genkey", "tls-crypt-v2-client", clientTLSCrypt)
	clientKey, err := os.ReadFile(clientTLSCrypt)
	if err != nil {
		t.Fatal(err)
	}
	config, err := Profile{
		Endpoint:         netip.MustParseAddr("203.0.113.20"),
		ServerName:       "node-01.openvpn.test",
		Ciphers:          []string{"AES-256-GCM", "CHACHA20-POLY1305"},
		CACertificates:   pki.caPEM,
		Certificate:      pki.clientCertPEM,
		PrivateKey:       pki.clientKeyPEM,
		TLSCryptV2Key:    string(clientKey),
		ManagementSocket: "/run/fuzevpn/openvpn/management.sock",
		Mark:             0x6675,
	}.Config()
	if err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(dir, "client")
	socket := filepath.Join(runDir, "management.sock")
	config = strings.Replace(config, "management /run/fuzevpn/openvpn/management.sock unix", "management "+socket+" unix", 1)

	for _, c := range []struct {
		name, authority, tlsMax string
		timeout                 time.Duration
		want                    string
	}{
		{"accepted", pki.caPath, "1.3", 40 * time.Second, ""},
		{"refused with TLS 1.3", unknown.caPath, "1.3", 6 * time.Second, "openvpn_client_certificate_unconfirmed"},
		{"refused with TLS 1.2", unknown.caPath, "1.2", 6 * time.Second, "openvpn_client_certificate_unconfirmed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			serverConfig := filepath.Join(dir, "server.conf")
			if err := os.WriteFile(serverConfig, []byte(strings.Join([]string{
				"dev fvt-srv", "dev-type tun", "proto udp4", "local 203.0.113.20", "port 1194",
				"topology subnet", "server 10.8.0.0 255.255.255.0",
				"keepalive 1 5", "dh none", "data-ciphers AES-256-GCM:CHACHA20-POLY1305",
				"ca " + c.authority, "cert " + pki.serverCertPath, "key " + pki.serverKeyPath,
				"tls-version-max " + c.tlsMax, "tls-crypt-v2 " + serverTLSCrypt, "verb 3", "",
			}, "\n")), 0o600); err != nil {
				t.Fatal(err)
			}
			logPath := filepath.Join(t.TempDir(), "server.log")
			serverLog, err := os.Create(logPath)
			if err != nil {
				t.Fatal(err)
			}
			defer serverLog.Close()
			server := exec.Command(binary, "--config", serverConfig)
			server.Stdout, server.Stderr = serverLog, serverLog
			if err := server.Start(); err != nil {
				t.Fatalf("server: %v", err)
			}
			defer func() {
				_ = server.Process.Kill()
				_ = server.Wait()
				_ = netconf.DeleteLink("fvt-srv")
				if t.Failed() {
					log, _ := os.ReadFile(logPath)
					t.Logf("server log:\n%s", log)
				}
			}()
			proc, err := Start(ctx, runDir, config, socket)
			if err != nil {
				t.Fatalf("start: %v", err)
			}
			defer func() {
				if t.Failed() {
					t.Logf("client log:\n%s", strings.Join(proc.RecentLog(), "\n"))
				}
				_ = proc.Stop(5 * time.Second)
			}()
			_, err = proc.WaitConnected(ctx, c.timeout)
			var failure *Failure
			switch {
			case c.want == "":
				if err != nil {
					t.Fatalf("connection: %v", err)
				}
			case !errors.As(err, &failure) || failure.Code != c.want:
				t.Fatalf("got %v, want %s", err, c.want)
			}
		})
	}
}
