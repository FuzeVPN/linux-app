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
	"math/big"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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
// (ifconfig-noexec), that the service's host addresses leave the main table
// alone and carry traffic, and that the client reconnects by itself after
// the server restarts, also when the restart changes the pushed options.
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
	for _, command := range []string{"ip", "nsenter", "sleep"} {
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
			"tls-crypt-v2 " + serverTLSCrypt, `push "tun-mtu 1400"`, "verb 3", "",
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
	stopServer := func() {
		if server != nil && server.Process != nil {
			_ = server.Process.Kill()
			_ = server.Wait()
			server = nil
		}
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
		ManagementSocket: "/run/fuzevpn/openvpn-management.sock",
		Mark:             0x6675,
	}
	config, err := profile.Config()
	if err != nil {
		t.Fatal(err)
	}
	// The test never writes to /run: same profile, management socket in the
	// temporary directory.
	socket := filepath.Join(dir, "management.sock")
	config = strings.Replace(config, "management "+profile.ManagementSocket+" unix", "management "+socket+" unix", 1)
	proc, err := Start(ctx, filepath.Join(dir, "client"), config, socket)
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
		t.Fatalf("first connection: %v", err)
	}
	first := TunnelAddresses{IPv4: netip.MustParseAddr("10.8.0.2"), IPv6: netip.MustParseAddr("fd00:8::1000")}
	if status.Addresses != first {
		t.Fatalf("reported addresses %+v, want %+v", status.Addresses, first)
	}
	// The pushed tun-mtu is ignored: OpenVPN frames for the MTU that
	// ConfigureInterface sets.
	if !waitLog(proc, 5*time.Second, "removed by filter", "tun-mtu 1400") {
		t.Fatal("the pushed tun-mtu was not ignored")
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
	// new address, which the service must check again.
	stopServer()
	startServer(changedConfig)
	status = waitStatus(t, proc, 90*time.Second, "reconnection with changed options", func(s Status) bool {
		return s.Connected && s.Connections >= 3
	})
	if status.Addresses.IPv4 != netip.MustParseAddr("10.9.0.2") {
		t.Fatalf("addresses after the change %+v", status.Addresses)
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
