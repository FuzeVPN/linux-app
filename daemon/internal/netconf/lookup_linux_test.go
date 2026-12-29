// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	dnsTypeA    = 1
	dnsTypeAAAA = 28
)

// dnsQuestion is one query a fake DNS server received: its name, its type
// and how many queries for that name and type came before it.
type dnsQuestion struct {
	name   string
	qtype  uint16
	before int
}

// dnsReply is what a fake DNS server does with a query: answer addrs (none
// is "no data"), answer with rcode, or stay silent.
type dnsReply struct {
	addrs  []netip.Addr
	rcode  int
	silent bool
}

// fakeDNS is a DNS server on the loopback.
type fakeDNS struct {
	address string
	mu      sync.Mutex
	seen    []dnsQuestion
	first   time.Time
}

// questions returns the queries received for name, of any type.
func (s *fakeDNS) questions(name string) []dnsQuestion {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result []dnsQuestion
	for _, q := range s.seen {
		if q.name == name {
			result = append(result, q)
		}
	}
	return result
}

// firstQuery returns when the first query arrived (zero when none did).
func (s *fakeDNS) firstQuery() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.first
}

// startFakeDNS serves UDP queries on the loopback with answer, until the
// test ends.
func startFakeDNS(t *testing.T, answer func(dnsQuestion) dnsReply) *fakeDNS {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback network: %v", err)
	}
	server := &fakeDNS{address: conn.LocalAddr().String()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			query := buffer[:n]
			if n < 12 {
				continue
			}
			// The question: labels up to the root, then type and class.
			var labels []string
			i := 12
			for i < n && query[i] != 0 {
				length := int(query[i])
				if i+1+length > n {
					break
				}
				labels = append(labels, string(query[i+1:i+1+length]))
				i += 1 + length
			}
			if i+5 > n {
				continue
			}
			question := dnsQuestion{name: strings.Join(labels, ".") + ".", qtype: binary.BigEndian.Uint16(query[i+1:])}
			end := i + 5
			server.mu.Lock()
			for _, q := range server.seen {
				if q.name == question.name && q.qtype == question.qtype {
					question.before++
				}
			}
			if len(server.seen) == 0 {
				server.first = time.Now()
			}
			server.seen = append(server.seen, question)
			server.mu.Unlock()
			reply := answer(question)
			if reply.silent {
				continue
			}
			var records []netip.Addr
			for _, a := range reply.addrs {
				if a.Is4() == (question.qtype == dnsTypeA) {
					records = append(records, a)
				}
			}
			response := make([]byte, 0, 512)
			response = append(response, query[0], query[1])
			response = binary.BigEndian.AppendUint16(response, 0x8180|uint16(reply.rcode))
			response = binary.BigEndian.AppendUint16(response, 1)
			response = binary.BigEndian.AppendUint16(response, uint16(len(records)))
			response = append(response, 0, 0, 0, 0)
			response = append(response, query[12:end]...)
			for _, a := range records {
				response = append(response, 0xc0, 12)
				response = binary.BigEndian.AppendUint16(response, question.qtype)
				response = binary.BigEndian.AppendUint16(response, 1)
				response = binary.BigEndian.AppendUint32(response, 60)
				response = binary.BigEndian.AppendUint16(response, uint16(len(a.AsSlice())))
				response = append(response, a.AsSlice()...)
			}
			_, _ = conn.WriteTo(response, from)
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	return server
}

// stubLookup makes lookupMarked ask servers with unmarked sockets (a mark
// needs CAP_NET_ADMIN) at the given pace. TCP connections go where redirect
// says, when it is given.
func stubLookup(t *testing.T, pace lookupPace, redirect func(address string) string, servers ...*fakeDNS) {
	t.Helper()
	savedServers, savedPace, savedDial := lookupServers, lookupTiming, dialMarked
	lookupServers = func() []string {
		var list []string
		for _, server := range servers {
			list = append(list, server.address)
		}
		return list
	}
	lookupTiming = pace
	dialMarked = func(ctx context.Context, _ uint32, network, address string) (net.Conn, error) {
		if redirect != nil && strings.HasPrefix(network, "tcp") {
			address = redirect(address)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	t.Cleanup(func() { lookupServers, lookupTiming, dialMarked = savedServers, savedPace, savedDial })
}

var (
	lookupTestV4 = netip.MustParseAddr("203.0.113.7")
	lookupTestV6 = netip.MustParseAddr("2001:db8::7")
)

func everyAddress(netip.Addr) bool { return true }

// F-44: a server that answers A and ignores AAAA in silence (many sign-in
// pages do) gives its answer at once: the lookup does not wait for the
// family that never comes, which used to cost the whole server.
func TestLookupTakesTheFamilyThatAnswers(t *testing.T) {
	server := startFakeDNS(t, func(q dnsQuestion) dnsReply {
		if q.qtype == dnsTypeAAAA {
			return dnsReply{silent: true}
		}
		return dnsReply{addrs: []netip.Addr{lookupTestV4}}
	})
	pace := lookupPace{try: 3 * time.Second, tries: 2, grace: 100 * time.Millisecond}
	stubLookup(t, pace, nil, server)
	started := time.Now()
	addrs, err := lookupMarked(context.Background(), "portal.example.", 1, everyAddress)
	if err != nil || !reflect.DeepEqual(addrs, []netip.Addr{lookupTestV4}) {
		t.Fatalf("addresses %v, error %v", addrs, err)
	}
	if elapsed := time.Since(started); elapsed >= pace.try {
		t.Fatalf("waited %v for the family that never answers", elapsed)
	}

	// Both families are returned when both answer, whichever comes first.
	both := startFakeDNS(t, func(dnsQuestion) dnsReply {
		return dnsReply{addrs: []netip.Addr{lookupTestV4, lookupTestV6}}
	})
	stubLookup(t, lookupPace{try: 3 * time.Second, tries: 2, grace: 2 * time.Second}, nil, both)
	addrs, err = Resolve(context.Background(), "both.example.", 1)
	if err != nil || !reflect.DeepEqual(addrs, []netip.Addr{lookupTestV4, lookupTestV6}) {
		t.Fatalf("addresses %v, error %v, want IPv4 then IPv6", addrs, err)
	}
	// The filter of the caller applies to each family.
	addrs, err = lookupMarked(context.Background(), "both.example.", 1, netip.Addr.Is6)
	if err != nil || !reflect.DeepEqual(addrs, []netip.Addr{lookupTestV6}) {
		t.Fatalf("addresses %v, error %v, want the IPv6 one", addrs, err)
	}
}

// F-44: a query whose datagram is lost is sent again to the same server,
// within the time one server is given. The resolver of Go alone would only
// do so after the 5 s of resolv.conf, past that time.
func TestLookupSendsALostQueryAgain(t *testing.T) {
	server := startFakeDNS(t, func(q dnsQuestion) dnsReply {
		if q.before == 0 {
			return dnsReply{silent: true}
		}
		return dnsReply{addrs: []netip.Addr{lookupTestV4}}
	})
	stubLookup(t, lookupPace{try: 300 * time.Millisecond, tries: 2, grace: 50 * time.Millisecond}, nil, server)
	addrs, err := lookupMarked(context.Background(), "lost.example.", 1, everyAddress)
	if err != nil || !reflect.DeepEqual(addrs, []netip.Addr{lookupTestV4}) {
		t.Fatalf("addresses %v, error %v", addrs, err)
	}

	// A server that never answers is given up after its last try.
	silent := startFakeDNS(t, func(dnsQuestion) dnsReply { return dnsReply{silent: true} })
	stubLookup(t, lookupPace{try: 200 * time.Millisecond, tries: 2, grace: 50 * time.Millisecond}, nil, silent)
	if addrs, err := lookupMarked(context.Background(), "silent.example.", 1, everyAddress); err == nil {
		t.Fatalf("addresses %v from a silent server", addrs)
	}
	for _, qtype := range []uint16{dnsTypeA, dnsTypeAAAA} {
		count := 0
		for _, q := range silent.questions("silent.example.") {
			if q.qtype == qtype {
				count++
			}
		}
		if count != 2 {
			t.Errorf("%d queries of type %d to the silent server, want 2", count, qtype)
		}
	}
}

// F-44: an answer is never asked again, even a negative one, and the next
// server is asked at once.
func TestLookupDoesNotRepeatAnAnswer(t *testing.T) {
	negative := startFakeDNS(t, func(dnsQuestion) dnsReply { return dnsReply{rcode: 3} })
	positive := startFakeDNS(t, func(dnsQuestion) dnsReply { return dnsReply{addrs: []netip.Addr{lookupTestV4}} })
	pace := lookupPace{try: 3 * time.Second, tries: 2, grace: 50 * time.Millisecond}
	stubLookup(t, pace, nil, negative, positive)
	started := time.Now()
	addrs, err := lookupMarked(context.Background(), "moved.example.", 1, everyAddress)
	if err != nil || !reflect.DeepEqual(addrs, []netip.Addr{lookupTestV4}) {
		t.Fatalf("addresses %v, error %v", addrs, err)
	}
	if elapsed := time.Since(started); elapsed >= pace.try {
		t.Fatalf("the next server waited %v behind a negative answer", elapsed)
	}
	if asked := negative.questions("moved.example."); len(asked) != 2 {
		t.Fatalf("%d queries to the server that answered no, want one per family: %+v", len(asked), asked)
	}
}

// A SERVFAIL is an answer too. The resolver of Go asks again for each server
// and each attempt of /etc/resolv.conf, here every time the same server.
func TestLookupDoesNotRepeatAServerFailure(t *testing.T) {
	failing := startFakeDNS(t, func(dnsQuestion) dnsReply { return dnsReply{rcode: 2} })
	positive := startFakeDNS(t, func(dnsQuestion) dnsReply { return dnsReply{addrs: []netip.Addr{lookupTestV4}} })
	stubLookup(t, lookupPace{try: 3 * time.Second, tries: 2, grace: 50 * time.Millisecond}, nil, failing, positive)
	addrs, err := lookupMarked(context.Background(), "failing.example", 1, everyAddress)
	if err != nil || !reflect.DeepEqual(addrs, []netip.Addr{lookupTestV4}) {
		t.Fatalf("addresses %v, error %v", addrs, err)
	}
	if asked := failing.questions("failing.example."); len(asked) != 2 {
		t.Fatalf("%d queries to the server that failed, want one per family: %+v", len(asked), asked)
	}
}

// mountsHelperEnv names the test that runs in the process with mounts of its
// own.
const mountsHelperEnv = "FUZEVPN_NETCONF_MOUNTS_HELPER"

// inOwnMounts runs the rest of the test in a copy of the test program whose
// mounts are its own. It returns false in the original.
func inOwnMounts(t *testing.T) bool {
	t.Helper()
	if os.Getenv(mountsHelperEnv) == t.Name() {
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			t.Fatal(err)
		}
		return true
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root (mounts of its own)")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(self, "-test.run=^"+t.Name()+"$", "-test.v")
	child.Env = append(os.Environ(), mountsHelperEnv+"="+t.Name())
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}
	out, err := child.CombinedOutput()
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EINVAL) {
		t.Skipf("no private mount namespace: %v", err)
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(string(out), "--- SKIP") {
		t.Skipf("%s", out)
	}
	return false
}

// Only the name asked for is looked up, whatever the search list of the
// network: a wildcard in that domain answers for a name its server refused,
// and adds its own IPv6 address to a name that only has an IPv4 one.
func TestLookupIgnoresTheSearchList(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	configuration := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(configuration, []byte("search corp.example\nnameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(configuration, "/etc/resolv.conf", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("/etc/resolv.conf cannot be replaced here: %v", err)
	}
	wildcard := []netip.Addr{netip.MustParseAddr("198.51.100.9"), netip.MustParseAddr("2001:db8:bad::9")}
	network := func(answer dnsReply) *fakeDNS {
		return startFakeDNS(t, func(q dnsQuestion) dnsReply {
			if strings.HasSuffix(q.name, ".corp.example.") {
				return dnsReply{addrs: wildcard}
			}
			return answer
		})
	}
	public := startFakeDNS(t, func(dnsQuestion) dnsReply { return dnsReply{addrs: []netip.Addr{lookupTestV4}} })
	for name, answer := range map[string]dnsReply{
		"the name does not exist": {rcode: 3},
		"the server fails":        {rcode: 2},
		"no IPv6 address":         {addrs: []netip.Addr{lookupTestV4}},
	} {
		server := network(answer)
		stubLookup(t, lookupPace{try: 3 * time.Second, tries: 2, grace: 500 * time.Millisecond}, nil, server, public)
		addrs, err := Resolve(context.Background(), "api.vpn.example", 1)
		if err != nil || !reflect.DeepEqual(addrs, []netip.Addr{lookupTestV4}) {
			t.Errorf("%s: addresses %v, error %v", name, addrs, err)
		}
		if asked := server.questions("api.vpn.example.corp.example."); len(asked) != 0 {
			t.Errorf("%s: the search list was used: %+v", name, asked)
		}
	}
}

// F-44: the next server is asked as soon as the first query to the previous
// one went unanswered, not once that server is given up. A caller with the
// time of four tries (the 8 s of the connectivity probes) reaches the
// fourth server; one server after the other, it reached two.
func TestLookupAsksTheNextServerBeforeGivingUpTheSilentOne(t *testing.T) {
	silent := func() *fakeDNS {
		return startFakeDNS(t, func(dnsQuestion) dnsReply { return dnsReply{silent: true} })
	}
	first, second, third := silent(), silent(), silent()
	fourth := startFakeDNS(t, func(dnsQuestion) dnsReply { return dnsReply{addrs: []netip.Addr{lookupTestV4}} })
	pace := lookupPace{try: 500 * time.Millisecond, tries: 2, grace: 50 * time.Millisecond}
	stubLookup(t, pace, nil, first, second, third, fourth)
	ctx, cancel := context.WithTimeout(context.Background(), 4*pace.try)
	defer cancel()
	started := time.Now()
	addrs, err := lookupMarked(ctx, "far.example.", 1, everyAddress)
	if err != nil || !reflect.DeepEqual(addrs, []netip.Addr{lookupTestV4}) {
		t.Fatalf("addresses %v, error %v after %v", addrs, err, time.Since(started))
	}
	// The second server was asked while the first one still had a try left.
	if asked := second.firstQuery(); asked.IsZero() || asked.Sub(started) >= 2*pace.try {
		t.Fatalf("second server asked after %v, want about %v", asked.Sub(started), pace.try)
	}
	// And not before the first query to the first server went unanswered.
	if asked := second.firstQuery(); asked.Sub(first.firstQuery()) < pace.try/2 {
		t.Fatalf("second server asked %v after the first one, want about %v", asked.Sub(first.firstQuery()), pace.try)
	}
}

// F-45: once the DNS manager has put the DNS servers of the VPN in place,
// the marked resolver does not take them for those of the network. Its
// sockets leave by the physical interface: the query would go in clear to
// whoever holds that address there.
func TestNameserversLeaveOutTheDNSOfTheVPN(t *testing.T) {
	vpn := netip.MustParseAddr("10.64.0.1")
	missing := filepath.Join(t.TempDir(), "missing")

	// File mode: resolv.conf now names the VPN, the servers of the network
	// are in the configuration saved before.
	d := testDNS(t, "nameserver 192.168.1.1\nnameserver 192.168.1.2\n", &fakeResolved{})
	if err := d.Apply("fuzevpn-wg", []netip.Addr{vpn}); err != nil {
		t.Fatal(err)
	}
	if d.Mode() != "file" {
		t.Fatalf("mode %q: this test needs the file mode", d.Mode())
	}
	if written, _ := os.ReadFile(d.path()); !strings.Contains(string(written), "nameserver 10.64.0.1") {
		t.Fatalf("resolv.conf does not name the VPN: this test proves nothing\n%s", written)
	}
	tunnelDNS.Lock()
	servers, backup := tunnelDNS.servers, tunnelDNS.backup
	tunnelDNS.Unlock()
	if !reflect.DeepEqual(servers, []netip.Addr{vpn}) || backup != d.backupPath() {
		t.Fatalf("the resolver was told %v and %q", servers, backup)
	}
	want := []string{"192.168.1.1:53", "192.168.1.2:53"}
	if got := nameserversFrom(d.path(), missing, backup, servers); !reflect.DeepEqual(got, want) {
		t.Fatalf("servers = %v, want those of the network %v", got, want)
	}
	// A file left by a previous run, whose saved configuration this run
	// does not know: never the servers it names.
	if got := nameserversFrom(d.path(), missing, "", nil); len(got) != 0 {
		t.Fatalf("servers = %v from a resolv.conf FuzeVPN wrote", got)
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	tunnelDNS.Lock()
	servers, backup = tunnelDNS.servers, tunnelDNS.backup
	tunnelDNS.Unlock()
	if len(servers) != 0 || backup != "" {
		t.Fatalf("after the tunnel the resolver still leaves out %v (%q)", servers, backup)
	}
	if got := nameserversFrom(d.path(), missing, backup, servers); !reflect.DeepEqual(got, want) {
		t.Fatalf("servers = %v after the tunnel, want %v", got, want)
	}

	// The saved configuration was a link to the stub of resolved: its
	// upstream file is read, relative to the directory of resolv.conf.
	dir := t.TempDir()
	generated := writeResolvConf(t, dir, "resolv.conf", generatedHeader+" while the VPN is connected.\nnameserver 10.64.0.1\n")
	writeResolvConf(t, dir, "stub-resolv.conf", "nameserver 127.0.0.53\n")
	upstream := writeResolvConf(t, dir, "upstream.conf", "nameserver 192.168.7.1\n")
	saved, err := json.Marshal(resolvBackup{Symlink: "stub-resolv.conf"})
	if err != nil {
		t.Fatal(err)
	}
	backup = writeResolvConf(t, dir, "backup.json", string(saved))
	if got := nameserversFrom(generated, upstream, backup, []netip.Addr{vpn}); !reflect.DeepEqual(got, []string{"192.168.7.1:53"}) {
		t.Fatalf("servers = %v behind a saved link to the stub", got)
	}
	// Nothing usable was saved: only the public resolvers are left.
	for _, lost := range []resolvBackup{{Regenerate: true}, {Missing: true}, {Content: []byte(generatedHeader + "\nnameserver 10.64.0.1\n")}} {
		saved, _ := json.Marshal(lost)
		backup := writeResolvConf(t, dir, "lost.json", string(saved))
		if got := nameserversFrom(generated, upstream, backup, []netip.Addr{vpn}); len(got) != 0 {
			t.Fatalf("servers = %v from the backup %+v", got, lost)
		}
	}

	// With resolved, the upstream file lists the servers of every link,
	// those of the tunnel included: they are left out before the list is
	// bounded, so they take the place of no server of the network.
	stub := writeResolvConf(t, dir, "stub.conf", "nameserver 127.0.0.53\n")
	upstream = writeResolvConf(t, dir, "links.conf",
		"nameserver 10.64.0.1\nnameserver ::ffff:10.64.0.1\nnameserver 192.168.1.1\nnameserver 192.168.1.2\nnameserver 192.168.1.3\nnameserver 192.168.1.4\n")
	want = []string{"192.168.1.1:53", "192.168.1.2:53", "192.168.1.3:53"}
	if got := nameserversFrom(stub, upstream, "", []netip.Addr{vpn}); !reflect.DeepEqual(got, want) {
		t.Fatalf("servers = %v, want %v", got, want)
	}
}

// anchorTestServer is a TLS server standing for the API, with the pool that
// verifies its certificate (valid for example.com).
func anchorTestServer(t *testing.T) (address string, roots *x509.CertPool) {
	t.Helper()
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	roots = x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return server.Listener.Addr().String(), roots
}

// interceptingTLSServer is a TLS server that presents a certificate it
// signed itself for name, as whoever intercepts the connection to the API
// can: valid dates, the right name, no authority behind it.
func interceptingTLSServer(t *testing.T, name string) (address string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func stubAnchorRoots(t *testing.T, roots *x509.CertPool) {
	t.Helper()
	saved := anchorRoots
	anchorRoots = roots
	t.Cleanup(func() { anchorRoots = saved })
}

// F-27: the proof that settles the connectivity is a TLS handshake that
// verifies the certificate of the API for its name. A server that presents
// another certificate, as whoever intercepts the connection must, proves
// nothing; neither does a server that only accepts the connection.
func TestAnchorProofNeedsAVerifiedCertificate(t *testing.T) {
	api, roots := anchorTestServer(t)
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	dns := startFakeDNS(t, func(dnsQuestion) dnsReply { return dnsReply{addrs: []netip.Addr{lookupTestV4}} })
	target := api
	var dialed []string
	var mu sync.Mutex
	stubLookup(t, lookupPace{try: time.Second, tries: 2, grace: 50 * time.Millisecond}, func(address string) string {
		mu.Lock()
		defer mu.Unlock()
		dialed = append(dialed, address)
		return target
	}, dns)

	stubAnchorRoots(t, roots)
	proof := func(host string) bool {
		return probeAnchor(context.Background(), currentLookup(), anchorRoots, 1, host)
	}
	if !proof("example.com") {
		t.Fatal("no proof from a server that presents a verified certificate")
	}
	mu.Lock()
	if len(dialed) == 0 || dialed[0] != netip.AddrPortFrom(lookupTestV4, 443).String() {
		t.Fatalf("connections to %v, want the resolved address on port 443", dialed)
	}
	mu.Unlock()
	// The certificate is valid for example.com, not for another name.
	if proof("api.other.example") {
		t.Fatal("proof from a certificate issued for another name")
	}
	// Not signed by an authority this computer trusts: the roots of the
	// system do not know the certificate of the test server, and a server
	// that signed its own for the right name is not known either.
	stubAnchorRoots(t, x509.NewCertPool())
	if proof("example.com") {
		t.Fatal("proof from a certificate no trusted authority signed")
	}
	stubAnchorRoots(t, roots)
	mu.Lock()
	target = interceptingTLSServer(t, "example.com")
	mu.Unlock()
	if proof("example.com") {
		t.Fatal("proof from a certificate the server signed itself")
	}
	// A server that accepts the connection and speaks no TLS.
	mu.Lock()
	target = strings.TrimPrefix(plain.URL, "http://")
	mu.Unlock()
	if proof("example.com") {
		t.Fatal("proof from a server without TLS")
	}
	// No host to authenticate.
	if proof("") {
		t.Fatal("proof without a host")
	}
}

// F-27: the whole probe, against a network that answers the checks of the
// desktops as a sign-in page does. While the API answers over TLS, that
// answer is the network's word against a proof: online. Once the API is
// intercepted or out of reach too, nothing tells such a network from a
// sign-in page; and a network that drops everything is not "offline".
func TestConnectivityProbeTrustsTheAPIOverThePlainChecks(t *testing.T) {
	api, roots := anchorTestServer(t)
	stubAnchorRoots(t, roots)
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://portal.example/login", http.StatusFound)
	}))
	defer portal.Close()
	online := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == portalHost {
			_, _ = w.Write([]byte(portalExpected + "\n"))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer online.Close()
	intercepting := interceptingTLSServer(t, "example.com")
	closed := httptest.NewServer(http.NotFoundHandler())
	nowhere := strings.TrimPrefix(closed.URL, "http://")
	closed.Close()

	dns := startFakeDNS(t, func(dnsQuestion) dnsReply { return dnsReply{addrs: []netip.Addr{lookupTestV4}} })
	stubAnchor(t, func() string { return "example.com" })

	for _, c := range []struct {
		name       string
		plain, tls string
		want       Connectivity
	}{
		{name: "checks held, API answers", plain: strings.TrimPrefix(portal.URL, "http://"), tls: api, want: ConnectivityOnline},
		{name: "checks dropped, API answers", plain: nowhere, tls: api, want: ConnectivityOnline},
		{name: "checks answer, API out of reach", plain: strings.TrimPrefix(online.URL, "http://"), tls: nowhere, want: ConnectivityOnline},
		{name: "checks held, API intercepted", plain: strings.TrimPrefix(portal.URL, "http://"), tls: intercepting, want: ConnectivityCaptivePortal},
		{name: "checks held, API out of reach", plain: strings.TrimPrefix(portal.URL, "http://"), tls: nowhere, want: ConnectivityCaptivePortal},
		{name: "nothing answers", plain: nowhere, tls: nowhere, want: ConnectivityNoAnswer},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubLookup(t, lookupPace{try: time.Second, tries: 2, grace: 50 * time.Millisecond}, func(address string) string {
				if strings.HasSuffix(address, ":443") {
					return c.tls
				}
				return c.plain
			}, dns)
			if got := probeConnectivity(context.Background(), 1, "example.com"); got != c.want {
				t.Fatalf("connectivity = %s, want %s", got, c.want)
			}
			// CaptivePortalSuspected is that verdict, and no probe of its own.
			stubConnectivity(t, false, probeConnectivity)
			if got := CaptivePortalSuspected(context.Background(), 1); got != (c.want == ConnectivityCaptivePortal) {
				t.Fatalf("portal suspected = %v with the connectivity %s", got, c.want)
			}
		})
	}
}

// The decision taken on F-27: with no host to authenticate, as while a
// tunnel is up, the probe sends nothing about the API outside the tunnel,
// neither a DNS query for its name nor a connection to it. The plain checks
// then decide alone: a network that answers them like a sign-in page gets
// that verdict, although the API would have answered.
func TestConnectivityProbeWithoutAnchorLeavesTheAPIAlone(t *testing.T) {
	api, roots := anchorTestServer(t)
	stubAnchorRoots(t, roots)
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://portal.example/login", http.StatusFound)
	}))
	defer portal.Close()
	dns := startFakeDNS(t, func(dnsQuestion) dnsReply { return dnsReply{addrs: []netip.Addr{lookupTestV4}} })
	var secure atomic.Int32
	stubLookup(t, lookupPace{try: time.Second, tries: 2, grace: 50 * time.Millisecond}, func(address string) string {
		if strings.HasSuffix(address, ":443") {
			secure.Add(1)
			return api
		}
		return strings.TrimPrefix(portal.URL, "http://")
	}, dns)
	bounded, release := context.WithTimeout(context.Background(), 20*time.Second)
	defer release()

	if got := probeConnectivity(bounded, 1, ""); got != ConnectivityCaptivePortal {
		t.Fatalf("connectivity without anchor = %s, want what the plain checks say alone", got)
	}
	if asked, dialed := dns.questions("example.com."), secure.Load(); len(asked) != 0 || dialed != 0 {
		t.Fatalf("without anchor: %d DNS queries for the API and %d connections on port 443", len(asked), dialed)
	}
	if len(dns.questions(portalHost+".")) == 0 {
		t.Fatal("the plain checks were not resolved by the test server")
	}
	// The same network with the anchor: the API is asked, and it settles.
	if got := probeConnectivity(bounded, 1, "example.com"); got != ConnectivityOnline {
		t.Fatalf("connectivity with the anchor = %s, want online", got)
	}
	if asked, dialed := dns.questions("example.com."), secure.Load(); len(asked) == 0 || dialed == 0 {
		t.Fatalf("with the anchor: %d DNS queries for the API and %d connections on port 443", len(asked), dialed)
	}
}
