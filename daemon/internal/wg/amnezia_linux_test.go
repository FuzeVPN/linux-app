// SPDX-License-Identifier: MPL-2.0

package wg

import (
	"net/netip"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// The version announced to the clients (system.hello) is the module linked
// into the service.
func TestAmneziaVersionIsTheLinkedModule(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build information")
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/amnezia-vpn/amneziawg-go/v3" {
			if dep.Replace != nil {
				t.Fatalf("amneziawg-go replaced by %s", dep.Replace.Path)
			}
			if dep.Version != "v"+AmneziaVersion {
				t.Fatalf("linked amneziawg-go %s, announced %s", dep.Version, AmneziaVersion)
			}
			return
		}
	}
	t.Fatal("amneziawg-go not linked")
}

func amneziaTestConfig(t *testing.T) Config {
	t.Helper()
	private, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	params := &AmneziaParams{
		S:              [4]uint16{16, 16, 16, 16},
		H:              [4]string{"1", "2", "3", "4"},
		RandomTrailers: true,
	}
	params.HeaderProtectionKey[0] = 0xab
	return Config{
		PrivateKey:          private,
		PeerPublicKey:       peer.PublicKey(),
		Endpoint:            netip.MustParseAddrPort("192.0.2.10:51821"),
		Addresses:           []netip.Prefix{netip.MustParsePrefix("10.240.0.2/32")},
		AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		Mark:                0x6675,
		PersistentKeepalive: 25 * time.Second,
		MTU:                 1280,
		Amnezia:             params,
	}
}

// The engine receives the parameters under the names of its UAPI, the
// switches as booleans and the header protection key in hex, with the mark
// that keeps its transport outside the tunnel.
func TestAmneziaUAPI(t *testing.T) {
	cfg := amneziaTestConfig(t)
	got := amneziaUAPI(cfg)
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	want := []string{
		"private_key=" + hexKey(cfg.PrivateKey),
		"fwmark=26229",
		"s1=16", "s2=16", "s3=16", "s4=16",
		"h1=1", "h2=2", "h3=3", "h4=4",
		"header_protection_key=ab" + strings.Repeat("00", 31),
		"random_trailers=true",
		"disable_cookies=false",
		"replace_peers=true",
		"public_key=" + hexKey(cfg.PeerPublicKey),
		"endpoint=192.0.2.10:51821",
		"persistent_keepalive_interval=25",
		"replace_allowed_ips=true",
		"allowed_ip=0.0.0.0/0",
	}
	if len(lines) != len(want) {
		t.Fatalf("UAPI:\n%s", got)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("line %d = %q, want %q", i, lines[i], want[i])
		}
	}
}

func TestAmneziaConfigValidation(t *testing.T) {
	if err := amneziaTestConfig(t).validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"no key":         func(c *Config) { c.Amnezia.HeaderProtectionKey = [32]byte{} },
		"empty header":   func(c *Config) { c.Amnezia.H[2] = "" },
		"line in header": func(c *Config) { c.Amnezia.H[0] = "1\nprivate_key=00" },
		"small MTU":      func(c *Config) { c.MTU = 1000 },
		"large MTU":      func(c *Config) { c.MTU = 9000 },
	} {
		cfg := amneziaTestConfig(t)
		params := *cfg.Amnezia
		cfg.Amnezia = &params
		change(&cfg)
		if cfg.validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	plain := amneziaTestConfig(t)
	plain.Amnezia, plain.MTU = nil, 0
	if err := plain.validate(); err != nil || plain.mtu() != DefaultMTU {
		t.Fatalf("WireGuard configuration: %v, MTU %d", err, plain.mtu())
	}
}
