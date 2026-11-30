// SPDX-License-Identifier: MPL-2.0

package firewall

import (
	"net/netip"
	"strings"
	"testing"
)

func basePolicy() Policy {
	return Policy{
		Phase:            PhasePrepared,
		KillSwitch:       true,
		DNSProtection:    true,
		WebRTCProtection: true,
		Mark:             0x6675,
		Endpoints:        []Endpoint{{Addr: netip.MustParseAddr("203.0.113.10"), Port: 51820, Protocol: "udp"}},
		APIAddresses:     []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")},
	}
}

func indexOf(t *testing.T, script, fragment string) int {
	t.Helper()
	i := strings.Index(script, fragment)
	if i < 0 {
		t.Fatalf("missing %q in:\n%s", fragment, script)
	}
	return i
}

// chain returns the body of the named chain.
func chain(t *testing.T, script, name string) string {
	t.Helper()
	start := strings.Index(script, "chain "+name+" {")
	if start < 0 {
		t.Fatalf("missing chain %s in:\n%s", name, script)
	}
	end := strings.Index(script[start:], "\n\t}\n")
	return script[start : start+end]
}

func mustRender(t *testing.T, p Policy) string {
	t.Helper()
	script, err := p.Render()
	if err != nil {
		t.Fatal(err)
	}
	return script
}

func TestKillSwitchPreparedBlocksEverythingElse(t *testing.T) {
	script := mustRender(t, basePolicy())
	indexOf(t, script, "delete table inet fuzevpn")
	output := chain(t, script, "output")
	indexOf(t, output, "meta mark 0x6675 accept")
	endpoint := indexOf(t, output, "ip daddr 203.0.113.10 udp dport 51820 accept")
	api := indexOf(t, output, "ip daddr { 198.51.100.7 } tcp dport 443 accept")
	indexOf(t, output, "ip6 daddr { 2001:db8::7 } tcp dport 443 accept")
	dns := indexOf(t, output, "udp dport { 53, 853 } drop")
	drop := strings.LastIndex(output, "\t\tdrop")
	if !(endpoint < dns && api < dns && dns < drop) {
		t.Fatalf("unexpected rule order:\n%s", output)
	}
	if strings.Contains(output, `oifname "fuzevpn`) {
		t.Fatal("prepared phase must not allow a tunnel interface")
	}
	forward := chain(t, script, "forward")
	if strings.Contains(forward, `oifname "fuzevpn-wg"`) || !strings.HasSuffix(strings.TrimSpace(forward), "drop") {
		t.Fatalf("forwarded traffic must be blocked before the tunnel:\n%s", forward)
	}
}

func TestTunnelPhaseAllowsInterface(t *testing.T) {
	p := basePolicy()
	p.Phase = PhaseTunnel
	p.Interface = "fuzevpn-wg"
	output := chain(t, mustRender(t, p), "output")
	tunnel := indexOf(t, output, `oifname "fuzevpn-wg" accept`)
	dns := indexOf(t, output, "udp dport { 53, 853 } drop")
	if tunnel > dns {
		t.Fatal("DNS through the tunnel must be allowed before the DNS block")
	}
	indexOf(t, output, "ip6 daddr != { fe80::/10, ff00::/8 } drop")
}

func TestTunnelIPv6RemovesIPv6Block(t *testing.T) {
	p := basePolicy()
	p.Phase = PhaseTunnel
	p.Interface = "fuzevpn-wg"
	p.TunnelIPv6 = true
	if strings.Contains(mustRender(t, p), "ip6 daddr != {") {
		t.Fatal("IPv6 must not be blocked when the tunnel carries it")
	}
}

func TestSelectiveProtectionsWithoutKillSwitch(t *testing.T) {
	p := basePolicy()
	p.KillSwitch = false
	script := mustRender(t, p)
	indexOf(t, script, "udp dport { 53, 853 } drop")
	indexOf(t, script, "meta l4proto udp drop")
	if strings.Contains(script, "chain forward") {
		t.Fatal("forward chain only with the kill switch")
	}
	p.DNSProtection = false
	p.WebRTCProtection = false
	script = mustRender(t, p)
	if strings.Contains(script, "dport { 53, 853 } drop") || strings.Contains(script, "meta l4proto udp drop") {
		t.Fatalf("protections should be off:\n%s", script)
	}
}

func TestLocalNetworkOnlyWithExclusion(t *testing.T) {
	p := basePolicy()
	p.AllowLAN = true
	if strings.Contains(chain(t, mustRender(t, p), "output"), "192.168.0.0/16") {
		t.Fatal("LAN must stay blocked without exclusion mode")
	}
	p.Split = SplitExclude
	p.SplitRanges = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("203.0.113.128/25")}
	output := chain(t, mustRender(t, p), "output")
	dns := indexOf(t, output, "udp dport { 53, 853 } drop")
	lan := indexOf(t, output, "192.168.0.0/16")
	if dns > lan {
		t.Fatal("the DNS block must precede the local network exception")
	}
	indexOf(t, output, "ip daddr { 203.0.113.0/24 } accept")
	if strings.Contains(output, "203.0.113.128/25") {
		t.Fatal("covered prefix must be merged")
	}
}

func TestInclusionKillSwitchOnlyBlocksListedRanges(t *testing.T) {
	p := basePolicy()
	p.Split = SplitInclude
	p.SplitRanges = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}
	script := mustRender(t, p)
	for _, name := range []string{"output", "forward"} {
		body := chain(t, script, name)
		indexOf(t, body, "ip daddr { 198.18.0.0/15 } drop")
		if strings.Contains(body, "\t\tdrop\n") || strings.HasSuffix(body, "\t\tdrop") {
			t.Fatalf("inclusion must not block all traffic:\n%s", body)
		}
	}
}

func TestForwardedTrafficUsesTheTunnel(t *testing.T) {
	p := basePolicy()
	p.Phase = PhaseTunnel
	p.Interface = "fuzevpn-wg"
	forward := chain(t, mustRender(t, p), "forward")
	tunnel := indexOf(t, forward, `oifname "fuzevpn-wg" accept`)
	dns := indexOf(t, forward, "udp dport { 53, 853 } drop")
	private := indexOf(t, forward, "ip daddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } accept")
	indexOf(t, forward, `iifname "fuzevpn-*" drop`)
	if !(tunnel < dns && dns < private) {
		t.Fatalf("unexpected order:\n%s", forward)
	}
	p.KillSwitch = false
	if strings.Contains(mustRender(t, p), "chain forward") {
		t.Fatal("forwarded traffic is only filtered by the kill switch")
	}
}

func TestRepliesToIncomingConnectionsAreMarked(t *testing.T) {
	script := mustRender(t, basePolicy())
	indexOf(t, chain(t, script, "prerouting"), `iifname != "fuzevpn-*" fib daddr type local ct direction original ct mark set 0x6675`)
	indexOf(t, chain(t, script, "mark_replies"), "ct mark 0x6675 meta mark set 0x6675")
	input := chain(t, script, "input")
	indexOf(t, input, `iifname "fuzevpn-*" ct state established,related accept`)
	indexOf(t, input, `iifname "fuzevpn-*" drop`)
	if strings.Contains(input, "\t\tdrop\n") {
		t.Fatal("connections to this computer from its networks stay possible")
	}
}

func TestLocalBridgesAreReachable(t *testing.T) {
	p := basePolicy()
	p.LocalBridges = []string{"docker0", "virbr0"}
	output := chain(t, mustRender(t, p), "output")
	bridge := indexOf(t, output, `oifname "docker0" accept`)
	if bridge > indexOf(t, output, "udp dport { 53, 853 } drop") {
		t.Fatal("bridges are local, before the DNS block")
	}
	p.LocalBridges = []string{"fuzevpn-wg"}
	if _, err := p.Render(); err == nil {
		t.Fatal("a tunnel interface is not a local bridge")
	}
}

func TestInvalidValuesRejected(t *testing.T) {
	cases := map[string]func(*Policy){
		"interface injection": func(p *Policy) { p.Phase = PhaseTunnel; p.Interface = `wg0" accept; drop` },
		"foreign interface":   func(p *Policy) { p.Phase = PhaseTunnel; p.Interface = "eth0" },
		"endpoint zone": func(p *Policy) {
			p.Endpoints = []Endpoint{{Addr: netip.MustParseAddr("fe80::1%x"), Port: 51820, Protocol: "udp"}}
		},
		"invalid API address": func(p *Policy) { p.APIAddresses = []netip.Addr{{}} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := basePolicy()
			mutate(&p)
			if _, err := p.Render(); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestNormalizePrefixes(t *testing.T) {
	got := NormalizePrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.1.2.3/16"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("10.0.0.0/8"),
	})
	if len(got) != 2 || got[0].String() != "10.0.0.0/8" || got[1].String() != "2001:db8::/32" {
		t.Fatalf("got %v", got)
	}
}
