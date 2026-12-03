// SPDX-License-Identifier: MPL-2.0

package firewall

import (
	"net/netip"
	"os"
	"os/exec"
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

// markingRule is the rule marking a connection opened from outside: only a
// unicast packet of the connection itself is a candidate, and it carries the
// mark during the strict reverse path check only, so that the source is
// looked up as the replies will be routed.
const markingRule = "meta mark 0x0 meta pkttype host ct state new,established ct direction original " +
	"ct mark != 0x6675 fib daddr type local " +
	"meta mark set 0x6675 fib saddr . mark . iif oif exists ct mark set 0x6675 meta mark set 0x0"

// resetRule clears the provisional mark of a packet that failed the check.
const resetRule = "ct mark != 0x6675 meta mark 0x6675 meta mark set 0x0"

func TestRepliesToIncomingConnectionsAreMarked(t *testing.T) {
	script := mustRender(t, basePolicy())
	prerouting := chain(t, script, "prerouting")
	indexOf(t, prerouting, "ct mark 0x6675 meta mark set 0x6675")
	indexOf(t, prerouting, markingRule)
	indexOf(t, chain(t, script, "mark_replies"), "ct mark 0x6675 meta mark set 0x6675")
	input := chain(t, script, "input")
	indexOf(t, input, `iifname "fuzevpn-*" ct state established,related accept`)
	indexOf(t, input, `iifname "fuzevpn-*" drop`)
	if strings.Contains(input, "\t\tdrop\n") {
		t.Fatal("connections to this computer from its networks stay possible")
	}
}

// A container, a virtual machine or a local process can forge the source of
// a request; its replies must not be marked to leave outside the tunnel.
func TestReplyMarkingExcludesLocalInterfaces(t *testing.T) {
	for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
		p := basePolicy()
		p.Phase = phase
		p.Interface = "fuzevpn-wg"
		p.LocalBridges = []string{"docker0", "virbr0"}
		prerouting := chain(t, mustRender(t, p), "prerouting")
		// Packets of connections already marked keep their mark first,
		// whatever their interface: the replies of a container behind a
		// published port arrive by its bridge.
		established := indexOf(t, prerouting, "ct mark 0x6675 meta mark set 0x6675")
		marking := indexOf(t, prerouting, markingRule)
		for _, name := range []string{"lo", "fuzevpn-*", "docker0", "virbr0"} {
			exclusion := indexOf(t, prerouting, `iifname "`+name+`" return`)
			if !(established < exclusion && exclusion < marking) {
				t.Fatalf("%s: %s must be excluded before the marking:\n%s", phase, name, prerouting)
			}
		}
		if strings.Contains(prerouting, "iifname !=") {
			t.Fatalf("%s: the old marking of every interface but the tunnel remains:\n%s", phase, prerouting)
		}
	}
}

// connectionMarking returns the only rule of the prerouting chain that sets
// the connection mark.
func connectionMarking(t *testing.T, prerouting string) string {
	t.Helper()
	var marking []string
	for _, line := range strings.Split(prerouting, "\n") {
		if strings.Contains(line, "ct mark set") {
			marking = append(marking, strings.TrimSpace(line))
		}
	}
	if len(marking) != 1 {
		t.Fatalf("connections must only be marked by the checked rule, got %q", marking)
	}
	return marking[0]
}

func TestReplyMarkingRequiresStrictReversePath(t *testing.T) {
	p := basePolicy()
	p.LocalBridges = []string{"docker0"}
	prerouting := chain(t, mustRender(t, p), "prerouting")
	// The only rule setting the connection mark does so after the check.
	rule := connectionMarking(t, prerouting)
	if rule != markingRule {
		t.Fatalf("connections must only be marked by the checked rule, got %q", rule)
	}
	set := strings.Index(rule, "meta mark set 0x6675")
	check := strings.Index(rule, "fib saddr . mark . iif oif exists")
	connection := strings.Index(rule, "ct mark set 0x6675")
	if !(set < check && check < connection) {
		t.Fatalf("the route back must be looked up with the mark, before marking the connection: %s", rule)
	}
	if !strings.HasPrefix(rule, "meta mark 0x0 ") {
		t.Fatalf("a packet marked by other software must not be a candidate: %s", rule)
	}
	// A failed check must not leave the provisional mark on the packet.
	reset := indexOf(t, prerouting, resetRule)
	if reset < indexOf(t, prerouting, markingRule) || !strings.HasSuffix(prerouting, resetRule) {
		t.Fatalf("the reset must follow the marking and end the chain:\n%s", prerouting)
	}
}

// fib accepts a looped back packet whatever its source: the local copy of a
// broadcast datagram forged by a process of this computer arrives by the
// physical interface with a looped back packet type, never host. An ICMP
// error belongs to the connection it quotes while its own source is
// another address, which may pass the check. Neither may mark a connection.
func TestReplyMarkingOnlyForUnicastPacketsOfTheConnection(t *testing.T) {
	for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
		p := basePolicy()
		p.Phase = phase
		p.Interface = "fuzevpn-wg"
		p.LocalBridges = []string{"docker0"}
		rule := connectionMarking(t, chain(t, mustRender(t, p), "prerouting"))
		set := strings.Index(rule, "meta mark set 0x6675")
		for _, guard := range []string{"meta pkttype host", "ct state new,established", "ct direction original"} {
			if i := strings.Index(rule, guard); i < 0 || i > set {
				t.Fatalf("%s: %q must restrict the candidates before the check: %s", phase, guard, rule)
			}
		}
		if strings.Contains(rule, "related") {
			t.Fatalf("%s: a related packet must not mark a connection: %s", phase, rule)
		}
	}
}

// Only the connection keeps the mark: the first packet leaves the chain
// unmarked. CNI portmap and kube-proxy masquerade packets carrying the mark
// bits 0x2000 or 0x4000, both set in 0x6675, which would hide the client
// address from the service behind a published port.
func TestReplyMarkingLeavesTheFirstPacketUnmarked(t *testing.T) {
	rule := connectionMarking(t, chain(t, mustRender(t, basePolicy()), "prerouting"))
	if !strings.HasSuffix(rule, " ct mark set 0x6675 meta mark set 0x0") {
		t.Fatalf("the provisional mark must be removed once the connection is marked: %s", rule)
	}
}

func TestWithoutReplyMarking(t *testing.T) {
	p := basePolicy()
	p.WithoutReplyMarking = true
	script := mustRender(t, p)
	if strings.Contains(script, "chain prerouting") || strings.Contains(script, "chain mark_replies") {
		t.Fatalf("marking chains must be omitted:\n%s", script)
	}
	// The daemon's own marked packets still leave.
	indexOf(t, chain(t, script, "output"), "meta mark 0x6675 accept")
}

// TestRenderedPoliciesAcceptedByKernel loads rendered policies with the nft
// of this system. Apply silently falls back to a policy without reply
// marking when nft refuses the script, so a construct unknown to nft or to
// the kernel would disable the marking without failing. The policies are
// only loaded in a new, empty network namespace (unshare -n): never in the
// network of the computer running the test. Needs root, nft and unshare.
func TestRenderedPoliciesAcceptedByKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	nft := ""
	for _, candidate := range []string{"nft", "/usr/sbin/nft", "/sbin/nft"} {
		if path, err := exec.LookPath(candidate); err == nil {
			nft = path
			break
		}
	}
	unshare, err := exec.LookPath("unshare")
	if nft == "" || err != nil {
		t.Skip("needs nft and unshare")
	}
	if err := exec.Command(unshare, "-n", "true").Run(); err != nil {
		t.Skipf("cannot create a network namespace: %v", err)
	}
	tunnel := func(p *Policy) { p.Phase = PhaseTunnel; p.Interface = "fuzevpn-wg" }
	cases := map[string]func(*Policy){
		"prepared": func(p *Policy) {},
		"tunnel":   tunnel,
		"tunnel bridges IPv6": func(p *Policy) {
			tunnel(p)
			p.TunnelIPv6 = true
			p.LocalBridges = []string{"docker0", "virbr0"}
		},
		"exclusion": func(p *Policy) {
			tunnel(p)
			p.Split = SplitExclude
			p.AllowLAN = true
			p.SplitRanges = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8:1::/48")}
		},
		"inclusion without kill switch": func(p *Policy) {
			tunnel(p)
			p.KillSwitch = false
			p.Split = SplitInclude
			p.SplitRanges = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := basePolicy()
			mutate(&p)
			script := mustRender(t, p)
			cmd := exec.Command(unshare, "-n", nft, "-f", "-")
			cmd.Stdin = strings.NewReader(script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("nft refused the policy: %v\n%s\n%s", err, out, script)
			}
		})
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
