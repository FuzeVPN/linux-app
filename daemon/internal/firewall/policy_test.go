// SPDX-License-Identifier: MPL-2.0

package firewall

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// bridges returns local bridges of these names, without subnets.
func bridges(names ...string) []Bridge {
	result := make([]Bridge, len(names))
	for i, name := range names {
		result[i] = Bridge{Name: name}
	}
	return result
}

func basePolicy() Policy {
	return Policy{
		Phase:            PhasePrepared,
		KillSwitch:       true,
		DNSProtection:    true,
		WebRTCProtection: true,
		Mark:             0x6675,
		Endpoints:        []Endpoint{{Addr: netip.MustParseAddr("203.0.113.10"), Port: 51820, Protocol: "udp"}},
		EndpointsMarked:  true,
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

// dnsBlock is the DNS block of the kill switch and DNS protection.
const dnsBlock = "\t\tudp dport { 53, 853 } drop"

// lines returns the rules of a chain body, without indentation.
func lines(body string) []string {
	var rules []string
	for _, line := range strings.Split(body, "\n") {
		rules = append(rules, strings.TrimSpace(line))
	}
	return rules
}

// hasRule reports whether body holds exactly this rule.
func hasRule(body, rule string) bool {
	for _, line := range lines(body) {
		if line == rule {
			return true
		}
	}
	return false
}

func TestKillSwitchPreparedBlocksEverythingElse(t *testing.T) {
	script := mustRender(t, basePolicy())
	indexOf(t, script, "delete table inet fuzevpn")
	output := chain(t, script, "output")
	indexOf(t, output, "meta mark 0x6675 accept")
	api := indexOf(t, output, "ip daddr { 198.51.100.7 } tcp dport 443 accept")
	indexOf(t, output, "ip6 daddr { 2001:db8::7 } tcp dport 443 accept")
	dns := indexOf(t, output, dnsBlock)
	drop := strings.LastIndex(output, "\t\tdrop")
	if !(api < dns && dns < drop) || !strings.HasSuffix(output, "\t\tdrop") {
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
	dns := indexOf(t, output, dnsBlock)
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
	if strings.Contains(chain(t, mustRender(t, p), "output"), "192.168.0.0/16, 224.0.0.0/24") {
		t.Fatal("LAN must stay blocked without exclusion mode")
	}
	p.Split = SplitExclude
	p.SplitRanges = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("203.0.113.128/25")}
	output := chain(t, mustRender(t, p), "output")
	dns := indexOf(t, output, "udp dport { 53, 853 } drop")
	lan := indexOf(t, output, "192.168.0.0/16, 224.0.0.0/24")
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
	// chain() returns the body without the newline of its last rule: look
	// at every rule, the last one included.
	if hasRule(input, "drop") {
		t.Fatalf("connections to this computer from its networks stay possible:\n%s", input)
	}
}

// A container, a virtual machine or a local process can forge the source of
// a request; its replies must not be marked to leave outside the tunnel.
func TestReplyMarkingExcludesLocalInterfaces(t *testing.T) {
	for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
		p := basePolicy()
		p.Phase = phase
		p.Interface = "fuzevpn-wg"
		p.LocalBridges = bridges("docker0", "virbr0")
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
	p.LocalBridges = bridges("docker0")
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
		p.LocalBridges = bridges("docker0")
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

// TCP packets crossing the tunnel must fit in 1280 bytes: the maximum
// segment size of the SYN and SYN-ACK packets is lowered, in both
// directions, for every tunnel interface, whatever the options, and only
// when it is larger. The clamp is already there before the protection is
// promoted: the routes send traffic into a new tunnel first.
func TestTunnelMSSClamp(t *testing.T) {
	clamp := func(direction, family string, mss int) string {
		return fmt.Sprintf(`%s "fuzevpn-*" meta nfproto %s tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d`,
			direction, family, mss, mss)
	}
	if TunnelMSS4+20+20 != 1280 || TunnelMSS6+40+20 != 1280 {
		t.Fatalf("MSS %d and %d do not fit a 1280-byte packet", TunnelMSS4, TunnelMSS6)
	}
	for _, iface := range []string{"", "fuzevpn-wg", "fuzevpn-ovpn"} {
		for _, options := range []string{"killswitch", "none"} {
			p := basePolicy()
			if iface != "" {
				p.Phase = PhaseTunnel
				p.Interface = iface
			}
			if options == "none" {
				p.KillSwitch, p.DNSProtection, p.WebRTCProtection = false, false, false
			}
			script := mustRender(t, p)
			in := chain(t, script, "tunnel_mss_in")
			out := chain(t, script, "tunnel_mss_out")
			want := map[string]string{
				"type filter hook prerouting priority -150; policy accept;":  in,
				"type filter hook postrouting priority -150; policy accept;": out,
				clamp("iifname", "ipv4", 1240):                               in,
				clamp("iifname", "ipv6", 1220):                               in,
				clamp("oifname", "ipv4", 1240):                               out,
				clamp("oifname", "ipv6", 1220):                               out,
			}
			for rule, body := range want {
				if !hasRule(body, rule) {
					t.Errorf("%s, %s: missing %q in:\n%s", iface, options, rule, body)
				}
			}
			// Two rules per chain, each guarded by the comparison that keeps
			// a smaller value whatever the kernel does with "set" alone.
			for _, body := range []string{in, out} {
				rules := lines(body)[2:]
				if len(rules) != 2 {
					t.Errorf("%s, %s: %d rules, want 2:\n%s", iface, options, len(rules), body)
				}
				for _, rule := range rules {
					guard := strings.Index(rule, "tcp option maxseg size > ")
					set := strings.Index(rule, "tcp option maxseg size set ")
					if guard < 0 || set < guard || !strings.Contains(rule, "tcp flags & (syn | rst) == syn") {
						t.Errorf("%s, %s: unguarded clamp %q", iface, options, rule)
					}
				}
			}
		}
	}

	// A policy installed without it keeps everything else.
	p := basePolicy()
	p.Phase = PhaseTunnel
	p.Interface = "fuzevpn-wg"
	p.WithoutMSSClamp = true
	script := mustRender(t, p)
	if strings.Contains(script, "maxseg") || strings.Contains(script, "tunnel_mss") {
		t.Fatalf("MSS clamped when left out:\n%s", script)
	}
	indexOf(t, chain(t, script, "output"), `oifname "fuzevpn-wg" accept`)
}

// combination is one rendered policy of policyCombinations.
type combination struct {
	name   string
	policy Policy
}

// policyCombinations returns every combination of the options the engine
// renders: phase, kill switch, DNS and WebRTC protections (which only change
// the policy without the kill switch), split mode, IPv6 in the tunnel (tunnel
// phase only, as the engine sets it), reply marking, and four sets of the
// values the engine adds (bridges, tunnel addresses, VPN DNS servers, time
// daemons, a policy without a mark).
func policyCombinations() []combination {
	type variant struct {
		name  string
		apply func(*Policy)
	}
	protections := []variant{
		{"killswitch", func(p *Policy) {}},
		{"none", func(p *Policy) { p.KillSwitch, p.DNSProtection, p.WebRTCProtection = false, false, false }},
		{"dns", func(p *Policy) { p.KillSwitch, p.DNSProtection, p.WebRTCProtection = false, true, false }},
		{"webrtc", func(p *Policy) { p.KillSwitch, p.DNSProtection, p.WebRTCProtection = false, false, true }},
		{"dns+webrtc", func(p *Policy) { p.KillSwitch = false }},
	}
	splits := []variant{
		{"off", func(p *Policy) {}},
		{"exclude", func(p *Policy) {
			p.Split = SplitExclude
			p.SplitRanges = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8:1::/48")}
		}},
		{"exclude+lan", func(p *Policy) {
			p.Split = SplitExclude
			p.AllowLAN = true
			p.SplitRanges = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
		}},
		{"include", func(p *Policy) {
			p.Split = SplitInclude
			p.SplitRanges = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("2001:db8:2::/48")}
		}},
	}
	extras := []variant{
		{"plain", func(p *Policy) {}},
		{"full", func(p *Policy) {
			p.LocalBridges = bridges("docker0", "Br.0", "br0.10", "lxd@x")
			p.LocalBridges[0].Prefixes = []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16"), netip.MustParsePrefix("fd00:17::/64"), netip.MustParsePrefix("fe80::/64")}
			p.DHCPClientUIDs = []uint32{998, 101}
			p.TunnelAddresses = []netip.Addr{netip.MustParseAddr("10.66.0.5"), netip.MustParseAddr("fd00:66::5"), netip.MustParseAddr("fe80::5")}
			p.TunnelDNS = []netip.Addr{netip.MustParseAddr("10.64.0.1"), netip.MustParseAddr("10.64.0.2"), netip.MustParseAddr("fd00:64::1")}
			p.TimeDaemonUIDs = []uint32{107, 105, 107}
		}},
		{"ipv4 values", func(p *Policy) {
			p.LocalBridges = bridges("virbr0")
			p.TunnelAddresses = []netip.Addr{netip.MustParseAddr("10.66.0.5")}
			p.TunnelDNS = []netip.Addr{netip.MustParseAddr("10.64.0.1")}
			p.TimeDaemonUIDs = []uint32{0, 105}
			p.APIAddresses = []netip.Addr{netip.MustParseAddr("::ffff:198.51.100.8")}
		}},
		{"unmarked", func(p *Policy) {
			p.Mark = 0
			p.TunnelDNS = []netip.Addr{netip.MustParseAddr("fd00:64::1")}
			p.TimeDaemonUIDs = []uint32{0}
			p.Endpoints = []Endpoint{
				{Addr: netip.MustParseAddr("2001:db8::10"), Port: 1194, Protocol: "tcp"},
				{Addr: netip.MustParseAddr("::ffff:203.0.113.11"), Port: 53, Protocol: "udp"},
			}
		}},
		{"stealth", func(p *Policy) {
			p.StealthPort = 40123
			p.StealthReplies = []StealthReply{{
				Source: netip.MustParseAddr("192.0.2.1"),
				Entry:  netip.MustParseAddrPort("203.0.113.11:443"),
			}}
			p.Endpoints = nil
			p.TunnelDNS = []netip.Addr{netip.MustParseAddr("10.64.0.1")}
		}},
		{"openvpn", func(p *Policy) {
			p.EndpointsMarked = false
			p.TunnelDNS = []netip.Addr{netip.MustParseAddr("10.64.0.1")}
			p.Endpoints = []Endpoint{
				{Addr: netip.MustParseAddr("203.0.113.12"), Port: 853, Protocol: "udp"},
				{Addr: netip.MustParseAddr("2001:db8::12"), Port: 443, Protocol: "tcp"},
			}
		}},
	}
	var result []combination
	for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
		for _, protection := range protections {
			for _, split := range splits {
				for _, ipv6 := range []bool{false, true} {
					if ipv6 && phase != PhaseTunnel {
						continue
					}
					for _, withoutMarking := range []bool{false, true} {
						for _, extra := range extras {
							p := basePolicy()
							p.Phase = phase
							if phase == PhaseTunnel {
								p.Interface = "fuzevpn-wg"
							}
							p.TunnelIPv6 = ipv6
							p.WithoutReplyMarking = withoutMarking
							protection.apply(&p)
							split.apply(&p)
							extra.apply(&p)
							name := fmt.Sprintf("%s/%s/%s/ipv6=%t/nomarking=%t/%s",
								phase, protection.name, split.name, ipv6, withoutMarking, extra.name)
							result = append(result, combination{name, p})
						}
					}
				}
			}
		}
	}
	return result
}

// ruleIndex returns the position of the first rule of rules equal to rule,
// or -1.
func ruleIndex(rules []string, rule string) int {
	for i, r := range rules {
		if r == rule {
			return i
		}
	}
	return -1
}

// rulePrefixIndex returns the position of the first rule starting with
// prefix, or -1.
func rulePrefixIndex(rules []string, prefix string) int {
	for i, r := range rules {
		if strings.HasPrefix(r, prefix) {
			return i
		}
	}
	return -1
}

// TestOutputOrderInEveryCombination checks the documented order of the
// output chain, and the other chains, in every rendered combination.
func TestOutputOrderInEveryCombination(t *testing.T) {
	for _, c := range policyCombinations() {
		p := c.policy
		script := mustRender(t, p)
		rules := lines(chain(t, script, "output"))[2:] // after the chain header
		fail := func(format string, args ...any) {
			t.Helper()
			t.Fatalf("%s: "+format+"\n%s", append(append([]any{c.name}, args...), script)...)
		}
		if p.StealthPort != 0 && p.Mark != 0 {
			if rules[0] != fmt.Sprintf(`oifname "lo" udp dport %d meta mark != 0x%x drop`, p.StealthPort, p.Mark) {
				fail("the port of the stealth engine must be guarded before loopback")
			}
			rules = rules[1:]
		}
		if rules[0] != `oifname "lo" accept` {
			fail("loopback must come first")
		}
		mark := ruleIndex(rules, "meta mark 0x6675 accept")
		if p.Mark != 0 && mark != 1 {
			fail("the daemon's own packets must follow loopback")
		}
		clients := `oifname != "fuzevpn-*" meta skuid { ` + joinUIDs(p.DHCPClientUIDs) + ` } `
		dhcp := ruleIndex(rules, clients+"ip daddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 255.255.255.255/32 } udp sport 68 udp dport 67 accept")
		dhcp6 := ruleIndex(rules, clients+"ip6 daddr { fe80::/10, ff02::1:2/128 } udp sport 546 udp dport 547 accept")
		nd := rulePrefixIndex(rules, "icmpv6 type { nd-router-solicit")
		if dhcp < 1 || dhcp6 < dhcp || nd < dhcp6 {
			fail("DHCP and neighbour discovery missing or out of order")
		}
		if rulePrefixIndex(rules, "udp sport 68") >= 0 || rulePrefixIndex(rules, "udp sport 546") >= 0 {
			fail("DHCP must not be accepted towards any destination")
		}
		dns := ruleIndex(rules, "udp dport { 53, 853 } drop")
		if (p.KillSwitch || p.DNSProtection) != (dns >= 0) || dns >= 0 && dns < nd {
			fail("DNS block missing or before DHCP and neighbour discovery")
		}
		// The API exception also starts with "meta skuid {": look for the
		// NTP rule itself.
		ntp := -1
		for i, rule := range rules {
			if strings.HasPrefix(rule, "meta skuid {") && strings.HasSuffix(rule, " udp dport 123 accept") {
				ntp = i
				break
			}
		}
		if uids := p.timeDaemonUIDs(); (p.Phase == PhasePrepared && uids != "") != (ntp >= 0) {
			fail("time daemons only before the tunnel, and only with accounts other than root")
		} else if ntp >= 0 && (ntp < nd || dns >= 0 && ntp > dns) {
			fail("time daemons out of order")
		}
		for _, e := range p.Endpoints {
			endpoint := rulePrefixIndex(rules, fmt.Sprintf("%s daddr %s ", family(e.Addr), e.Addr.Unmap()))
			if (p.Mark == 0 || !p.EndpointsMarked) != (endpoint >= 0) || endpoint >= 0 && endpoint < dns {
				fail("the endpoint exception is only for a transport not entirely marked, after the DNS block")
			}
		}
		tunnel := ruleIndex(rules, `oifname "fuzevpn-wg" accept`)
		restriction := ruleIndex(rules, `oifname != "fuzevpn-wg" udp dport { 53, 853 } drop`)
		if p.Phase == PhaseTunnel {
			if restriction < 1 || tunnel < restriction || tunnel > dhcp {
				fail("the DNS restriction of the tunnel must precede the tunnel and every exception")
			}
		} else if tunnel >= 0 || restriction >= 0 {
			fail("no tunnel before the tunnel phase")
		}
		// The end of the chain is what blocks, in both phases: the rules
		// above only accept, or drop DNS.
		end := len(rules) - 1
		everything := ruleIndex(rules, "drop")
		udp := ruleIndex(rules, "meta l4proto udp drop")
		ipv6 := ruleIndex(rules, "ip6 daddr != { fe80::/10, ff00::/8 } drop")
		listed4 := ruleIndex(rules, "ip daddr { 198.18.0.0/15 } drop")
		listed6 := ruleIndex(rules, "ip6 daddr { 2001:db8:2::/48 } drop")
		if p.Split == SplitInclude {
			// Only the listed ranges belong to the VPN.
			if everything >= 0 || udp >= 0 || ipv6 >= 0 {
				fail("inclusion must not block the traffic outside the listed ranges")
			}
			if p.KillSwitch && (listed4 != end-1 || listed6 != end) || !p.KillSwitch && (listed4 >= 0 || listed6 >= 0) {
				fail("the listed ranges must end the chain, dropped, with the kill switch and only with it")
			}
		} else {
			if listed4 >= 0 || listed6 >= 0 {
				fail("ranges dropped outside inclusion")
			}
			blocking := end + 1 // position of the first rule of the end
			switch {
			case p.KillSwitch:
				if everything != end || udp >= 0 {
					fail("the kill switch must end the chain by dropping everything")
				}
				blocking = end
			case p.WebRTCProtection:
				if udp != end || everything >= 0 {
					fail("without the kill switch, WebRTC protection must end the chain by dropping UDP, and nothing else")
				}
				blocking = end
			default:
				if everything >= 0 || udp >= 0 {
					fail("traffic dropped without the kill switch or WebRTC protection")
				}
			}
			// Whatever the kill switch: an IPv4-only tunnel cannot carry
			// IPv6, which must not leave beside it.
			if (ipv6 >= 0) != !p.TunnelIPv6 {
				fail("IPv6 must be blocked outside the tunnel if and only if the tunnel carries none")
			}
			if ipv6 >= 0 && ipv6 != blocking-1 {
				fail("the IPv6 block must come after every exception, right before the end of the chain")
			}
			// No exception may follow the block: the split tunnel and the
			// local network are accepted above it.
			excluded := ruleIndex(rules, "ip daddr { 203.0.113.0/24 } accept")
			if (p.Split == SplitExclude) != (excluded >= 0) {
				fail("the excluded ranges are accepted in exclusion mode only")
			}
		}
		if strings.Contains(script, "chain forward {") != p.KillSwitch {
			fail("forwarded traffic is filtered with the kill switch and only with it")
		}
		if p.KillSwitch {
			forward := lines(chain(t, script, "forward"))[2:]
			last := forward[len(forward)-1]
			if p.Split == SplitInclude {
				if ruleIndex(forward, "drop") >= 0 || last != "ip6 daddr { 2001:db8:2::/48 } drop" ||
					ruleIndex(forward, "ip daddr { 198.18.0.0/15 } drop") != len(forward)-2 {
					fail("forwarded traffic: inclusion must drop the listed ranges and nothing else")
				}
			} else if last != "drop" || ruleIndex(forward, "drop") != len(forward)-1 {
				fail("the kill switch must end the forward chain by dropping everything")
			}
		}
		if hasRule(chain(t, script, "input"), "drop") {
			fail("the input chain must not refuse every connection")
		}
		hasMarking := strings.Contains(script, "chain prerouting {")
		if hasMarking == (p.WithoutReplyMarking || p.Mark == 0) {
			fail("reply marking present without a mark or when disabled")
		}
		v4, v6 := p.tunnelAddresses()
		guarded := strings.Contains(script, "chain tunnel_addresses {")
		if guarded != (len(v4)+len(v6) > 0) {
			fail("the tunnel addresses chain must follow the tunnel addresses")
		}
		if guarded != (p.Phase == PhaseTunnel && len(p.TunnelAddresses) > 0) {
			fail("the tunnel addresses are only protected in the tunnel phase")
		}
		if strings.Contains(script, "table arp fuzevpn {") != (len(v4) > 0) {
			fail("the arp table must follow the IPv4 addresses of the tunnel")
		}
		if !strings.Contains(script, "table arp fuzevpn\ndelete table arp fuzevpn\n") {
			fail("the arp table of a previous policy must be removed")
		}
		clamped := strings.Contains(script, "chain tunnel_mss_in {") && strings.Contains(script, "chain tunnel_mss_out {")
		if !clamped || strings.Count(script, "tcp option maxseg size set") != 4 {
			fail("the MSS is clamped in both directions and both families, whatever the phase and the options")
		}
	}
}

// TestRenderedPoliciesAcceptedByKernel loads every rendered combination with
// the nft of this system. Apply silently falls back to a policy without
// reply marking, the arp table or the MSS clamping when nft refuses the
// script, so a construct unknown to nft or to the kernel in one of them
// would disable it without failing; any other error makes the protection
// impossible to apply. The policies are only
// loaded in a new, empty network namespace (unshare -n): never in the
// network of the computer running the test. Needs root, nft and unshare.
//
// With FUZEVPN_NFT_IN_PLACE=1 (the installation test of each distribution,
// in a container that has a network namespace of its own but may not create
// another one), each policy is only checked in the current namespace with
// nft -c: the kernel validates the whole transaction, then discards it.
// Nothing is skipped in that mode: without root or nft, the test fails.
func TestRenderedPoliciesAcceptedByKernel(t *testing.T) {
	inPlace := os.Getenv(nftInPlace) == "1"
	skip := t.Skip
	if inPlace {
		skip = t.Fatal
	}
	if os.Geteuid() != 0 {
		skip("needs root")
	}
	nft := systemNft()
	if nft == "" {
		skip("needs nft")
	}
	command := []string{nft, "-c", "-f", "-"}
	if !inPlace {
		unshare, err := exec.LookPath("unshare")
		if err != nil {
			t.Skip("needs unshare")
		}
		if err := exec.Command(unshare, "-n", "true").Run(); err != nil {
			t.Skipf("cannot create a network namespace: %v", err)
		}
		command = []string{unshare, "-n", nft, "-f", "-"}
	}
	// Identical scripts are loaded once.
	seen := map[string]bool{}
	for _, c := range policyCombinations() {
		script := mustRender(t, c.policy)
		if seen[script] {
			continue
		}
		seen[script] = true
		cmd := exec.Command(command[0], command[1:]...)
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: nft refused the policy: %v\n%s\n%s", c.name, err, out, script)
		}
	}
	if inPlace {
		t.Logf("%d distinct policies checked (nft -c) in the current network namespace", len(seen))
	} else {
		t.Logf("%d distinct policies loaded", len(seen))
	}
}

// nftInPlace names the variable that makes TestRenderedPoliciesAcceptedByKernel
// check the policies in its own network namespace (nft -c) and fail instead
// of skipping.
const nftInPlace = "FUZEVPN_NFT_IN_PLACE"

// systemNft returns the nft of this system, or "" without one.
func systemNft() string {
	for _, candidate := range []string{"nft", "/usr/sbin/nft", "/sbin/nft"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	return ""
}

// TestKernelCheckInPlace runs TestRenderedPoliciesAcceptedByKernel again,
// in place, as the installation test does. Without root or nft it must
// fail, not skip: an installation test that lost either would otherwise
// pass without checking anything. As root with nft it must check every
// policy; nft -c commits nothing to the namespace it runs in.
func TestKernelCheckInPlace(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run", "^TestRenderedPoliciesAcceptedByKernel$", "-test.v")
	cmd.Env = append(os.Environ(), nftInPlace+"=1")
	out, err := cmd.CombinedOutput()
	missing := ""
	switch {
	case os.Geteuid() != 0:
		missing = "needs root"
	case systemNft() == "":
		missing = "needs nft"
	}
	if missing != "" {
		if err == nil || !strings.Contains(string(out), "--- FAIL: TestRenderedPoliciesAcceptedByKernel") ||
			!strings.Contains(string(out), missing) {
			t.Fatalf("in place: %v, want a failure (%s), not a skip\n%s", err, missing, out)
		}
		return
	}
	if err != nil || !strings.Contains(string(out), "--- PASS: TestRenderedPoliciesAcceptedByKernel") ||
		!strings.Contains(string(out), "policies checked (nft -c)") {
		t.Fatalf("in place as root: %v, want every policy checked\n%s", err, out)
	}
}

// F-72: the chain tunnel_addresses only sees IP. Linux answers on every
// interface the ARP request for any of its addresses, so a host of the
// local network would find the IPv4 address of the tunnel by ARP: a table
// of the arp family drops what names one, on input as the target and on
// output as the sender, in the tunnel phase only.
func TestTunnelAddressesAreHiddenFromARP(t *testing.T) {
	p := basePolicy()
	p.Phase = PhaseTunnel
	p.Interface = "fuzevpn-wg"
	p.TunnelAddresses = []netip.Addr{
		netip.MustParseAddr("10.66.0.5"), netip.MustParseAddr("fd00:66::5"),
		netip.MustParseAddr("fe80::5"), netip.MustParseAddr("::ffff:10.66.0.6"),
	}
	script := mustRender(t, p)
	// The arp table of the previous policy goes in the same transaction,
	// after the inet table, which blocks traffic.
	replaced := indexOf(t, script, "table arp fuzevpn\ndelete table arp fuzevpn\n")
	table := indexOf(t, script, "table arp fuzevpn {")
	if !(indexOf(t, script, "table inet fuzevpn {") < replaced && replaced < table) {
		t.Fatalf("order of the tables:\n%s", script)
	}
	arp := script[table:]
	const ethernet = "arp htype 1 arp hlen 6 arp plen 4 "
	input := chain(t, arp, "input")
	indexOf(t, input, "type filter hook input priority 0; policy accept;")
	output := chain(t, arp, "output")
	indexOf(t, output, "type filter hook output priority 0; policy accept;")
	for _, address := range []string{"0x0a420005", "0x0a420006"} {
		// The target address of an ARP packet is at byte 24 (bit 192), the
		// sender address at byte 14 (bit 112).
		indexOf(t, input, ethernet+"@nh,192,32 "+address+" drop")
		indexOf(t, output, ethernet+"@nh,112,32 "+address+" drop")
	}
	if strings.Contains(input, "@nh,112,") || strings.Contains(output, "@nh,192,") {
		t.Fatalf("sender and target mixed up:\n%s", arp)
	}
	if n := strings.Count(arp, " drop\n"); n != 4 {
		t.Fatalf("%d rules in the arp table, want two per IPv4 address and none for IPv6:\n%s", n, arp)
	}

	// IPv6 has no ARP, and nothing is hidden before the tunnel exists: the
	// table is only removed.
	for name, change := range map[string]func(*Policy){
		"IPv6 only":      func(p *Policy) { p.TunnelAddresses = []netip.Addr{netip.MustParseAddr("fd00:66::5")} },
		"prepared phase": func(p *Policy) { p.Phase = PhasePrepared },
	} {
		q := p
		change(&q)
		script := mustRender(t, q)
		indexOf(t, script, "table arp fuzevpn\ndelete table arp fuzevpn\n")
		if strings.Contains(script, "table arp fuzevpn {") {
			t.Errorf("%s: arp table rendered:\n%s", name, script)
		}
	}
	// A kernel without the arp family refuses any mention of it.
	p.WithoutARP = true
	script = mustRender(t, p)
	if strings.Contains(script, "arp") {
		t.Fatalf("policy without ARP still names it:\n%s", script)
	}
	chain(t, script, "tunnel_addresses")
}

func TestLocalBridgesAreReachable(t *testing.T) {
	p := basePolicy()
	p.LocalBridges = bridges("docker0", "virbr0")
	output := chain(t, mustRender(t, p), "output")
	bridge := indexOf(t, output, `oifname "docker0" ip daddr { `)
	if bridge > indexOf(t, output, "udp dport { 53, 853 } drop") {
		t.Fatal("bridges are local, before the DNS block")
	}
	p.LocalBridges = bridges("fuzevpn-wg")
	if _, err := p.Render(); err == nil {
		t.Fatal("a tunnel interface is not a local bridge")
	}
}

// Linux accepts bridge names nft can still quote safely (capitals, dots,
// "@"): such a bridge must not make the protection impossible to apply.
func TestSafeBridgeName(t *testing.T) {
	for name, want := range map[string]bool{
		"docker0":          true,
		"br-0123456789ab":  true,
		"Br.0":             true,
		"br0.10":           true,
		"lxd@x":            true,
		"":                 false,
		"br0123456789abcd": false, // 16 characters
		"br*":              false,
		`br"0`:             false,
		`br\0`:             false,
		"br 0":             false,
		"brü":              false,
		"fuzevpn-wg":       false,
		"FuzeVPN-x":        false,
	} {
		if got := SafeBridgeName(name); got != want {
			t.Errorf("SafeBridgeName(%q) = %t, want %t", name, got, want)
		}
	}
	p := basePolicy()
	p.Phase = PhaseTunnel
	p.Interface = "fuzevpn-wg"
	p.LocalBridges = bridges("Br.0", "lxd@x")
	script := mustRender(t, p)
	indexOf(t, chain(t, script, "output"), `oifname "Br.0" ip daddr { `)
	indexOf(t, chain(t, script, "prerouting"), `iifname "lxd@x" return`)
}

// A host of the local network must not reach the addresses of the tunnel
// (CVE-2019-14899): it could find them, reach the services bound to them,
// and the marking would send the replies outside the tunnel.
func TestTunnelAddressesOnlyReachableThroughTheTunnel(t *testing.T) {
	p := basePolicy()
	p.Phase = PhaseTunnel
	p.Interface = "fuzevpn-wg"
	p.TunnelAddresses = []netip.Addr{
		netip.MustParseAddr("10.66.0.5"), netip.MustParseAddr("fd00:66::5"),
		netip.MustParseAddr("fe80::5"), netip.MustParseAddr("::ffff:10.66.0.6"),
	}
	script := mustRender(t, p)
	guard := chain(t, script, "tunnel_addresses")
	indexOf(t, guard, "type filter hook prerouting priority -300; policy accept;")
	lo := indexOf(t, guard, `iifname "lo" return`)
	tunnel := indexOf(t, guard, `iifname "fuzevpn-*" return`)
	drop4 := indexOf(t, guard, "ip daddr { 10.66.0.5, 10.66.0.6 } drop")
	drop6 := indexOf(t, guard, "ip6 daddr { fd00:66::5 } drop")
	if !(lo < drop4 && tunnel < drop4 && drop4 < drop6) {
		t.Fatalf("only loopback and the tunnel may reach the tunnel addresses:\n%s", guard)
	}
	if strings.Contains(guard, "fe80::5") {
		t.Fatalf("a link-local address is only accepted on its own interface:\n%s", guard)
	}
	// The tunnel addresses chain runs before the marking, which never
	// marks a connection to them either.
	if indexOf(t, script, "chain tunnel_addresses {") > indexOf(t, script, "chain prerouting {") {
		t.Fatal("the tunnel addresses must be guarded before connection tracking and marking")
	}
	prerouting := chain(t, script, "prerouting")
	if indexOf(t, prerouting, "ip daddr { 10.66.0.5, 10.66.0.6 } return") > indexOf(t, prerouting, markingRule) ||
		indexOf(t, prerouting, "ip6 daddr { fd00:66::5 } return") > indexOf(t, prerouting, markingRule) {
		t.Fatalf("connections to the tunnel addresses must not be marked:\n%s", prerouting)
	}
	// The guard needs no fib: it stays without reply marking.
	p.WithoutReplyMarking = true
	chain(t, mustRender(t, p), "tunnel_addresses")
	// Before the tunnel exists, there is nothing to guard.
	p.Phase = PhasePrepared
	if strings.Contains(mustRender(t, p), "tunnel_addresses") {
		t.Fatal("tunnel addresses are only guarded in the tunnel phase")
	}
}

// Once the tunnel exists, DNS only goes to the VPN servers through the
// tunnel whatever the options: systemd-resolved would otherwise send queries
// to the resolvers of the physical network for the domains it announces.
func TestTunnelDNSOnlyToTheVPNServers(t *testing.T) {
	p := basePolicy()
	p.Phase = PhaseTunnel
	p.Interface = "fuzevpn-wg"
	p.KillSwitch, p.DNSProtection, p.WebRTCProtection = false, false, false
	p.TunnelDNS = []netip.Addr{netip.MustParseAddr("10.64.0.2"), netip.MustParseAddr("10.64.0.1"), netip.MustParseAddr("fd00:64::1")}
	output := chain(t, mustRender(t, p), "output")
	lo := indexOf(t, output, `oifname "lo" accept`)
	tunnel := indexOf(t, output, `oifname "fuzevpn-wg" accept`)
	for _, rule := range []string{
		`oifname != "fuzevpn-wg" udp dport { 53, 853 } drop`,
		`oifname != "fuzevpn-wg" tcp dport { 53, 853 } drop`,
		"ip daddr != { 10.64.0.1, 10.64.0.2 } udp dport { 53, 853 } drop",
		"ip daddr != { 10.64.0.1, 10.64.0.2 } tcp dport { 53, 853 } drop",
		"ip6 daddr != { fd00:64::1 } udp dport { 53, 853 } drop",
		"ip6 daddr != { fd00:64::1 } tcp dport { 53, 853 } drop",
		`oifname != "fuzevpn-wg" udp dport { 5353, 5355 } drop`,
		`oifname != "fuzevpn-wg" tcp dport 5355 drop`,
	} {
		if i := indexOf(t, output, rule); !(lo < i && i < tunnel) {
			t.Fatalf("%q must follow loopback (the resolved stub) and precede the tunnel:\n%s", rule, output)
		}
	}
	// Without a VPN DNS server of a family, no DNS server of that family.
	p.TunnelDNS = []netip.Addr{netip.MustParseAddr("10.64.0.1")}
	output = chain(t, mustRender(t, p), "output")
	indexOf(t, output, "meta nfproto ipv6 udp dport { 53, 853 } drop")
	indexOf(t, output, "meta nfproto ipv6 tcp dport { 53, 853 } drop")
	// Local name discovery stays possible when local network access is
	// allowed; DNS still does not.
	p.Split = SplitExclude
	p.AllowLAN = true
	output = chain(t, mustRender(t, p), "output")
	if strings.Contains(output, "5353") || strings.Contains(output, "5355") {
		t.Fatalf("mDNS and LLMNR belong to the allowed local network:\n%s", output)
	}
	indexOf(t, output, `oifname != "fuzevpn-wg" udp dport { 53, 853 } drop`)
	// Before the tunnel, the options decide.
	p.Phase = PhasePrepared
	if output := chain(t, mustRender(t, p), "output"); strings.Contains(output, "dport { 53") || strings.Contains(output, "5353") {
		t.Fatalf("no DNS rule before the tunnel without the protections:\n%s", output)
	}
}

// Before the tunnel exists, the time daemons alone may reach NTP and NTS-KE
// servers: the handshake and the TLS certificates depend on the clock.
func TestTimeDaemonsSynchronizeBeforeTheTunnel(t *testing.T) {
	p := basePolicy()
	p.TimeDaemonUIDs = []uint32{107, 0, 105, 107}
	output := chain(t, mustRender(t, p), "output")
	ntp := indexOf(t, output, "meta skuid { 105, 107 } udp dport 123 accept")
	nts := indexOf(t, output, "meta skuid { 105, 107 } tcp dport 4460 accept")
	if dns := indexOf(t, output, dnsBlock); ntp > dns || nts > dns {
		t.Fatalf("the time daemons must precede the blocks:\n%s", output)
	}
	for _, rule := range lines(output) {
		if (strings.Contains(rule, "dport 123") || strings.Contains(rule, "dport 4460")) && !strings.HasPrefix(rule, "meta skuid {") {
			t.Fatalf("NTP must be limited to the time daemons: %q", rule)
		}
	}
	// Root is never a time daemon: no exception for every root process.
	p.TimeDaemonUIDs = []uint32{0}
	if strings.Contains(mustRender(t, p), "dport 123") {
		t.Fatal("root must not get the NTP exception")
	}
	// The tunnel carries the time daemons' traffic.
	p.TimeDaemonUIDs = []uint32{105}
	p.Phase = PhaseTunnel
	p.Interface = "fuzevpn-wg"
	if strings.Contains(mustRender(t, p), "dport 123") {
		t.Fatal("the NTP exception is only needed before the tunnel")
	}
}

// DHCP clients only talk to broadcast and the local server: a process able
// to bind the DHCP client ports must not reach any address past the kill
// switch.
func TestDHCPOnlyTowardsLocalServers(t *testing.T) {
	output := chain(t, mustRender(t, basePolicy()), "output")
	indexOf(t, output, "oifname != \"fuzevpn-*\" meta skuid { 0 } ip daddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 255.255.255.255/32 } udp sport 68 udp dport 67 accept")
	indexOf(t, output, "oifname != \"fuzevpn-*\" meta skuid { 0 } ip6 daddr { fe80::/10, ff02::1:2/128 } udp sport 546 udp dport 547 accept")
	for _, rule := range lines(output) {
		if strings.HasPrefix(rule, "udp sport 68") || strings.HasPrefix(rule, "udp sport 546") {
			t.Fatalf("DHCP accepted towards any destination: %q", rule)
		}
	}
}

// The transport of the tunnel is marked: the address and port of the server
// must not be an exception for every process, and above all not before the
// DNS block when the server listens on port 53.
func TestEndpointOnlyThroughTheMarkedTransport(t *testing.T) {
	p := basePolicy()
	p.Endpoints = []Endpoint{{Addr: netip.MustParseAddr("192.0.2.53"), Port: 53, Protocol: "udp"}}
	for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
		p.Phase = phase
		p.Interface = "fuzevpn-wg"
		output := chain(t, mustRender(t, p), "output")
		if strings.Contains(output, "192.0.2.53") {
			t.Fatalf("%s: the marked transport needs no address exception:\n%s", phase, output)
		}
		indexOf(t, output, "meta mark 0x6675 accept")
	}
	// Without a mark, or for a transport whose packets do not all carry it
	// (OpenVPN with data channel offload), the exception remains, after the
	// DNS block and, in the tunnel phase, after the DNS restriction.
	for _, unmarked := range []func(*Policy){
		func(p *Policy) { p.Mark = 0 },
		func(p *Policy) { p.EndpointsMarked = false },
	} {
		for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
			q := p
			q.Phase = phase
			unmarked(&q)
			output := chain(t, mustRender(t, q), "output")
			exception := indexOf(t, output, "ip daddr 192.0.2.53 udp dport 53 accept")
			if exception < indexOf(t, output, dnsBlock) {
				t.Fatalf("%s: the DNS block must precede the endpoint exception:\n%s", phase, output)
			}
			if phase == PhaseTunnel && exception < indexOf(t, output, `oifname != "fuzevpn-wg" udp dport { 53, 853 } drop`) {
				t.Fatalf("the DNS restriction of the tunnel must precede the endpoint exception:\n%s", output)
			}
		}
	}
}

// Only marked packets, those of WireGuard, reach the loopback port of the
// Stealth engine: the rule precedes the acceptance of loopback, and exists
// only with the engine.
func TestStealthPortOnlyForMarkedPackets(t *testing.T) {
	const guard = `oifname "lo" udp dport 40123 meta mark != 0x6675 drop`
	p := basePolicy()
	p.StealthPort = 40123
	for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
		q := p
		q.Phase = phase
		q.Interface = "fuzevpn-wg"
		output := chain(t, mustRender(t, q), "output")
		if !hasRule(output, guard) || indexOf(t, output, guard) > indexOf(t, output, `oifname "lo" accept`) {
			t.Fatalf("%s: the stealth port must be guarded before loopback:\n%s", phase, output)
		}
	}
	for _, without := range []func(*Policy){
		func(p *Policy) { p.StealthPort = 0 },
		func(p *Policy) { p.Mark = 0 },
	} {
		q := p
		without(&q)
		if output := chain(t, mustRender(t, q), "output"); strings.Contains(output, "udp dport 40123") {
			t.Fatalf("stealth port guarded without the engine or the mark:\n%s", output)
		}
	}
}

// Guard the precise selectors of the reverse paths before exceptions
// (even the root API exception to the same address). The guard stays
// when the kill switch is off and the local Stealth port is gone.
func TestStealthReplyGuard(t *testing.T) {
	p := basePolicy()
	p.KillSwitch = false
	p.Endpoints = nil
	p.Split = SplitExclude
	p.SplitRanges = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	p.StealthReplies = []StealthReply{
		{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddrPort("198.51.100.7:443")},
		{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddrPort("198.51.100.7:8000")},
	}
	for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
		q := p
		q.Phase = phase
		if phase == PhaseTunnel {
			q.Interface = "fuzevpn-wg"
		}
		output := chain(t, mustRender(t, q), "output")
		for _, s := range q.StealthReplies {
			rule := fmt.Sprintf("ip saddr %s ip daddr %s tcp dport %d drop", s.Source, s.Entry.Addr(), s.Entry.Port())
			if phase == PhaseTunnel {
				rule = `oifname != "fuzevpn-wg" ` + rule
			}
			pos := indexOf(t, output, rule)
			if !hasRule(output, rule) || pos < indexOf(t, output, "meta mark 0x6675 accept") ||
				pos > indexOf(t, output, "meta skuid { 0 } ip daddr") {
				t.Fatalf("%s: wrong guard or rule order:\n%s", phase, output)
			}
		}
		q.StealthReplies = nil
		if strings.Contains(mustRender(t, q), "ip saddr 192.0.2.") {
			t.Fatal("stale guard after removing the reverse paths")
		}
	}
}

func TestStealthReplyValidation(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddrPort("198.51.100.7:443")
	p := basePolicy()
	for _, s := range []StealthReply{
		{}, {a, netip.AddrPort{}}, {a, netip.AddrPortFrom(b.Addr(), 0)},
		{b.Addr(), b}, {a, netip.MustParseAddrPort("[2001:db8::1]:443")},
		{netip.MustParseAddr("::ffff:192.0.2.1"), b}, {netip.IPv4Unspecified(), b},
		{a, netip.MustParseAddrPort("224.0.0.1:443")},
	} {
		p.StealthReplies = []StealthReply{s}
		if _, err := p.Render(); err == nil {
			t.Errorf("accepted invalid tuple %v", s)
		}
	}
	p.StealthReplies = []StealthReply{{a, b}}
	p.Mark = 0
	if _, err := p.Render(); err == nil {
		t.Fatal("accepted reverse paths without a transport mark")
	}
}

// The documented order of the output chain: loopback, the daemon's own
// packets, DHCP and neighbour discovery, then the DNS block.
func TestOutputChainOrder(t *testing.T) {
	p := basePolicy()
	p.LocalBridges = bridges("docker0")
	output := chain(t, mustRender(t, p), "output")
	order := []int{
		indexOf(t, output, `oifname "lo" accept`),
		indexOf(t, output, "meta mark 0x6675 accept"),
		indexOf(t, output, `oifname "docker0" ip daddr { `),
		indexOf(t, output, "udp sport 68 udp dport 67 accept"),
		indexOf(t, output, "udp sport 546 udp dport 547 accept"),
		indexOf(t, output, "icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept"),
		indexOf(t, output, dnsBlock),
		strings.LastIndex(output, "\t\tdrop"),
	}
	for i := 1; i < len(order); i++ {
		if order[i-1] >= order[i] {
			t.Fatalf("rule %d out of order:\n%s", i, output)
		}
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
		"bridge wildcard":     func(p *Policy) { p.LocalBridges = bridges("br*") },
		"bridge injection":    func(p *Policy) { p.LocalBridges = bridges(`br" accept`) },
		"tunnel address zone": func(p *Policy) {
			p.TunnelAddresses = []netip.Addr{netip.MustParseAddr("fe80::1%x")}
		},
		"invalid VPN DNS server": func(p *Policy) { p.TunnelDNS = []netip.Addr{{}} },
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

// F-02: a local bridge is never accepted by its name alone. A route may send
// any destination through it (a virtual machine acting as the router of
// this computer, a bridge read before its physical port was attached): only
// its private subnets and the link scope are accepted.
func TestLocalBridgesOnlyReachTheirSubnets(t *testing.T) {
	for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
		p := basePolicy()
		p.Phase = phase
		p.Interface = "fuzevpn-wg"
		p.LocalBridges = []Bridge{
			{Name: "docker0", Prefixes: []netip.Prefix{
				netip.MustParsePrefix("172.17.0.1/16"), netip.MustParsePrefix("fd00:17::/64"), netip.MustParsePrefix("fe80::/64")}},
			{Name: "virbr1"},
		}
		output := chain(t, mustRender(t, p), "output")
		first := indexOf(t, output, `oifname "docker0" ip daddr { 172.17.0.0/16, 224.0.0.0/24, 255.255.255.255/32 } accept`)
		indexOf(t, output, `oifname "docker0" ip6 daddr { fd00:17::/64, fe80::/10, ff02::/16 } accept`)
		indexOf(t, output, `oifname "virbr1" ip daddr { 224.0.0.0/24, 255.255.255.255/32 } accept`)
		indexOf(t, output, `oifname "virbr1" ip6 daddr { fe80::/10, ff02::/16 } accept`)
		if first > indexOf(t, output, "udp dport { 53, 853 } drop") {
			t.Fatalf("%s: the subnets of the bridges come before the DNS block", phase)
		}
		for _, rule := range lines(output) {
			if rule == `oifname "docker0" accept` || rule == `oifname "virbr1" accept` {
				t.Fatalf("%s: bridge accepted whatever the destination: %q", phase, rule)
			}
		}
	}
	for name, prefix := range map[string]netip.Prefix{
		"default": netip.MustParsePrefix("0.0.0.0/0"),
		"invalid": {},
	} {
		p := basePolicy()
		p.LocalBridges = []Bridge{{Name: "docker0", Prefixes: []netip.Prefix{prefix}}}
		if _, err := p.Render(); err == nil {
			t.Fatalf("%s bridge subnet accepted", name)
		}
	}
}

// F-11: where unprivileged processes may bind port 68 or 546, the DHCP
// exception must not let any of them exchange UDP with private hosts past
// the kill switch, nor through a tunnel interface.
func TestDHCPOnlyForItsClients(t *testing.T) {
	for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
		p := basePolicy()
		p.Phase = phase
		p.Interface = "fuzevpn-wg"
		p.DHCPClientUIDs = []uint32{998, 101, 0, 998}
		output := chain(t, mustRender(t, p), "output")
		indexOf(t, output, `oifname != "fuzevpn-*" meta skuid { 0, 101, 998 } ip daddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 255.255.255.255/32 } udp sport 68 udp dport 67 accept`)
		indexOf(t, output, `oifname != "fuzevpn-*" meta skuid { 0, 101, 998 } ip6 daddr { fe80::/10, ff02::1:2/128 } udp sport 546 udp dport 547 accept`)
		for _, rule := range lines(output) {
			if !strings.Contains(rule, "udp sport 68") && !strings.Contains(rule, "udp sport 546") {
				continue
			}
			if !strings.HasPrefix(rule, `oifname != "fuzevpn-*" meta skuid { `) {
				t.Fatalf("%s: DHCP accepted for any account or interface: %q", phase, rule)
			}
		}
	}
	p := basePolicy()
	p.DHCPClientUIDs = []uint32{^uint32(0)}
	if _, err := p.Render(); err == nil {
		t.Fatal("the overflow account accepted as a DHCP client")
	}
}
