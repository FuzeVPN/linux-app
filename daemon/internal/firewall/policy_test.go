// SPDX-License-Identifier: MPL-2.0

package firewall

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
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

func tunnelPolicy() Policy {
	p := basePolicy()
	p.Phase = PhaseTunnel
	p.Interface = "fuzevpn-wg"
	p.TunnelAddresses = []netip.Addr{netip.MustParseAddr("10.66.0.5")}
	return p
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
	indexOf(t, chain(t, script, "mark_incoming"), markingRule)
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
		marking := indexOf(t, prerouting, "goto mark_incoming")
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

// connectionMarking returns the only rule that sets the connection mark of
// received packets.
func connectionMarking(t *testing.T, script string) string {
	t.Helper()
	replies := chain(t, script, "mark_replies")
	var marking []string
	for _, line := range strings.Split(script, "\n") {
		if strings.Contains(line, "ct mark set") && !strings.Contains(replies, line) {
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
	script := mustRender(t, p)
	incoming := chain(t, script, "mark_incoming")
	// The only rule setting the connection mark does so after the check.
	rule := connectionMarking(t, script)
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
	reset := indexOf(t, incoming, resetRule)
	if reset < indexOf(t, incoming, markingRule) || !strings.HasSuffix(incoming, resetRule) {
		t.Fatalf("the reset must follow the marking and end the chain:\n%s", incoming)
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
		rule := connectionMarking(t, mustRender(t, p))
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
	rule := connectionMarking(t, mustRender(t, basePolicy()))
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
// renders: phase, kill switch, DNS and WebRTC protections, split mode, IPv6
// in the tunnel (tunnel phase only, as the engine sets it), reply marking,
// and sets of the values the engine adds (bridges, open connections, tunnel
// addresses, VPN DNS servers, time daemons, a shared connection, the servers
// of a tunnel being replaced, a policy without a mark).
func policyCombinations() []combination {
	type variant struct {
		name  string
		apply func(*Policy)
	}
	var protections []variant
	for _, killSwitch := range []bool{true, false} {
		for _, dns := range []bool{true, false} {
			for _, webRTC := range []bool{true, false} {
				protections = append(protections, variant{
					fmt.Sprintf("killswitch=%t,dns=%t,webrtc=%t", killSwitch, dns, webRTC),
					func(p *Policy) { p.KillSwitch, p.DNSProtection, p.WebRTCProtection = killSwitch, dns, webRTC },
				})
			}
		}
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
			p.UplinkBridges = []UplinkBridge{{"br0", "02:00:00:00:00:01"}}
			p.OpenFlows = testFlows
			p.DHCPClientUIDs = []uint32{998, 101}
			p.TunnelAddresses = []netip.Addr{netip.MustParseAddr("10.66.0.5"), netip.MustParseAddr("fd00:66::5"), netip.MustParseAddr("fe80::5")}
			p.TunnelDNS = []netip.Addr{netip.MustParseAddr("10.64.0.1"), netip.MustParseAddr("10.64.0.2"), netip.MustParseAddr("fd00:64::1")}
			p.TimeDaemonUIDs = []uint32{107, 105, 107}
		}},
		{"ipv4 values", func(p *Policy) {
			p.LocalBridges = bridges("virbr0")
			p.OpenFlows.UDPKnown = true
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
		{"stealth, open connections not readable", func(p *Policy) {
			p.OpenFlows.UDPUnread = true
			p.StealthPort = 40123
			p.StealthEntries = []netip.AddrPort{netip.MustParseAddrPort("203.0.113.11:443"), netip.MustParseAddrPort("[2001:db8::11]:443")}
			p.ReturnGuard.Sources = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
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
		{"shared connection, tunnel being replaced", func(p *Policy) {
			p.SharedInterfaces = []string{"wlan0", "Ap.1"}
			p.DHCPServerUIDs = []uint32{985, 0}
			p.ReturnGuard = ReturnGuard{
				Sources:      []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")},
				Destinations: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("10.42.0.0/24")},
			}
			p.UnmarkedEndpoints = []Endpoint{
				{Addr: netip.MustParseAddr("203.0.113.13"), Port: 1194, Protocol: "udp"},
				{Addr: netip.MustParseAddr("2001:db8::13"), Port: 1194, Protocol: "udp"},
			}
			p.MarkedEndpoints = []Endpoint{{Addr: netip.MustParseAddr("2001:db8::14"), Port: 51820, Protocol: "udp"}}
			p.APIDirect = true
			p.TunnelAddresses = []netip.Addr{netip.MustParseAddr("10.66.0.5"), netip.MustParseAddr("fd00:66::5")}
			p.TunnelDNS = []netip.Addr{netip.MustParseAddr("10.64.0.1")}
		}},
	}
	var result []combination
	for _, tunnel := range []struct {
		phase Phase
		iface string
		ipv6  bool
	}{
		{PhasePrepared, "", false},
		// The tunnel of the other protocol, until the connection being
		// prepared replaces it.
		{PhasePrepared, "fuzevpn-ovpn", false},
		{PhasePrepared, "fuzevpn-ovpn", true},
		{PhaseTunnel, "fuzevpn-wg", false},
		{PhaseTunnel, "fuzevpn-wg", true},
	} {
		for _, protection := range protections {
			for _, split := range splits {
				for _, withoutMarking := range []bool{false, true} {
					for _, extra := range extras {
						p := basePolicy()
						p.Phase, p.Interface, p.TunnelIPv6 = tunnel.phase, tunnel.iface, tunnel.ipv6
						p.WithoutReplyMarking = withoutMarking
						protection.apply(&p)
						split.apply(&p)
						extra.apply(&p)
						name := fmt.Sprintf("%s/%s/%s/tunnel=%q/ipv6=%t/nomarking=%t/%s",
							tunnel.phase, protection.name, split.name, tunnel.iface, tunnel.ipv6, withoutMarking, extra.name)
						result = append(result, combination{name, p})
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

// testFlows are open connections of each kind and family.
var testFlows = OpenFlows{
	InboundTCP: []Flow{
		{netip.MustParseAddrPort("192.0.2.1:22"), netip.MustParseAddrPort("198.51.100.20:40000")},
		{netip.MustParseAddrPort("[::ffff:192.0.2.1]:22"), netip.MustParseAddrPort("[::ffff:198.51.100.20]:40000")}, // the same
		{netip.MustParseAddrPort("[2001:db8:91::1]:22"), netip.MustParseAddrPort("[2001:db8::20]:40001")},
	},
	OutboundTCP: []Flow{{netip.MustParseAddrPort("192.0.2.1:50000"), netip.MustParseAddrPort("203.0.113.50:443")}},
	OutboundUDP: []Flow{
		{netip.MustParseAddrPort("192.0.2.1:50001"), netip.MustParseAddrPort("203.0.113.50:443")},
		{netip.MustParseAddrPort("192.0.2.1:50002"), netip.MustParseAddrPort("203.0.113.51:3478")},
		{netip.MustParseAddrPort("[2001:db8:91::1]:50003"), netip.MustParseAddrPort("[2001:db8::50]:443")},
	},
	UDPKnown: true,
}

// wantForward is the whole forward chain of p, in order.
func wantForward(p Policy) []string {
	var want []string
	when := func(condition bool, rules ...string) {
		if condition {
			want = append(want, rules...)
		}
	}
	full := len(p.UplinkBridges) > 0
	when(p.Mark != 0, "ct mark 0x6675 accept")
	for _, bridge := range p.LocalBridges {
		when(true, `iifname "`+bridge.Name+`" oifname "`+bridge.Name+`" accept`)
	}
	when(full, `iifname "br0" oifname "br0" ether daddr != 02:00:00:00:00:01 accept`)
	when(p.Interface != "" && !p.TunnelIPv6,
		`oifname "`+p.Interface+`" meta nfproto ipv6 meta l4proto tcp reject with tcp reset`,
		`oifname "`+p.Interface+`" meta nfproto ipv6 reject with icmpv6 type admin-prohibited`)
	when(p.Phase == PhaseTunnel, `oifname "fuzevpn-wg" accept`)
	when(true, `iifname "fuzevpn-*" ct state established,related accept`, `iifname "fuzevpn-*" drop`)
	dns := p.KillSwitch || p.DNSProtection
	when(dns && full,
		`oifname "docker0" ip daddr { 172.17.0.0/16 } accept`,
		`oifname "docker0" ip6 daddr { fd00:17::/64, fe80::/64 } accept`)
	when(dns, "udp dport { 53, 853 } drop", "tcp dport { 53, 853 } drop")
	if !p.KillSwitch {
		return want
	}
	if p.Split == SplitInclude {
		return append(want, "ip daddr { 198.18.0.0/15 } drop", "ip6 daddr { 2001:db8:2::/48 } drop")
	}
	when(p.Split == SplitExclude, "ip daddr { 203.0.113.0/24 } accept")
	when(p.Split == SplitExclude && !p.AllowLAN, "ip6 daddr { 2001:db8:1::/48 } accept")
	when(true,
		"ip daddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } accept",
		"ip6 daddr { fc00::/7, fe80::/10, ff00::/8 } accept",
		"drop")
	return want
}

// wantMarking are the whole chains that mark the connections opened from
// outside, in order.
func wantMarking(p Policy) map[string][]string {
	listed := len(p.OpenFlows.InboundTCP) > 0
	prerouting := []string{"type filter hook prerouting priority -150; policy accept;",
		"ct mark 0x6675 meta mark set 0x6675", `iifname "lo" return`, `iifname "fuzevpn-*" return`}
	for _, bridge := range p.LocalBridges {
		prerouting = append(prerouting, `iifname "`+bridge.Name+`" return`)
	}
	v4, v6 := p.tunnelAddresses()
	if len(v4) > 0 {
		prerouting = append(prerouting, "ip daddr { 10.66.0.5 } return")
	}
	if len(v6) > 0 {
		prerouting = append(prerouting, "ip6 daddr { fd00:66::5 } return")
	}
	if listed {
		prerouting = append(prerouting,
			"ip saddr . tcp sport . ip daddr . tcp dport @outbound_tcp4 return",
			"ip saddr . udp sport . ip daddr . udp dport @outbound_udp4 return",
			"ip6 saddr . udp sport . ip6 daddr . udp dport @outbound_udp6 return")
	}
	prerouting = append(prerouting, "ct status dnat goto mark_incoming")
	if !p.OpenFlows.UDPKnown {
		prerouting = append(prerouting, "meta l4proto udp return")
	}
	if listed {
		prerouting = append(prerouting,
			"ip saddr . tcp sport . ip daddr . tcp dport @inbound_tcp4 goto mark_incoming",
			"ip6 saddr . tcp sport . ip6 daddr . tcp dport @inbound_tcp6 goto mark_incoming")
	}
	replies := []string{"type route hook output priority -150; policy accept;"}
	if listed {
		replies = append(replies,
			`oifname != "lo" ct state new ip daddr . tcp dport . ip saddr . tcp sport @inbound_tcp4 ct mark set 0x6675`,
			`oifname != "lo" ct state new ip6 daddr . tcp dport . ip6 saddr . tcp sport @inbound_tcp6 ct mark set 0x6675`,
			`oifname != "lo" ct state established ct direction reply tcp flags & syn == 0x0 ip daddr . tcp dport . ip saddr . tcp sport @inbound_tcp4 ct mark set 0x6675`,
			`oifname != "lo" ct state established ct direction reply tcp flags & syn == 0x0 ip6 daddr . tcp dport . ip6 saddr . tcp sport @inbound_tcp6 ct mark set 0x6675`,
			// The connections this computer opened itself lose the mark first.
			"ct mark 0x6675 ip daddr . udp dport . ip saddr . udp sport @outbound_udp4 ct mark set 0x0",
			"ct mark 0x6675 ip6 daddr . udp dport . ip6 saddr . udp sport @outbound_udp6 ct mark set 0x0")
	}
	if p.OpenFlows.UDPUnread {
		replies = append(replies, "ct mark 0x6675 meta l4proto udp ct status & dnat != dnat ct mark set 0x0")
	}
	// The answers of the far ends of the transport over IPv6.
	transport := func(carried, assigned uint32) (rules []string) {
		answer := func(a netip.Addr, protocol string, port uint16) {
			if a.Is6() {
				rules = append(rules, fmt.Sprintf(`iifname != "fuzevpn-*" ip6 saddr %s %s sport %d meta mark 0x%x meta mark set 0x%x`,
					a, protocol, port, carried, assigned))
			}
		}
		for _, e := range slices.Concat(p.Endpoints, p.UnmarkedEndpoints, p.MarkedEndpoints) {
			answer(e.Addr, e.Protocol, e.Port)
		}
		for _, e := range p.StealthEntries {
			answer(e.Addr(), "tcp", e.Port())
		}
		return rules
	}
	return map[string][]string{
		"prerouting":    append(prerouting, "tcp flags & (fin | syn | rst | ack) != syn return", "goto mark_incoming"),
		"mark_incoming": {markingRule, resetRule},
		"rpfilter_mark": append([]string{"type filter hook prerouting priority 9; policy accept;",
			"meta nfproto ipv6 ct state new ct direction original ct mark 0x6675 meta mark 0x0 meta mark set 0x6675",
			`iifname != "fuzevpn-*" icmpv6 type nd-neighbor-advert meta mark 0x0 meta mark set 0x6675`},
			transport(0, 0x6675)...),
		"rpfilter_unmark": append([]string{"type filter hook prerouting priority 11; policy accept;",
			"meta nfproto ipv6 ct state new ct direction original ct mark 0x6675 meta mark 0x6675 meta mark set 0x0",
			`iifname != "fuzevpn-*" icmpv6 type nd-neighbor-advert meta mark 0x6675 meta mark set 0x0`},
			transport(0x6675, 0)...),
		"mark_replies": append(replies, "ct mark 0x6675 meta mark set 0x6675"),
	}
}

// The connections given to the policy are declared once each, by family,
// with the remote end first; one that cannot be written is refused.
func TestOpenFlowsAreDeclaredByFamily(t *testing.T) {
	p := basePolicy()
	p.OpenFlows = testFlows
	script := mustRender(t, p)
	for name, want := range map[string]string{
		"inbound_tcp4":  "198.51.100.20 . 40000 . 192.0.2.1 . 22",
		"inbound_tcp6":  "2001:db8::20 . 40001 . 2001:db8:91::1 . 22",
		"outbound_tcp4": "203.0.113.50 . 443 . 192.0.2.1 . 50000",
		"outbound_udp4": "203.0.113.50 . 443 . 192.0.2.1 . 50001, 203.0.113.51 . 3478 . 192.0.2.1 . 50002",
		"outbound_udp6": "2001:db8::50 . 443 . 2001:db8:91::1 . 50003",
	} {
		address := map[byte]string{'4': "ipv4_addr", '6': "ipv6_addr"}[name[len(name)-1]]
		indexOf(t, script, "\tset "+name+" {\n\t\ttype "+address+" . inet_service . "+address+" . inet_service\n\t\telements = { "+want+" }\n\t}\n")
	}
	if strings.Contains(script, "set outbound_tcp6") {
		t.Fatal("empty set declared")
	}
	for name, flow := range map[string]Flow{
		"no address":     {Remote: netip.MustParseAddrPort("203.0.113.50:443")},
		"no port":        {netip.MustParseAddrPort("192.0.2.1:0"), netip.MustParseAddrPort("203.0.113.50:443")},
		"mixed families": {netip.MustParseAddrPort("192.0.2.1:1"), netip.MustParseAddrPort("[2001:db8::50]:443")},
		"zone":           {netip.MustParseAddrPort("[fe80::1%eth0]:1"), netip.MustParseAddrPort("[fe80::2]:443")},
	} {
		p.OpenFlows = OpenFlows{OutboundUDP: []Flow{flow}, UDPKnown: true}
		if _, err := p.Render(); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
	p = basePolicy()
	for _, bridge := range []UplinkBridge{{"br*", "02:00:00:00:00:01"}, {"br0", ""}, {"br0", "02:00:00:00:00:01 accept"}, {"br0", "02-00-00-00-00-01"}} {
		p.UplinkBridges = []UplinkBridge{bridge}
		if _, err := p.Render(); err == nil {
			t.Errorf("uplink bridge %q accepted", bridge)
		}
	}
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
		for _, e := range p.UnmarkedEndpoints {
			exception := fmt.Sprintf("%s daddr %s %s dport %d accept", family(e.Addr), e.Addr, e.Protocol, e.Port)
			if ruleIndex(rules, exception) <= max(dns, nd) {
				fail("the server of a tunnel being replaced must stay reachable, after the DNS block")
			}
		}
		for _, e := range p.MarkedEndpoints {
			if strings.Contains(strings.Join(rules, "\n"), e.Addr.String()) {
				fail("a marked transport needs no exception")
			}
		}
		shared := ruleIndex(rules, `oifname { "wlan0", "Ap.1" } meta skuid { 0, 985 } ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 255.255.255.255/32 } udp sport 67 udp dport 68 accept`)
		if (len(p.SharedInterfaces) > 0) != (shared >= 0) || shared >= 0 && (shared < dhcp || dns >= 0 && shared > dns) {
			fail("the DHCP answers to the clients of a shared connection missing or out of order")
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
		refused := rulePrefixIndex(rules, `oifname "`+p.Interface+`" meta nfproto ipv6 `)
		if (p.Interface != "" && !p.TunnelIPv6) != (refused >= 0) || refused > mark+1 && refused != 1 {
			fail("a tunnel must refuse the IPv6 it does not carry, whatever the phase, before anything else is decided about it")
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
			if (ipv6 >= 0) != (p.Phase == PhasePrepared || !p.TunnelIPv6) {
				fail("IPv6 must be blocked outside the tunnel until the tunnel phase, and as long as the tunnel carries none")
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
		returnGuard := "ip saddr { 192.0.2.1 } drop"
		if len(p.ReturnGuard.Destinations) > 0 {
			returnGuard = "ip saddr { 192.0.2.1, 192.0.2.2 } ip daddr { 10.42.0.0/24, 192.0.2.0/24 } drop"
		}
		if guard := ruleIndex(rules, returnGuard); (len(p.ReturnGuard.Sources) > 0) != (guard >= 0) {
			fail("the way out of a reverse path filter is not guarded")
		} else if guard >= 0 {
			for i, rule := range rules {
				if i > guard && strings.HasSuffix(rule, " accept") {
					fail("the guard refuses what a later rule accepts: %s", rule)
				}
			}
		}
		// The API is reached through the tunnel once it exists, unless the
		// routes of that tunnel leave it out.
		for _, rule := range rules {
			if p.Phase == PhaseTunnel && !p.APIDirect && strings.Contains(rule, "tcp dport 443 accept") && strings.HasPrefix(rule, "meta skuid") {
				fail("API exception in the tunnel phase: %s", rule)
			}
		}
		if (p.Phase == PhasePrepared || p.APIDirect) && rulePrefixIndex(rules, "meta skuid { 0 } ip daddr { 198.51.100.") < 0 {
			fail("no API exception before the tunnel, or beside routes that leave the API out")
		}
		if got, want := lines(chain(t, script, "forward"))[2:], wantForward(p); !slices.Equal(got, want) {
			fail("forward chain:\n%s\nwant:\n%s\n", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		if hasRule(chain(t, script, "input"), "drop") {
			fail("the input chain must not refuse every connection")
		}
		hasMarking := strings.Contains(script, "chain prerouting {")
		if hasMarking == (p.WithoutReplyMarking || p.Mark == 0) {
			fail("reply marking present without a mark or when disabled")
		}
		if hasMarking {
			for name, want := range wantMarking(p) {
				if got := lines(chain(t, script, name))[1:]; !slices.Equal(got, want) {
					fail("chain %s:\n%s\nwant:\n%s\n", name, strings.Join(got, "\n"), strings.Join(want, "\n"))
				}
			}
		} else if strings.Contains(script, "\tset ") {
			fail("open connections listed without the marking that reads them")
		}
		v4, v6 := p.tunnelAddresses()
		guarded := strings.Contains(script, "chain tunnel_addresses {")
		if guarded != (len(v4)+len(v6) > 0) {
			fail("the tunnel addresses chain must follow the tunnel addresses")
		}
		if guarded != (len(p.TunnelAddresses) > 0) {
			fail("the tunnel addresses are protected as long as a tunnel holds them, whatever the phase")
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
// output as the sender, as long as a tunnel holds one.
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
	// A tunnel stays while a connection of the other protocol is prepared.
	prepared := p
	prepared.Phase = PhasePrepared
	if script := mustRender(t, prepared); script[indexOf(t, script, "table arp fuzevpn {"):] != arp {
		t.Fatalf("the arp table depends on the phase:\n%s", script)
	}

	// IPv6 has no ARP, and nothing is hidden without a tunnel: the table is
	// only removed.
	for name, change := range map[string]func(*Policy){
		"IPv6 only": func(p *Policy) { p.TunnelAddresses = []netip.Addr{netip.MustParseAddr("fd00:66::5")} },
		"no tunnel": func(p *Policy) { p.Phase, p.TunnelAddresses = PhasePrepared, nil },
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
	if indexOf(t, prerouting, "ip daddr { 10.66.0.5, 10.66.0.6 } return") > indexOf(t, prerouting, "goto mark_incoming") ||
		indexOf(t, prerouting, "ip6 daddr { fd00:66::5 } return") > indexOf(t, prerouting, "goto mark_incoming") {
		t.Fatalf("connections to the tunnel addresses must not be marked:\n%s", prerouting)
	}
	// The guard needs no fib: it stays without reply marking.
	p.WithoutReplyMarking = true
	chain(t, mustRender(t, p), "tunnel_addresses")
	// Nor does it depend on the phase: a preparation of the other protocol
	// leaves the tunnel in place.
	p.Phase = PhasePrepared
	if prepared := chain(t, mustRender(t, p), "tunnel_addresses"); prepared != guard {
		t.Fatalf("guard in the prepared phase:\n%s\nwant:\n%s", prepared, guard)
	}
	// Without a tunnel, there is nothing to guard.
	p.TunnelAddresses = nil
	if strings.Contains(mustRender(t, p), "tunnel_addresses") {
		t.Fatal("tunnel addresses guarded without a tunnel")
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

// The server of an OpenVPN tunnel that still runs while the protection was
// prepared for WireGuard keeps its exception, and only that one: the packets
// of its data channel do not all carry the mark.
func TestUnmarkedEndpointKeepsItsException(t *testing.T) {
	p := basePolicy()
	p.UnmarkedEndpoints = []Endpoint{{Addr: netip.MustParseAddr("203.0.113.12"), Port: 53, Protocol: "udp"},
		{Addr: netip.MustParseAddr("2001:db8::12"), Port: 1194, Protocol: "udp"}}
	for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
		p.Phase = phase
		p.Interface = "fuzevpn-wg"
		output := chain(t, mustRender(t, p), "output")
		exception := indexOf(t, output, "\t\tip daddr 203.0.113.12 udp dport 53 accept")
		if exception < indexOf(t, output, dnsBlock) || strings.Count(output, "203.0.113.12") != 1 {
			t.Fatalf("%s: one exception, after the DNS block:\n%s", phase, output)
		}
		if strings.Contains(output, "203.0.113.10") {
			t.Fatalf("%s: the marked transport needs no address exception:\n%s", phase, output)
		}
		// Its answers pass the IPv6 reverse path filter of the system.
		indexOf(t, chain(t, mustRender(t, p), "rpfilter_mark"), "ip6 saddr 2001:db8::12 udp sport 1194")
	}
	p.UnmarkedEndpoints[0].Port = 0
	if _, err := p.Render(); err == nil {
		t.Fatal("an endpoint without a port was rendered")
	}
}

// The server of a WireGuard tunnel that runs until OpenVPN replaces it only
// needs its answers to pass the IPv6 reverse path filter of the system: its
// transport is marked, and no program may send anything to it.
func TestMarkedEndpointGetsNoException(t *testing.T) {
	p := basePolicy()
	p.EndpointsMarked = false
	p.Endpoints = nil
	without := chain(t, mustRender(t, p), "output")
	p.MarkedEndpoints = []Endpoint{{Addr: netip.MustParseAddr("203.0.113.14"), Port: 51820, Protocol: "udp"},
		{Addr: netip.MustParseAddr("2001:db8::14"), Port: 51820, Protocol: "udp"}}
	script := mustRender(t, p)
	if output := chain(t, script, "output"); output != without {
		t.Fatalf("output chain:\n%s\nwant:\n%s", output, without)
	}
	indexOf(t, chain(t, script, "rpfilter_mark"), "ip6 saddr 2001:db8::14 udp sport 51820 meta mark 0x0 meta mark set 0x6675")
	indexOf(t, chain(t, script, "rpfilter_unmark"), "ip6 saddr 2001:db8::14 udp sport 51820 meta mark 0x6675 meta mark set 0x0")
	p.MarkedEndpoints[0].Port = 0
	if _, err := p.Render(); err == nil {
		t.Fatal("an endpoint without a port was rendered")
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

// What a strict reverse path filter lets out of the tunnel is refused whatever
// the options, after what may leave directly: in inclusion mode, only what
// belongs to the tunnel.
func TestReturnGuard(t *testing.T) {
	p := basePolicy()
	p.KillSwitch, p.WebRTCProtection = false, false
	p.Endpoints = nil
	p.ReturnGuard.Sources = []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1")}
	for _, phase := range []Phase{PhasePrepared, PhaseTunnel} {
		q := p
		q.Phase, q.Split, q.AllowLAN = phase, SplitExclude, true
		q.SplitRanges = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
		if phase == PhaseTunnel {
			q.Interface = "fuzevpn-wg"
		}
		output := chain(t, mustRender(t, q), "output")
		guard := indexOf(t, output, "ip saddr { 192.0.2.1, 192.0.2.2 } drop")
		for _, before := range []string{"meta mark 0x6675 accept", "udp sport 68 udp dport 67 accept",
			"ip daddr { 198.51.100.0/24 } accept", "ip daddr { 10.0.0.0/8, "} {
			if indexOf(t, output, before) > guard {
				t.Fatalf("%s: the guard refuses what %q accepts:\n%s", phase, before, output)
			}
		}
		q.ReturnGuard.Destinations = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("fd42::/64")}
		q.Split, q.AllowLAN, q.SplitRanges = SplitInclude, false, q.ReturnGuard.Destinations
		if output := chain(t, mustRender(t, q), "output"); !hasRule(output, "ip saddr { 192.0.2.1, 192.0.2.2 } ip daddr { 203.0.113.0/24 } drop") {
			t.Fatalf("%s: inclusion: wrong guard:\n%s", phase, output)
		}
		q.ReturnGuard.Destinations = q.ReturnGuard.Destinations[1:]
		if output := chain(t, mustRender(t, q), "output"); strings.Contains(output, "ip saddr") {
			t.Fatalf("%s: a tunnel that carries no IPv4 range blocks IPv4:\n%s", phase, output)
		}
	}
	for _, source := range []string{"0.0.0.0", "2001:db8::1", "::ffff:192.0.2.1"} {
		p.ReturnGuard.Sources = []netip.Addr{netip.MustParseAddr(source)}
		if _, err := p.Render(); err == nil {
			t.Errorf("accepted the physical address %s", source)
		}
	}
}

// Between two states of the rules, the guard covers both.
func TestReturnGuardUnion(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	x, y := netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.51.100.0/24")
	everything := ReturnGuard{Sources: []netip.Addr{a}}
	ranges := ReturnGuard{Sources: []netip.Addr{b}, Destinations: []netip.Prefix{x}}
	for name, c := range map[string]struct{ got, want ReturnGuard }{
		"from nothing":     {ReturnGuard{}.Union(ranges), ranges},
		"to nothing":       {ranges.Union(ReturnGuard{}), ranges},
		"any destination":  {everything.Union(ranges), ReturnGuard{Sources: []netip.Addr{a, b}}},
		"two destinations": {ranges.Union(ReturnGuard{Sources: []netip.Addr{a}, Destinations: []netip.Prefix{y}}), ReturnGuard{Sources: []netip.Addr{a, b}, Destinations: []netip.Prefix{y, x}}},
	} {
		if !c.got.Equal(c.want) {
			t.Errorf("%s: %+v, want %+v", name, c.got, c.want)
		}
	}
}

// Only the DHCP servers of this computer answer the clients of a network it
// serves, before the kill switch and the WebRTC protection.
func TestSharedNetworkDHCP(t *testing.T) {
	p := basePolicy()
	if output := chain(t, mustRender(t, p), "output"); strings.Contains(output, "udp sport 67") {
		t.Fatal("DHCP answers allowed without a network to serve")
	}
	p.SharedInterfaces = []string{"wlan1", "enp3s0"}
	p.DHCPServerUIDs = []uint32{994, 65534}
	output := chain(t, mustRender(t, p), "output")
	if indexOf(t, output, `oifname { "wlan1", "enp3s0" } meta skuid { 0, 994, 65534 } ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 255.255.255.255/32 } udp sport 67 udp dport 68 accept`) >
		indexOf(t, output, dnsBlock) {
		t.Fatalf("DHCP answers after the blocks:\n%s", output)
	}
	p.SharedInterfaces = []string{"wlan*"}
	if _, err := p.Render(); err == nil {
		t.Error("accepted a wildcard interface")
	}
}

// IPv6 that a tunnel does not carry is refused with an answer in both chains,
// whatever the options, also while a connection of the other protocol is
// prepared over that tunnel, and dropped by a kernel that cannot answer.
func TestRefusedIPv6(t *testing.T) {
	for _, phase := range []Phase{PhaseTunnel, PhasePrepared} {
		p := tunnelPolicy()
		p.Phase = phase
		p.KillSwitch, p.DNSProtection, p.WebRTCProtection = false, false, false
		answer := `oifname "fuzevpn-wg" meta nfproto ipv6 meta l4proto tcp reject with tcp reset`
		for _, name := range []string{"output", "forward"} {
			rules := chain(t, mustRender(t, p), name)
			if !hasRule(rules, answer) || !hasRule(rules, `oifname "fuzevpn-wg" meta nfproto ipv6 reject with icmpv6 type admin-prohibited`) ||
				phase == PhaseTunnel && indexOf(t, rules, answer) > indexOf(t, rules, `oifname "fuzevpn-wg" accept`) {
				t.Fatalf("%s, %s: IPv6 not refused before the tunnel is accepted:\n%s", phase, name, rules)
			}
		}
		p.WithoutReject = true
		if script := mustRender(t, p); strings.Contains(script, "reject") ||
			strings.Count(script, `oifname "fuzevpn-wg" meta nfproto ipv6 drop`) != 2 {
			t.Fatalf("%s: IPv6 not dropped without reject", phase)
		}
		p.WithoutReject, p.TunnelIPv6 = false, true
		if strings.Contains(mustRender(t, p), "reject") {
			t.Fatalf("%s: a dual-stack tunnel refuses IPv6", phase)
		}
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
		indexOf(t, output, `oifname != "fuzevpn-*" ip6 hoplimit 1 icmpv6 type { mld-listener-report, mld-listener-done, mld2-listener-report } accept`),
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
		"interface injection":                 func(p *Policy) { p.Phase = PhaseTunnel; p.Interface = `wg0" accept; drop` },
		"foreign interface":                   func(p *Policy) { p.Phase = PhaseTunnel; p.Interface = "eth0" },
		"no interface":                        func(p *Policy) { p.Phase = PhaseTunnel },
		"foreign interface before the tunnel": func(p *Policy) { p.Interface = "eth0" },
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
