// SPDX-License-Identifier: MPL-2.0

package firewall

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The API exception is only for the sockets of root and of the listed
// accounts: an address a lying DNS server slipped into the answer must not
// let the services and the other accounts of the computer out of the
// protection.
func TestAPIExceptionLimitedToTheClients(t *testing.T) {
	p := basePolicy()
	p.APIUIDs = []uint32{1001, 1000, 1000, 0}
	output := chain(t, mustRender(t, p), "output")
	v4 := indexOf(t, output, "meta skuid { 0, 1000, 1001 } ip daddr { 198.51.100.7 } tcp dport 443 accept")
	indexOf(t, output, "meta skuid { 0, 1000, 1001 } ip6 daddr { 2001:db8::7 } tcp dport 443 accept")
	if v4 > indexOf(t, output, "udp dport { 53, 853 } drop") {
		t.Fatal("the API exception precedes the DNS block")
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "tcp dport 443") && !strings.Contains(line, "meta skuid {") {
			t.Fatalf("API exception open to every process: %q", line)
		}
	}

	// Without a listed account, root alone.
	p.APIUIDs = nil
	indexOf(t, chain(t, mustRender(t, p), "output"), "meta skuid { 0 } ip daddr { 198.51.100.7 } tcp dport 443 accept")

	// No address, no rule.
	p.APIAddresses = nil
	p.APIUIDs = []uint32{1000}
	if output := chain(t, mustRender(t, p), "output"); strings.Contains(output, "tcp dport 443") {
		t.Fatalf("API rule without addresses:\n%s", output)
	}

	// Once the tunnel exists, only while its routes leave the API outside.
	for _, direct := range []bool{false, true} {
		p = basePolicy()
		p.Phase, p.Interface, p.APIDirect = PhaseTunnel, "fuzevpn-wg", direct
		if output := chain(t, mustRender(t, p), "output"); strings.Contains(output, "tcp dport 443 accept") != direct {
			t.Fatalf("API outside the tunnel %v:\n%s", direct, output)
		}
	}

	// The marker of an unknown owner is never rendered as an account.
	p = basePolicy()
	p.APIUIDs = []uint32{^uint32(0)}
	if _, err := p.Render(); err == nil {
		t.Fatal("expected rejection of the unknown-owner marker")
	}
}

// TestAPIExceptionAcceptedByKernel loads the restricted API exception with the
// nft of this system, in a new network namespace (unshare -n). Needs root,
// nft and unshare.
func TestAPIExceptionAcceptedByKernel(t *testing.T) {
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
	for name, uids := range map[string][]uint32{"root only": nil, "owner": {1000}, "guests": {1000, 1001, 60000}} {
		t.Run(name, func(t *testing.T) {
			p := basePolicy()
			p.APIUIDs = uids
			script := mustRender(t, p)
			cmd := exec.Command(unshare, "-n", nft, "-f", "-")
			cmd.Stdin = strings.NewReader(script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("nft refused the policy: %v\n%s\n%s", err, out, script)
			}
		})
	}
}
