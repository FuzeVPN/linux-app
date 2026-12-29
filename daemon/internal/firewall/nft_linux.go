// SPDX-License-Identifier: MPL-2.0

package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/bits"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

// nftPaths lists where distributions install nft.
var nftPaths = []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"}

func nftBinary() (string, error) {
	for _, path := range nftPaths {
		if _, err := exec.LookPath(path); err == nil {
			return path, nil
		}
	}
	return "", errors.New("nft not found: install the nftables package")
}

// nftTimeout bounds one run of nft.
const nftTimeout = 15 * time.Second

// runNft runs nft; a variable so that tests can stand in for it.
var runNft = execNft

func execNft(ctx context.Context, script string, args ...string) (string, error) {
	nft, err := nftBinary()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, nftTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, nft, args...)
	if script != "" {
		cmd.Stdin = strings.NewReader(script)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// nft prints the offending rules below its diagnostic. They can
		// contain the physical address and the Stealth entry and port.
		// Only the diagnostic belongs in the daemon's journal.
		diagnostic, _, _ := strings.Cut(strings.TrimSpace(stderr.String()), "\n")
		return "", fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, diagnostic)
	}
	return stdout.String(), nil
}

// Apply atomically installs p. If the system refuses the arp table (kernel
// without ARP support in nf_tables), the marking of incoming connections
// (older kernel or nft), the clamping of the TCP maximum segment size
// (kernel or nft unable to rewrite TCP options) or the answers to refused IPv6
// (kernel without reject), the protection is installed without what it
// refuses. When the transaction as a whole is too large, leave out MSS
// clamping and those answers before sacrificing the ARP guard or reply marking.
// The full policy is tried again at every apply.
func Apply(ctx context.Context, p Policy) error {
	script, err := p.Render()
	if err != nil {
		return err
	}
	// One budget for every attempt: an nft that hangs must not hold the
	// caller once per reduced policy.
	ctx, cancel := context.WithTimeout(ctx, 2*nftTimeout)
	defer cancel()
	if _, err = runNft(ctx, script, "-f", "-"); err == nil {
		reportReduced(0, nil)
		return nil
	}
	for _, reduced := range reducedPolicies(p) {
		fallback, renderErr := reduced.Render()
		if renderErr != nil {
			continue
		}
		if _, retryErr := runNft(ctx, fallback, "-f", "-"); retryErr != nil {
			continue
		}
		var missing uint32
		if reduced.WithoutARP != p.WithoutARP {
			missing |= reducedARP
		}
		if reduced.WithoutReplyMarking != p.WithoutReplyMarking {
			missing |= reducedMarking
		}
		if reduced.WithoutMSSClamp != p.WithoutMSSClamp {
			missing |= reducedMSSClamp
		}
		if reduced.WithoutReject != p.WithoutReject {
			missing |= reducedReject
		}
		reportReduced(missing, err)
		return nil
	}
	return err
}

// reducedPolicies returns what Apply installs when nft refuses p, in the
// order it tries them: without one part, then two, then all of those p has.
func reducedPolicies(p Policy) []Policy {
	var drops []func(*Policy)
	if !p.WithoutMSSClamp {
		drops = append(drops, func(q *Policy) { q.WithoutMSSClamp = true })
	}
	if !p.WithoutReject && p.refusesIPv6() {
		drops = append(drops, func(q *Policy) { q.WithoutReject = true })
	}
	if !p.WithoutARP {
		drops = append(drops, func(q *Policy) { q.WithoutARP = true })
	}
	if !p.WithoutReplyMarking && p.Mark != 0 {
		drops = append(drops, func(q *Policy) { q.WithoutReplyMarking = true })
	}
	var reduced []Policy
	for size := 1; size <= len(drops); size++ {
		for set := 1; set < 1<<len(drops); set++ {
			if bits.OnesCount(uint(set)) != size {
				continue
			}
			q := p
			for i, drop := range drops {
				if set&(1<<i) != 0 {
					drop(&q)
				}
			}
			reduced = append(reduced, q)
		}
	}
	return reduced
}

const (
	reducedARP uint32 = 1 << iota
	reducedMarking
	reducedMSSClamp
	reducedReject
)

// reduced is what the last policy applied went without: the table is
// applied again every minute, and the journal is told once per change.
var reduced atomic.Uint32

func reportReduced(missing uint32, cause error) {
	if reduced.Swap(missing) == missing {
		return
	}
	if missing == 0 {
		slog.Info("protection applied in full again")
		return
	}
	var parts, effects []string
	if missing&reducedMarking != 0 {
		parts = append(parts, "reply marking")
	}
	if missing&reducedMSSClamp != 0 {
		parts = append(parts, "TCP MSS clamping")
		effects = append(effects, "TCP connections through the tunnel can stall where its path drops large packets")
	}
	if missing&reducedARP != 0 {
		parts = append(parts, "the arp table")
		effects = append(effects, "a host of the local network can find the IPv4 address of the tunnel by ARP")
	}
	if missing&reducedReject != 0 {
		parts = append(parts, "the answer to refused IPv6")
		effects = append(effects, "a program that tries IPv6 waits instead of going on with IPv4 at once")
	}
	message := "protection applied without " + strings.Join(parts, " and without ")
	if len(effects) > 0 {
		message += ": " + strings.Join(effects, "; ")
	}
	slog.Warn(message, "error", cause)
}

// Remove deletes the FuzeVPN tables, if present. The inet table decides the
// result: it is the one that blocks traffic. A kernel without ARP support
// in nf_tables refuses any mention of the arp family, so when deleting both
// in one transaction fails, the inet table is deleted alone, then the arp
// table as far as possible.
func Remove(ctx context.Context) error {
	inet := fmt.Sprintf("table inet %s\ndelete table inet %s\n", TableName, TableName)
	arp := fmt.Sprintf("table arp %s\ndelete table arp %s\n", TableName, TableName)
	// One budget for the three attempts, that of a single nft before.
	ctx, cancel := context.WithTimeout(ctx, nftTimeout)
	defer cancel()
	if _, err := runNft(ctx, inet+arp, "-f", "-"); err == nil {
		return nil
	}
	_, err := runNft(ctx, inet, "-f", "-")
	if _, arpErr := runNft(ctx, arp, "-f", "-"); arpErr != nil && err == nil {
		slog.Debug("arp table not removed", "error", arpErr)
	}
	return err
}

// Present reports whether the FuzeVPN table is installed.
func Present(ctx context.Context) (bool, error) {
	out, err := runNft(ctx, "", "list", "tables")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "table inet "+TableName {
			return true, nil
		}
	}
	return false, nil
}

// Available reports whether nft can be executed.
func Available() bool {
	_, err := nftBinary()
	return err == nil
}
