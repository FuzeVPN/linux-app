// SPDX-License-Identifier: MPL-2.0

package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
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

func runNft(ctx context.Context, script string, args ...string) (string, error) {
	nft, err := nftBinary()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, nft, args...)
	if script != "" {
		cmd.Stdin = strings.NewReader(script)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// Apply atomically installs p. If the system refuses the marking of
// incoming connections (older kernel or nft), the protection is installed
// without it rather than not at all.
func Apply(ctx context.Context, p Policy) error {
	script, err := p.Render()
	if err != nil {
		return err
	}
	_, err = runNft(ctx, script, "-f", "-")
	if err == nil || p.WithoutReplyMarking || p.Mark == 0 {
		return err
	}
	p.WithoutReplyMarking = true
	fallback, renderErr := p.Render()
	if renderErr != nil {
		return err
	}
	if _, retryErr := runNft(ctx, fallback, "-f", "-"); retryErr != nil {
		return err
	}
	slog.Warn("protection applied without reply marking", "error", err)
	return nil
}

// Remove deletes the FuzeVPN table, if present.
func Remove(ctx context.Context) error {
	_, err := runNft(ctx, fmt.Sprintf("table inet %s\ndelete table inet %s\n", TableName, TableName), "-f", "-")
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
