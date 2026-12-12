// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

func TestInterruptedConnectReportsRemainingProtection(t *testing.T) {
	// Deliver a real signal to a child with the parent's fake service and API.
	if socket := os.Getenv("FUZEVPN_TEST_INTERRUPT_SOCKET"); socket != "" {
		apiBaseURL = os.Getenv("FUZEVPN_TEST_INTERRUPT_API")
		app := New("test")
		app.daemon.Path = socket
		os.Exit(app.Run([]string{"connect", "paris", "--protocol", "auto"}))
	}
	interceptingAPI(t)
	d, app := connectingDaemon(t, &portalProbe{})
	entered := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	d.handle("wireguard.prepareIdentityForAccount", func(json.RawMessage) (any, *ipc.Error) {
		close(entered)
		<-release
		return nil, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInterruptedConnectReportsRemainingProtection$")
	cmd.Env = append(os.Environ(), "FUZEVPN_TEST_INTERRUPT_SOCKET="+app.daemon.Path, "FUZEVPN_TEST_INTERRUPT_API="+apiBaseURL)
	var output strings.Builder
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		t.Fatalf("child exited before interrupt: %v\n%s", err, output.String())
	case <-entered:
	}
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		cancel()
		<-done
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if err := <-done; !errors.As(err, &exit) || exit.ExitCode() != 130 {
		t.Fatalf("child: %v\n%s", err, output.String())
	}
	if d.called("openvpn.prepareConnection") || !d.called("system.status") || !strings.Contains(output.String(), "kill switch keeps blocking") || !strings.Contains(output.String(), "fuzevpn disconnect") {
		t.Fatalf("missing final check or attempted fallback:\n%s", output.String())
	}
}
