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
	cmd, output, done := startConnecting(t, ctx, app.daemon.Path, "")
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

// startConnecting runs `fuzevpn connect paris` in a child that starts with the
// signals of ignored ignored, as nohup does.
func startConnecting(t *testing.T, ctx context.Context, socket, ignored string) (*exec.Cmd, *strings.Builder, <-chan error) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", `[ -z "$0" ] || trap "" $0; exec "$@"`, ignored,
		os.Args[0], "-test.run=^TestInterruptedConnectReportsRemainingProtection$")
	cmd.Env = append(os.Environ(), "FUZEVPN_TEST_INTERRUPT_SOCKET="+socket, "FUZEVPN_TEST_INTERRUPT_API="+apiBaseURL)
	var output strings.Builder
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return cmd, &output, done
}

// A signal the command was started to ignore does not interrupt the
// connection: `nohup fuzevpn connect` outlives its terminal.
func TestIgnoredSignalsDoNotInterruptConnect(t *testing.T) {
	b := newAccountBench(t)
	entered, release := make(chan struct{}), make(chan struct{})
	prepare := b.d.handlers["wireguard.prepareIdentityForAccount"]
	b.d.handle("wireguard.prepareIdentityForAccount", func(raw json.RawMessage) (any, *ipc.Error) {
		close(entered)
		<-release
		return prepare(raw)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd, output, done := startConnecting(t, ctx, b.daemon.Path, "HUP INT")
	select {
	case err := <-done:
		close(release)
		t.Fatalf("child exited before the signals: %v\n%s", err, output)
	case <-entered:
	}
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGINT} {
		if err := cmd.Process.Signal(sig); err != nil {
			t.Error(err)
		}
	}
	select {
	case err := <-done:
		close(release)
		t.Fatalf("interrupted: %v\n%s", err, output)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil || !strings.Contains(output.String(), "Connected to Paris.") {
		t.Fatalf("child: %v\n%s", err, output)
	}
}
