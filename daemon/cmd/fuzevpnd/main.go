// SPDX-License-Identifier: MPL-2.0

// Command fuzevpnd is the privileged FuzeVPN service for Linux. It runs as a
// systemd service, owns the VPN tunnels and the network protection, and
// answers the graphical interface and the fuzevpn command over a local
// socket. It never contacts the FuzeVPN API with an account session.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/FuzeVPN/linux-app/daemon/internal/engine"
	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/wg"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	socket := flag.String("socket", ipc.DefaultSocketPath, "control socket path")
	showVersion := flag.Bool("version", false, "print the version and exit")
	recover := flag.Bool("recover-network", false, "remove every FuzeVPN network rule and exit (administrator recovery)")
	earlyBoot := flag.Bool("early-boot", false, "apply an armed kill switch before the network starts, then exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "fuzevpnd must run as root (it is started by systemd).")
		os.Exit(1)
	}
	cfg := engine.DefaultConfig(version)
	if *recover {
		os.Exit(recoverNetwork(cfg))
	}
	if *earlyBoot {
		eng, err := engine.New(cfg)
		if err != nil {
			slog.Error("initialization failed", "error", err)
			os.Exit(1)
		}
		if err := eng.RestoreEarlyBoot(context.Background()); err != nil {
			slog.Error("early kill switch failed", "error", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	eng, err := engine.New(cfg)
	if err != nil {
		slog.Error("initialization failed", "error", err)
		os.Exit(1)
	}
	eng.Restore(ctx)

	// The connection quotas follow the same login account range as the
	// authorization, so uids that can never be authorized share one pool.
	server, err := ipc.Listen(*socket, eng.Handle, ipc.WithLoginUIDs(eng.IsLoginUID))
	if err != nil {
		slog.Error("control socket unavailable", "error", err)
		os.Exit(1)
	}
	go eng.RunWatchdog(ctx)
	go eng.RunNetworkWatch(ctx)
	slog.Info("fuzevpnd ready", "version", version, "socket", *socket)
	if err := server.Serve(ctx); err != nil {
		slog.Error("control socket failed", "error", err)
	}
	eng.Shutdown()
	slog.Info("fuzevpnd stopped")
}

// recoverNetwork is the explicit administrator recovery: it removes the
// FuzeVPN firewall table, routes, interfaces and resolver changes, and
// forgets the persisted protection. The service must be stopped first.
func recoverNetwork(cfg engine.Config) int {
	ctx := context.Background()
	failed := false
	dns := &netconf.DNS{StateDir: cfg.StateDir}
	if err := dns.RestoreAfterCrash(); err != nil {
		fmt.Fprintln(os.Stderr, "resolver:", err)
		failed = true
	}
	_ = wg.RemoveStale()
	_ = netconf.DeleteLink(ovpn.InterfaceName)
	routing := netconf.Routing{Table: cfg.Table, Mark: cfg.Mark, PriorityBase: cfg.RulePriority}
	if err := routing.Remove(); err != nil {
		fmt.Fprintln(os.Stderr, "routing:", err)
		failed = true
	}
	if err := firewall.Remove(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "firewall:", err)
		failed = true
	}
	if err := os.Remove(cfg.StateDir + "/protection.json"); err != nil && !os.IsNotExist(err) {
		fmt.Fprintln(os.Stderr, "state:", err)
		failed = true
	}
	if failed {
		return 1
	}
	fmt.Println("FuzeVPN network rules removed.")
	return 0
}
