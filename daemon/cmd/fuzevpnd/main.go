// SPDX-License-Identifier: MPL-2.0

// Command fuzevpnd is the privileged FuzeVPN service for Linux. It runs as a
// systemd service, owns the VPN tunnels and the network protection, and
// answers the graphical interface and the fuzevpn command over a local
// socket. It never contacts the FuzeVPN API with an account session.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/engine"
	"github.com/FuzeVPN/linux-app/daemon/internal/firewall"
	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/netconf"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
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
	// Every mode, the recovery included, refuses to run beside another
	// instance: it would tear down that instance's tunnels and socket.
	lock, err := lockInstance(cfg.StateDir)
	if errors.Is(err, errNoInstance) && (*recover || *earlyBoot) {
		// The kill switch is applied, and the recovery done, whatever the
		// state of the disk.
		err = nil
	}
	if err != nil {
		if errors.Is(err, errAlreadyRunning) {
			fmt.Fprintf(os.Stderr, "fuzevpnd: %v.\nStop the service first: sudo systemctl stop fuzevpnd\n", err)
		} else {
			fmt.Fprintln(os.Stderr, "fuzevpnd:", err)
		}
		os.Exit(1)
	}
	instanceLock = lock
	if *recover {
		os.Exit(recoverNetwork(cfg, rootOfProcess()))
	}
	if *earlyBoot {
		if !appliesEarlyBoot(rootOfProcess()) {
			slog.Warn("not the root directory of the running system (chroot): kill switch not applied")
			return
		}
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
		// Restore may have started the boot connection.
		eng.Shutdown()
		os.Exit(1)
	}
	// Serve waits for the requests in progress before it returns, and a
	// detached connection does not end with ctx: begin the shutdown of the
	// engine as soon as the signal arrives, so it cancels that connection
	// instead of the service waiting for it until systemd kills it.
	go func() {
		<-ctx.Done()
		eng.BeginShutdown()
	}()
	var watchers sync.WaitGroup
	watchers.Go(func() { eng.RunWatchdog(ctx) })
	watchers.Go(func() { eng.RunNetworkWatch(ctx) })
	slog.Info("fuzevpnd ready", "version", version, "socket", *socket)
	if err := server.Serve(ctx); err != nil {
		slog.Error("control socket failed", "error", err)
	}
	// Serve also returns when the socket fails: stop the watchers in every
	// case, and let them finish before the tunnels are removed, so none of
	// them reinstalls anything after Shutdown.
	stop()
	if !waitFor(&watchers, 3*time.Second) {
		slog.Warn("watchers still running at shutdown")
	}
	eng.Shutdown()
	slog.Info("fuzevpnd stopped")
}

// waitFor waits at most limit for group.
func waitFor(group *sync.WaitGroup, limit time.Duration) bool {
	done := make(chan struct{})
	go func() {
		group.Wait()
		close(done)
	}()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// recoverNetwork is the explicit administrator recovery: it removes the
// FuzeVPN firewall table, routes, interfaces and resolver changes, and
// forgets the persisted protection and the connection to resume. Like an
// explicit disconnect, it keeps the connection at startup from coming back
// before the computer restarts. The service
// must be stopped first: main refuses to get here while it holds the instance
// lock.
//
// From another root directory than that of the running system (where), the
// network is the one of that system, and its service does not hold the lock
// taken here: only the records of this root directory are forgotten.
func recoverNetwork(cfg engine.Config, where rootKind) int {
	failed := false
	if where == systemRoot {
		failed = !removeNetworkChanges(cfg)
	}
	protection := cfg.StateDir + "/protection.json"
	// On a read-only file system, removing fails even when there is nothing
	// to remove.
	if _, err := os.Lstat(protection); !errors.Is(err, os.ErrNotExist) {
		if err := os.Remove(protection); err != nil {
			fmt.Fprintln(os.Stderr, "state:", err)
			failed = true
		}
	}
	// The connection the stop of the service just recorded must not come
	// back, with its kill switch, at the next start.
	if err := engine.ForgetResume(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "state:", err)
		failed = true
	}
	// Nor may the connection at startup. Another root directory has no
	// service in this start of the computer.
	if where == systemRoot {
		if err := engine.RecordStop(cfg); err != nil {
			fmt.Fprintln(os.Stderr, "warning: the connection at startup may come back the next time the service starts:", err)
		}
	}
	// An interrupted write may have left a copy of it, which the removal of
	// the package would leave behind.
	vault.RemoveTemporaries(cfg.StateDir)
	if failed {
		return 1
	}
	if where != systemRoot {
		fmt.Println("Not the root directory of the running system (chroot): the network is left as it is. The FuzeVPN protection and connection saved in this directory are forgotten.")
		return 0
	}
	fmt.Println("FuzeVPN network rules removed.")
	return 0
}

// removeNetworkChanges removes what FuzeVPN changed in the network of the
// machine and reports whether everything could be removed. A variable, so
// that a test can see whether the recovery reaches the network.
var removeNetworkChanges = func(cfg engine.Config) bool {
	ctx := context.Background()
	failed := false
	dns := &netconf.DNS{StateDir: cfg.StateDir}
	if err := dns.RestoreAfterCrash(wg.InterfaceName, ovpn.InterfaceName); err != nil {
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
	return !failed
}
