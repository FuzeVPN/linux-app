// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Loading a kernel module runs modprobe under the engine lock. Everything
// here is bounded, so that a modprobe that does not return (a slow install
// directive, a module initialisation stuck in the kernel) cannot keep a
// disconnect, the release of the kill switch or the stop of the service
// waiting.
var (
	// moduleLoadTimeout is the time all the modprobe runs of one LoadModule
	// have together.
	moduleLoadTimeout = 5 * time.Second
	// moduleWaitDelay is how long a killed modprobe has to end.
	moduleWaitDelay = time.Second
	// moduleRetryDelay is how long LoadModule runs no modprobe after one
	// ran out of time.
	moduleRetryDelay = 10 * time.Minute

	modprobePath  = "modprobe"
	sysModulePath = "/sys/module"
	// moduleRun waits for a modprobe; the tests replace it.
	moduleRun = func(cmd *exec.Cmd) error { return cmd.Run() }
)

var moduleLoad struct {
	sync.Mutex
	// retryAt is when modprobe may run again after it ran out of time.
	retryAt time.Time
	// abandoned counts the modprobe runs nobody waits for any more.
	abandoned int
}

// moduleLoaded reports whether the kernel lists the module: loaded, or
// built in with parameters. A module file named with dashes registers with
// underscores.
func moduleLoaded(name string) bool {
	_, err := os.Stat(filepath.Join(sysModulePath, strings.ReplaceAll(name, "-", "_")))
	return err == nil
}

// LoadModule makes sure one of the kernel modules names is loaded, trying
// them in order, and returns its name, or "" when none could be loaded. It
// returns with ctx, and after moduleLoadTimeout at the latest.
func LoadModule(ctx context.Context, names ...string) string {
	for _, name := range names {
		if moduleLoaded(name) {
			return name
		}
	}
	moduleLoad.Lock()
	wait := moduleLoad.abandoned > 0 || time.Now().Before(moduleLoad.retryAt)
	moduleLoad.Unlock()
	if wait || ctx.Err() != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, moduleLoadTimeout)
	defer cancel()
	for _, name := range names {
		cmd := exec.CommandContext(ctx, modprobePath, "-q", name)
		cmd.WaitDelay = moduleWaitDelay
		done := make(chan error, 1)
		go func() { done <- moduleRun(cmd) }()
		select {
		case err := <-done:
			if err == nil {
				return name
			}
			if ctx.Err() == nil {
				continue
			}
		case <-ctx.Done():
			// A process stuck in the kernel does not die when killed, and
			// its Wait does not return: past the time it had to end, it
			// is left behind.
			timer := time.NewTimer(2 * moduleWaitDelay)
			select {
			case <-done:
				timer.Stop()
			case <-timer.C:
				moduleLoad.Lock()
				moduleLoad.abandoned++
				moduleLoad.Unlock()
				go func() {
					<-done
					moduleLoad.Lock()
					moduleLoad.abandoned--
					moduleLoad.Unlock()
				}()
			}
		}
		if ctx.Err() == context.DeadlineExceeded {
			moduleLoad.Lock()
			moduleLoad.retryAt = time.Now().Add(moduleRetryDelay)
			moduleLoad.Unlock()
			slog.Warn("modprobe did not end in time; no kernel module is loaded for a while", "module", name)
		}
		return ""
	}
	return ""
}
