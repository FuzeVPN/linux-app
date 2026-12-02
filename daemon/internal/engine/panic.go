// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"log/slog"
	"runtime/debug"
)

// logPanic stops a panic in a background task of the service and logs it
// with its stack. It must be deferred directly by the function it guards:
//
//	defer logPanic("watchdog")
//
// An unrecovered panic in any goroutine ends fuzevpnd; systemd restarts it,
// the restart removes the tunnels, and after ten failures in a minute
// systemd gives up and leaves an armed kill switch with nobody to release
// it. The boot connection, the watchdog, the network and sleep watches, the
// OpenVPN supervision and every goBackground task are guarded.
//
// A recovered panic must not leave a lock held, or the service would hang
// instead: e.mu and fwMu are released with defer (lockOwned hands e.mu to
// its caller only once its checks passed), and so is the state lock where
// it covers more than a few field reads and assignments (the policy build
// of applyFirewall). The task can then simply run again on its next turn.
func logPanic(task string) {
	if r := recover(); r != nil {
		slog.Error("internal error recovered", "task", task, "panic", r, "stack", string(debug.Stack()))
	}
}
