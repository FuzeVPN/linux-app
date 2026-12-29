// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
	"github.com/FuzeVPN/linux-app/daemon/internal/ovpn"
)

// Clock checks after a failed connection (contract C8 with the clients).
//
// A WireGuard initiation carries a TAI64N timestamp of the wall clock, and
// the server accepts it only when it is later than the last one it accepted
// from this peer; the server certificate of OpenVPN is checked against the
// local clock too. A clock behind (a computer without a real-time clock after
// a power cut) or one that was ahead at an earlier handshake (a dual boot
// whose firmware clock keeps local time) makes every handshake fail without
// an answer. Under the kill switch, NTP reaches only time servers given by
// address, so the clock may never correct itself: the clients are told to
// disconnect instead of being sent to another location or protocol. Once a
// time daemon has synchronized the clock, a time earlier than the last
// connection means the clock was ahead then: disconnecting cannot help, the
// server ignores the handshakes until that time, and OpenVPN, which carries
// no such timestamp, may still connect, so that case keeps the ordinary
// handshake error. The service never refuses a connection in advance
// because of the clock: the check only explains a handshake that already
// timed out.

// errClockUnsynchronized is contract C8.
var errClockUnsynchronized = &ipc.Error{Code: "clock_unsynchronized",
	Message: "The VPN server did not confirm the connection, and the clock of this computer seems wrong. Disconnect to let the clock synchronize, or set the date and time, then connect again."}

// clockBehindTolerance is how far the clock may be behind the last
// connection that succeeded before it is suspect: more than the drift of a
// clock that a time daemon corrected since.
const clockBehindTolerance = 2 * time.Minute

// Readings of the clock, replaced by the tests.
var (
	clockNow            = time.Now
	clockUnsynchronized = func() bool { return kernelClockUnsynchronized() && timeDaemonRunning() }
	clockSynchronized   = func() bool { return kernelClockSynchronized() && timeDaemonRunning() }
)

// kernelClockStatus reads the status word of the kernel clock (adjtimex,
// read without changing anything: the unit allows the call, and without
// CAP_SYS_TIME the kernel refuses any change). ok is false when the read
// failed.
func kernelClockStatus() (status int32, ok bool) {
	var tx unix.Timex
	if _, err := unix.Adjtimex(&tx); err != nil {
		return 0, false
	}
	return tx.Status, true
}

// kernelClockUnsynchronized reports whether the kernel flags its clock as
// not synchronized (STA_UNSYNC). The flag is set at boot and whenever the
// time is set by hand, and cleared by a time daemon once it has
// synchronized the clock. A failed read suggests nothing.
func kernelClockUnsynchronized() bool {
	status, ok := kernelClockStatus()
	return ok && status&unix.STA_UNSYNC != 0
}

// kernelClockSynchronized reports whether the kernel flags its clock as
// synchronized (STA_UNSYNC clear). A failed read proves nothing either.
func kernelClockSynchronized() bool {
	status, ok := kernelClockStatus()
	return ok && status&unix.STA_UNSYNC == 0
}

// procRoot is /proc, replaced by the tests.
var procRoot = "/proc"

// timeDaemonNames are the process names (comm, at most 15 characters) of
// the daemons that clear STA_UNSYNC once they have synchronized the clock:
// systemd-timesyncd, chrony, ntpd (ntp, NTPsec, OpenNTPD, BusyBox) and
// ntpd-rs.
var timeDaemonNames = map[string]bool{"systemd-timesyn": true, "chronyd": true, "ntpd": true, "ntp-daemon": true}

// processOwner returns the account that the process of a /proc directory
// runs as: the higher of its real and effective uids. A setuid program such as
// su is root by its effective uid alone, its real one is the user who started
// it. The owner of the directory only tells the effective one.
func processOwner(dir string) (uint32, bool) {
	status, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(status), "\n") {
		// Real, effective, saved and file system uids.
		uids, found := strings.CutPrefix(line, "Uid:")
		if !found {
			continue
		}
		fields := strings.Fields(uids)
		if len(fields) < 2 {
			return 0, false
		}
		real, realErr := strconv.ParseUint(fields[0], 10, 32)
		effective, effectiveErr := strconv.ParseUint(fields[1], 10, 32)
		if realErr != nil || effectiveErr != nil {
			return 0, false
		}
		return uint32(max(real, effective)), true
	}
	return 0, false
}

// timeDaemonRunning reports whether a time daemon runs, as root or as a
// system account: any program may take its name (a symbolic link is enough).
// This leaves out what a user starts, setuid programs included as long as
// they keep the real uid of the user; one that also gives it up before it
// waits for the user would still pass. Without a time daemon (many
// virtual machines and containers, a system set by hand), STA_UNSYNC stays
// set forever and says nothing about the clock: taking it as a sign would
// blame the clock for every handshake that times out, and keep the clients
// from trying the other protocol. With /proc hidden (hidepid), no daemon is
// seen and only the record of the last connection tells.
func timeDaemonRunning() bool {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == "" || name[0] < '0' || name[0] > '9' {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(procRoot, name, "comm"))
		if err != nil {
			continue
		}
		if !timeDaemonNames[strings.TrimSpace(string(comm))] {
			continue
		}
		uidMin, _ := loginUIDRange()
		if uid, ok := processOwner(filepath.Join(procRoot, name)); ok && uid < uidMin {
			return true
		}
	}
	return false
}

// clockSuspect reports why the clock is suspect for uid, or "" when it is
// not: the time is earlier, by more than clockBehindTolerance, than the last
// WireGuard connection of uid that succeeded (saved_at of
// wireguard-last.json), or the kernel says its clock is not synchronized
// while a time daemon runs (it could not reach its servers).
// The time of a connection is recorded only once its handshake succeeded,
// so a clock that has gone back since cannot be right on both occasions.
// When a running time daemon has synchronized the clock since, the clock is
// right now and was ahead at that connection: it is not suspect, and only
// the journal says until when the server refuses WireGuard. A time set by
// hand raises STA_UNSYNC again, so it stays suspect.
func (e *Engine) clockSuspect(uid uint32) string {
	// Without a readable record (never connected, forgotten, account not
	// verified yet), only the kernel flag tells.
	var last lastWireGuard
	if err := e.vault.ReadJSON(uid, lastWireGuardRecord, &last); err == nil && !last.SavedAt.IsZero() &&
		clockNow().Before(last.SavedAt.Add(-clockBehindTolerance)) {
		if !clockSynchronized() {
			return "earlier than the last connection"
		}
		slog.Warn("the last WireGuard connection was made while the clock was ahead: the server ignores this computer's handshakes until then",
			"until", last.SavedAt)
	}
	if clockUnsynchronized() {
		return "not synchronized"
	}
	return ""
}

// handshakeFailure is the error of a WireGuard connection of uid whose
// handshake timed out, once the connection is back in its prepared phase.
// The order is that of contract C8: captive_portal_suspected (a sign-in page
// holds the network, C7), then clock_unsynchronized, then
// network_unavailable when this computer is offline, then fallback
// (tunnel_handshake_timeout).
func (e *Engine) handshakeFailure(ctx context.Context, uid uint32, fallback *ipc.Error) *ipc.Error {
	logForeignUplink()
	if portal := e.portalOr(ctx, nil); portal != nil {
		return portal
	}
	if ctx.Err() != nil {
		return fallback
	}
	if reason := e.clockSuspect(uid); reason != "" {
		slog.Warn("WireGuard handshake timed out and the clock seems wrong", "clock", reason)
		return errClockUnsynchronized
	}
	return e.offlineOr(ctx, fallback)
}

// openVPNFailure is the error of an OpenVPN connection that failed with
// code, once OpenVPN is stopped and the protection back in its prepared
// phase. A server certificate that the local verification refused for its
// dates (not yet valid, or expired) points at the clock of this computer, so
// it gets the code of contract C8. A server that never answered, a
// connection that timed out, wherever it was, and a TLS negotiation that
// failed are what a sign-in page holding the network looks like: the portal probe decides
// first (contract C7), as for a WireGuard handshake that timed out. A server
// that fell silent once it had the certificate of this device is not
// suspected of refusing it while this computer is offline. log is
// the output of that OpenVPN process (ovpn.Process.RecentLog).
func (e *Engine) openVPNFailure(ctx context.Context, code string, log []string) *ipc.Error {
	if code == "openvpn_certificate_validation_failed" && ovpn.CertificateDateRefused(log) {
		slog.Warn("OpenVPN refused the server certificate for its dates: the clock seems wrong")
		return errClockUnsynchronized
	}
	switch code {
	case "openvpn_no_server_response", "openvpn_connection_timeout", "openvpn_client_certificate_unconfirmed", "openvpn_tls_handshake_failed":
		logForeignUplink()
		if portal := e.portalOr(ctx, nil); portal != nil {
			return portal
		}
	}
	failure := &ipc.Error{Code: code, Message: "The OpenVPN connection failed."}
	if code == "openvpn_client_certificate_unconfirmed" {
		return e.offlineOr(ctx, failure)
	}
	return failure
}
