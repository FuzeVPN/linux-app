// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"errors"
	"log/slog"
	"os"

	"golang.org/x/sys/unix"

	"github.com/FuzeVPN/linux-app/daemon/internal/vault"
)

// labelAttr holds the SELinux context of a file. Tests may use another
// attribute where SELinux is not enabled.
var labelAttr = "security.selinux"

// Under SELinux a file the service creates in /etc gets the type of the
// directory, etc_t, not the type of the file it replaces: resolv.conf is
// net_conf_t, and NetworkManager may only replace a resolv.conf of that
// type. Once FuzeVPN had written it, NetworkManager could no longer apply
// the DNS servers of a new network, even after the disconnection. So each
// replacement of resolv.conf takes the context of the file it replaces.
// Without SELinux there is no such attribute and nothing is done. Tests
// replace these functions.
var (
	fileLabel    = lgetLabel
	setFileLabel = func(f *os.File, label []byte) error {
		return unix.Fsetxattr(int(f.Fd()), labelAttr, label, 0)
	}
	setLinkLabel = func(path string, label []byte) error {
		return unix.Lsetxattr(path, labelAttr, label, 0)
	}
)

// lgetLabel returns the SELinux context of path itself (a symbolic link is
// not followed), or nil where it has none.
func lgetLabel(path string) []byte {
	buf := make([]byte, 256)
	for {
		n, err := unix.Lgetxattr(path, labelAttr, buf)
		if errors.Is(err, unix.ERANGE) && len(buf) < 4096 {
			buf = make([]byte, 2*len(buf))
			continue
		}
		if err != nil || n <= 0 {
			return nil
		}
		return buf[:n]
	}
}

// replaceResolvConf writes data over path, with the SELinux context of the
// file it replaces. A context that cannot be kept is logged: the DNS of the
// tunnel still has to be applied.
func replaceResolvConf(path string, data []byte) error {
	label := fileLabel(path)
	return vault.WriteFileAtomicPrepared(path, data, 0o644, func(f *os.File) {
		if label == nil {
			return
		}
		if err := setFileLabel(f, label); err != nil {
			slog.Warn("the SELinux context of resolv.conf could not be kept", "path", path, "error", err)
		}
	})
}

// labelLike gives the symbolic link at link the SELinux context of path.
func labelLike(link, path string) {
	label := fileLabel(path)
	if label == nil {
		return
	}
	if err := setLinkLabel(link, label); err != nil {
		slog.Warn("the SELinux context of resolv.conf could not be kept", "path", path, "error", err)
	}
}
