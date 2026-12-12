// SPDX-License-Identifier: MPL-2.0

package vault

import "golang.org/x/sys/unix"

// statHome returns the mark of the directory at path, false when there is no
// directory there or the file system does not record creation times. It
// never triggers an automount, and takes what a network file system has in
// its cache.
func statHome(path string) (homeMark, bool) {
	const want = unix.STATX_TYPE | unix.STATX_INO | unix.STATX_BTIME
	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, unix.AT_NO_AUTOMOUNT|unix.AT_STATX_DONT_SYNC, want, &stx); err != nil {
		return homeMark{}, false
	}
	if stx.Mask&want != want || stx.Mode&unix.S_IFMT != unix.S_IFDIR {
		return homeMark{}, false
	}
	return homeMark{Inode: stx.Ino, Born: stx.Btime.Sec*1_000_000_000 + int64(stx.Btime.Nsec)}, true
}
