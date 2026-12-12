// SPDX-License-Identifier: MPL-2.0

//go:build !linux

package vault

// statHome has no creation time to read outside Linux: no home directory is
// ever marked.
func statHome(string) (homeMark, bool) { return homeMark{}, false }
