#!/bin/sh
# fuzevpn-core: before an upgrade from 1.0.0, restore the comment line of an
# APT source written by hand from the 1.0.0 instructions.
#
# Those instructions wrote /etc/apt/sources.list.d/fuzevpn.sources without
# the comment line of the packaged file. dpkg asked about the conffile at the
# 1.0.0 installation, and the default answer kept the hand-written file, which
# dpkg has recorded since as changed by the administrator. The packaged file
# changes in this version (Signed-By names /etc/apt/keyrings), so dpkg would
# ask again: a non-interactive upgrade would fail ("end of file on stdin at
# conffile prompt") and unattended-upgrades would hold the package back for
# good. The hand-written text differs from the 1.0.0 packaged file only by
# that comment line: once it is restored, the file is the unchanged 1.0.0
# conffile, which dpkg then replaces silently. Any other content is a real
# local change and stays dpkg's question to the administrator.
#
# Rendered by tools/build-packages.sh (@REPO_URL@). rpm passes 1 or 2 and
# has no APT source: nothing to do.
set -e

# Test hook (packaging/tests/run.sh): prefix of the paths below. Empty when
# the package manager runs the script.
root=${FUZEVPN_PKG_ROOT:-}
source_file=$root/etc/apt/sources.list.d/fuzevpn.sources

# dpkg: "upgrade <old-version>", or "install <old-version>" after a removal
# that kept the conffiles.
case "$1" in
    upgrade|install) [ -n "$2" ] || exit 0 ;;
    *) exit 0 ;;
esac
if [ ! -f "$source_file" ] || [ -L "$source_file" ]; then
    exit 0
fi

comment='# FuzeVPN updates. Installed by the fuzevpn-core package.'
manual='Types: deb
URIs: @REPO_URL@/apt
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/fuzevpn-archive-keyring.gpg'

# apt ignores this name (no .list or .sources extension).
tmp=$source_file.fuzevpn-new
trap 'rm -f "$tmp"' EXIT
printf '%s\n' "$manual" >"$tmp"
if cmp -s "$tmp" "$source_file"; then
    printf '%s\n%s\n' "$comment" "$manual" >"$tmp"
    chmod 0644 "$tmp"
    mv -f "$tmp" "$source_file"
fi
exit 0
