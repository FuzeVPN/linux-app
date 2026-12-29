#!/bin/sh
# fuzevpn-core: before a reinstallation, note the removal that preceded it;
# before an upgrade from 1.0.0, restore the comment line of an APT source
# written by hand from the 1.0.0 instructions; before a first installation,
# add the architecture to one written from the instructions of 1.0.1 to 1.0.7.
#
# dpkg names the old version to the postinst for a reinstallation as for an
# upgrade, and only an upgrade may leave the units as they are. The marker the
# removal left in /var/lib/fuzevpn tells them apart, but an administrator may
# have erased that directory since: dpkg tells the preinst which one it is.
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
# The instructions of 1.0.1 to 1.0.7 wrote the packaged file of those versions,
# without Architectures. Where the package was already installed, dpkg knows
# that text and replaces it. On a first installation, dpkg would ask about any
# file that differs from the packaged one: with the missing line, the file is
# the packaged one.
#
# Rendered by tools/build-packages.sh (repository URL, architecture). rpm
# passes 1 or 2 and has no APT source: nothing to do.
set -e

# Test hook (packaging/tests/run.sh): prefix of the paths below. Empty when
# the package manager runs the script.
root=${FUZEVPN_PKG_ROOT:-}
source_file=$root/etc/apt/sources.list.d/fuzevpn.sources

# dpkg: "upgrade <old-version>", "install <old-version>" after a removal that
# kept the conffiles, or "install" alone for a first installation.
case "$1" in
    upgrade|install) ;;
    *) exit 0 ;;
esac
if [ "$1" = install ] && [ -n "$2" ]; then
    (umask 077; mkdir -p "$root/var/lib/fuzevpn" && touch "$root/var/lib/fuzevpn/.package-removed")
fi
if [ ! -f "$source_file" ] || [ -L "$source_file" ]; then
    exit 0
fi

comment='# FuzeVPN updates. Installed by the fuzevpn-core package.'
manual='Types: deb
URIs: @REPO_URL@/apt
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/fuzevpn-archive-keyring.gpg'
start="$comment
Types: deb
URIs: @REPO_URL@/apt
Suites: stable
Components: main"
key='Signed-By: /etc/apt/keyrings/fuzevpn-archive-keyring.gpg'

if [ -n "$2" ]; then
    known=$manual
    wanted=$comment'
'$manual
else
    known=$start'
'$key
    wanted=$start'
Architectures: @PKG_ARCH@
'$key
fi

# apt ignores this name (no .list or .sources extension).
tmp=$source_file.fuzevpn-new
trap 'rm -f "$tmp"' EXIT
printf '%s\n' "$known" >"$tmp"
if cmp -s "$tmp" "$source_file"; then
    printf '%s\n' "$wanted" >"$tmp"
    chmod 0644 "$tmp"
    mv -f "$tmp" "$source_file"
fi
exit 0
