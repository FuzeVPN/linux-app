#!/bin/sh
# fuzevpn-core: purge (dpkg) removes the identities and settings of every
# account. An rpm erase has no purge: it removes the secrets of every account
# (sessions, WireGuard and OpenVPN private keys in users/) and keeps only the
# machine settings, as rpm does for state directories. A dpkg remove keeps
# everything until the purge.
set -e

# Test hook (packaging/tests/run.sh): prefix of the paths below. Empty when
# the package manager runs the script.
root=${FUZEVPN_PKG_ROOT:-}

if [ -d "$root/run/systemd/system" ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
case "$1" in
    purge) rm -rf "$root/var/lib/fuzevpn" ;;
    0) rm -rf "$root/var/lib/fuzevpn/users" ;;
esac
exit 0
