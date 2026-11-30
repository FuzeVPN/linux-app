#!/bin/sh
# fuzevpn-core: purge (dpkg) removes the identities and settings of every
# account. An rpm erase keeps them, as rpm does for state directories.
set -e

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [ "$1" = "purge" ]; then
    rm -rf /var/lib/fuzevpn
fi
exit 0
