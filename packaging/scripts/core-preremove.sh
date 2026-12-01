#!/bin/sh
# fuzevpn-core: on removal (not upgrade), stop the service and remove every
# FuzeVPN network rule so the computer keeps its normal connection.
set -e

removing=0
case "$1" in
    remove|purge|0) removing=1 ;;
esac

if [ "$removing" = 1 ]; then
    if [ -d /run/systemd/system ]; then
        systemctl disable --now fuzevpnd.service fuzevpnd-early-boot.service >/dev/null 2>&1 || true
    fi
    if [ -x /usr/sbin/fuzevpnd ]; then
        /usr/sbin/fuzevpnd --recover-network >/dev/null 2>&1 || true
    fi
    # A later reinstallation (dpkg passes it the old version, as for an
    # upgrade) must enable the service again.
    mkdir -p /var/lib/fuzevpn && touch /var/lib/fuzevpn/.package-removed
fi
exit 0
