#!/bin/sh
# fuzevpn-core: on removal (not upgrade), stop the service and remove every
# FuzeVPN network rule so the computer keeps its normal connection.
#
# Disabling only removes symbolic links and works without a running systemd
# (chroot, image build): it is always done, so no link to a removed unit is
# left in /etc/systemd/system/*.wants. Stopping needs a running systemd.
set -e

# Test hook (packaging/tests/run.sh): prefix of the paths below. Empty when
# the package manager runs the script.
root=${FUZEVPN_PKG_ROOT:-}

removing=0
case "$1" in
    remove|purge|0) removing=1 ;;
esac

if [ "$removing" = 1 ]; then
    if [ -d "$root/run/systemd/system" ]; then
        # deb-systemd-invoke honours policy-rc.d on Debian.
        if command -v deb-systemd-invoke >/dev/null 2>&1; then
            deb-systemd-invoke stop fuzevpnd.service >/dev/null 2>&1 || true
        else
            systemctl stop fuzevpnd.service >/dev/null 2>&1 || true
        fi
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable fuzevpnd.service >/dev/null 2>&1 || true
        systemctl disable fuzevpnd-early-boot.service >/dev/null 2>&1 || true
    fi
    if [ -x "$root/usr/sbin/fuzevpnd" ]; then
        "$root/usr/sbin/fuzevpnd" --recover-network >/dev/null 2>&1 || true
    fi
    # A later reinstallation (dpkg passes it the old version, as for an
    # upgrade) must enable the service again.
    mkdir -p "$root/var/lib/fuzevpn" && touch "$root/var/lib/fuzevpn/.package-removed"
fi
exit 0
