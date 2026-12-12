#!/bin/sh
# fuzevpn-core: on removal (not upgrade), stop the service and remove every
# FuzeVPN network rule so the computer keeps its normal connection.
#
# Disabling only removes symbolic links and works without a running systemd
# (chroot, image build): it is always done, so no link to a removed unit is
# left in /etc/systemd/system/*.wants. Stopping needs a running systemd.
#
# The recovery is asked in every case. fuzevpnd itself tells whether it runs
# from the root directory of the running system: in a chroot (package removed
# from another root, image build), the network is the one of the system that
# runs, so it only forgets the protection saved in the chroot.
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
        # A failure does not stop the removal, but it is said: the rules
        # left may block the network, and the command that removes them
        # goes away with the package.
        if ! recovery=$("$root/usr/sbin/fuzevpnd" --recover-network 2>&1); then
            {
                echo "fuzevpn: the network rules of FuzeVPN could not be removed:"
                [ -z "$recovery" ] || echo "$recovery"
                echo "fuzevpn: if the network stays blocked, restart the computer, or run as root:"
                echo "fuzevpn:   nft delete table inet fuzevpn; nft delete table arp fuzevpn"
            } >&2
        fi
    fi
    # A later reinstallation (dpkg passes it the old version, as for an
    # upgrade) must enable the service again.
    mkdir -p "$root/var/lib/fuzevpn" && touch "$root/var/lib/fuzevpn/.package-removed"
fi
exit 0
